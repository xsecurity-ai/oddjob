"""detect-secrets in a separate, long-lived process (issue #518).

The asset sweep's other two scanners (opengrep, trufflehog) were always
subprocesses. detect-secrets is a Python LIBRARY, so it ran in-process --
on the event loop, file after file with no await between them. It is pure
CPU (line-based regex plugins plus Shannon entropy on every line of a
minified bundle), and one batch of large assets held the single uvicorn
worker's loop for 6-19 s at a time: every request, websocket and Ghost
check-in waited. The stall watchdog named it every time.

Why a PROCESS and not `asyncio.to_thread`: a CPU-bound Python thread
still holds the GIL for most of its run, and the loop only gets it back
at the interpreter's switch interval -- so a thread turns one 19 s stall
into 19 s of a loop that crawls. A separate interpreter has its own GIL;
the loop's only cost is reading one JSON line per file.

Shape, and why each part is the way it is:

  * ONE worker, reused across files and sweeps, never one spawn per file:
    importing detect-secrets and building its plugin set is most of a
    second, and paying it per file would be the opengrep startup mistake
    over again. Calls are serialized by a lock, which is also what
    `default_settings()` needs -- it swaps module-global state in and out
    and is not safe to run concurrently.
  * Its memory is bounded twice: an address-space ceiling set between
    fork and exec (`DS_MEM_LIMIT_BYTES`; CPython's virtual size tracks
    its resident size closely, unlike a Go binary's), and a restart after
    `MAX_FILES_PER_WORKER` files, so whatever the interpreter's allocator
    keeps after the largest file it has seen does not stay resident for
    the life of the app. The application is the process that has been
    OOM-killed before; this one is small and disposable.
  * The BODY never crosses the pipe. `assetwork.scan_batch` has already
    written every file of the batch to its temporary directory for
    opengrep and trufflehog, so the worker is handed that path and reads
    the bytes itself -- no second multi-megabyte copy in the app's heap.
    What comes back is plain `Finding` data, one JSON line per file.
  * Every file is bounded in time (`FILE_TIMEOUT_S`). A file that runs
    past it, a worker that dies, or a scan that raises is reported as
    "could not scan" (`None`), never as an empty result: an empty list
    means read-and-clean, and the caller stamps that file scanned for
    ever. On a timeout the worker is killed, which is the only way to stop
    a pure-Python loop, and the next file starts a fresh one.

Run as `python -m app.dsworker`; the stdin/stdout protocol is private to
this module.
"""
from __future__ import annotations

import asyncio
import dataclasses
import json
import logging
import os
import resource
import sys
import time

log = logging.getLogger("oddjob.dsworker")

_BACKEND_DIR = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def _env_float(name: str, default: float) -> float:
    try:
        return float(os.environ.get(name) or default)
    except ValueError:
        return default


#: Longest one file may take. Generous: the worst whole BATCH measured
#: in production was 19 s, and one 8 MB bundle is a fraction of that. A
#: file that still runs past it is pathological, and is reported as not
#: scanned rather than allowed to hold the sweep.
FILE_TIMEOUT_S = _env_float("ODDJOB_DS_FILE_TIMEOUT_S", 120.0)

#: Files one worker process handles before it is retired and replaced.
#: Bounds how long a high-water mark from one large file stays resident;
#: the replacement costs one interpreter start, well under a second.
MAX_FILES_PER_WORKER = int(_env_float("ODDJOB_DS_MAX_FILES_PER_WORKER", 256))

#: Address-space ceiling for the worker. detect-secrets over the largest
#: file the fetcher keeps (8 MB) stays in the low hundreds of MB; a
#: worker that needs more than this has gone wrong, and failing that one
#: file is better than letting it grow into the container's limit.
DS_MEM_LIMIT_BYTES = 1536 * 1024 * 1024

#: One response line can carry up to `assetscan.MAX_PER_FILE` findings,
#: each with its value and detail: far past asyncio's 64 KB default.
_LINE_LIMIT = 16 * 1024 * 1024


def _bound_worker_memory() -> None:
    """Runs in the forked child, before exec. Best effort, never raises.

    Same rules as `assetscan._bound_memory`: macOS refuses RLIMIT_AS, an
    exception here would fail the spawn itself, and nothing may be logged
    between fork and exec.
    """
    try:
        resource.setrlimit(resource.RLIMIT_AS,
                           (DS_MEM_LIMIT_BYTES, DS_MEM_LIMIT_BYTES))
    except (AttributeError, ValueError, OSError):
        pass


class DetectSecretsWorker:
    """The app-side handle on the worker process. One per app process."""

    def __init__(self, timeout_s: float | None = None,
                 max_files: int | None = None) -> None:
        self.timeout_s = timeout_s if timeout_s is not None else FILE_TIMEOUT_S
        self.max_files = max_files if max_files is not None else MAX_FILES_PER_WORKER
        self._proc: asyncio.subprocess.Process | None = None
        self._served = 0
        self._lock: asyncio.Lock | None = None
        self._loop: asyncio.AbstractEventLoop | None = None
        # Counters, for tests and for anyone poking at a live process.
        self.spawned = 0
        self.timeouts = 0
        self.failures = 0

    async def _start(self) -> asyncio.subprocess.Process:
        proc = await asyncio.create_subprocess_exec(
            sys.executable, "-m", "app.dsworker",
            stdin=asyncio.subprocess.PIPE, stdout=asyncio.subprocess.PIPE,
            # Inherited: the worker's own warnings belong in the same log.
            stderr=None,
            cwd=_BACKEND_DIR,
            env={**os.environ,
                 "PYTHONPATH": _BACKEND_DIR + (
                     os.pathsep + os.environ["PYTHONPATH"]
                     if os.environ.get("PYTHONPATH") else "")},
            limit=_LINE_LIMIT,
            preexec_fn=_bound_worker_memory)
        self.spawned += 1
        self._served = 0
        return proc

    async def _kill(self) -> None:
        proc, self._proc = self._proc, None
        if proc is None or proc.returncode is not None:
            return
        try:
            proc.kill()
        except ProcessLookupError:
            pass
        try:
            await asyncio.wait_for(proc.wait(), timeout=5)
        except TimeoutError:
            pass

    async def close(self) -> None:
        """Retire the worker: EOF on stdin, then a kill if it lingers."""
        proc, self._proc = self._proc, None
        if proc is None or proc.returncode is not None:
            return
        try:
            if proc.stdin is not None:
                proc.stdin.close()
            await asyncio.wait_for(proc.wait(), timeout=5)
        except (TimeoutError, OSError):
            self._proc = proc
            await self._kill()

    async def scan(self, disk_path: str, name: str):
        """detect-secrets over the file at `disk_path`, reported as `name`.

        -> list[assetscan.Finding], or None when the file could NOT be
        scanned (timeout, worker died, scanner raised). None is never to
        be read as clean.
        """
        from . import assetscan

        loop = asyncio.get_running_loop()
        if self._loop is not loop:
            # A pipe belongs to the loop that opened it. Production has one
            # loop for its whole life; a test harness that calls
            # asyncio.run twice does not, and the old worker is unusable.
            old, self._proc = self._proc, None
            if old is not None and old.returncode is None:
                try:
                    old.kill()
                except ProcessLookupError:
                    pass
            self._loop, self._lock = loop, asyncio.Lock()
        assert self._lock is not None
        async with self._lock:
            if self._proc is not None and (
                    self._proc.returncode is not None
                    or self._served >= self.max_files):
                await self.close()
            if self._proc is None:
                try:
                    self._proc = await self._start()
                except OSError as e:
                    self.failures += 1
                    log.warning("dsworker: could not start (%s)", e)
                    return None
            proc = self._proc
            assert proc.stdin is not None and proc.stdout is not None
            req = json.dumps({"path": disk_path, "name": name}) + "\n"
            try:
                proc.stdin.write(req.encode())
                await proc.stdin.drain()
                line = await asyncio.wait_for(proc.stdout.readline(),
                                              timeout=self.timeout_s)
            except TimeoutError:
                self.timeouts += 1
                log.warning("dsworker: detect-secrets ran past %gs on %s; "
                            "worker killed, file NOT scanned", self.timeout_s,
                            name)
                await self._kill()
                return None
            except (OSError, ValueError, asyncio.LimitOverrunError) as e:
                self.failures += 1
                log.warning("dsworker: worker pipe failed on %s (%s)", name, e)
                await self._kill()
                return None
            self._served += 1
            if not line:
                # EOF: the worker died -- most likely the memory ceiling.
                self.failures += 1
                rc = await proc.wait()
                self._proc = None
                log.warning("dsworker: worker exited rc=%s on %s; file NOT "
                            "scanned", rc, name)
                return None
            try:
                msg = json.loads(line)
            except ValueError:
                self.failures += 1
                await self._kill()
                return None
            if "error" in msg:
                self.failures += 1
                log.warning("dsworker: detect-secrets failed on %s (%s); "
                            "file NOT scanned", name, msg["error"])
                return None
            # JSON has no tuples.
            return [assetscan.Finding(**{**f, "matched": tuple(f.get("matched") or ())})
                    for f in msg.get("findings", [])]


#: The app's one worker.
worker = DetectSecretsWorker()


# ---------------------------------------------------------------- child --


def _serve() -> None:
    """The worker loop: one JSON request per line in, one JSON line out."""
    logging.basicConfig(
        level=logging.INFO, stream=sys.stderr,
        format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    from app import assetscan

    # Imported once, here, so the first file does not pay for it. A
    # failure is not fatal: each request will then report the error and
    # the caller marks the file not-scanned.
    try:
        import detect_secrets.core.scan  # noqa: F401
    except Exception as e:                              # noqa: BLE001
        log.warning("dsworker: detect-secrets unavailable (%s)", e)

    out = sys.stdout
    for raw in sys.stdin:
        try:
            req = json.loads(raw)
            # newline="" so a lone "\r" survives as written: line numbers
            # must match what the in-process scan reported.
            with open(req["path"], encoding="utf-8", errors="replace",
                      newline="") as fh:
                body = fh.read()
            t0 = time.monotonic()
            found = assetscan.detect_secrets_strict(req["name"], body)
            del body
            took = time.monotonic() - t0
            if took > 10:
                log.info("dsworker: %s took %.1fs", req["name"], took)
            resp = {"findings": [dataclasses.asdict(f) for f in found]}
        except Exception as e:                          # noqa: BLE001
            resp = {"error": f"{type(e).__name__}: {e}"[:500]}
        out.write(json.dumps(resp) + "\n")
        out.flush()


if __name__ == "__main__":
    _serve()
