"""detect-secrets off the event loop (issue #518).

No server and no database. `assetwork.scan_batch` used to run
detect-secrets in process, on the loop, file after file with no await
between them; production's stall watchdog caught it holding the single
uvicorn worker for 6-19 s per batch of large bundles. It now runs in one
long-lived worker process (`app/dsworker.py`).

Asserted here, all on synthetic ACME fixtures:

  * a lag ticker beside `scan_batch` over a batch of large minified JS,
    detect-secrets on: the loop is never held past MAX_BLOCK_S. The SAME
    ticker beside the old in-process loop is asserted to blow the bound,
    so the fixture is heavy enough that a regression would fail;
  * parity: the worker's findings equal the in-process scan's, field for
    field -- rule, line, severity, fingerprint, value -- including the
    `implausible_secret` filtering and the entropy-blob drop;
  * a file the worker cannot scan (timeout, missing file) is None and
    fails the batch's `ok`, never an empty "clean" list;
  * the worker is reused, not spawned per file, and is retired after
    `max_files`.

The fake credentials are assembled at run time so this file itself
carries nothing a secret scanner would flag.
"""
import asyncio
import dataclasses
import os
import pathlib
import random
import string
import sys
import tempfile
import time

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

import app.assetscan as AS  # noqa: E402
import app.assetwork as AW  # noqa: E402
import app.dsworker as DW  # noqa: E402

passed = 0


def check(label, cond, got=None):
    global passed
    if not cond:
        raise AssertionError(f"{label}: {got!r}")
    passed += 1
    print(f"  PASS  {label}" + (f"  {got}" if got is not None else ""), flush=True)


#: The longest the loop may be held while a batch is scanned. Prod
#: alerts at 0.5 s; the issue's bound.
MAX_BLOCK_S = 0.5

if not AS.available().get("detect-secrets"):
    raise SystemExit("detect-secrets is not installed; this suite proves nothing")

rnd = random.Random(518)


def minified_bundle(kib: int) -> str:
    """A large minified-looking JS bundle: short identifiers, short
    string literals, wrapped at 4,000 columns like a minifier's output."""
    parts, n = [], 0
    while n < kib * 1024:
        w = "".join(rnd.choice(string.ascii_letters) for _ in range(rnd.randint(3, 10)))
        v = "".join(rnd.choice(string.ascii_letters + string.digits)
                    for _ in range(rnd.randint(4, 14)))
        s = f'var {w}=function(a,b){{return a.{w}("{v}",b)||{rnd.randint(0, 999)}}};'
        parts.append(s)
        n += len(s)
    flat = "".join(parts)
    return "\n".join(flat[i:i + 4000] for i in range(0, len(flat), 4000))


def token(alphabet: str, n: int) -> str:
    return "".join(rnd.choice(alphabet) for _ in range(n))


# Known fake secrets, built at run time. A named vendor shape, a keyword
# assignment, and a few high-entropy literals; plus things
# `implausible_secret` must drop (a URL, a digest-length hex).
B64 = string.ascii_letters + string.digits + "+/"
AKID = "AK" + "IA" + token(string.ascii_uppercase + "234567", 16)
CONFIG_FIXTURE = "\n".join([
    "// ACME portal config -- synthetic test fixture",
    f'var awsKey = "{AKID}";',
    f'var aws_secret_access_key = "{token(B64, 40)}";',
    f'const password = "{token(string.ascii_letters + string.digits, 20)}";',
    f'var blob = "{token(B64, 48)}";',
    f'var hex = "{token("0123456789abcdef", 40)}";',
    'var cdn = "https://cdn.acme.example/static/js/app.min.js";',
    "\r".join(["var a=1;", f'var b = "{token(B64, 44)}";']),   # lone CR
    f'var tail = "{token(B64, 52)}";',
])
# A generated file: past MAX_ENTROPY_PER_FILE entropy strings, all dropped,
# while the named shape in it survives.
BLOB_FIXTURE = "\n".join(
    [f'var k{i} = "{token(B64, 40)}";' for i in range(AS.MAX_ENTROPY_PER_FILE + 5)]
    + [f'var awsKey = "{"AK" + "IA" + token(string.ascii_uppercase + "234567", 16)}";'])

HEAVY = [(100 + i, f"static/js/chunk-{i}.acme.min.js", minified_bundle(1536))
         for i in range(4)]
# detect-secrets' config/YAML transformers, CRLF lines, and a non-text
# extension it refuses by name -- each a branch of `scan_file` that the
# in-memory scan has to reproduce.
YAML_FIXTURE = "\r\n".join([
    "# ACME service settings -- synthetic",
    "service:",
    f"  password: {token(string.ascii_letters + string.digits, 24)}",
    f"  api_key: '{token(B64, 40)}'",
    f"  aws_access_key_id: {'AK' + 'IA' + token(string.ascii_uppercase + '234567', 16)}",
])
INI_FIXTURE = "\n".join([
    "[acme]",
    f"password = {token(string.ascii_letters + string.digits, 22)}",
    f"token = {token(B64, 44)}",
])
FIXTURES = [
    (1, "src/config.js", CONFIG_FIXTURE),
    (4, "deploy/acme.yaml", YAML_FIXTURE),
    (5, "conf/acme.ini", INI_FIXTURE),
    (6, "img/logo.png", CONFIG_FIXTURE),
    (2, "static/js/sprites.js", BLOB_FIXTURE),
    (3, "index.html", "<html><body>ACME</body></html>"),
]


def only_detect_secrets():
    """scan_batch with opengrep/trufflehog switched off: this suite is
    about the detect-secrets half, and CI may not have the binaries."""
    return {"opengrep": False, "detect-secrets": True, "trufflehog": False}


AS.available = only_detect_secrets


async def lag_beside(coro_fn):
    """Run `coro_fn()` with a 20 ms ticker beside it; return (result,
    longest gap between ticks)."""
    gaps = [0.0]
    stop = asyncio.Event()

    async def ticker():
        last = time.monotonic()
        while not stop.is_set():
            await asyncio.sleep(0.02)
            now = time.monotonic()
            gaps.append(now - last - 0.02)
            last = now

    t = asyncio.create_task(ticker())
    await asyncio.sleep(0.05)
    try:
        result = await coro_fn()
    finally:
        stop.set()
        await t
    return result, max(gaps)


def file_based_reference(path, body):
    """detect-secrets' own `scan_file` over a REAL file -- what the sweep
    did before the in-memory scan -- through the same post-processing.
    The yardstick for `_ds_in_memory`."""
    from detect_secrets.core import scan as ds_scan
    from detect_secrets.settings import default_settings
    with tempfile.TemporaryDirectory(prefix="oddjob-ds-") as d:
        fp = os.path.join(d, "subject" + (os.path.splitext(path)[1][:8] or ".txt"))
        with open(fp, "w", encoding="utf-8", errors="replace") as fh:
            fh.write(body)
        with default_settings():
            return AS._drop_entropy_blobs(
                path, AS._findings_from(path, ds_scan.scan_file(fp)))


def as_dicts(found):
    return sorted((dataclasses.asdict(f) for f in found),
                  key=lambda d: (d["line"] or 0, d["rule"], d["fingerprint"]))


async def old_in_process(items):
    """The code #518 removed, verbatim in effect: detect-secrets on the
    loop, one file after another, no await between them."""
    out = {i: [] for i, _, _ in items}
    for fid, fpath, fbody in items:
        for f in AS.scan_detect_secrets(fpath, fbody):
            out[fid].append(f)
    return out, True


async def main():
    # Warm the worker so the measured run is the steady state the sweep
    # sees (the worker is long-lived); its startup is not on the loop
    # anyway, but this keeps the timing honest.
    await DW.worker.scan("/nonexistent/acme-warmup.js", "warmup.js")

    # --- the loop is not held --------------------------------------------
    (found, ok), lag_new = await lag_beside(lambda: AW.scan_batch(HEAVY + FIXTURES))
    check("scan_batch completed and says so", ok is True, ok)
    check(f"loop never held past {MAX_BLOCK_S}s with detect-secrets on "
          f"({len(HEAVY)} x 1.5 MiB minified JS)", lag_new < MAX_BLOCK_S,
          f"max lag {lag_new:.3f}s")

    _, lag_old = await lag_beside(lambda: old_in_process(HEAVY + FIXTURES))
    check("...and the old in-process loop over the same batch DOES blow the "
          "bound (the fixture is heavy enough to catch a regression)",
          lag_old > MAX_BLOCK_S, f"max lag {lag_old:.3f}s")

    # --- parity --------------------------------------------------------------
    for fid, path, body in HEAVY + FIXTURES:
        want = as_dicts(AS.scan_detect_secrets(path, body))
        got = as_dicts(found[fid])
        check(f"identical findings for {path}", got == want,
              f"{len(got)} finding(s)" if got == want else (got, want))
        ref = as_dicts(file_based_reference(path, body))
        check(f"...and identical to detect-secrets' scan_file over a real "
              f"file for {path}", got == ref,
              f"{len(ref)} finding(s)" if got == ref else (got, ref))
    check("the YAML/INI fixtures exercise the transformers (they find things)",
          bool(found[4]) and bool(found[5]), (len(found[4]), len(found[5])))
    check("a non-text extension is refused by name, as scan_file refuses it",
          found[6] == [], found[6])
    cfg = found[1]
    rules = {f.rule for f in cfg}
    check("the named AWS key shape is found", "AWS Access Key" in rules, rules)
    check("its value is carried for the sealed store, never in the title",
          any(f.secret == AKID for f in cfg) and all(AKID not in f.title for f in cfg))
    check("implausible values (a URL) are filtered",
          not any(f.secret and "acme.example" in f.secret for f in cfg))
    check("a lone CR keeps the line numbering of the in-process scan",
          [f.line for f in cfg] == [f.line for f in AS.scan_detect_secrets(
              "src/config.js", CONFIG_FIXTURE)])
    blob_rules = {f.rule for f in found[2]}
    check("a generated file's entropy strings are dropped, its named key kept",
          blob_rules == {"AWS Access Key"}, blob_rules)
    check("fingerprints are the in-process ones",
          {f.fingerprint for f in cfg}
          == {f.fingerprint for f in AS.scan_detect_secrets("src/config.js",
                                                             CONFIG_FIXTURE)})

    # --- reuse, not one process per file ------------------------------------
    check("one worker served the whole batch (and the warm-up)",
          DW.worker.spawned == 1, DW.worker.spawned)

    # --- could not scan is never clean --------------------------------------
    missing = await DW.worker.scan("/nonexistent/acme.js", "acme.js")
    check("a file the worker cannot read is None, not []", missing is None, missing)

    slow = DW.DetectSecretsWorker(timeout_s=0.05)
    real_worker, DW.worker = DW.worker, slow
    try:
        (_, ok_slow), _lag = await lag_beside(lambda: AW.scan_batch(HEAVY[:1]))
    finally:
        DW.worker = real_worker
    check("a file that runs past the timeout fails the batch's ok "
          "(stays queued, not stamped clean)", ok_slow is False, ok_slow)
    check("...and the stuck worker was killed", slow.timeouts == 1
          and slow._proc is None, (slow.timeouts, slow._proc))

    # --- retired after max_files, so its high-water mark does not stay ------
    short = DW.DetectSecretsWorker(max_files=2)
    for fid, path, body in FIXTURES[:3] * 2:
        with tempfile.TemporaryDirectory() as d:
            p = os.path.join(d, f"{fid}.js")
            with open(p, "w") as fh:
                fh.write(body)
            await short.scan(p, path)
    check("a worker is retired and replaced after max_files",
          short.spawned == 3, short.spawned)
    await short.close()
    await slow.close()
    await DW.worker.close()
    check("close() ends the worker", DW.worker._proc is None)
    print(f"\n  measured loop lag: worker {lag_new:.3f}s, in-process {lag_old:.3f}s",
          flush=True)


asyncio.run(main())
print(f"\n{passed} passed, 0 failed")
