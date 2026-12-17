"""The server end of a live browser: one recording's frames, relayed.

A recording is a conversation (see `app/livedrive.py`), and this module is
the part of it that lives while it is happening:

* it binds the stream a Ghost allocates to the JOB that asked for it, so a
  frame cannot be filed against another operator's recording;
* it queues what the browser says for the one driver watching that job;
* it writes the operator's actions down to that same stream.

Kept apart from `shellhub` deliberately. That hub turns an arriving stream
into a `ShellSession` and writes every byte to `ShellExchange`, which is a
transcript of what was done to a client's host. A recording is not that: it
has no target, no transcript to keep and no `sh` on the far end. Letting it
in would put every recording in C2 as a shell and every keystroke of a
signup into the engagement record.

**Per process, like every other tunnel here.** A Ghost holds one websocket
and it is in one worker; a recording driven from a request served by a
different worker cannot be relayed. Same constraint as the shell and proxy
hubs, same answer: it is true where its socket is.
"""

from __future__ import annotations

import asyncio
import base64
import json
import logging
import time
from collections.abc import Awaitable, Callable
from dataclasses import dataclass, field

from . import agentcrypto, proxytunnel

log = logging.getLogger("oddjob.livebrowser")

#: How many of the browser's lines to hold for a driver that has not read
#: them yet. A recording's control stream is a trace event at a time; a
#: driver that stops reading must not grow this process's memory.
QUEUE_DEPTH = 64

#: One JSON line's ceiling. A 64 KiB RFB chunk is ~85 KiB base64 plus the
#: envelope, so this is comfortably above a real rate-1 line and below
#: anything that could only be a broken stream.
MAX_LINE = 4 * 1024 * 1024

#: The same, for raw RFB bytes on their way to the viewer. Deeper than the
#: control queue because a desktop is a byte stream: a viewer that is
#: momentarily slow (a tab in the background) should catch up rather than
#: have its connection ended.
RFB_DEPTH = 256

Send = Callable[[bytes], Awaitable[None]]


@dataclass(eq=False, frozen=True)
class BrowserTunnel:
    agent_id: int
    send: Send


@dataclass
class Recording:
    """One live recording's relay.

    The job's assigned Ghost is pinned before it receives the desired job.
    A BROWSER frame from any other Ghost is refused.

    Two channels share the stream, and the split is the point:

    * **JSON lines** -- the control vocabulary (`hello`, `trace`, `save`,
      ...). Read from `inbox` by the control socket.
    * **raw RFB** -- `{"t":"rfb",...}` lines on the wire are raw desktop
      bytes once unwrapped. They are moved to `rfb_in` and only the ONE
      viewer socket (`app/desktopview.py`) may read them. The control
      socket never sees them, so a program driving the control stream
      cannot be handed the client's pixels by accident.

    `viewer` is 0 until a viewer authenticates, and `rfb_open` is only sent
    to the Ghost once it is -- a Ghost that started streaming before
    anybody was looking must not have its Desktop stream dropped, so the
    bytes wait in `rfb_in` (bounded) until the viewer reads them.
    """

    job_id: int
    agent_id: int
    project_id: int
    key: bytes
    nonce: str
    origin: str = ""
    last_activity: float = field(default_factory=time.monotonic)
    incoming: int = 0
    outgoing: int = 0
    #: The stream the Ghost allocated for it. 0 until its BROWSER frame.
    stream: int = 0
    tunnel: BrowserTunnel | None = None
    #: Browser JSON lines waiting for the control socket.
    inbox: asyncio.Queue[bytes | None] = field(default_factory=lambda: asyncio.Queue(QUEUE_DEPTH))
    #: Raw RFB from the Ghost waiting for the viewer.
    rfb_in: asyncio.Queue[bytes | None] = field(default_factory=lambda: asyncio.Queue(RFB_DEPTH))
    #: 0 until a viewer has authenticated on the desktop socket.
    viewer: int = 0
    desktop_ready: bool = False
    rfb_opened: bool = False
    #: A failure the viewer reported, for the control socket to render.
    note: str = ""
    #: Set when a viewer attaches; no second viewer shares the stream.
    viewer_attached: bool = False
    #: Newline framing carried between decrypted chunks.
    _carry: bytes = b""
    ended: bool = False

    def binding(self, direction: str, sequence: int) -> bytes:
        return agentcrypto.channel_binding(
            direction, self.agent_id, "BROWSER", f"/record/{self.job_id}", str(sequence), self.nonce
        )

    def browser_said(self, line: bytes) -> None:
        plain = agentcrypto.unseal(
            self.key, line.decode("ascii", "replace"), self.binding("res", self.incoming)
        )
        if plain is None:
            self.finished()
            return
        self.incoming += 1
        self._route(plain)

    def _route(self, plain: bytes) -> None:
        """Feed decrypted bytes into the per-recording line buffer."""
        if self.ended:
            return
        self._carry += plain
        if len(self._carry) > MAX_LINE:
            # The wire is newline JSON; a buffer this long means no newline
            # arrived and nothing can be parsed. Ending the stream is the
            # honest answer -- truncating would corrupt every later line.
            self.finished()
            return
        while not self.ended:
            nl = self._carry.find(b"\n")
            if nl < 0:
                return
            line, self._carry = self._carry[: nl + 1], self._carry[nl + 1 :]
            self._line(line)

    def _line(self, line: bytes) -> None:
        # Only full newline-terminated JSON. No raw fallback: the Ghost's
        # pump reads arbitrary 64 KiB and can split or join lines.
        if not line.strip():
            return
        try:
            msg = json.loads(line)
        except ValueError:
            self.finished()
            return
        if not isinstance(msg, dict):
            self.finished()
            return
        if msg.get("t") == "rfb":
            raw = _b64(msg.get("data"))
            if raw is None:
                self.finished()
                return
            self._rfb(raw)
            return
        self.push_inbox(line)

    def _rfb(self, raw: bytes) -> None:
        # Bounded, and an overflow ends the stream rather than dropping a
        # chunk: an RFB byte stream with a hole in it is not a desktop, and
        # a viewer shown a corrupt picture cannot tell it from a broken app.
        try:
            self.rfb_in.put_nowait(raw)
        except asyncio.QueueFull:
            self.finished()

    def push_inbox(self, line: bytes) -> None:
        try:
            self.inbox.put_nowait(line)
        except asyncio.QueueFull:
            # A DATA chunk can contain a step or part of a larger frame.
            # Dropping any chunk would silently alter the recording.
            self.finished()

    def finished(self) -> None:
        if self.ended:
            return
        self.ended = True
        self._carry = b""
        for q in (self.inbox, self.rfb_in):
            try:
                q.put_nowait(None)
            except asyncio.QueueFull:
                q.get_nowait()
                q.put_nowait(None)


def _b64(value) -> bytes | None:
    if not isinstance(value, str):
        return None
    try:
        return base64.b64decode(value.encode("ascii"), validate=True)
    except (ValueError, UnicodeEncodeError):
        return None


class LiveBrowsers:
    """Recordings this process is relaying, by job id."""

    def __init__(self) -> None:
        self._by_job: dict[int, Recording] = {}
        self._streams: dict[tuple[BrowserTunnel, int], int] = {}
        # Only the newest authenticated connection can bind new jobs.
        self._tunnels: dict[int, BrowserTunnel] = {}
        #: One sequence-number allocation at a time across every writer.
        self._write_lock = asyncio.Lock()

    def tunnel_up(self, agent_id: int, send: Send) -> BrowserTunnel:
        tunnel = BrowserTunnel(agent_id, send)
        self._tunnels[agent_id] = tunnel
        return tunnel

    def tunnel_down(self, tunnel: BrowserTunnel) -> list[int]:
        """End only the streams carried by this connection; pending jobs wait."""
        if self._tunnels.get(tunnel.agent_id) is tunnel:
            del self._tunnels[tunnel.agent_id]
        gone = [job_id for (owner, _), job_id in self._streams.items() if owner is tunnel]
        for job_id in gone:
            self.close(job_id)
        return gone

    def open(
        self,
        job_id: int,
        agent_id: int,
        project_id: int,
        *,
        key: bytes,
        nonce: str,
        origin: str = "",
    ) -> Recording:
        """A recording has started. Any earlier relay for this job ends."""
        self.close(job_id)
        rec = Recording(
            job_id=job_id,
            agent_id=agent_id,
            project_id=project_id,
            key=key,
            nonce=nonce,
            origin=origin,
        )
        self._by_job[job_id] = rec
        return rec

    def bind(self, tunnel: BrowserTunnel, stream: int, job_id: int) -> Recording | None:
        """A BROWSER frame arrived: this Ghost's stream is this job.

        None when the job is not open on this process -- the ordinary case
        for a frame that arrived after the dialog closed, and the caller
        closes the stream rather than leaving a browser running behind a
        dialog nobody is watching.
        """
        rec = self._by_job.get(job_id)
        if rec is None or self._tunnels.get(tunnel.agent_id) is not tunnel:
            return None
        if (
            rec.agent_id != tunnel.agent_id
            or rec.tunnel is not None
            or (tunnel, stream) in self._streams
        ):
            # A second Ghost claiming a recording that another one has
            # already opened. Refused, not swapped: two browsers on one
            # recording would interleave their pages into one flow.
            return None
        rec.tunnel = tunnel
        rec.stream = stream
        self._streams[(tunnel, stream)] = job_id
        return rec

    def get(self, job_id: int) -> Recording | None:
        return self._by_job.get(job_id)

    def by_stream(self, tunnel: BrowserTunnel, stream: int) -> Recording | None:
        job_id = self._streams.get((tunnel, stream))
        return self._by_job.get(job_id) if job_id is not None else None

    def close(self, job_id: int) -> None:
        rec = self._by_job.pop(job_id, None)
        if rec is None:
            return
        if rec.tunnel is not None:
            self._streams.pop((rec.tunnel, rec.stream), None)
        rec.finished()

    def holds(self, job_id: int) -> bool:
        return job_id in self._by_job

    async def write(self, job_id: int, data: bytes) -> bool:
        """Write the server's JSON line down to its browser. -> reached it.

        False rather than raising: a recording whose Ghost is between
        tunnels is ordinary, and the dialog says "not connected" rather
        than the request failing.

        **One writer per recording.** Sequence numbers are allocated under
        one lock, because the control socket and the desktop viewer both
        write now (`{"a":"rfb"}` chunks interleave with `nav`/`stop`) and
        two allocations from the same counter would make the Ghost refuse
        every later frame as a replay.
        """
        rec = self._by_job.get(job_id)
        if rec is None or rec.ended or rec.tunnel is None:
            return False
        try:
            async with self._write_lock:
                if rec.ended:
                    return False
                envelope = agentcrypto.seal(rec.key, data, rec.binding("req", rec.outgoing))
                rec.outgoing += 1
                await rec.tunnel.send(
                    proxytunnel.encode(proxytunnel.DATA, rec.stream, envelope.encode("ascii"))
                )
            rec.last_activity = time.monotonic()
            return True
        except Exception:  # noqa: BLE001
            log.info("recording %d: could not write to the ghost", job_id)
            return False

    async def rfb_write(self, job_id: int, data: bytes) -> bool:
        """The viewer's raw desktop bytes down to the Ghost."""
        import json

        line = (
            json.dumps(
                {"a": "rfb", "data": base64.b64encode(data).decode("ascii")}, separators=(",", ":")
            )
            + "\n"
        ).encode()
        return await self.write(job_id, line)

    async def open_desktop(self, job_id: int) -> bool:
        """Tell the Ghost to start streaming. Only once a viewer is ready.

        Recorded on the relay so a reconnecting viewer, or a Ghost asked
        twice by a slow loop, does not get a second `rfb_open`.
        """
        rec = self._by_job.get(job_id)
        if rec is None or rec.rfb_opened or not rec.viewer:
            return False
        rec.rfb_opened = True
        if not await self.write(job_id, b'{"a":"rfb_open"}\n'):
            rec.rfb_opened = False
            return False
        return True


#: One per process, like the shell and proxy hubs.
live = LiveBrowsers()


def consume(tunnel: BrowserTunnel, frame: proxytunnel.Frame) -> bool:
    """Route one BROWSER/DATA/CLOSE frame. -> whether it was a recording's.

    False means "not a browser frame", and the caller carries on to the
    shell handling it always did. Kept synchronous because it touches no
    database: what a recording does to a job row is the driver's business,
    and the driver is the thing that knows which job a person is looking at.
    """
    if frame.kind == proxytunnel.BROWSER:
        job_id = proxytunnel.decode_browser(frame)
        live.bind(tunnel, frame.stream, job_id)
        # Consumed either way. An unbound BROWSER means the dialog closed
        # before the browser started, and the caller closes the stream --
        # a browser nobody is watching must not keep running.
        return True
    if frame.kind == proxytunnel.DATA:
        rec = live.by_stream(tunnel, frame.stream)
        if rec is None:
            return False
        rec.browser_said(frame.payload)
        return True
    if frame.kind == proxytunnel.CLOSE:
        rec = live.by_stream(tunnel, frame.stream)
        if rec is None:
            return False
        live.close(rec.job_id)
        return True
    return False
