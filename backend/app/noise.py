"""The noise governor: how hard Oddjob leans on one host.

An authorisation letter says more than "these hosts". It says how
much noise the client will tolerate on them, and that is a dial, not a
switch: a fragile estate under change-freeze wants one request every
couple of seconds, a lab wants everything at once, and most
engagements want something in between. Before this the pace Oddjob's
own fetchers used was a constant in whatever module happened to be
sending -- `assetwork` serialised per host and ran eight hosts at
once, and nobody could turn that down for the one engagement that
needed it.

So the pace is a per-engagement setting -- `Project.noise_profile`,
one of `quiet | balanced | aggressive` -- and this module turns that
word into numbers and enforces them. It governs the requests ODDJOB
ITSELF sends to a target; the forward-deployed Ghost scanners get the
same intent through their own low-and-slow flags, which is a
follow-up (see the PR) and not this module.

# What a profile controls

    rate         requests per second, per host. The steady state.
    burst        how many may go at once before the rate bites --
                 the token-bucket capacity, so a host that has been
                 quiet for a while absorbs a small burst and then
                 settles to `rate`.
    in_flight    concurrent requests to ONE host. Distinct from
                 burst: burst is "how many in a moment", in_flight is
                 "how many unanswered at once", and a slow server
                 pins the second without touching the first.
    jitter       a random pause before each request, so a paced
                 sweep does not arrive as a metronome a WAF can key
                 on. 0 on `aggressive`, where blending in is not the
                 point.
    backoff      what a 429 or a 503 buys the host: an exponential
                 cooldown during which nothing is sent to it, because
                 a server saying "too many" is answered by stopping,
                 not by retrying into the wall it just put up.

# Enforcement is in-process and per host

The state -- buckets, semaphores, cooldowns -- lives in the
`NoiseGovernor` instance and is keyed on the hostname a request will
actually reach. It is deliberately not shared across processes: a
Ghost is a different sender on a different machine and paces itself,
and two Oddjob workers pacing one host independently is a
known, bounded overshoot (at most one process's worth) that a
cross-process lock would cost far more to remove than it is worth.

The pure parts -- the profile table, the back-off curve, which status
codes are a throttle -- are functions with no clock, so they test
without sleeping. The governor wraps them in the one async context
manager a caller needs: `async with gov.slot(host): ...`.
"""
from __future__ import annotations

import asyncio
import random
from contextlib import asynccontextmanager
from dataclasses import dataclass
from time import monotonic

#: The three words a `Project.noise_profile` may hold, least to most
#: noisy. Kept here, like the other project-vocabulary tuples in
#: `models.py` point at, so `schemas.py` validates against one source.
NOISE_PROFILES = ("quiet", "balanced", "aggressive")

#: The profile every project has until somebody chooses otherwise.
#: Not `quiet`: a default that quietly made every existing sweep eight
#: times slower on upgrade would be a surprise nobody asked for, and
#: not `aggressive` either, for the obvious reason. `balanced` is close
#: to the pace Oddjob already used.
DEFAULT_PROFILE = "balanced"


@dataclass(frozen=True)
class Pacing:
    """The numbers one profile resolves to. Immutable: a running
    governor holds one and never edits it, so two hosts under the same
    profile cannot drift."""
    rate: float          # requests/second/host, steady state
    burst: int           # token-bucket capacity
    in_flight: int       # concurrent requests to one host
    jitter: float        # max random pre-request pause, seconds
    backoff_base: float  # first cooldown on a throttle, seconds
    backoff_max: float   # ceiling the exponential cooldown stops at


#: Word -> numbers. The one place the profiles are defined.
_PROFILES: dict[str, Pacing] = {
    # One request every two seconds, one at a time, half-second jitter,
    # and a 429 costs five seconds that doubles. For the estate where
    # the engagement is really "touch it as little as you can".
    "quiet": Pacing(rate=0.5, burst=1, in_flight=1, jitter=0.5,
                    backoff_base=5.0, backoff_max=120.0),
    # Close to what the fetchers did before this existed: ONE request
    # at a time per host -- the serial-per-host invariant the sweep has
    # always held -- now with a couple a second, a small burst, a
    # little jitter and a back-off on top. The default, so an upgrade
    # changes the pace at a host hardly at all. Only `aggressive` opens
    # per-host concurrency beyond one.
    "balanced": Pacing(rate=2.0, burst=4, in_flight=1, jitter=0.1,
                       backoff_base=2.0, backoff_max=60.0),
    # A lab, or a client who said go. No jitter, a real burst, eight at
    # once -- still backs off on a 429, because overrunning a server
    # into failure is nobody's idea of thorough.
    "aggressive": Pacing(rate=10.0, burst=20, in_flight=8, jitter=0.0,
                         backoff_base=1.0, backoff_max=20.0),
}


def pacing_for(profile: str | None) -> Pacing:
    """The numbers for a profile name, defaulting an unknown or empty
    one to `balanced` rather than raising. The setting is validated at
    the API, so an unknown value here means a hand-edited row or an
    older project, and the safe reading of "I don't recognise this" is
    the middle pace, not a crash in a background sweep."""
    return _PROFILES.get((profile or "").strip().lower(),
                         _PROFILES[DEFAULT_PROFILE])


#: HTTP statuses that mean "you are sending too fast": 429 Too Many
#: Requests and 503 Service Unavailable. A 503 is arguably the server
#: being down rather than throttling, but the right response to both
#: is the same -- stop and let it breathe -- so they share the path.
THROTTLE_STATUSES = frozenset({429, 503})


def is_throttle(status: int | None) -> bool:
    return status in THROTTLE_STATUSES


def backoff_delay(attempts: int, base: float, ceiling: float) -> float:
    """Exponential cooldown for the `attempts`-th consecutive throttle,
    capped. `attempts` is 1 for the first, so the first cooldown is
    exactly `base` and each further one doubles until `ceiling`.

    Pure and clockless on purpose: this is the part worth testing, and
    a test of a back-off that has to wait for it is a test nobody runs
    long enough to trust."""
    if attempts < 1:
        return 0.0
    return min(ceiling, base * (2.0 ** (attempts - 1)))


class _HostState:
    """One host's bucket, concurrency slot and cooldown. Not shared
    between hosts: the whole point is that leaning on one server does
    not slow the others."""

    __slots__ = ("sem", "lock", "tokens", "last", "not_before", "throttles")

    def __init__(self, pacing: Pacing):
        self.sem = asyncio.Semaphore(max(1, pacing.in_flight))
        self.lock = asyncio.Lock()
        self.tokens = float(max(1, pacing.burst))
        self.last = monotonic()
        #: Monotonic time before which nothing may be sent -- a 429's
        #: cooldown. 0 means no cooldown standing.
        self.not_before = 0.0
        #: Consecutive throttles, for the doubling. Reset by a clean
        #: response so a host that recovers is not punished for ever.
        self.throttles = 0


class NoiseGovernor:
    """Per-host client-side pacing for the requests one worker sends.

    Build one per sweep from the project's profile and share it across
    that sweep's fetches:

        gov = NoiseGovernor(pacing_for(project.noise_profile))
        async with gov.slot(host):
            r = await client.get(url)
        gov.note_status(host, r.status_code)

    `slot` holds a concurrency slot and does not return until the
    bucket and any standing cooldown allow the request. `note_status`
    feeds the result back so a throttle arms the cooldown and a clean
    response clears it.
    """

    def __init__(self, pacing: Pacing):
        self.pacing = pacing
        self._hosts: dict[str, _HostState] = {}

    def _state(self, host: str) -> _HostState:
        st = self._hosts.get(host)
        if st is None:
            st = self._hosts[host] = _HostState(self.pacing)
        return st

    async def _wait_turn(self, st: _HostState) -> None:
        """Block until the bucket and the cooldown permit one request,
        then spend a token. Serialised per host by the lock, which is
        what makes the token accounting correct under `in_flight > 1`:
        two coroutines cannot both read the bucket as full."""
        p = self.pacing
        async with st.lock:
            # A standing cooldown comes first: a host under a 429 gets
            # nothing until it lifts, bucket or no bucket.
            now = monotonic()
            if st.not_before > now:
                await asyncio.sleep(st.not_before - now)
            # Refill, then spend. Clamped to capacity so an idle host
            # does not bank unlimited credit.
            now = monotonic()
            st.tokens = min(float(max(1, p.burst)),
                            st.tokens + (now - st.last) * p.rate)
            st.last = now
            if st.tokens < 1.0:
                # Not enough for one request yet; wait exactly long
                # enough for the next token to arrive.
                deficit = 1.0 - st.tokens
                await asyncio.sleep(deficit / p.rate if p.rate > 0 else 0.0)
                st.tokens = 0.0
            else:
                st.tokens -= 1.0
            if p.jitter > 0:
                await asyncio.sleep(random.uniform(0.0, p.jitter))

    @asynccontextmanager
    async def slot(self, host: str):
        """Acquire a concurrency slot for `host`, wait out the rate
        limit and any cooldown, then yield. The slot is held for the
        body, so `in_flight` bounds how many requests to one host are
        unanswered at once."""
        st = self._state((host or "").lower())
        async with st.sem:
            await self._wait_turn(st)
            yield

    def note_status(self, host: str, status: int | None) -> float:
        """Record a response's status. A throttle arms (and lengthens)
        the host's cooldown and returns the seconds it will now wait; a
        clean response clears the streak so the host is not held back
        once it recovers. Returns 0.0 when nothing was armed.

        Separate from `slot` because the status is known only after the
        request returns, and a caller that never inspects it still gets
        correct pacing -- it just never benefits from backing off."""
        st = self._state((host or "").lower())
        if is_throttle(status):
            st.throttles += 1
            delay = backoff_delay(st.throttles, self.pacing.backoff_base,
                                  self.pacing.backoff_max)
            st.not_before = monotonic() + delay
            return delay
        # Any non-throttle answer -- success or an ordinary error -- is
        # evidence the host is not asking us to stop, so the streak
        # resets. The cooldown already set is left to expire on its own.
        st.throttles = 0
        return 0.0
