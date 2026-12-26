"""What the DigitalOcean, Google Cloud and Azure fleets share.

`cloudaws.AwsFleet` is the reference implementation of the fleet interface:
the orchestration in `cloudaws` (provision, cycle, terminate, sweep) calls
only these methods, so each provider here implements the same ones.

    resolve_ami() eip_headroom() ensure_ghost_sg(ports, subnet_id=)
    ensure_eip_quota() launch(...) wait_running(id)
    allocate_and_associate(id) reassociate(id, old) terminate(id, alloc)
    terminate_instance(id) instance_enis(id) cleanup_enis(id, ids)
    orphan_enis() delete_eni(id) release(alloc) ghost_addresses()

Plain HTTPS through httpx, no provider SDKs. Every call has a timeout, and
nothing that goes into an exception carries a request header, a request
body, the credential or a token.

The one rule every destructive method follows: read the resource first and
act only if it carries THIS install's mark (`install_id`). An unreadable or
unmarked resource is left alone.
"""
from __future__ import annotations

import logging
import threading
import time

import httpx
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from .. import cloudaws
from ..security import SECRET

log = logging.getLogger("oddjob.fleets")

TIMEOUT = 20.0
#: Poll cadence and budget for a provider's long-running operations.
POLL_SECONDS = 3.0
POLL_TRIES = 100

#: Test seams: an `httpx.MockTransport`, and a sleep that does not.
TRANSPORT: httpx.BaseTransport | None = None
SLEEP = time.sleep


def install_id() -> str:
    """Eight hex characters naming this Oddjob install, derived from its
    master secret. Two installs sharing one cloud account therefore never
    touch each other's resources. If the secret changes, the old resources
    stop being recognised, which is the safe direction to fail."""
    return HKDF(algorithm=hashes.SHA256(), length=4, salt=None,
                info=b"oddjob-install-id-v1").derive(SECRET.encode()).hex()


class CloudApiError(cloudaws.CloudError):
    """A provider call failed. Shaped like botocore's ClientError (`response`)
    so `cloudaws._err_code` / `_gone` read it without knowing which cloud."""

    def __init__(self, message: str, code: str = "Error", status: int = 0):
        super().__init__(message)
        self.status = status
        #: No answer arrived: the request may have been carried out.
        self.lost = False
        self.response = {"Error": {"Code": code}}


class LaunchUncertain(CloudApiError):
    """A launch that may have made an instance Oddjob could not confirm or
    remove. `instance_id` goes on the Ghost, so it can still be terminated."""

    def __init__(self, message: str, instance_id: str):
        super().__init__(message, "LaunchUncertain")
        self.instance_id = instance_id


def not_found(message: str) -> CloudApiError:
    return CloudApiError(message, "Resource.NotFound", 404)


#: Access tokens by (provider, credential identity), so a dialog that reads
#: forty regions does not sign in forty times. Memory only.
_tokens: dict[tuple, tuple[str, float]] = {}
_token_lock = threading.Lock()


def cached_token(key: tuple, fetch) -> str:
    """`fetch()` -> (token, lifetime seconds), reused until a minute short."""
    with _token_lock:
        hit = _tokens.get(key)
        if hit and time.monotonic() < hit[1]:
            return hit[0]
    token, ttl = fetch()
    with _token_lock:
        _tokens[key] = (token, time.monotonic() + max(ttl - 60, 0))
    return token


class Http:
    """One provider's HTTPS client. `secrets` are removed from every error
    message, in case a provider ever echoes one back."""

    def __init__(self, base: str, token=None, secrets: tuple[str, ...] = ()):
        self.base = base
        #: Zero-arg callable returning the bearer token, or None.
        self._token = token
        self.secrets = tuple(s for s in secrets if s)

    def scrub(self, m: str) -> str:
        for s in self.secrets:
            m = m.replace(s, "[secret]")
        return m[:400]

    def send(self, method: str, url: str, *, params=None, json=None,
             data=None) -> httpx.Response:
        full = url if url.startswith("https://") else self.base + url
        headers = {}
        token = None
        if self._token is not None:
            token = self._token()
            headers["Authorization"] = f"Bearer {token}"
        where = f"{method} {httpx.URL(full).path}"
        for attempt in range(3):
            try:
                with httpx.Client(timeout=TIMEOUT, transport=TRANSPORT,
                                  follow_redirects=False) as c:
                    r = c.request(method, full, params=params, json=json,
                                  data=data, headers=headers)
            except httpx.HTTPError as e:
                err = CloudApiError(f"{where}: {type(e).__name__}",
                                    type(e).__name__)
                err.lost = True
                raise err from None
            if r.status_code == 429 and attempt < 2:
                SLEEP(2.0 * (attempt + 1))
                continue
            break
        if r.status_code >= 300:
            code, message = _error_of(r)
            if token:
                message = message.replace(token, "[token]")
            if r.status_code == 404:
                code = "Resource.NotFound"
            raise CloudApiError(
                self.scrub(f"{where}: {r.status_code} {code}: {message}"),
                code, r.status_code)
        return r

    def call(self, method: str, url: str, **kw) -> dict:
        r = self.send(method, url, **kw)
        if not r.content:
            return {}
        try:
            return r.json()
        except ValueError:
            raise CloudApiError(f"{method}: the answer was not JSON") from None

    def get_or_none(self, url: str, **kw) -> dict | None:
        try:
            return self.call("GET", url, **kw)
        except CloudApiError as e:
            if e.status == 404:
                return None
            raise


def _error_of(r: httpx.Response) -> tuple[str, str]:
    """(code, message) from the three providers' error shapes."""
    try:
        body = r.json()
    except ValueError:
        return f"HTTP{r.status_code}", r.text[:200]
    if not isinstance(body, dict):
        return f"HTTP{r.status_code}", ""
    err = body.get("error")
    if isinstance(err, dict):                       # Google, Azure
        errs = err.get("errors") or []
        code = (errs[0].get("reason") if errs else None) or err.get("status") \
            or err.get("code") or f"HTTP{r.status_code}"
        return str(code), str(err.get("message") or "")
    if isinstance(err, str):                        # OAuth
        return err, str(body.get("error_description") or "")
    return (str(body.get("id") or f"HTTP{r.status_code}"),    # DigitalOcean
            str(body.get("message") or ""))


#: Unassigned addresses with no timestamp of their own, first seen by a sweep
#: (see `first_seen`).
_first_seen: dict[str, str] = {}


def first_seen(key: str) -> str:
    """For resources a provider gives no creation time or tag: the grace
    period counts from when a sweep first saw it unused."""
    return _first_seen.setdefault(key, now_stamp())


def now_stamp() -> str:
    from datetime import UTC, datetime
    return datetime.now(UTC).strftime("%Y-%m-%dT%H:%M:%SZ")


def name_slug(name: str, limit: int = 32) -> str:
    """A Ghost's name as a resource name all three clouds accept."""
    s = "".join(c if c.isascii() and c.isalnum() else "-" for c in name.lower())
    s = "-".join(p for p in s.split("-") if p)
    if not s or not s[0].isalpha():
        s = "g-" + s
    if len(s) > limit:                  # keep the unique tail
        s = s[:limit - 13].rstrip("-") + "-" + s[-12:].lstrip("-")
    return s


class Fleet:
    """Base class: the parts that are the same, and the no-ops."""

    ip_noun = "public IP"
    #: True where an operator's `security_group_id` only adds to Oddjob's own
    #: inbound rule, which must then still be made.
    extra_security_group = False
    #: Shell lines that install Docker on this provider's default image.
    host_setup = (
        "export DEBIAN_FRONTEND=noninteractive\n"
        "apt-get update -y\n"
        "apt-get install -y docker.io curl")

    def __init__(self, region: str):
        self.region = region
        self.iid = install_id()
        self._sleep = lambda s: SLEEP(s)

    # Rotation and release-first swap are provider-neutral.
    reassociate = cloudaws.AwsFleet.reassociate
    swap = cloudaws.AwsFleet.swap

    def headroom(self, *, in_use=None, free=None, quota=0,
                 source="applied", note=None) -> dict:
        return {"region": self.region, "in_use": in_use, "quota": quota,
                "quota_source": source, "free": free, "note": note,
                "noun": self.ip_noun}

    def ensure_eip_quota(self) -> str | None:
        return None

    def prepare_ipv6(self, *, subnet_id: str | None, security_group_id: str | None,
                     instance_type: str, reserved: int = 0) -> dict:
        """See `AwsFleet.prepare_ipv6`."""
        raise CloudApiError("not supported on this provider")

    def open_ipv6(self, ports, *, subnet_id: str | None = None,
                  group: str | None = None) -> None:
        """Nothing to do where the inbound rule covers both families."""

    def terminate(self, instance_id: str, alloc: str | None) -> str | None:
        self.terminate_instance(instance_id)
        if not alloc:
            return None
        return None if self.release(alloc) else alloc

    def instance_enis(self, instance_id: str) -> list[str]:
        return []

    def cleanup_enis(self, instance_id: str, eni_ids: list[str]) -> dict:
        return {"terminated": True, "deleted": [], "remaining": []}

    def orphan_enis(self) -> list[dict]:
        return []

    def delete_eni(self, eni_id: str) -> bool:
        return True

    def ghost_addresses(self) -> list[dict]:
        return []
