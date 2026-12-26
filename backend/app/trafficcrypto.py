"""Envelope encryption at rest for captured web-exchange bodies.

A `WebAddress` row's `request` and `response` are the raw bytes of one
captured HTTP exchange, and the model says plainly what they hold: "they
routinely contain session cookies, bearer tokens and credentials." A dump of
the database reads them in the clear. This seals those two columns at rest,
the same way `app/secretcrypto.py` seals a finding's credential value -- and
it reuses that feature's key and switch exactly, so there is one key to set
and one thing to turn on.

**Inert by default, and it is the same switch as feat-13.** The key lives only
in the environment, in ``ODDJOB_SECRET_ENC_KEY`` (``secretcrypto.ENV_KEY``),
and this module turns on and off with `secretcrypto.enabled()`. With no key
set the feature is OFF: every write stores plaintext in `request`/`response`
exactly as before, every read returns it, and not a byte of behaviour changes.
Merging this changes nothing until an operator sets the key -- and that is
asserted by a test.

**When on**, a write seals each body under a key derived from the environment
secret and stores the ciphertext in `request_enc`/`response_enc`; the
plaintext column is set to NULL (both are nullable), so the value does not
also sit in the clear. A read prefers the `*_enc` column and decrypts it;
when there is no ciphertext it falls back to the plaintext column, so a row
written before the key was set -- or on an instance that never set one --
keeps working whether or not a key is present now.

**When a sealed body cannot be opened** -- the key was rotated, or a database
was carried to a host with a different key -- `reveal` raises
`WebBodyDecryptError` rather than returning a wrong or empty value. The caller
turns that into a clear message; it never crashes the request that read it.

**Performance.** One import can land thousands of exchanges, and this codebase
has a history of freezing the single event loop with per-item CPU on the
request path. The AEAD is CPU-bound, so the bulk import path seals a whole
batch of bodies in a worker thread via `seal_bodies` (called under
``asyncio.to_thread``) and hands the results to `apply`. When the feature is
OFF, `apply` and `reveal` add nothing beyond one cheap `enabled()` check --
no derive, no seal, no per-body work -- so a disabled instance imports at
exactly the throughput it does today.

Clean-room over the library already vetted in this tree, mirroring
`secretcrypto`: the same `agentcrypto.seal`/`unseal` (ChaCha20-Poly1305 AEAD),
a key derived by HKDF-SHA256 from the same environment secret but under a
DIFFERENT info string, and a different associated-data tag -- so a sealed web
body cannot be confused with, or lifted into, a sealed finding credential or
any other use of the same material.
"""
from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import agentcrypto, secretcrypto

#: The plaintext body columns and the ciphertext column each is sealed into.
#: `enc_alg`/`enc_key_id` are shared by both (a row's bodies are sealed
#: together, under the one key the process holds).
FIELDS = ("request", "response")

#: Namespacing for the derived key and the AEAD associated data, DISTINCT from
#: secretcrypto's, so a web body and a finding credential sealed under the same
#: environment secret produce different keys and cannot be cross-opened.
_INFO = b"oddjob-web-exchange-body-v1"
_AAD = b"web-exchange-body"

#: What `enc_alg` records. Bumped if the construction below ever changes, so
#: an old blob meets a clear refusal instead of a silent decryption failure.
ALG = "chacha20poly1305-hkdf-sha256-v1"

#: The ONE environment variable the whole feature uses -- feat-13's, re-
#: exported here so callers need not reach into `secretcrypto`. There is no
#: second key and no second switch; this is a name for the same one.
ENV_KEY = secretcrypto.ENV_KEY


class WebBodyDecryptError(Exception):
    """A sealed body is present but cannot be opened with the current key."""

    def __init__(self, reason: str):
        super().__init__(reason)
        self.reason = reason


def _raw() -> str | None:
    """The configured key material, or None when the feature is off.

    The SAME environment variable feat-13 reads -- one key, never a second --
    read through `secretcrypto.ENV_KEY` so the name lives in exactly one place.
    """
    return (os.environ.get(secretcrypto.ENV_KEY) or "").strip() or None


def enabled() -> bool:
    """True iff a key is configured. The one switch, shared with feat-13."""
    return secretcrypto.enabled()


def _derive(raw: str) -> bytes:
    """A 256-bit key from the environment secret, under this module's info.

    HKDF rather than using the bytes directly: the env value is operator
    input of arbitrary shape, not a uniformly random key. The info string
    differs from secretcrypto's, so the same secret yields a different key
    here than it does for finding credentials.
    """
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=None, info=_INFO).derive(raw.encode("utf-8"))


def _key_id(key: bytes) -> str:
    """A short, non-secret fingerprint of the derived key.

    Stored on the row so a read under a *different* key can say "this was
    sealed under another key", and so a rotation can tell which rows are
    still on the old key. A truncated hash of the derived key.
    """
    return hashlib.sha256(b"oddjob-web-body-keyid\x00" + key).hexdigest()[:16]


def current_key_id() -> str | None:
    """The fingerprint of the key in the environment now, or None if off."""
    raw = _raw()
    return _key_id(_derive(raw)) if raw else None


def seal(plaintext: str) -> tuple[str, str, str]:
    """Seal a body for storage. -> (blob, alg, key_id).

    Only called when `enabled()`; a programming error otherwise, surfaced
    rather than silently writing plaintext into the ciphertext column.
    """
    raw = _raw()
    if raw is None:
        raise RuntimeError("trafficcrypto.seal called with no key configured")
    key = _derive(raw)
    blob = agentcrypto.seal(key, plaintext.encode("utf-8"), _AAD)
    return blob, ALG, _key_id(key)


def seal_bodies(values: list[str | None]) -> list[tuple[str, str, str] | None]:
    """Seal each non-empty value; a None or empty value stays None.

    CPU-bound and deliberately batched: an import seals one of these per
    captured body, thousands at a time, and that work belongs in a worker
    thread (call this under ``asyncio.to_thread``), never inline on the
    event loop. A single `_derive` cost is amortised over the batch.
    """
    raw = _raw()
    if raw is None:
        raise RuntimeError("trafficcrypto.seal_bodies called with no key")
    key = _derive(raw)
    kid = _key_id(key)
    out: list[tuple[str, str, str] | None] = []
    for v in values:
        if v:
            out.append((agentcrypto.seal(key, v.encode("utf-8"), _AAD), ALG, kid))
        else:
            out.append(None)
    return out


def _open(blob: str, alg: str | None, key_id: str | None) -> str:
    """Open a sealed blob, or raise `WebBodyDecryptError` with a clear reason."""
    raw = _raw()
    if raw is None:
        raise WebBodyDecryptError(
            "this captured body is encrypted at rest and no encryption key is "
            f"configured: set {secretcrypto.ENV_KEY} to the key it was sealed "
            "with")
    if alg and alg != ALG:
        raise WebBodyDecryptError(
            f"this captured body was sealed with an unsupported algorithm {alg!r}")
    key = _derive(raw)
    if key_id and key_id != _key_id(key):
        raise WebBodyDecryptError(
            "this captured body was sealed with a different key than the one "
            f"{secretcrypto.ENV_KEY} now holds: restore the original key, or "
            "re-seal it")
    out = agentcrypto.unseal(key, blob, _AAD)
    if out is None:
        raise WebBodyDecryptError(
            "this captured body could not be decrypted with the configured key")
    return out.decode("utf-8")


# --------------------------------------------------------- row helpers
#
# Duck-typed over anything carrying the body columns, so the model does not
# have to import this and a test can pass a plain stand-in. `apply` is the one
# place a write decides plaintext-vs-ciphertext for a body; `reveal` is the
# one place a read prefers the ciphertext and falls back. Every call site goes
# through these, so the inert default and the read fallback live in exactly
# one place -- as they do for secretcrypto.


def apply(row, field: str, value: str | None,
          presealed: tuple[str, str, str] | None = None) -> None:
    """Store `value` in `row.<field>`, sealed when a key is configured, else plain.

    `field` is one of `FIELDS`; the ciphertext goes in ``<field>_enc`` and the
    shared ``enc_alg``/``enc_key_id`` record how. `presealed` is the triple
    `seal_bodies` already produced for this value off the event loop; when it
    is given the CPU-bound seal is not repeated here. When it is not (a
    single-row write path), and the feature is on with a non-empty value, the
    seal is done inline -- one body, not a bulk loop.

    OFF, or an empty/None value (not a body worth sealing): plaintext exactly
    as today, the ciphertext column cleared. The shared `enc_alg`/`enc_key_id`
    are only cleared when NO body on the row remains sealed, so sealing one
    body does not wipe the other's metadata.
    """
    enc_field = field + "_enc"
    if enabled() and value:
        blob, alg, kid = presealed if presealed is not None else seal(value)
        setattr(row, enc_field, blob)
        setattr(row, field, None)
        row.enc_alg, row.enc_key_id = alg, kid
        return
    # Plaintext path -- the only work when the feature is off.
    setattr(row, field, value)
    setattr(row, enc_field, None)
    # Clear the shared metadata only if no sibling body is still sealed.
    if not any(getattr(row, f + "_enc", None) for f in FIELDS):
        row.enc_alg = row.enc_key_id = None


def reveal(row, field: str) -> str | None:
    """The plaintext of `row.<field>`, preferring the sealed column.

    Fallback to the plaintext column when there is no ciphertext keeps every
    pre-existing row working, with or without a key set. A present-but-
    unopenable ciphertext raises `WebBodyDecryptError`.
    """
    blob = getattr(row, field + "_enc", None)
    if blob:
        return _open(blob, getattr(row, "enc_alg", None),
                     getattr(row, "enc_key_id", None))
    return getattr(row, field)


def reveal_columns(plain: str | None, blob: str | None,
                   alg: str | None, key_id: str | None) -> str | None:
    """`reveal` for a code path that SELECTed the raw columns, not an ORM row.

    The bulk readers that pull only a few columns to stay cheap (wafobs) hold
    the values, not a row object; this opens them with the same preference and
    the same clean error, so those paths need not materialise a row.
    """
    if blob:
        return _open(blob, alg, key_id)
    return plain
