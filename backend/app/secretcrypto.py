"""Envelope encryption at rest for a finding's stored credential value.

`FindingSecret.secret` is the actual credential behind a secret finding --
captured in traffic, lifted from a bundle, or typed in by hand -- and it is
the one field in this database whose disclosure *is* the client's exposure.
It already stays out of `vulns.description` and behind an audited reveal; this
seals the value itself so a database dump alone does not read it.

**Inert by default.** The key lives only in the environment, in
``ODDJOB_SECRET_ENC_KEY``. With no key set the feature is OFF: every write
stores plaintext in `secret` exactly as before, every read returns it, and
not a byte of behaviour changes. An operator turns it on by setting the key;
until they do, merging this changes nothing. This is deliberate and is the
safe direction to be wrong in -- "we did not claim to encrypt" -- and it is
asserted by a test.

**When on**, a write seals the value under a key derived from the environment
secret and stores the ciphertext in `secret_enc`; the plaintext column holds
the empty string rather than the value (the column is NOT NULL, and an empty
string is not a credential). A read prefers `secret_enc` and decrypts it;
when there is no ciphertext it falls back to the plaintext column, so a row
written before the key was set -- or on an instance that never set one --
keeps working whether or not a key is present now.

**When a sealed row cannot be opened** -- the key was rotated, or a database
was carried to a host with a different key -- `reveal` raises
`SecretDecryptError` rather than returning a wrong or empty value. The caller
turns that into a clear "re-enter the key" message; it never crashes the
request that happened to read the row.

Clean-room over the library already vetted in this tree: the same
`agentcrypto.seal`/`unseal` (ChaCha20-Poly1305 AEAD) the Ghost channel and
`cloudcrypto` use, with a key derived by HKDF-SHA256 and a fixed info string
so this key cannot be confused with any other use of the same material, and a
fixed associated-data tag so a sealed blob cannot be lifted into another field
and opened.
"""
from __future__ import annotations

import hashlib
import os

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import agentcrypto

#: The one place the key comes from. Environment only, never the database:
#: a key beside the ciphertext it unlocks is not a key, and the whole point
#: is that a dump of the database alone discloses nothing.
ENV_KEY = "ODDJOB_SECRET_ENC_KEY"

#: Namespacing for the derived key (so it cannot collide with any other use
#: of the same secret) and the AEAD associated data (so a sealed blob cannot
#: be moved to a different field and opened).
_INFO = b"oddjob-finding-secret-v1"
_AAD = b"finding-secret"

#: What `enc_alg` records. Bumped if the construction below ever changes, so
#: an old blob meets a clear refusal instead of a silent decryption failure.
ALG = "chacha20poly1305-hkdf-sha256-v1"


class SecretDecryptError(Exception):
    """A sealed value is present but cannot be opened with the current key."""


def _raw() -> str | None:
    """The configured key material, or None when the feature is off."""
    return (os.environ.get(ENV_KEY) or "").strip() or None


def enabled() -> bool:
    """True iff a key is configured. False -> every path stays plaintext."""
    return _raw() is not None


def _derive(raw: str) -> bytes:
    """A 256-bit key from the environment secret.

    HKDF rather than using the bytes directly: the env value is operator
    input of arbitrary shape and length, not a uniformly random key, and
    is not safe to hand to an AEAD as-is. The info string pins the use.
    """
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=None, info=_INFO).derive(raw.encode("utf-8"))


def _key_id(key: bytes) -> str:
    """A short, non-secret fingerprint of the derived key.

    Stored on the row so a reveal under a *different* key can say "this was
    sealed under another key" rather than only "it would not open", and so a
    rotation can tell which rows are still on the old key. A hash of the
    derived key, truncated: it identifies the key without disclosing it.
    """
    return hashlib.sha256(b"oddjob-finding-secret-keyid\x00" + key).hexdigest()[:16]


def current_key_id() -> str | None:
    """The fingerprint of the key in the environment now, or None if off."""
    raw = _raw()
    return _key_id(_derive(raw)) if raw else None


def seal(plaintext: str) -> tuple[str, str, str]:
    """Seal a value for storage. -> (blob, alg, key_id).

    Only called when `enabled()`; a programming error otherwise, surfaced
    rather than silently writing plaintext into the ciphertext column.
    """
    raw = _raw()
    if raw is None:
        raise RuntimeError("secretcrypto.seal called with no key configured")
    key = _derive(raw)
    blob = agentcrypto.seal(key, plaintext.encode("utf-8"), _AAD)
    return blob, ALG, _key_id(key)


def _open(blob: str, alg: str | None, key_id: str | None) -> str:
    """Open a sealed blob, or raise `SecretDecryptError` with a clear reason."""
    raw = _raw()
    if raw is None:
        raise SecretDecryptError(
            "this credential is encrypted at rest and no encryption key is "
            f"configured: set {ENV_KEY} to the key it was sealed with")
    if alg and alg != ALG:
        raise SecretDecryptError(
            f"this credential was sealed with an unsupported algorithm {alg!r}")
    key = _derive(raw)
    if key_id and key_id != _key_id(key):
        raise SecretDecryptError(
            "this credential was sealed with a different key than the one "
            f"{ENV_KEY} now holds: restore the original key, or re-seal it")
    out = agentcrypto.unseal(key, blob, _AAD)
    if out is None:
        raise SecretDecryptError(
            "this credential could not be decrypted with the configured key")
    return out.decode("utf-8")


# --------------------------------------------------------- row helpers
#
# Duck-typed over anything carrying the four columns, so the model does not
# have to import this and a test can pass a plain stand-in. `apply` is the one
# place a write decides plaintext-vs-ciphertext; `reveal` is the one place a
# read prefers the ciphertext and falls back. Every call site goes through
# these so the inert default and the read fallback live in exactly one place.


def apply(row, value: str) -> None:
    """Store `value` on `row`, sealed when a key is configured, else plain.

    Off, or an empty value (not a credential): plaintext as today, and the
    encryption columns cleared, so a row that used to be sealed and is now
    being rewritten does not keep a stale ciphertext beside fresh plaintext.
    """
    if enabled() and value:
        row.secret_enc, row.enc_alg, row.enc_key_id = seal(value)
        # NOT NULL column; the value does not live here when it is sealed.
        row.secret = ""
    else:
        row.secret = value
        row.secret_enc = row.enc_alg = row.enc_key_id = None


def reveal(row) -> str:
    """The plaintext of `row`, preferring the sealed column.

    Fallback to `secret` when there is no ciphertext keeps every pre-existing
    plaintext row working, with or without a key set. A present-but-unopenable
    ciphertext raises `SecretDecryptError`.
    """
    blob = getattr(row, "secret_enc", None)
    if blob:
        return _open(blob, getattr(row, "enc_alg", None),
                     getattr(row, "enc_key_id", None))
    return row.secret
