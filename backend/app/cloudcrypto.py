"""Encrypt a cloud provider's secret key at rest.

The engagement's own credentials are stored in plaintext, and `Credential`
says why at length: doing it properly needs a key that does not live beside
the database, and a half-built scheme reads as protection without being it.

A cloud *provider* key is a different risk and gets the different answer.
A client's captured password is the client's exposure, already made by the
engagement; an AWS secret access key is OURS, and one lifted from a database
dump spins up instances, reads every bucket the key can see and bills the
account until someone notices. So it is sealed, and with the one key this
process has that is NOT in the database: `security.SECRET`, which comes from
`ODDJOB_SECRET` (or its file) in any real deployment. A dump of the database
alone therefore cannot open it.

The honest caveat, stated rather than hidden: in a bare dev checkout with no
`ODDJOB_SECRET` set, `security.SECRET` falls back to the `.secret` file beside
the tree, which on SQLite is beside the database too. There the sealing is
obfuscation, not protection -- the same place the credential comment lands.
In production the secret is in the environment and this is real.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF

from . import agentcrypto
from .security import SECRET

#: Namespacing for the derived key, so this cannot be confused with any
#: other use of the same master secret, and the AEAD's associated data,
#: so a sealed blob cannot be lifted into a different field and opened.
_INFO = b"oddjob-cloud-credential-v1"
_AAD = b"cloud-credential"


def _key() -> bytes:
    """A 256-bit key derived from the server's master secret.

    HKDF with a fixed info string: the master secret also signs tokens, and
    deriving rather than reusing it keeps the two uses from sharing key
    material. Recomputed per call -- it is a hash of an in-memory string, not
    a round trip to anything, and caching it would only mean a second copy of
    the key sitting in the heap for the life of the process.
    """
    return HKDF(algorithm=hashes.SHA256(), length=32,
                salt=None, info=_INFO).derive(SECRET.encode("utf-8"))


def seal_secret(plaintext: str) -> str:
    """Seal a provider secret for storage. Returns base64 nonce||ciphertext."""
    return agentcrypto.seal(_key(), plaintext.encode("utf-8"), _AAD)


def open_secret(blob: str | None) -> str | None:
    """Open a sealed provider secret, or None if it cannot be opened.

    None rather than an exception on failure: the one case that reaches here
    is a blob sealed under a *different* `ODDJOB_SECRET` than the one now in
    the environment -- a secret rotated, or a database carried to a host that
    sets a different one. That is an operational fact to surface ("re-enter
    the key"), not a crash in the request that happened to read the row.
    """
    if not blob:
        return None
    raw = agentcrypto.unseal(_key(), blob, _AAD)
    return raw.decode("utf-8") if raw is not None else None
