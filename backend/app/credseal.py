"""Sealing a test account's values, and opening them for the few who may.

Two rules, and everything here exists to make them hard to break:

1. **A value never reaches a response, a log line or a task's `args`.**
   The only readers are the recorder (which files what it just saw), the
   replay (which needs the values to type them), and the session endpoint
   an agent fetches over the sealed channel. `open_value` is called in
   exactly those places and nowhere else, and each of them is audited.

2. **Nothing is stored at all without a key.** An installation that has
   not set `report.blob_key` gets a refusal, not a plaintext fallback.
   `blobs.seal` would otherwise store plain and say `key_version = None`,
   which reads as "encrypted" to whoever sees the row. Claiming
   protection we do not have is worse than not offering the feature, so
   the row is not written and the operator is told which setting to add.

The key is the installation's existing blob key rather than a new one,
deliberately: it is already SUPPLIED BY YOU, already documented as
something to keep out of the database, and a second key would be a second
thing to lose.

The AAD binds each ciphertext to its account and its name
(`oddjob-test-account:<id>:<name>`), so a sealed value copied into
another account's row, or renamed, does not open. The same for a session,
keyed on its own id.
"""
from __future__ import annotations

import json

from .reports import blobs

ACCOUNT_AAD = "oddjob-test-account"
SESSION_AAD = "oddjob-test-session"


class SealedStoreError(RuntimeError):
    """The value could not be sealed, or an existing one cannot be opened."""


def key_available() -> bool:
    """Whether this installation has a key to seal under.

    Deliberately the same predicate `blobs.seal` uses, asked before
    anything is written so the caller can refuse with a sentence rather
    than store plaintext.
    """
    return blobs.blob_key() is not None


def _aad(account_id: int, name: str) -> bytes:
    return f"{ACCOUNT_AAD}:{account_id}:{name}".encode()


def seal_value(account_id: int, name: str, value: str) -> tuple[bytes, str, int]:
    """-> (sealed bytes, nonce hex, key version). Refuses without a key."""
    if not key_available():
        raise SealedStoreError(
            "no report blob key is configured, so a test account's values "
            "would have to be stored in the clear. Set "
            "Site Config -> Report attachment encryption key first (64 hex "
            "characters or base64 for 32 bytes); nothing was stored.")
    sealed, nonce, version = blobs.seal(
        value.encode("utf-8"), aad=_aad(account_id, name))
    if nonce is None or version is None:      # pragma: no cover - guarded above
        raise SealedStoreError("the value was stored without a key; refusing")
    return sealed, nonce, version


def open_value(row) -> str:
    """The plaintext of one `TestAccountSecret` row.

    Raises `SealedStoreError` naming the cause -- a rotated key and a
    tampered envelope are different problems with different fixes, and
    "cannot decrypt" tells an operator neither.
    """
    try:
        raw = blobs.open_sealed(row.sealed, row.nonce, row.key_version,
                                aad=_aad(row.account_id, row.name))
    except blobs.UploadRefused as e:
        raise SealedStoreError(str(e)) from e
    return raw.decode("utf-8")


def seal_session(session_id: int, cookies: list[dict]) -> tuple[bytes, str, int]:
    """Seal a cookie list for one session row. Same key, different AAD."""
    if not key_available():
        raise SealedStoreError(
            "no report blob key is configured, so a session's cookies would "
            "have to be stored in the clear. Set Site Config -> Report "
            "attachment encryption key first; nothing was stored.")
    plain = json.dumps(cookies, separators=(",", ":")).encode("utf-8")
    sealed, nonce, version = blobs.seal(
        plain, aad=f"{SESSION_AAD}:{session_id}".encode())
    if nonce is None or version is None:      # pragma: no cover - guarded above
        raise SealedStoreError("the session was stored without a key; refusing")
    return sealed, nonce, version


def open_session(row) -> list[dict]:
    try:
        raw = blobs.open_sealed(row.sealed, row.nonce, row.key_version,
                                aad=f"{SESSION_AAD}:{row.id}".encode())
    except blobs.UploadRefused as e:
        raise SealedStoreError(str(e)) from e
    got = json.loads(raw.decode("utf-8"))
    return got if isinstance(got, list) else []


def _candidate_aad(account_id: int, task_id: int) -> bytes:
    return f"oddjob-test-signin-candidate:{account_id}:{task_id}".encode()


def seal_candidate(account_id: int, task_id: int, candidate: dict) -> tuple[bytes, str, int]:
    sealed, nonce, version = blobs.seal(
        json.dumps(candidate, separators=(",", ":")).encode(),
        aad=_candidate_aad(account_id, task_id))
    if nonce is None or version is None:
        raise SealedStoreError("no report blob key is configured; the sign-in was not queued")
    return sealed, nonce, version


def open_candidate(account, task_id: int) -> dict:
    if (account.candidate_task_id != task_id or not account.candidate_sealed
            or not account.candidate_nonce or account.candidate_key_version is None):
        raise SealedStoreError("this validation no longer owns the staged sign-in")
    try:
        raw = blobs.open_sealed(account.candidate_sealed, account.candidate_nonce,
                                account.candidate_key_version,
                                aad=_candidate_aad(account.id, task_id))
        return json.loads(raw)
    except (blobs.UploadRefused, ValueError) as e:
        raise SealedStoreError("the staged sign-in could not be opened") from e
