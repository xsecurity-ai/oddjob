"""A repository's token or deploy key, sealed.

Sealed under the server's own key (`ODDJOB_SECRET`), like a cloud account's
(`cloudcrypto`), and bound to the row and to the server it was given for
(`Repository.cred_host`): a sealed value copied to another repository does not
open, and `reveal` refuses once the address names another server. The two
fetchers hold it to that server across redirects.

`reveal` has two callers: the worker's stdin when this server fetches, and
the sealed Ghost channel when a Ghost does. No route returns it, and it is
never in a URL, an argument list, an environment, a git config or a task row.
"""
from __future__ import annotations

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.kdf.hkdf import HKDF
from sqlalchemy.ext.asyncio import AsyncSession

from .. import agentcrypto
from ..models import Credential, Repository
from ..security import SECRET
from . import urls


class CredentialError(Exception):
    """There is a credential and it cannot be used."""


def _key() -> bytes:
    return HKDF(algorithm=hashes.SHA256(), length=32, salt=None,
                info=b"oddjob-repository-credential-v1").derive(SECRET.encode())


def _aad(repo: Repository) -> bytes:
    return f"repository-credential:{repo.id}:{repo.cred_host}".encode()


def bind(repo: Repository) -> None:
    """Tie what is about to be stored to the server the address names now."""
    repo.cred_host = urls.parse(repo.url, repo.access).origin


def seal(repo: Repository, value: str) -> None:
    """After `bind`."""
    repo.cred_sealed = agentcrypto.seal(_key(), value.encode(), _aad(repo))


def forget(repo: Repository) -> None:
    repo.cred_kind = repo.cred_username = repo.cred_sealed = None
    repo.credential_id = repo.ssh_host_key = repo.cred_host = None


async def reveal(session: AsyncSession, repo: Repository
                 ) -> tuple[str, str | None, str] | None:
    """-> (kind, username, value), or None when it is read without one."""
    if repo.cred_kind is None:
        return None
    if repo.cred_host != urls.parse(repo.url, repo.access).origin:
        raise CredentialError("the credential was given for another host and is "
                              "not sent to this one; set it again")
    if repo.credential_id is not None:
        row = await session.get(Credential, repo.credential_id)
        if row is None or row.project_id != repo.project_id or not row.secret:
            raise CredentialError("the stored credential this repository uses "
                                  "is gone or empty")
        return repo.cred_kind, repo.cred_username or row.username, row.secret
    if not repo.cred_sealed:
        raise CredentialError("the credential this repository used was "
                              "deleted; set another")
    raw = agentcrypto.unseal(_key(), repo.cred_sealed, _aad(repo))
    if raw is None:
        raise CredentialError("the stored credential was sealed under another "
                              "ODDJOB_SECRET and cannot be opened; set it again")
    return repo.cred_kind, repo.cred_username, raw.decode()


def scrub(text: str | None, secret: str | None) -> str:
    """`text` without the secret. The last line of defence, not the first."""
    out = text or ""
    for s in {secret or "", (secret or "").strip()}:
        if len(s) >= 4:
            out = out.replace(s, "[removed]")
    return out
