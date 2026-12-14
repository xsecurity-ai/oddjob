"""The `report.blob_key` setting, cached for the synchronous calls that need it.

Blob sealing and opening happen inside request handlers that already hold an
async session -- but `blobs.seal` is called from code that also runs in a
plain worker, and threading an `await` through every file path for a value
that changes once in an installation's life is the wrong trade.

The last value read from `settings` is kept here. Startup and writes of
this setting call `refresh()`. A process that has never loaded it reads
`None`, which means PLAIN storage -- the safe direction to be wrong in is
"we did not claim to encrypt", never the other way.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.ext.asyncio import AsyncSession

from .models import Setting

_KEY = "report.blob_key"
_value: str | None = None


async def refresh(session: AsyncSession) -> None:
    """Load the stored value. Called at startup and after a settings write."""
    global _value
    row = (await session.execute(
        select(Setting.value).where(Setting.key == _KEY))).scalar_one_or_none()
    _value = (row or "").strip() or None


def blob_key_setting() -> str | None:
    """The cached setting. None until something has loaded it."""
    return _value
