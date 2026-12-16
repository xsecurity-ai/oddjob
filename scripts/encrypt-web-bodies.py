"""Seal existing plaintext captured web bodies once a key is configured.

Encryption at rest for captured request/response bodies is inert until an
operator sets ``ODDJOB_SECRET_ENC_KEY`` (the SAME key feat-13 uses -- see
`app/trafficcrypto.py` and `app/secretcrypto.py`), and turning it on only
changes what NEW writes do: a body already in the database stays in its
plaintext `request`/`response` column, read through the same fallback as any
pre-key row. This script is the deliberate, one-time act that seals those
existing rows -- and it is a script on purpose. Re-encrypting live captured
traffic (which routinely holds session cookies and bearer tokens) is not
something a migration or a startup hook should ever do on its own: it reads
and rewrites long, sensitive columns across the whole table, and that belongs
to a person who ran it, watched the dry run, and then passed ``--apply``.

What it does, per row that still has a plaintext body and no ciphertext yet:
seal each present body under the configured key, write the ciphertext into
`request_enc`/`response_enc` (with the shared algorithm and key fingerprint),
and NULL the plaintext column -- exactly the shape a fresh encrypted write
produces. Rows already sealed are left untouched, so a re-run is a no-op, and
rows sealed under a *different* key are left as they are rather than clobbered.

**Dry run by default.** It prints what it would seal and reconciles the
counts, and writes nothing until ``--apply``. Setting ``DRY_RUN`` to a truthy
value forces a dry run even with ``--apply``, so a wrapper that always passes
the flag can still be made safe from the environment.

Usage, from the backend directory or with PYTHONPATH set to it:

    ODDJOB_SECRET_ENC_KEY=... python scripts/encrypt-web-bodies.py
    ODDJOB_SECRET_ENC_KEY=... python scripts/encrypt-web-bodies.py --apply

In production the image is distroless and has no shell:

    docker exec -w /app/backend -e PYTHONPATH=/app/backend \
        -e ODDJOB_SECRET_ENC_KEY=... \
        oddjob-app python /tmp/encrypt-web-bodies.py --apply
"""
import asyncio
import os
import sys

from sqlalchemy import func, or_, select

from app import trafficcrypto
from app.db import SessionLocal
from app.models import WebAddress

#: Seal and commit in batches, so a long run checkpoints its progress and a
#: re-run after an interruption only has the unsealed remainder to do. Bodies
#: are large, so this is smaller than the finding-secrets backfill's.
BATCH = 200

#: A row has a plaintext body still to seal when some body column is non-empty
#: and its ciphertext column is still NULL.
_TODO = or_(
    func.coalesce(WebAddress.request, "") != "",
    func.coalesce(WebAddress.response, "") != "",
)
#: ...and nothing sealed yet. A row half-sealed cannot happen -- both bodies of
#: a row are sealed together -- but requiring both `*_enc` NULL is the precise
#: statement of "no ciphertext on this row".
_UNSEALED = (WebAddress.request_enc.is_(None),
             WebAddress.response_enc.is_(None))


def _dry(apply_flag: bool) -> bool:
    """Whether this is a dry run: default yes, and the env can force it."""
    if (os.environ.get("DRY_RUN") or "").strip().lower() in ("1", "true", "yes"):
        return True
    return not apply_flag


async def main(apply_flag: bool) -> int:
    if not trafficcrypto.enabled():
        print(f"no encryption key configured: set {trafficcrypto.ENV_KEY} to "
              "the key you want existing captured bodies sealed under")
        return 2
    dry = _dry(apply_flag)

    async with SessionLocal() as s:
        total = (await s.execute(
            select(func.count(WebAddress.id)))).scalar_one()
        already = (await s.execute(select(func.count(WebAddress.id)).where(
            or_(WebAddress.request_enc.is_not(None),
                WebAddress.response_enc.is_not(None))))).scalar_one()
        todo = (await s.execute(select(func.count(WebAddress.id)).where(
            _TODO, *_UNSEALED))).scalar_one()

        print(f"{total} captured web address(es) total")
        print(f"{already} already have a sealed body (left as they are)")
        print(f"{todo} with a plaintext body to seal under key "
              f"{trafficcrypto.current_key_id()}")
        if todo == 0:
            print("nothing to do")
            return 0
        if dry:
            print("\ndry run — pass --apply to seal (and unset DRY_RUN)")
            return 0

        sealed = 0
        while True:
            rows = (await s.execute(
                select(WebAddress)
                .where(_TODO, *_UNSEALED)
                .order_by(WebAddress.id)
                .limit(BATCH))).scalars().all()
            if not rows:
                break
            for row in rows:
                # `apply` seals (key is configured) and NULLs the plaintext,
                # exactly as a fresh encrypted write does. The plaintext is
                # read straight off the column -- these are, by the predicate,
                # unsealed rows, so there is no ciphertext to reveal first.
                trafficcrypto.apply(row, "request", row.request)
                trafficcrypto.apply(row, "response", row.response)
                sealed += 1
            await s.commit()
            print(f"  {sealed} sealed", flush=True)

        # Reconcile: nothing plaintext-and-unsealed remains, and the count of
        # rows carrying a sealed body grew by exactly what we touched.
        remaining = (await s.execute(select(func.count(WebAddress.id)).where(
            _TODO, *_UNSEALED))).scalar_one()
        now_sealed = (await s.execute(select(func.count(WebAddress.id)).where(
            or_(WebAddress.request_enc.is_not(None),
                WebAddress.response_enc.is_not(None))))).scalar_one()
        print(f"done: {sealed} sealed; {remaining} plaintext remaining; "
              f"{now_sealed} with a sealed body in total (was {already})")
        if remaining != 0 or now_sealed != already + sealed:
            print("RECONCILE FAILED: counts do not add up — investigate")
            return 1
        return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main("--apply" in sys.argv[1:])))
