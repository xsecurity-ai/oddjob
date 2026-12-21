"""Seal existing plaintext finding credentials once a key is configured.

Encryption at rest for finding secrets is inert until an operator sets
``ODDJOB_SECRET_ENC_KEY`` (see `app/secretcrypto.py`), and turning it on only
changes what NEW writes do: a credential already in the database stays in its
plaintext `secret` column, read through the same fallback as any pre-key row.
This script is the deliberate, one-time act that seals those existing rows --
and it is a script on purpose. Re-encrypting live credential data is not
something a migration or a startup hook should ever do on its own: it reads
and rewrites the most sensitive column in the database, and that belongs to a
person who ran it, watched the dry run, and then passed ``--apply``.

What it does, per row with a plaintext value and no ciphertext yet:
seal the value under the configured key, write the ciphertext into
`secret_enc` (with its algorithm and key fingerprint), and blank the plaintext
`secret` column -- exactly the shape a fresh encrypted write produces. Rows
already sealed are left untouched, so a re-run is a no-op, and rows sealed
under a *different* key are reported and skipped rather than clobbered.

**Dry run by default.** It prints what it would seal and reconciles the
counts, and writes nothing until ``--apply``. Setting ``DRY_RUN`` to a truthy
value forces a dry run even with ``--apply``, so a wrapper that always passes
the flag can still be made safe from the environment.

Usage, from the backend directory or with PYTHONPATH set to it:

    ODDJOB_SECRET_ENC_KEY=... python scripts/encrypt-finding-secrets.py
    ODDJOB_SECRET_ENC_KEY=... python scripts/encrypt-finding-secrets.py --apply

In production the image is distroless and has no shell:

    docker exec -w /app/backend -e PYTHONPATH=/app/backend \
        -e ODDJOB_SECRET_ENC_KEY=... \
        oddjob-app python /tmp/encrypt-finding-secrets.py --apply
"""
import asyncio
import os
import sys

from sqlalchemy import func, select

from app import secretcrypto
from app.db import SessionLocal
from app.models import FindingSecret

#: Seal and commit in batches, so a long run checkpoints its progress and a
#: re-run after an interruption only has the unsealed remainder to do.
BATCH = 500


def _dry(apply_flag: bool) -> bool:
    """Whether this is a dry run: default yes, and the env can force it."""
    if (os.environ.get("DRY_RUN") or "").strip().lower() in ("1", "true", "yes"):
        return True
    return not apply_flag


async def main(apply_flag: bool) -> int:
    if not secretcrypto.enabled():
        print(f"no encryption key configured: set {secretcrypto.ENV_KEY} to "
              "the key you want existing credentials sealed under")
        return 2
    dry = _dry(apply_flag)

    async with SessionLocal() as s:
        total = (await s.execute(
            select(func.count(FindingSecret.id)))).scalar_one()
        already = (await s.execute(select(func.count(FindingSecret.id))
                   .where(FindingSecret.secret_enc.is_not(None)))).scalar_one()
        # Plaintext rows still to seal: no ciphertext yet, and a non-empty
        # value (an empty `secret` is the placeholder a sealed row leaves, or
        # a row that never held a value -- nothing to encrypt either way).
        todo = (await s.execute(select(func.count(FindingSecret.id)).where(
            FindingSecret.secret_enc.is_(None),
            FindingSecret.secret != ""))).scalar_one()

        print(f"{total} finding credential(s) total")
        print(f"{already} already sealed (left as they are)")
        print(f"{todo} plaintext to seal under key {secretcrypto.current_key_id()}")
        if todo == 0:
            print("nothing to do")
            return 0
        if dry:
            print("\ndry run — pass --apply to seal (and unset DRY_RUN)")
            return 0

        sealed = 0
        while True:
            rows = (await s.execute(
                select(FindingSecret)
                .where(FindingSecret.secret_enc.is_(None),
                       FindingSecret.secret != "")
                .order_by(FindingSecret.id)
                .limit(BATCH))).scalars().all()
            if not rows:
                break
            for row in rows:
                # `apply` seals (key is configured) and blanks the plaintext,
                # exactly as a fresh encrypted write does.
                secretcrypto.apply(row, row.secret)
                sealed += 1
            await s.commit()
            print(f"  {sealed} sealed", flush=True)

        # Reconcile: everything that was plaintext is now sealed, and the
        # sealed total grew by exactly what we touched.
        remaining = (await s.execute(select(func.count(FindingSecret.id)).where(
            FindingSecret.secret_enc.is_(None),
            FindingSecret.secret != ""))).scalar_one()
        now_sealed = (await s.execute(select(func.count(FindingSecret.id))
                      .where(FindingSecret.secret_enc.is_not(None)))).scalar_one()
        print(f"done: {sealed} sealed; {remaining} plaintext remaining; "
              f"{now_sealed} sealed in total (was {already})")
        if remaining != 0 or now_sealed != already + sealed:
            print("RECONCILE FAILED: counts do not add up — investigate")
            return 1
        return 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main("--apply" in sys.argv[1:])))
