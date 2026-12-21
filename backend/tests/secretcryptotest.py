"""Encryption at rest for finding credentials: inert by default, and reversible.

The one guarantee that must never slip is the first block below: with no key
in the environment, a write stores plaintext and a read returns it, exactly as
before the feature existed. A merge of this changes nothing until an operator
sets a key, and that is asserted here rather than asserted in a design doc.

The rest exercises the on path: a value round-trips through seal/reveal, the
plaintext is not left in the `secret` column, a pre-existing plaintext row
still reads whether or not a key is set, and a row sealed under a key this
process no longer holds raises a clear error rather than returning a wrong or
empty value. The backfill script is then driven against a real database: a dry
run writes nothing and reconciles, `--apply` seals, and a second run is a
no-op.

No server. The crypto and row helpers are pure and asserted directly; the
backfill is run in-process against the suite's own migrated database.
"""
import importlib.util
import os
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import secretcrypto  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


class Row:
    """A stand-in for a FindingSecret row: the four columns the helpers touch."""

    def __init__(self, secret="", secret_enc=None, enc_alg=None, enc_key_id=None):
        self.secret = secret
        self.secret_enc = secret_enc
        self.enc_alg = enc_alg
        self.enc_key_id = enc_key_id


def _set_key(value):
    if value is None:
        os.environ.pop(secretcrypto.ENV_KEY, None)
    else:
        os.environ[secretcrypto.ENV_KEY] = value


# ---------------------------------------------------------------------------
# THE inert-by-default guarantee: no key => plaintext write and read, byte for
# byte what the code did before this feature existed.
print("== inert by default (no key) ==")
_set_key(None)
check("enabled() is False with no key", secretcrypto.enabled() is False)
check("current_key_id() is None with no key", secretcrypto.current_key_id() is None)

VALUE = "AKIA-not-a-real-key/s3cr3t+value=="
r = Row()
secretcrypto.apply(r, VALUE)
check("plaintext stored verbatim in secret", r.secret == VALUE, repr(r.secret))
check("no ciphertext column written", r.secret_enc is None)
check("no alg written", r.enc_alg is None)
check("no key id written", r.enc_key_id is None)
check("reveal returns the plaintext unchanged", secretcrypto.reveal(r) == VALUE)
# The whole promise in one line: apply-with-no-key is exactly a plain assign.
plain = Row()
plain.secret = VALUE
check("apply(no key) == plain assignment",
      (r.secret, r.secret_enc, r.enc_alg, r.enc_key_id)
      == (plain.secret, None, None, None))

# A pre-existing plaintext row reads back with no key set.
legacy = Row(secret="legacy-password")
check("legacy plaintext row reveals with no key",
      secretcrypto.reveal(legacy) == "legacy-password")


# ---------------------------------------------------------------------------
print("== on: round-trip, plaintext not persisted ==")
_set_key("unit-test-key-one")
check("enabled() is True with a key", secretcrypto.enabled() is True)
kid = secretcrypto.current_key_id()
check("current_key_id() is a short fingerprint", bool(kid) and len(kid) == 16, kid)

r = Row()
secretcrypto.apply(r, VALUE)
check("ciphertext column is written", bool(r.secret_enc))
check("algorithm recorded", r.enc_alg == secretcrypto.ALG, r.enc_alg)
check("key id recorded and matches current", r.enc_key_id == kid)
check("plaintext column NOT left holding the value", r.secret != VALUE, repr(r.secret))
check("plaintext column is the empty placeholder", r.secret == "")
check("the value does not appear in the ciphertext blob", VALUE not in r.secret_enc)
check("reveal round-trips to the original value", secretcrypto.reveal(r) == VALUE)

# Fallback is preferred-not-exclusive: a plaintext row with a key set still
# reads from `secret`, so pre-key rows keep working on an enabled instance.
check("legacy plaintext row reveals with a key set too",
      secretcrypto.reveal(Row(secret="legacy-password")) == "legacy-password")

# An empty value is not sealed: nothing to protect, and sealing "" would make
# every empty row a ciphertext that collides on decrypt-to-"".
e = Row()
secretcrypto.apply(e, "")
check("empty value stays plaintext even with a key", e.secret == "" and e.secret_enc is None)


# ---------------------------------------------------------------------------
print("== undecryptable rows fail cleanly, never silently ==")
_set_key("unit-test-key-one")
sealed = Row()
secretcrypto.apply(sealed, VALUE)

# Rotated key: a different key cannot open it, and says so.
_set_key("unit-test-key-two-different")
try:
    secretcrypto.reveal(sealed)
    check("reveal under a different key raises", False)
except secretcrypto.SecretDecryptError as exc:
    check("reveal under a different key raises SecretDecryptError", True)
    check("the error names a key mismatch", "different key" in str(exc), str(exc))

# No key at all: also a clear error, not a crash and not a wrong value.
_set_key(None)
try:
    secretcrypto.reveal(sealed)
    check("reveal with no key raises", False)
except secretcrypto.SecretDecryptError as exc:
    check("reveal with no key raises SecretDecryptError", True)
    check("the error names the missing key env var",
          secretcrypto.ENV_KEY in str(exc), str(exc))

# Tampered ciphertext under the right key: the AEAD tag fails -> error.
_set_key("unit-test-key-one")
tampered = Row()
secretcrypto.apply(tampered, VALUE)
tampered.secret_enc = tampered.secret_enc[:-4] + ("AAAA" if not
                      tampered.secret_enc.endswith("AAAA") else "BBBB")
try:
    secretcrypto.reveal(tampered)
    check("tampered ciphertext raises", False)
except secretcrypto.SecretDecryptError:
    check("tampered ciphertext raises SecretDecryptError", True)

# Unknown algorithm is refused rather than attempted.
_set_key("unit-test-key-one")
weird = Row()
secretcrypto.apply(weird, VALUE)
weird.enc_alg = "rot13-v99"
try:
    secretcrypto.reveal(weird)
    check("unknown algorithm raises", False)
except secretcrypto.SecretDecryptError as exc:
    check("unknown algorithm raises SecretDecryptError", "unsupported" in str(exc))


# ---------------------------------------------------------------------------
# The backfill script against a real database. Guarded so the pure checks
# above still run standalone; the suite runner always provides a migrated DB.
if os.environ.get("ODDJOB_DATABASE_URL"):
    import asyncio

    print("== backfill script: dry run writes nothing, --apply seals, re-run no-op ==")
    _set_key("unit-test-backfill-key")

    # Load the one-off script by path (it lives outside the package).
    _script = (_pathlib.Path(__file__).resolve().parents[2]
               / "scripts" / "encrypt-finding-secrets.py")
    _spec = importlib.util.spec_from_file_location("encrypt_finding_secrets", _script)
    backfill = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(backfill)

    from sqlalchemy import func, select  # noqa: E402

    from app.db import SessionLocal  # noqa: E402
    from app.models import FindingSecret, Project, Target, Vuln  # noqa: E402

    async def _seed():
        """Two plaintext rows and one already-sealed row. -> (vuln_ids)."""
        async with SessionLocal() as s:
            pr = Project(code="ACME-ENC", name="acme encryption test")
            s.add(pr)
            await s.flush()
            t = Target(project_id=pr.id, host="host.acme.example", kind="host")
            s.add(t)
            await s.flush()
            ids = []
            for i, val in enumerate(("plain-one.acme.example",
                                     "plain-two.acme.example")):
                v = Vuln(target_id=t.id, title=f"secret {i}")
                s.add(v)
                await s.flush()
                fs = FindingSecret(vuln_id=v.id, detector="manual")
                fs.secret = val            # plaintext, as a pre-key row
                s.add(fs)
                ids.append(v.id)
            # One row already sealed, which the backfill must leave alone.
            v = Vuln(target_id=t.id, title="secret sealed")
            s.add(v)
            await s.flush()
            fs = FindingSecret(vuln_id=v.id, detector="manual")
            secretcrypto.apply(fs, "already-sealed.acme.example")
            s.add(fs)
            await s.commit()
            return ids

    async def _snapshot():
        async with SessionLocal() as s:
            plain = (await s.execute(select(func.count(FindingSecret.id)).where(
                FindingSecret.secret_enc.is_(None),
                FindingSecret.secret != ""))).scalar_one()
            sealed = (await s.execute(select(func.count(FindingSecret.id)).where(
                FindingSecret.secret_enc.is_not(None)))).scalar_one()
            return plain, sealed

    async def _run_backfill():
        ids = await _seed()
        before = await _snapshot()
        check("seed: two plaintext, one sealed", before == (2, 1), before)

        # Dry run (default): returns 0 and writes nothing.
        rc = await backfill.main(apply_flag=False)
        check("dry run returns 0", rc == 0)
        check("dry run wrote nothing", (await _snapshot()) == before)

        # DRY_RUN env forces dry even with --apply.
        os.environ["DRY_RUN"] = "1"
        rc = await backfill.main(apply_flag=True)
        os.environ.pop("DRY_RUN", None)
        check("DRY_RUN=1 forces dry even with --apply", rc == 0)
        check("DRY_RUN env wrote nothing", (await _snapshot()) == before)

        # Apply: seals both plaintext rows, leaves the sealed one, reconciles.
        rc = await backfill.main(apply_flag=True)
        check("apply returns 0 (reconciled)", rc == 0)
        after = await _snapshot()
        check("apply left no plaintext and sealed all three", after == (0, 3), after)

        # The sealed values still reveal to their originals.
        async with SessionLocal() as s:
            rows = (await s.execute(select(FindingSecret).where(
                FindingSecret.vuln_id.in_(ids)))).scalars().all()
            vals = sorted(secretcrypto.reveal(r) for r in rows)
        check("backfilled rows reveal to their original values",
              vals == ["plain-one.acme.example", "plain-two.acme.example"], vals)

        # Idempotent: a second apply seals nothing more.
        rc = await backfill.main(apply_flag=True)
        check("second apply is a no-op (returns 0)", rc == 0)
        check("second apply changed nothing", (await _snapshot()) == (0, 3))

    asyncio.run(_run_backfill())
else:
    print("== backfill DB checks skipped (no ODDJOB_DATABASE_URL) ==")


print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
