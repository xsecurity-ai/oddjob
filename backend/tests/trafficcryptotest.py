"""Encryption at rest for captured web bodies: inert by default, and reversible.

The one guarantee that must never slip is the first block below: with no key
in the environment, a write stores plaintext in `request`/`response` and a read
returns it, byte for byte what the code did before this feature existed. A
merge of this changes nothing until an operator sets a key -- and this feature
deliberately reuses feat-13's ``ODDJOB_SECRET_ENC_KEY`` and switch, so there is
one key, not two. All of that is asserted here rather than in a design doc.

The rest exercises the on path: a body round-trips through apply/reveal, the
plaintext is not left in the column, a pre-existing plaintext row still reads
whether or not a key is set, a body sealed under a rotated key raises a clear
error rather than returning a wrong or empty value, and a web body cannot be
opened as a finding credential (the two namespaces are kept apart). The
backfill script is then driven against a real database: a dry run writes
nothing and reconciles, `--apply` seals, and a second run is a no-op.

No server. The crypto and row helpers are pure and asserted directly; the
backfill is run in-process against the suite's own migrated database.
"""
import importlib.util
import os
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import secretcrypto, trafficcrypto  # noqa: E402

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
    """A stand-in for a WebAddress row: the body columns the helpers touch."""

    def __init__(self, request=None, response=None, request_enc=None,
                 response_enc=None, enc_alg=None, enc_key_id=None):
        self.request = request
        self.response = response
        self.request_enc = request_enc
        self.response_enc = response_enc
        self.enc_alg = enc_alg
        self.enc_key_id = enc_key_id


def _set_key(value):
    if value is None:
        os.environ.pop(trafficcrypto.ENV_KEY, None)
    else:
        os.environ[trafficcrypto.ENV_KEY] = value


REQ = "GET /login HTTP/1.1\r\nHost: app.acme.example\r\nCookie: s=secret\r\n\r\n"
RESP = "HTTP/1.1 200 OK\r\nSet-Cookie: token=abc.acme.example\r\n\r\n<html>hi</html>"


# ---------------------------------------------------------------------------
# THE inert-by-default guarantee: no key => plaintext write and read, byte for
# byte what the code did before this feature existed.
print("== inert by default (no key) ==")
_set_key(None)
check("enabled() is False with no key", trafficcrypto.enabled() is False)
check("it is feat-13's switch", trafficcrypto.enabled() is secretcrypto.enabled())
check("current_key_id() is None with no key", trafficcrypto.current_key_id() is None)

r = Row()
trafficcrypto.apply(r, "request", REQ)
trafficcrypto.apply(r, "response", RESP)
check("plaintext request stored verbatim", r.request == REQ, repr(r.request[:20]))
check("plaintext response stored verbatim", r.response == RESP)
check("no request ciphertext written", r.request_enc is None)
check("no response ciphertext written", r.response_enc is None)
check("no alg written", r.enc_alg is None)
check("no key id written", r.enc_key_id is None)
check("reveal returns the request unchanged", trafficcrypto.reveal(r, "request") == REQ)
check("reveal returns the response unchanged", trafficcrypto.reveal(r, "response") == RESP)
# The whole promise in one line: apply-with-no-key is exactly a plain assign.
plain = Row(request=REQ, response=RESP)
check("apply(no key) == plain assignment",
      (r.request, r.response, r.request_enc, r.response_enc, r.enc_alg, r.enc_key_id)
      == (plain.request, plain.response, None, None, None, None))

# A pre-existing plaintext row reads back with no key set.
legacy = Row(response="legacy-body.acme.example")
check("legacy plaintext row reveals with no key",
      trafficcrypto.reveal(legacy, "response") == "legacy-body.acme.example")


# ---------------------------------------------------------------------------
print("== on: round-trip, plaintext not persisted ==")
_set_key("unit-test-key-one")
check("enabled() is True with a key", trafficcrypto.enabled() is True)
kid = trafficcrypto.current_key_id()
check("current_key_id() is a short fingerprint", bool(kid) and len(kid) == 16, kid)

r = Row()
trafficcrypto.apply(r, "request", REQ)
trafficcrypto.apply(r, "response", RESP)
check("request ciphertext is written", bool(r.request_enc))
check("response ciphertext is written", bool(r.response_enc))
check("algorithm recorded", r.enc_alg == trafficcrypto.ALG, r.enc_alg)
check("key id recorded and matches current", r.enc_key_id == kid)
check("plaintext request column NULLed, not the value", r.request is None)
check("plaintext response column NULLed, not the value", r.response is None)
check("the request does not appear in its ciphertext", REQ not in r.request_enc)
check("reveal round-trips the request", trafficcrypto.reveal(r, "request") == REQ)
check("reveal round-trips the response", trafficcrypto.reveal(r, "response") == RESP)

# A row with only a response (no request): the present body seals, the absent
# one stays NULL, and the shared metadata is set once.
only_resp = Row()
trafficcrypto.apply(only_resp, "request", None)
trafficcrypto.apply(only_resp, "response", RESP)
check("absent request stays NULL with a key set",
      only_resp.request is None and only_resp.request_enc is None)
check("present response seals and shares the metadata",
      bool(only_resp.response_enc) and only_resp.enc_key_id == kid)
check("absent-body row still reveals its sealed response",
      trafficcrypto.reveal(only_resp, "response") == RESP)

# Fallback is preferred-not-exclusive: a plaintext row with a key set still
# reads from the plaintext column, so pre-key rows keep working on an enabled
# instance.
check("legacy plaintext row reveals with a key set too",
      trafficcrypto.reveal(Row(response="legacy-body.acme.example"), "response")
      == "legacy-body.acme.example")

# An empty/None body is not sealed: nothing to protect.
e = Row()
trafficcrypto.apply(e, "response", None)
check("None body stays plaintext even with a key",
      e.response is None and e.response_enc is None)

# seal_bodies: the batched, off-event-loop form used by the bulk import path.
out = trafficcrypto.seal_bodies([REQ, None, RESP])
check("seal_bodies seals non-empty and skips empty",
      out[1] is None and bool(out[0]) and bool(out[2]))
pre = Row()
trafficcrypto.apply(pre, "response", RESP, presealed=out[2])
check("apply with a presealed triple stores it without re-sealing",
      pre.response is None and pre.response_enc == out[2][0]
      and trafficcrypto.reveal(pre, "response") == RESP)


# ---------------------------------------------------------------------------
print("== web bodies and finding credentials do not cross ==")
_set_key("shared-key")
wb = Row()
trafficcrypto.apply(wb, "response", "the-body.acme.example")
check("web-body key id differs from secretcrypto's under the same key",
      trafficcrypto.current_key_id() != secretcrypto.current_key_id())


class _Sec:
    def __init__(self):
        self.secret = ""
        self.secret_enc = self.enc_alg = self.enc_key_id = None


# A finding credential sealed under the same env key must NOT open as a web
# body: different info string, different AAD.
sec = _Sec()
secretcrypto.apply(sec, "a-credential.acme.example")
crossed = Row(response_enc=sec.secret_enc, enc_alg=sec.enc_alg,
              enc_key_id=sec.enc_key_id)
try:
    trafficcrypto.reveal(crossed, "response")
    check("a finding-credential blob does not open as a web body", False)
except trafficcrypto.WebBodyDecryptError:
    check("a finding-credential blob does not open as a web body", True)


# ---------------------------------------------------------------------------
print("== undecryptable bodies fail cleanly, never silently ==")
_set_key("unit-test-key-one")
sealed = Row()
trafficcrypto.apply(sealed, "response", RESP)

# Rotated key: a different key cannot open it, and says so.
_set_key("unit-test-key-two-different")
try:
    trafficcrypto.reveal(sealed, "response")
    check("reveal under a different key raises", False)
except trafficcrypto.WebBodyDecryptError as exc:
    check("reveal under a different key raises WebBodyDecryptError", True)
    check("the error names a key mismatch", "different key" in str(exc), str(exc))

# No key at all: also a clear error, not a crash and not a wrong value.
_set_key(None)
try:
    trafficcrypto.reveal(sealed, "response")
    check("reveal with no key raises", False)
except trafficcrypto.WebBodyDecryptError as exc:
    check("reveal with no key raises WebBodyDecryptError", True)
    check("the error names the missing key env var",
          trafficcrypto.ENV_KEY in str(exc), str(exc))

# Tampered ciphertext under the right key: the AEAD tag fails -> error.
_set_key("unit-test-key-one")
tampered = Row()
trafficcrypto.apply(tampered, "response", RESP)
tampered.response_enc = tampered.response_enc[:-4] + (
    "AAAA" if not tampered.response_enc.endswith("AAAA") else "BBBB")
try:
    trafficcrypto.reveal(tampered, "response")
    check("tampered ciphertext raises", False)
except trafficcrypto.WebBodyDecryptError:
    check("tampered ciphertext raises WebBodyDecryptError", True)

# Unknown algorithm is refused rather than attempted.
weird = Row()
trafficcrypto.apply(weird, "response", RESP)
weird.enc_alg = "rot13-v99"
try:
    trafficcrypto.reveal(weird, "response")
    check("unknown algorithm raises", False)
except trafficcrypto.WebBodyDecryptError as exc:
    check("unknown algorithm raises WebBodyDecryptError", "unsupported" in str(exc))

# reveal_columns mirrors reveal for the column-select read paths.
_set_key("unit-test-key-one")
col = Row()
trafficcrypto.apply(col, "response", RESP)
check("reveal_columns opens a sealed column tuple",
      trafficcrypto.reveal_columns(col.response, col.response_enc, col.enc_alg,
                                   col.enc_key_id) == RESP)
check("reveal_columns falls back to plaintext",
      trafficcrypto.reveal_columns("plain", None, None, None) == "plain")


# ---------------------------------------------------------------------------
# The backfill script against a real database. Guarded so the pure checks
# above still run standalone; the suite runner always provides a migrated DB.
if os.environ.get("ODDJOB_DATABASE_URL"):
    import asyncio

    print("== backfill script: dry run writes nothing, --apply seals, re-run no-op ==")
    _set_key("unit-test-backfill-key")

    _script = (_pathlib.Path(__file__).resolve().parents[2]
               / "scripts" / "encrypt-web-bodies.py")
    _spec = importlib.util.spec_from_file_location("encrypt_web_bodies", _script)
    backfill = importlib.util.module_from_spec(_spec)
    _spec.loader.exec_module(backfill)

    from sqlalchemy import func, or_, select  # noqa: E402

    from app.db import SessionLocal  # noqa: E402
    from app.models import Project, Target, WebAddress  # noqa: E402
    from app.weburl import exchange_key, url_key  # noqa: E402

    async def _seed():
        """Two plaintext-body rows, one already-sealed, one body-less. -> ids."""
        async with SessionLocal() as s:
            pr = Project(code="ACME-WENC", name="acme web-enc test")
            s.add(pr)
            await s.flush()
            t = Target(project_id=pr.id, host="host.acme.example", kind="host")
            s.add(t)
            await s.flush()
            ids = []
            for i, (req, resp) in enumerate(
                    (f"REQ-{i}.acme.example", f"RESP-{i}.acme.example")
                     for i in range(2)):
                u = f"https://host.acme.example/p{i}"
                w = WebAddress(target_id=t.id, url=u, url_hash=url_key(u),
                               exchange_hash=exchange_key("GET", u, req, resp),
                               scheme="https", path=f"/p{i}", method="GET")
                w.request, w.response = req, resp     # plaintext, pre-key rows
                s.add(w)
                await s.flush()
                ids.append(w.id)
            # One row already sealed, which the backfill must leave alone.
            u = "https://host.acme.example/sealed"
            w = WebAddress(target_id=t.id, url=u, url_hash=url_key(u),
                           exchange_hash=exchange_key("GET", u, None, "S"),
                           scheme="https", path="/sealed", method="GET")
            trafficcrypto.apply(w, "response", "already-sealed.acme.example")
            s.add(w)
            # One body-less row (a content-discovery hit): nothing to seal.
            u = "https://host.acme.example/empty"
            s.add(WebAddress(target_id=t.id, url=u, url_hash=url_key(u),
                             exchange_hash=exchange_key("GET", u, None, None),
                             scheme="https", path="/empty", method="GET"))
            await s.commit()
            return ids

    async def _snapshot():
        async with SessionLocal() as s:
            plain = (await s.execute(select(func.count(WebAddress.id)).where(
                backfill._TODO, *backfill._UNSEALED))).scalar_one()
            sealed = (await s.execute(select(func.count(WebAddress.id)).where(
                or_(WebAddress.request_enc.is_not(None),
                    WebAddress.response_enc.is_not(None))))).scalar_one()
            return plain, sealed

    async def _run_backfill():
        ids = await _seed()
        before = await _snapshot()
        check("seed: two plaintext-body rows, one sealed", before == (2, 1), before)

        rc = await backfill.main(apply_flag=False)
        check("dry run returns 0", rc == 0)
        check("dry run wrote nothing", (await _snapshot()) == before)

        os.environ["DRY_RUN"] = "1"
        rc = await backfill.main(apply_flag=True)
        os.environ.pop("DRY_RUN", None)
        check("DRY_RUN=1 forces dry even with --apply", rc == 0)
        check("DRY_RUN env wrote nothing", (await _snapshot()) == before)

        rc = await backfill.main(apply_flag=True)
        check("apply returns 0 (reconciled)", rc == 0)
        after = await _snapshot()
        check("apply left no plaintext body and sealed all three",
              after == (0, 3), after)

        # The sealed bodies still reveal to their originals, and the plaintext
        # columns were NULLed.
        async with SessionLocal() as s:
            rows = (await s.execute(select(WebAddress).where(
                WebAddress.id.in_(ids)))).scalars().all()
            vals = sorted(trafficcrypto.reveal(r, "response") for r in rows)
            nulled = all(r.response is None and r.request is None for r in rows)
        check("backfilled rows reveal their original responses",
              vals == ["RESP-0.acme.example", "RESP-1.acme.example"], vals)
        check("backfilled plaintext columns were NULLed", nulled)

        rc = await backfill.main(apply_flag=True)
        check("second apply is a no-op (returns 0)", rc == 0)
        check("second apply changed nothing", (await _snapshot()) == (0, 3))

    asyncio.run(_run_backfill())
else:
    print("== backfill DB checks skipped (no ODDJOB_DATABASE_URL) ==")


print(f"\n{passed} passed, {failed} failed")
_sys.exit(1 if failed else 0)
