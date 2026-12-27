"""Skill hints: the fingerprint auto-trigger's reconcile, against a real DB.

The roadmap's test for 1.3: adding a matching fingerprint surfaces the skill
(a `skill:<slug>` tag on the host) and removing it withdraws the hint. Driven
through `skillhints.reconcile` directly on the ORM — the same call the
fingerprint sweep makes in `softwarework.refresh` for every touched host.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import json  # noqa: E402

from sqlalchemy import select  # noqa: E402
from sqlalchemy.orm import selectinload  # noqa: E402

from app import skillhints, skillindex, skills  # noqa: E402
from app.agent import tools, turnbudget, untrusted  # noqa: E402
from app.db import SessionLocal  # noqa: E402
from app.models import Project, Service, Tag, Target, User, WebAddress  # noqa: E402

ok = fail = 0


def check(label, condition, extra=""):
    global ok, fail
    if condition:
        ok += 1
        print(f"  PASS  {label}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


async def hint_tags(s, target_id):
    rows = (await s.execute(select(Tag.tag).where(
        Tag.entity_type == "target", Tag.entity_id == target_id,
        Tag.tag.like("skill:%")))).scalars().all()
    return sorted(rows)


async def read_whole(tool, slug):
    """A skill as an unattended turn reads it: (text, was any of it cut)."""
    text, n, cut = "", 1, False
    while True:
        raw = await tools.run(tool, {"slug": slug, "part": n},
                              limit=turnbudget.RESULT_CHARS)
        try:
            got = json.loads(untrusted.unframe(raw))
        except ValueError:
            return text, True
        if "instructions" not in got:
            return f"{slug}: {got}", True
        text += got["instructions"]
        if "next" not in got:
            return text, cut
        n += 1


async def long_skills(s):
    print("== an unattended turn can read every skill to its end ==")
    user = User(username="reader", password_hash="x")
    s.add(user)
    await s.commit()
    user = (await s.execute(select(User).options(selectinload(User.groups)).where(
        User.id == user.id))).scalar_one()
    tool = next(t for t in tools.build(s, None, user, False) if t.name == "get_skill")
    shipped = skills.load_all()
    check("some need more than one part",
          any(len(skillindex.parts(x.body)) > 1 for x in shipped))
    bad = []
    # The rest are far below the limit even once escaped.
    for x in [x for x in shipped if len(json.dumps(x.body)) > 11_000]:
        text, cut = await read_whole(tool, x.slug)
        if cut or text != x.body:
            bad.append((x.slug, text[:200] if cut else "differs"))
    check("none is cut short", not bad, bad[:5])
    raw = await tools.run(tool, {"slug": shipped[0].slug, "part": 99})
    check("a part past the end is the last one",
          json.loads(untrusted.unframe(raw))["instructions"]
          == skillindex.parts(shipped[0].body)[-1])
    check("one long line is still divided",
          [len(x) for x in skillindex.parts("a" * 30_000)] == [12_000, 12_000, 6_000])


async def main():
    async with SessionLocal() as s:
        await long_skills(s)
        await s.commit()
        pr = Project(code="HINTS", name="Hints")
        s.add(pr)
        await s.flush()
        t = Target(project_id=pr.id, host="box.acme.example", kind="host")
        s.add(t)
        await s.flush()

        print("== a host with no signals has no hints ==")
        r = await skillhints.reconcile(s, t)
        check("nothing matched", r["hints"] == [] and r["added"] == [], r)
        check("no skill tags on the host", await hint_tags(s, t.id) == [])

        print("\n== a matching service surfaces exactly its skill ==")
        # port 8443 is an exposed-admin-panel trigger; service name 'http'
        # (not 'https') keeps it to that one skill, so the assertion is crisp.
        svc = Service(target_id=t.id, port=8443, name="http")
        s.add(svc)
        await s.flush()
        r = await skillhints.reconcile(s, t)
        await s.commit()
        check("the admin-panel hint was ADDED",
              r["added"] == ["skill:exposed-admin-panel"], r)
        now = await hint_tags(s, t.id)
        check("the tag is on the host", now == ["skill:exposed-admin-panel"], now)
        check("unrelated skills were not tagged",
              all(x not in now
                  for x in ("skill:weak-tls", "skill:leaked-api-key-validation")), now)

        print("\n== reconcile is idempotent ==")
        r = await skillhints.reconcile(s, t)
        await s.commit()
        check("a second run adds and removes nothing",
              r["added"] == [] and r["removed"] == [], r)
        check("the tag is still there (not duplicated)",
              await hint_tags(s, t.id) == ["skill:exposed-admin-panel"],
              await hint_tags(s, t.id))

        print("\n== removing the fingerprint WITHDRAWS the hint ==")
        await s.delete(svc)
        await s.flush()
        r = await skillhints.reconcile(s, t)
        await s.commit()
        check("the hint was REMOVED",
              r["removed"] == ["skill:exposed-admin-panel"], r)
        check("no skill tags remain", await hint_tags(s, t.id) == [])

        print("\n== a web-title fingerprint also triggers (the sweep's path) ==")
        w = WebAddress(target_id=t.id, url="https://box.acme.example/",
                       url_hash="h" * 64, exchange_hash="e" * 64, method="GET",
                       title="Admin Login Portal", has_login=False, truncated=False)
        s.add(w)
        await s.flush()
        r = await skillhints.reconcile(s, t)
        await s.commit()
        check("the 'login' title re-surfaces the admin-panel hint",
              "skill:exposed-admin-panel" in r["hints"], r)
        check("the tag is back on the host",
              "skill:exposed-admin-panel" in await hint_tags(s, t.id),
              await hint_tags(s, t.id))


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
