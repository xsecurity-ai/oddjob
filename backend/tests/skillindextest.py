"""Skill index + ranking — pure, no server, no database.

The index is the compact catalogue the agent lists; rank is how a host's
fingerprint picks techniques. The headline case is the roadmap's: a
Drupal-fingerprinted host ranks a drupal skill above unrelated ones.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))

from app import skillindex, skills

ok = fail = 0


def check(l, c, e=""):
    global ok, fail
    if c: ok += 1; print(f"  PASS  {l}")
    else: fail += 1; print(f"  FAIL  {l} {e}")


def tech(slug, name, triggers, tier="recon"):
    body = "\n".join(["t: " + ", ".join(triggers)])
    fm = (f"---\nname: {name}\ndescription: {name}.\n"
          f"roe_tier: {tier}\ntriggers:\n"
          + "".join(f"  - {t}\n" for t in triggers)
          + f"---\n\n# {name}\n\n{body}\n")
    return skills.parse(slug, fm)


DRUPAL = tech("drupal", "Drupal attack", ["fingerprint:drupal", "port:443"])
SHIPPED = skills.load_all()          # the real tree (weak-tls, admin, api-key, guides)
ALL = SHIPPED + [DRUPAL]

print("== index ==")
rows = skillindex.index(SHIPPED)
check("one row per shipped skill", len(rows) == len(SHIPPED), len(rows))
check("rows carry no body", all("body" not in r for r in rows), rows[0].keys())
check("rows are sorted by slug", [r["slug"] for r in rows] == sorted(r["slug"] for r in rows))
check("pick finds a skill", skillindex.pick(SHIPPED, "weak-tls") is not None)
check("pick misses cleanly", skillindex.pick(SHIPPED, "nope") is None)

print("\n== host_signals ==")
drupal_host = ([{"port": 443, "name": "http", "product": "nginx"}],
               [{"url": "https://acme.example/", "title": "Welcome | Drupal",
                 "webserver": "nginx"}])
exp, blob = skillindex.host_signals(*drupal_host)
check("port is an explicit token", "port:443" in exp, exp)
check("service name is an explicit token", "service:http" in exp, exp)
check("product/title land in the blob", "drupal" in blob and "nginx" in blob, blob)

ALL_ROWS = skillindex.index(ALL)

print("\n== rank: a Drupal host ==")
ranked = skillindex.rank(ALL_ROWS, exp, blob)
check("the drupal skill is present", any(r["slug"] == "drupal" for r in ranked))
check("the drupal skill ranks FIRST", ranked and ranked[0]["slug"] == "drupal",
      [(r["slug"], r["match"]) for r in ranked])
check("drupal outscores the port-443-only skills",
      next(r["match"] for r in ranked if r["slug"] == "drupal")
      > max((r["match"] for r in ranked if r["slug"] != "drupal"), default=0),
      [(r["slug"], r["match"]) for r in ranked])
check("every ranked row matched at least one trigger", all(r["match"] >= 1 for r in ranked))

print("\n== rank: an FTP host (no drupal, no 443) ==")
ftp = ([{"port": 21, "name": "ftp", "product": "vsftpd", "banner": "220 FTPS ready"}], [])
fexp, fblob = skillindex.host_signals(*ftp)
franked = skillindex.rank(ALL_ROWS, fexp, fblob)
check("weak-tls matches the ftps port", any(r["slug"] == "weak-tls" for r in franked),
      [r["slug"] for r in franked])
check("the drupal skill does NOT match an ftp host",
      all(r["slug"] != "drupal" for r in franked), [r["slug"] for r in franked])

print("\n== rank: a host with nothing we fingerprinted ==")
nexp, nblob = skillindex.host_signals([{"port": 22, "name": "ssh"}], [])
check("no 443/technique match → empty ranking", skillindex.rank(ALL_ROWS, nexp, nblob) == [])

print(f"\n{ok} passed, {fail} failed")
raise SystemExit(1 if fail else 0)
