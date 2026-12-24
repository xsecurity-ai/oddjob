"""Version-signature matches become findings, and get confirmed (#543).

The Exploit-DB and NVD feeds synced daily and filed nothing: an exact
version match against a KEV-listed CVE showed only on the exposure page.
`app/versionmatch.py` files them. This suite asserts the rules that make
that safe to run unattended on a client's estate:

  exact only      a CPE naming the version, or a range containing it --
                  never a product-wide CPE, never a service with no version;
  range edges     `versionEndExcluding` excludes, `...Including` includes;
  sources         a service banner and a web technology label both file;
  never a double  a CVE another finding already names on the host (NSE) is
                  not filed again; a scanner import that names the CVE takes
                  the version-match finding over (one row, now nuclei's);
  references      Exploit-DB entries for the CVE are in the description, by
                  exact id (CVE-2099-00011 is not CVE-2099-0001);
  operator wins   triage and an operator's severity survive every re-run;
  lifecycle       a version change or a feed update closes with the reason,
                  matching again reopens, a person's close stays closed, and
                  an empty corpus closes nothing;
  idempotent      a re-run over an unchanged estate writes nothing;
  confirmation    on by default; one nuclei_confirm per endpoint naming only
                  its CVEs; no template -> recorded, not queued; in flight ->
                  not doubled; no match / could not run recorded as such;
                  switch off, read-only rules of engagement and no fleet
                  queue nothing;
  bounded         the same product+version on 400 hosts is ONE corpus read,
                  and the exposure ranking's cache still serves the same
                  answer (and never its private fields).

Direct calls on the suite's own Postgres (`_pg.emptied_engine`); synthetic
ACME data only. `VM_HOSTS` scales the bounded section for a measurement.
"""
import pathlib as _pathlib
import sys as _sys

_sys.path.insert(0, str(_pathlib.Path(__file__).resolve().parents[1]))
import asyncio  # noqa: E402
import json  # noqa: E402
import os  # noqa: E402
import time  # noqa: E402

from _pg import emptied_engine  # noqa: E402
from sqlalchemy import func, select, text  # noqa: E402
from sqlalchemy.ext.asyncio import async_sessionmaker  # noqa: E402

from app import db as appdb  # noqa: E402
from app import software as sw  # noqa: E402
from app import softwareexposure as sx  # noqa: E402
from app import softwarenorm as norm  # noqa: E402
from app import versionmatch as vm  # noqa: E402
from app import vulnfeed  # noqa: E402
from app.importers.model import ParsedScan, ParsedVuln  # noqa: E402
from app.models import (  # noqa: E402
    Agent,
    AgentTask,
    NucleiTemplateCve,
    Project,
    Target,
    VersionMatch,
    Vuln,
)
from app.routers.scans import ImportResult, _vuln  # noqa: E402

ok = fail = 0


def check(label, cond, extra=""):
    global ok, fail
    if cond:
        ok += 1
        print(f"  PASS  {label} {extra}")
    else:
        fail += 1
        print(f"  FAIL  {label} {extra}")


ACME, FALCON = 1, 2
W = "cpe:2.3:a:{}:{}:{}:*:*:*:*:*:*:*"
# id -> (vendor, product, cpe version, bounds, cvss, kev)
CVES = {
    "CVE-2099-0001": ("apache", "http_server", "*", {"ee": "2.4.50"}, 9.8, True),
    "CVE-2099-0002": ("apache", "http_server", "*", {"si": "2.4.45", "ee": "2.4.52"}, 7.5,
                      False),
    "CVE-2099-0003": ("apache", "http_server", "2.4.49", {}, 5.3, False),
    "CVE-2099-0004": ("openbsd", "openssh", "*", {"ei": "7.4"}, 6.5, False),
    # Product-wide: names nginx with no version and no bounds.
    "CVE-2099-0005": ("nginx", "nginx", "*", {}, 9.1, False),
}
HOSTS = {  # target id -> (host, port, product, version)
    1: ("web1.acme.example", 443, "Apache httpd", "2.4.49"),
    2: ("ssh2.acme.example", 22, "OpenSSH", "7.4"),
    3: ("web3.acme.example", 443, "Apache httpd", "2.4.50"),
    4: ("web4.acme.example", 443, "Apache httpd", None),
    5: ("web5.acme.example", 80, "nginx", "1.0.0"),
    6: ("app6.acme.example", 8443, "Apache httpd", "2.4.49"),
}
TECH_HOST = (7, "web7.acme.example")
FALCON_HOST = (8, "web8.acme.example")


async def build(mk):
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO projects (id, name, code, status, slack_delivery, created_at,"
            " updated_at) VALUES (1, 'ACME', 'ACME', 'active', 'off', now(), now()),"
            " (2, 'FALCON', 'FALCON', 'active', 'off', now(), now())"))
        await s.execute(text("SELECT setval(pg_get_serial_sequence('projects', 'id'), 2)"))
        rows = [(i, ACME, h) for i, (h, *_rest) in HOSTS.items()]
        rows += [(TECH_HOST[0], ACME, TECH_HOST[1]), (FALCON_HOST[0], FALCON, FALCON_HOST[1])]
        for i, pid, h in rows:
            await s.execute(text(
                "INSERT INTO targets (id, project_id, host, kind, hacked, created_at,"
                " updated_at) VALUES (:i, :p, :h, 'host', false, now(), now())"),
                {"i": i, "p": pid, "h": h})
        await s.execute(text("SELECT setval(pg_get_serial_sequence('targets', 'id'), 100)"))
        for i, (_h, port, product, version) in HOSTS.items():
            await s.execute(text(
                "INSERT INTO services (target_id, port, protocol, state, name, product,"
                " version, method, created_at, updated_at) VALUES (:t, :p, 'tcp', 'open',"
                " :n, :pr, :v, 'probed', now(), now())"),
                {"t": i, "p": port, "n": "ssh" if port == 22 else "https",
                 "pr": product, "v": version})
        # FALCON runs the same vulnerable version: none of it may land in ACME.
        await s.execute(text(
            "INSERT INTO services (target_id, port, protocol, state, name, product, version,"
            " method, created_at, updated_at) VALUES (:t, 443, 'tcp', 'open', 'https',"
            " 'Apache httpd', '2.4.49', 'probed', now(), now())"), {"t": FALCON_HOST[0]})
        # A web technology label, and no service: the second source.
        await s.execute(text(
            "INSERT INTO web_addresses (target_id, url, url_hash, exchange_hash, scheme, path,"
            " crawled, created_at, updated_at, method, truncated, has_login, sources,"
            " status_code, tech) VALUES (:t, :u, md5(:u) || md5(:u), md5(:u || 'x') ||"
            # A day old: the exposure cache treats any exchange touched in
            # the last few seconds as a change (its skew window), and on a
            # fast runner the whole suite fits inside that window.
            " md5(:u), 'https', '/', false, now() - interval '1 day',"
            " now() - interval '1 day', 'GET', false, false, 'httpx', 200,"
            " :tech)"),
            {"t": TECH_HOST[0], "u": f"https://{TECH_HOST[1]}/",
             "tech": json.dumps(["Apache HTTP Server:2.4.49"])})
        for cid, (vendor, product, ver, rng, cvss, kev) in CVES.items():
            await s.execute(text(
                "INSERT INTO cve_records (id, cvss_score, severity, cpes, cpe_ranges,"
                " products, kev, summary) VALUES (:id, :cvss, :sev, :cpes, :ranges,"
                " :products, :kev, 'Synthetic test record.')"),
                {"id": cid, "cvss": cvss, "sev": "critical" if cvss >= 9 else "high",
                 "cpes": json.dumps([W.format(vendor, product, ver)]),
                 "ranges": json.dumps([{"c": W.format(vendor, product, ver), "v": True,
                                        **rng}]),
                 "products": f"{vendor} {product}".replace("_", " "), "kev": kev})
        await s.execute(text(
            "INSERT INTO exploits (id, title, type, verified, cves) VALUES"
            " (50001, 'Acme httpd path traversal', 'webapps', true, 'CVE-2099-0001'),"
            " (50002, 'A different bug', 'remote', false, 'CVE-2099-00011')"))
        for src in ("exploitdb", "nvd"):
            await s.execute(text(
                "INSERT INTO feed_state (source, last_success_at, records, running)"
                " VALUES (:s, now(), 1, false)"), {"s": src})
        # NSE already reported CVE-2099-0004 on the SSH host.
        await s.execute(text(
            "INSERT INTO vulns (target_id, title, severity, severity_source, status,"
            " triage, external_id, scanner, port, protocol, poe_level,"
            " verification_status, remediation_attempts, created_at, updated_at) VALUES"
            " (2, 'ssh-vuln: VULNERABLE (CVE-2099-0004)', 'medium', 'scanner', 'open',"
            " 'needs_investigating', 'nse:tcp/22:ssh-vuln', 'nse', 22, 'tcp', 'none',"
            " 'unverified', 0, now(), now())"))
        await s.commit()


async def run(mk, pid=ACME):
    async with mk() as s:
        return await vm.match_project(s, pid)


async def ours(mk, tid=None, *, open_only=False):
    async with mk() as s:
        q = select(Vuln).where(Vuln.external_id.like("version-match:%"))
        if tid is not None:
            q = q.where(Vuln.target_id == tid)
        if open_only:
            q = q.where(Vuln.status == "open")
        return list((await s.execute(q.order_by(Vuln.id))).scalars().all())


def by_cve(rows):
    return {r.external_id.rsplit(":", 1)[1]: r for r in rows}


async def sql(mk, stmt, params=None):
    async with mk() as s:
        await s.execute(text(stmt), params or {})
        await s.commit()


def pure_section():
    print("--- pure helpers ---")
    check("CVSS bands", [vm.cvss_severity(x) for x in (9.8, 9.0, 7.0, 6.9, 4.0, 0.1, 0.0)]
          == ["critical", "critical", "high", "medium", "medium", "low", "info"])
    check("no score falls back to NVD's word", vm.cvss_severity(None, "HIGH") == "high")
    check("CVE ids are found case-insensitively",
          vm.cves_named("nuclei-cve-2099-0001-x", None, "(CVE-2099-0002)")
          == {"CVE-2099-0001", "CVE-2099-0002"})
    check("the key is per port and CVE",
          vm.external_id(443, "cve-2099-0001") == "version-match:tcp/443:CVE-2099-0001")
    got = vulnfeed.parse_nuclei_cves(
        '{"ID":"CVE-2099-0001","file_path":"http/cves/2099/CVE-2099-0001.yaml"}\n'
        'not json\n{"ID":"acme-panel-detect"}\n{"ID":"cve-2099-0002"}\n')
    check("template index: JSON lines, CVE ids only",
          got == {"CVE-2099-0001": "http/cves/2099/CVE-2099-0001.yaml",
                  "CVE-2099-0002": None}, got)
    check("template index: a JSON array too",
          set(vulnfeed.parse_nuclei_cves('[{"ID":"CVE-2099-0003"}]')) == {"CVE-2099-0003"})


async def first_pass_section(mk):
    print("--- first pass: exact matches only, one per (target, port, CVE) ---")
    res = await run(mk)
    print(f"        {res}")
    t1 = by_cve(await ours(mk, 1))
    check("2.4.49: the range, the 2.4.45-2.4.52 range and the exact CPE all file",
          set(t1) == {"CVE-2099-0001", "CVE-2099-0002", "CVE-2099-0003"}, sorted(t1))
    t3 = by_cve(await ours(mk, 3))
    check("2.4.50 is outside `< 2.4.50` (excluding edge) and inside 2.4.45-2.4.52",
          set(t3) == {"CVE-2099-0002"}, sorted(t3))
    check("a service with no version files nothing (product-only)", not await ours(mk, 4))
    check("a product-wide CPE files nothing", not await ours(mk, 5))
    check("a CVE NSE already reported on the host is not doubled", not await ours(mk, 2))
    check("...and the pass says it was covered", res.get("covered") == 1, res)
    t7 = by_cve(await ours(mk, TECH_HOST[0]))
    check("a web technology label with a version files too",
          "CVE-2099-0001" in t7 and t7["CVE-2099-0001"].port == 443, sorted(t7))
    check("another engagement's identical service files nothing in it",
          not await ours(mk, FALCON_HOST[0]))
    v = t1["CVE-2099-0001"]
    check("labelled: scanner, title, proof strength, verification",
          v.scanner == "version-match" and v.title.endswith("2.4.49 — CVE-2099-0001")
          and v.poe_level == "theoretical" and v.verification_status == "unverified"
          and v.triage == "needs_investigating", v.title)
    check("severity is CVSS's band, KEV does not inflate it",
          (t1["CVE-2099-0001"].severity, t1["CVE-2099-0002"].severity,
           t1["CVE-2099-0003"].severity) == ("critical", "high", "medium"))
    d = v.description
    check("description: observed, matched range, CVSS, KEV, not confirmed",
          "Observed:" in d and "Matched: cpe:2.3:a:apache:http_server" in d
          and "up to 2.4.50 (excluding)" in d and "CVSS 9.8" in d
          and "Known Exploited" in d and "NOT confirmed" in d, d[:200])
    check("Exploit-DB entry attached by exact id",
          "EDB-ID 50001" in d and "EDB-ID 50002" not in d)
    check("...and not filed as a finding of its own",
          not any("50001" in (r.title or "") for r in await ours(mk)))
    async with mk() as s:
        st = await s.get(VersionMatch, v.id)
    check("state recorded: product, version, confirm target",
          st is not None and st.version == "2.4.49"
          and st.confirm_target == "https://web1.acme.example:443", vars(st) if st else None)


async def idempotent_section(mk):
    print("--- idempotent ---")
    before = {r.id: (r.updated_at, r.description, r.severity) for r in await ours(mk)}
    res = await run(mk)
    after = {r.id: (r.updated_at, r.description, r.severity) for r in await ours(mk)}
    check("a re-run creates, updates and closes nothing",
          res["created"] == res["updated"] == res["closed"] == res["reopened"] == 0, res)
    check("...and writes no row", before == after)


async def operator_section(mk):
    print("--- operator triage and severity are never overwritten ---")
    v = by_cve(await ours(mk, 1))["CVE-2099-0001"]
    await sql(mk, "UPDATE vulns SET triage='false_positive', severity='low',"
                  " severity_source='operator' WHERE id=:i", {"i": v.id})
    await sql(mk, "UPDATE cve_records SET cvss_score=9.9 WHERE id='CVE-2099-0001'")
    sx.forget_exposure()
    await run(mk)
    v2 = by_cve(await ours(mk, 1))["CVE-2099-0001"]
    check("triage stands", v2.triage == "false_positive")
    check("the operator's severity stands, the tool's reading is kept beside it",
          v2.severity == "low" and v2.scanner_severity == "critical"
          and "CVSS 9.9" in v2.description, (v2.severity, v2.scanner_severity))


async def lifecycle_section(mk):
    print("--- lifecycle: close with a reason, reopen, a person's close stands ---")
    await sql(mk, "UPDATE services SET version='2.4.53', updated_at=now() WHERE target_id=3")
    # A scanner write: a READER of the exposure ranking is now served the
    # held pass, marked stale, while it refreshes in the background (#545).
    # The version-match pass must not act on that one (it asks fresh=True);
    # #543 and #545 merged the same minute and this path was untested.
    async with mk() as s:
        _b, _hit, stale = await sx._base(s, ACME, await vulnfeed.status(s))
    check("a scanner write leaves readers a STALE ranking (the #545 path)", stale)
    res = await run(mk)
    v = by_cve(await ours(mk, 3))["CVE-2099-0002"]
    async with mk() as s:
        st = await s.get(VersionMatch, v.id)
    check("version moved out of range: closed", v.status == "closed", res)
    check("...with the reason", st.closed_reason and "now 2.4.53" in st.closed_reason,
          st.closed_reason)
    check("...written at the top of the description",
          v.description.startswith("NO LONGER MATCHES:"))
    await sql(mk, "UPDATE services SET version='2.4.50', updated_at=now() WHERE target_id=3")
    res = await run(mk)
    v = by_cve(await ours(mk, 3))["CVE-2099-0002"]
    check("back in range: reopened, same row", v.status == "open" and res["reopened"] == 1,
          res)
    check("...and the closing note is gone", not v.description.startswith("NO LONGER"))

    p = by_cve(await ours(mk, 1))["CVE-2099-0003"]
    await sql(mk, "UPDATE vulns SET status='closed' WHERE id=:i", {"i": p.id})
    await run(mk)
    p = by_cve(await ours(mk, 1))["CVE-2099-0003"]
    check("a finding a PERSON closed stays closed while it still matches",
          p.status == "closed")

    rng = json.dumps([{"c": W.format("apache", "http_server", "*"), "v": True,
                       "si": "2.4.45", "ee": "2.4.49"}])
    await sql(mk, "UPDATE cve_records SET cpe_ranges=:r WHERE id='CVE-2099-0002'",
              {"r": rng})
    await sql(mk, "UPDATE feed_state SET last_success_at=now() WHERE source='nvd'")
    res = await run(mk)
    v = by_cve(await ours(mk, 1))["CVE-2099-0002"]
    async with mk() as s:
        st = await s.get(VersionMatch, v.id)
    check("a feed update that moves the range closes it",
          v.status == "closed" and "affected range" in (st.closed_reason or ""),
          st.closed_reason)

    # Put the range back (and the feed's clock forward) for what follows.
    rng = json.dumps([{"c": W.format("apache", "http_server", "*"), "v": True,
                       "si": "2.4.45", "ee": "2.4.52"}])
    await sql(mk, "UPDATE cve_records SET cpe_ranges=:r WHERE id='CVE-2099-0002'",
              {"r": rng})
    await sql(mk, "UPDATE feed_state SET last_success_at=now() + interval '1 second'"
                  " WHERE source='nvd'")
    res = await run(mk)
    check("...and the range moving back reopens it",
          by_cve(await ours(mk, 1))["CVE-2099-0002"].status == "open", res)

    # An empty / unsynced corpus is "could not determine": nothing closes.
    await sql(mk, "DELETE FROM feed_state WHERE source='nvd'")
    open_before = len(await ours(mk, open_only=True))
    res = await run(mk)
    check("unsynced corpus: the pass is skipped and closes nothing",
          res.get("skipped") and len(await ours(mk, open_only=True)) == open_before, res)
    await sql(mk, "INSERT INTO feed_state (source, last_success_at, records, running)"
                  " VALUES ('nvd', now(), 1, false)")


async def dedupe_section(mk):
    print("--- merged, never doubled ---")
    # A scanner finding for the CVE arrives later on web3: ours closes as covered.
    await sql(mk, "INSERT INTO vulns (target_id, title, severity, severity_source, status,"
                  " triage, external_id, scanner, port, protocol, poe_level,"
                  " verification_status, remediation_attempts, created_at, updated_at)"
                  " VALUES (3, 'Acme scanner plugin (CVE-2099-0002)', 'high', 'scanner',"
                  " 'open', 'needs_investigating', 'nessus-1234', 'nessus', 443, 'tcp',"
                  " 'none', 'unverified', 0, now(), now())")
    res = await run(mk)
    v = by_cve(await ours(mk, 3))["CVE-2099-0002"]
    async with mk() as s:
        st = await s.get(VersionMatch, v.id)
    check("a later scanner finding naming the CVE closes ours as covered",
          v.status == "closed" and "covered by finding" in (st.closed_reason or ""),
          (res, st.closed_reason))

    # nuclei names CVE-2099-0001 on web1: the import adopts our finding.
    v = by_cve(await ours(mk, 1))["CVE-2099-0001"]
    async with mk() as s:
        t = await s.get(Target, 1)
        pv = ParsedVuln(host=t.host, title="Acme httpd 2.4.49 - Path Traversal",
                        severity="critical", description="nuclei matched.",
                        external_id="nuclei-CVE-2099-0001-https-web1-acme-example",
                        port=443, protocol="tcp")
        res_ = ImportResult(project="ACME", format="nuclei", tool="nuclei")
        await _vuln(s, t, pv, ParsedScan(tool="nuclei"), res_, "test", scanner="nuclei")
        await s.commit()
    async with mk() as s:
        rows = (await s.execute(select(Vuln).where(
            Vuln.target_id == 1, Vuln.external_id.ilike("%cve-2099-0001%")))).scalars().all()
        st = await s.get(VersionMatch, v.id)
    check("one row for the CVE on the host after the nuclei import", len(rows) == 1,
          [r.external_id for r in rows])
    a = rows[0] if rows else None
    check("...the SAME finding, now nuclei's",
          a is not None and a.id == v.id and a.scanner == "nuclei"
          and a.external_id.startswith("nuclei-"), a and a.external_id)
    check("...proof strength observed, triage still the operator's",
          a is not None and a.poe_level == "observed" and a.triage == "false_positive")
    check("...state says confirmed by nuclei",
          st.adopted_by == "nuclei" and st.confirm_state == "matched")
    check("...and the version evidence is on the timeline",
          (await _count(mk, "SELECT count(*) FROM events WHERE source=:s AND summary"
                            " LIKE '%confirmed by nuclei%'", {"s": f"vuln:{v.id}"})) == 1)
    res = await run(mk)
    check("a re-run does not file the version match again beside it",
          "CVE-2099-0001" not in by_cve(await ours(mk, 1)), res)


async def _count(mk, stmt, params=None):
    async with mk() as s:
        return (await s.execute(text(stmt), params or {})).scalar_one()


async def confirm_section(mk):
    print("--- confirmation: default on, one task per endpoint, gated ---")
    async with mk() as s:
        pr = await s.get(Project, ACME)
        check("auto_version_confirm defaults ON for a project made without it",
              pr.auto_version_confirm is True)
        res = await vm.queue_confirms(s, ACME)
    check("no live Ghost: nothing queued, and it says why",
          res.get("skipped") == "no live Ghost to run a confirmation", res)
    async with mk() as s:
        s.add(Agent(project_id=ACME, name="edge-01", callback_key_hash="x",
                    status="online"))
        s.add(NucleiTemplateCve(cve_id="CVE-2099-0001"))
        s.add(NucleiTemplateCve(cve_id="CVE-2099-0002"))
        await s.commit()
        res = await vm.queue_confirms(s, ACME)
    print(f"        {res}")
    async with mk() as s:
        tasks = (await s.execute(select(AgentTask).where(
            AgentTask.kind == "nuclei_confirm"))).scalars().all()
        sts = {(st.vuln_id, st.cve_id): st for st in
               (await s.execute(select(VersionMatch))).scalars().all()}
    t6 = [t for t in tasks if "app6.acme.example" in t.args]
    check("one nuclei_confirm for app6:8443", len(t6) == 1, [t.args for t in tasks])
    a = json.loads(t6[0].args) if t6 else {}
    check("...aimed at that endpoint, naming ONLY its CVEs with a template",
          a.get("targets") == ["https://app6.acme.example:8443"]
          and a.get("extra", "").endswith("-id CVE-2099-0001,CVE-2099-0002")
          and "CVE-2099-0003" not in a.get("extra", ""), a)
    check("...imported as nuclei", t6 and t6[0].import_as == "nuclei")
    open_ids = {v.id for v in await ours(mk, open_only=True)}
    nt = [st for (vid, c), st in sts.items() if c == "CVE-2099-0003" and vid in open_ids]
    check("a CVE with no template is recorded and never queued",
          nt and all(st.confirm_state == "no_template" for st in nt)
          and res["no_template"] >= 1, [st.confirm_state for st in nt])
    check("no task for another engagement", not any("web8" in t.args for t in tasks))
    async with mk() as s:
        res2 = await vm.queue_confirms(s, ACME)
        n2 = (await s.execute(select(func.count(AgentTask.id)).where(
            AgentTask.kind == "nuclei_confirm"))).scalar_one()
    check("a second pass queues nothing new", n2 == len(tasks), res2)

    # The result: done with no match.
    async with mk() as s:
        t = await s.get(AgentTask, t6[0].id)
        t.status = "done"
        await s.commit()
        n = await vm.on_confirm_result(s, t)
        v = by_cve(await ours(mk, 6))["CVE-2099-0001"]
        st = await s.get(VersionMatch, v.id)
    check("no template matched: recorded, the finding otherwise unchanged",
          n == 2 and st.confirm_state == "no_match" and v.status == "open"
          and v.poe_level == "theoretical" and "no template matched" in v.description,
          (n, st.confirm_state))

    # Could not run: nothing learned, and nothing about the finding moves.
    async with mk() as s:
        await s.execute(text("UPDATE version_matches SET confirm_state=NULL"
                             " WHERE confirm_state='no_match'"))
        await s.commit()
        res3 = await vm.queue_confirms(s, ACME)
    async with mk() as s:
        t = (await s.execute(select(AgentTask).where(AgentTask.kind == "nuclei_confirm")
                             .order_by(AgentTask.id.desc()).limit(1))).scalar_one()
        t.status = "failed"
        await s.commit()
        await vm.on_confirm_result(s, t)
        v = by_cve(await ours(mk, 6))["CVE-2099-0001"]
        st = await s.get(VersionMatch, v.id)
    check("could not run: `untested`, finding still open and theoretical",
          res3["queued_tasks"] == 1 and st.confirm_state == "untested"
          and v.status == "open" and v.poe_level == "theoretical", res3)

    async with mk() as s:
        await s.execute(text("UPDATE version_matches SET confirm_state=NULL"))
        await s.execute(text("UPDATE agent_tasks SET status='done'"))
        await s.execute(text("UPDATE projects SET max_impact='read_only' WHERE id=1"))
        await s.commit()
        r_roe = await vm.queue_confirms(s, ACME)
        await s.execute(text("UPDATE projects SET max_impact='destructive',"
                             " auto_version_confirm=false WHERE id=1"))
        await s.commit()
        r_off = await vm.queue_confirms(s, ACME)
        n3 = (await s.execute(select(func.count(AgentTask.id)).where(
            AgentTask.status == "queued"))).scalar_one()
    check("read-only rules of engagement: nothing queued",
          r_roe.get("skipped") and r_roe["queued_tasks"] == 0, r_roe)
    check("switch off: nothing queued", r_off.get("skipped") and n3 == 0, r_off)
    await sql(mk, "UPDATE projects SET auto_version_confirm=true WHERE id=1")


async def coarse_cleanup_section(mk):
    print("--- a finding filed before the major-only rule is closed once ---")
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO targets (id, project_id, host, kind, hacked, created_at, updated_at)"
            " VALUES (20, 1, 'web20.acme.example', 'host', false, now(), now())"))
        await s.execute(text(
            "INSERT INTO services (target_id, port, protocol, state, name, product, version,"
            " method, created_at, updated_at) VALUES (20, 443, 'tcp', 'open', 'https',"
            " 'Apache httpd', '3', 'probed', now(), now())"))
        await s.execute(text(
            "INSERT INTO cve_records (id, cvss_score, severity, cpes, cpe_ranges, products,"
            " kev, summary) VALUES ('CVE-2099-0009', 7.5, 'high', :c, :r,"
            " 'apache http server', false, 'Synthetic test record.')"),
            {"c": json.dumps([W.format("apache", "http_server", "*")]),
             "r": json.dumps([{"c": W.format("apache", "http_server", "*"), "v": True,
                               "si": "3.0.0", "ee": "3.2.0"}])})
        await s.commit()
    real = norm.major_only
    norm.major_only = lambda v: False             # as before the rule
    try:
        sx.forget_exposure()
        await run(mk)
    finally:
        norm.major_only = real
    check("filed under the old rule", len(await ours(mk, 20, open_only=True)) == 1)
    sx.forget_exposure()
    res = await run(mk)
    rows = await ours(mk, 20)
    check("closed with no replacement, inputs unchanged",
          [r.status for r in rows] == ["closed"] and res["created"] == 0, res)
    res = await run(mk)
    check("a re-run neither reopens nor duplicates it",
          res["reopened"] == res["created"] == res["closed"] == 0
          and len(await ours(mk, 20)) == 1, res)


async def bounded_section(mk):
    n = int(os.environ.get("VM_HOSTS", "400"))
    print(f"--- bounded: one product+version on {n} hosts ---")
    async with mk() as s:
        await s.execute(text(
            "INSERT INTO targets (id, project_id, host, kind, hacked, created_at, updated_at)"
            " SELECT 1000 + i, 1, 'pop' || i || '.acme.example', 'host', false, now(), now()"
            " FROM generate_series(1, CAST(:n AS int)) i"), {"n": n})
        await s.execute(text(
            "INSERT INTO services (target_id, port, protocol, state, name, product, version,"
            " method, created_at, updated_at) SELECT 1000 + i, 443, 'tcp', 'open', 'https',"
            " 'Apache httpd', '2.4.49', 'probed', now(), now()"
            " FROM generate_series(1, CAST(:n AS int)) i"), {"n": n})
        await s.commit()
    calls = []
    real = sx._cves_for

    async def counted(session, product):
        calls.append(product.key)
        return await real(session, product)

    sx._cves_for = counted
    try:
        sx.forget_exposure()
        t0 = time.perf_counter()
        res = await run(mk)
        ms = (time.perf_counter() - t0) * 1000
    finally:
        sx._cves_for = real
    print(f"        {res} in {ms:.0f} ms")
    check("one corpus read per product, not per host",
          len(calls) == len(set(calls)), calls)
    pop = await _count(mk, "SELECT count(*) FROM vulns v JOIN targets t ON t.id=v.target_id"
                           " WHERE t.host LIKE 'pop%' AND v.external_id LIKE 'version-match:%'")
    # 0001, 0002 and 0003 each name 2.4.49.
    check(f"a finding per host per CVE: {pop}", pop == n * 3, pop)
    t0 = time.perf_counter()
    res = await run(mk)
    ms2 = (time.perf_counter() - t0) * 1000
    check("an unchanged re-run writes nothing",
          res["created"] == res["updated"] == res["closed"] == 0, res)
    print(f"        re-run {ms2:.0f} ms")
    async with mk() as s:
        out = await sx.exposure(s, ACME, include_noise=True)
        again = await sx.exposure(s, ACME, include_noise=True)
    check("exposure is still served from its cache, unchanged",
          again["cached"] and again["items"] == out["items"])
    check("...without the private full CVE list",
          not any(k.startswith("_") for g in out["items"] for k in g))
    check("...with the matched range on each affected CVE",
          any(c.get("matched") for g in out["items"] for c in g["affected"]))

    # The worker's change test: nothing changed -> no pass at all.
    w = vm.Worker()
    r1 = await w.run_project(ACME)
    r2 = await w.run_project(ACME)
    check("worker: first call runs the pass, an unchanged second call skips it",
          r1["matched"] is not None and r2["matched"] is None, (r1["matched"], r2["matched"]))


async def main():
    pure_section()
    eng = await emptied_engine()
    mk = async_sessionmaker(eng, expire_on_commit=False)
    # The worker opens sessions of its own; point them at this database.
    appdb.SessionLocal = mk
    vm.SessionLocal = mk
    sx.forget_exposure()
    sw.forget_observations()
    await build(mk)
    await first_pass_section(mk)
    await idempotent_section(mk)
    await operator_section(mk)
    await lifecycle_section(mk)
    await dedupe_section(mk)
    await confirm_section(mk)
    await coarse_cleanup_section(mk)
    await bounded_section(mk)
    await eng.dispose()
    sx.forget_exposure()
    sw.forget_observations()


asyncio.run(main())
print(f"\n{ok} passed, {fail} failed")
_sys.exit(1 if fail else 0)
