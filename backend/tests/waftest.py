"""Round-trip and filter passive WAF observations on individual targets.

Also the per-endpoint evidence records beside them
(`target_waf_observations`): what they may cite, who may see them on a
shared target, and what they deliberately do not do -- roll up into the
target's own conclusion.
"""
import asyncio
import hashlib
import json
import os
import sys

import httpx

# `_pg` lives beside this file, which runtests.py puts on the path. The
# app itself is never imported: everything below talks to the running
# server, and the one direct database read is a capture the importers
# would have written -- there is no HTTP route that creates a `WebAddress`.
from _pg import connect  # noqa: E402

#: A captured Cloudflare refusal, as the proxy would store it: status line,
#: headers, blank line, body. Invented, from the wording in
#: `app.blocked.BODY_MARKS` -- no client data.
CF_BLOCK = ("HTTP/1.1 403 Forbidden\r\n"
            "Server: cloudflare\r\n"
            "CF-RAY: 0a1b2c3d4e5f6a7b-AMS\r\n"
            "Content-Type: text/html; charset=UTF-8\r\n"
            "\r\n"
            "<html><head><title>Attention Required! | Cloudflare</title>"
            "</head><body>Sorry, you have been blocked<br>Ray ID: 0a1b2c3d"
            "</body></html>")

#: The same refusal with nothing left of it but a `cf-ray` header: the body
#: was cut short, or the page is a customer-defined one with none of the
#: product's wording. A header-only refusal is the case that a
#: body-only matcher misses.
CF_HEADERS_ONLY = ("HTTP/1.1 403 Forbidden\r\nCF-RAY: 0a1b2c3d4e5f6a7b-AMS\r\n"
                   "\r\n")


def test_observations():
    with httpx.Client(base_url=os.environ["ODDJOB_TEST_BASE"], timeout=30) as admin:
        admin.post("/api/auth/setup", json={
            "username": "root", "password": "root-password-1",
        }).raise_for_status()
        admin.post("/api/projects", json={"code": "WAF", "name": "WAF review"}).raise_for_status()
        host = "/api/targets/WAF/portal.acme.example"
        for name in ("portal.acme.example", "unknown.acme.example"):
            row = admin.post("/api/targets", params={"project": "WAF"}, json={
                "host": name, "alive": True, "notes": "General notes",
            }).raise_for_status().json()
            assert (row["observed_waf"], row["reachability"], row["waf_notes"]) == (None, "unknown", None)
        print("  PASS  new targets default to Unknown with no WAF product or notes")

        expected = {"observed_waf": "Example Edge", "reachability": "blocked",
                    "waf_notes": "Archive A: edge denial only; no application response."}
        admin.patch(host, json={**expected, "observed_waf": "  Example Edge  "}).raise_for_status()
        admin.patch(host, json={"notes": "Updated general notes"}).raise_for_status()
        detail = admin.get(host + "/detail").raise_for_status().json()["target"]
        assert {key: detail[key] for key in expected} == expected
        assert detail["alive"] is True and detail["notes"] == "Updated general notes"
        print("  PASS  WAF observations round-trip separately from liveness and general notes")

        for bad in ({"reachability": "up"}, {"reachability": None}, {"observed_waf": "x" * 256}):
            response = admin.patch(host, json={**bad, "waf_notes": "Must not persist"})
            assert response.status_code == 422, response.text
        detail = admin.get(host).raise_for_status().json()
        assert {key: detail[key] for key in expected} == expected
        print("  PASS  invalid values reject the entire edit")

        for filters in (
            [{"field": "reachability", "op": "equals", "value": "blocked"}],
            [{"field": "observed_waf", "op": "contains", "value": "example edge"}],
        ):
            page = admin.get("/api/targets", params={"project": "WAF", "filters": json.dumps(filters)})
            [target] = page.raise_for_status().json()["items"]
            assert target["host"] == "portal.acme.example"
        page = admin.get("/api/targets", params={"project": "WAF", "q": "Archive A"})
        [target] = page.raise_for_status().json()["items"]
        assert target["host"] == "portal.acme.example"
        print("  PASS  server filters WAF product and state and searches evidence notes")

        admin.post("/api/projects", json={"code": "OTHER", "name": "Other"}).raise_for_status()
        admin.post("/api/targets", params={"project": "OTHER"}, json={
            "host": "bucket.acme.example", "kind": "cloud",
        }).raise_for_status()
        cloud = "/api/targets/OTHER/bucket.acme.example"
        admin.patch(cloud, json={"observed_waf": "Example Edge", "reachability": "reachable"}).raise_for_status()
        admin.post(cloud + "/share", json={"project": "WAF", "confirm": "OTHER,WAF"}).raise_for_status()
        admin.post("/api/targets", params={"project": "OTHER"}, json={
            "host": "private.acme.example",
        }).raise_for_status()
        summary_url = "/api/targets/waf-summary"
        summary = {
            "reachability": {"unknown": 1, "reachable": 1, "partial": 0, "blocked": 1},
            "products": [{"product": "Example Edge", "count": 2}],
            "no_product": 1,
        }
        assert admin.get(summary_url, params={
            "project": "WAF", "limit": 1, "cloud": "false", "q": "portal",
        }).raise_for_status().json() == summary
        print("  PASS  summary counts whole inventory, including shared cloud targets and missing products")

        login = {"username": "reviewer", "password": "review-password-123"}
        admin.post("/api/users", json=login).raise_for_status()
        admin.post("/api/projects/WAF/acl", json={"username": "reviewer", "role": "readonly"}).raise_for_status()
        with httpx.Client(base_url=os.environ["ODDJOB_TEST_BASE"], timeout=30) as reader:
            reader.post("/api/auth/login", json=login).raise_for_status()
            assert reader.get(host).raise_for_status().json()["reachability"] == "blocked"
            assert reader.get(summary_url, params={"project": "WAF"}).raise_for_status().json() == summary
            assert reader.get(summary_url, params={"project": "OTHER"}).status_code == 404
            assert reader.patch(host, json={"reachability": "reachable"}).status_code == 403
        print("  PASS  a project reader can see local observations and counts only")

        for state in ("partial", "reachable", "unknown"):
            row = admin.patch(host, json={"reachability": state}).raise_for_status().json()
            assert row["reachability"] == state
            assert row["observed_waf"] == expected["observed_waf"]
        row = admin.patch(host, json={"observed_waf": " \x00 ", "waf_notes": None}).raise_for_status().json()
        assert (row["observed_waf"], row["reachability"], row["waf_notes"]) == (None, "unknown", None)
        print("  PASS  all four states are accepted and observations can be cleared")

        test_recorded_evidence(admin, host, login)


def test_recorded_evidence(admin, host, login):
    """The dated, endpoint-scoped records, and the rules around them."""
    obs = host + "/waf-observations"

    page = admin.get(obs).raise_for_status().json()
    assert page == {"items": [], "total": 0, "limit": 200, "offset": 0}, page
    print("  PASS  a target with no evidence lists none")

    # ---------------------------------------------------- what is written
    # Two records for one endpoint that disagree. Neither is wrong, and
    # neither is merged away.
    first = admin.post(obs, json={
        "endpoint": "/api/login", "product": "Example Edge",
        "observed_result": "blocked", "source": "configuration",
        "note": "Asked the client; edge is theirs.",
    }).raise_for_status().json()
    assert (first["recorded_by"], first["project_code"]) == ("root", "WAF"), first
    assert first["observed_at"] is None and first["recorded_at"], first
    assert first["provenance"] == "recorded" and first["capture"] is None, first
    second = admin.post(obs, json={
        "endpoint": "/api/login", "observed_result": "reachable",
        "source": "observation", "observed_at": "2026-03-02T09:15:00+00:00",
    }).raise_for_status().json()
    assert second["observed_at"].startswith("2026-03-02T09:15"), second
    assert second["product"] is None, second
    print("  PASS  evidence round-trips with its author, its date and no invented time")

    page = admin.get(obs).raise_for_status().json()
    assert [i["id"] for i in page["items"]] == [second["id"], first["id"]], page
    assert page["total"] == 2
    undated = admin.post(obs, json={"endpoint": "/x"}).raise_for_status().json()
    page = admin.get(obs).raise_for_status().json()
    assert [i["id"] for i in page["items"]] == [second["id"], undated["id"], first["id"]], \
        [(i["id"], i["observed_at"], i["recorded_at"]) for i in page["items"]]
    assert [i["endpoint"] for i in page["items"]][2] == "/api/login", page["items"][2]
    print("  PASS  dated first, then undated newest-written, so a conflict stays side by side")

    page = admin.get(obs, params={"limit": 1, "offset": 1}).raise_for_status().json()
    assert [i["id"] for i in page["items"]] == [undated["id"]] and page["total"] == 3
    print("  PASS  the list is paged and its total is the whole set")

    # -------------------------------------------- what is NOT rolled up
    detail = admin.get(host + "/detail").raise_for_status().json()["target"]
    assert (detail["observed_waf"], detail["reachability"], detail["waf_notes"]) == (None, "unknown", None)
    print("  PASS  recording evidence does not touch the target's own conclusion")

    # ------------------------------------------------------- refusals
    for bad in (
        {"endpoint": "  \x00 \t "},
        {"endpoint": "/a", "source": "saved_capture"},
        {"endpoint": "/a", "source": "vibes"},
        {"endpoint": "/a", "web_address_id": 999999},
        {"endpoint": "/a", "observed_result": "up"},
        {"endpoint": "/a", "product": "x" * 256},
        {"endpoint": "/a", "web_address_id": "not-an-id"},
    ):
        response = admin.post(obs, json=bad)
        assert response.status_code == 422, (bad, response.status_code, response.text)
    assert admin.get(obs).raise_for_status().json()["total"] == 3
    print("  PASS  empty locators, unknown sources, dangling citations and bad states are refused")

    nul = admin.post(obs, json={"endpoint": " GET /a\x00pi/items ", "note": "a\x00b"})
    nul.raise_for_status()
    row = [i for i in admin.get(obs).raise_for_status().json()["items"]
           if i["id"] == nul.json()["id"]][0]
    assert row["endpoint"] == "GET /api/items" and row["note"] == "ab", row
    admin.delete(obs + f"/{row['id']}").raise_for_status()
    print("  PASS  a locator and note are NUL-stripped and trimmed")

    # ------------------------------------------------ citing a capture
    owner = admin.post("/api/targets", params={"project": "OTHER"}, json={
        "host": "capture.acme.example", "alive": True,
    }).raise_for_status().json()
    with connect() as db:
        wrows = {}
        for key, (code, url, body) in {
            "blocked": (403, "https://capture.acme.example/api/login",
                        CF_BLOCK),
            "ok": (200, "https://capture.acme.example/api/status",
                   "<html><body>up</body></html>"),
        }.items():
            (wid,) = db.execute(
                "INSERT INTO web_addresses (target_id, url, url_hash, "
                "exchange_hash, scheme, path, method, status_code, response, "
                "crawled, has_login, truncated, sources, created_at, "
                "updated_at) VALUES (%s, %s, md5(%s), md5(%s), 'https', %s, "
                "'GET', %s, %s, false, false, false, 'root', now(), "
                "now()) RETURNING id",
                (owner["id"], url, url, url + key, "/" + url.split("/", 3)[3],
                 code, body)).fetchone()
            wrows[key] = wid
        other_wid = wrows["blocked"]
    other_obs = "/api/targets/OTHER/capture.acme.example/waf-observations"

    _r = admin.post(other_obs, json={
        "endpoint": "/api/login", "source": "saved_capture",
        "web_address_id": wrows["ok"],
    })
    assert _r.status_code == 201, _r.text
    cited = admin.post(other_obs, json={
        "endpoint": "/api/login", "source": "saved_capture",
        "web_address_id": other_wid,
    }).raise_for_status().json()
    assert cited["capture"]["id"] == other_wid
    assert cited["capture"]["status_code"] == 403
    # No durable origin, but the target is in exactly one project, so only
    # that project could have captured it: `shared`, readable.
    assert cited["capture_provenance"] == "shared", cited
    assert cited["capture"].get("response") is None, cited
    assert "in_project" not in cited["capture"], cited
    print("  PASS  a record may cite a saved exchange, and gets a summary and no body")

    # The tentative read-only suggestion: strongest on the captured refusal.
    assert cited["suggested_product"] == "Cloudflare", cited
    assert cited["suggestion"] and "not recorded" in cited["suggestion"], cited
    assert cited["product"] is None and cited["observed_result"] is None, cited
    quiet = admin.get(other_obs).raise_for_status().json()["items"][1]
    assert quiet["capture"]["status_code"] == 200 and quiet["suggested_product"] is None, quiet
    print("  PASS  a recognised refusal is suggested tentatively and nothing is saved from it")

    # A refusal with no product wording left in the body: the captured
    # `cf-ray` header is what carries it, which is why the header block is
    # read and not only the page.
    with connect() as db:
        (bare,) = db.execute(
            "INSERT INTO web_addresses (target_id, url, url_hash, "
            "exchange_hash, scheme, path, method, status_code, response, "
            "crawled, has_login, truncated, sources, created_at, "
            "updated_at) VALUES (%s, 'https://capture.acme.example/bare', "
            "md5('bare'), md5('bare-exchange'), 'https', '/bare', 'GET', 403, "
            "%s, false, false, true, 'root', now(), now()) RETURNING id",
            (owner["id"], CF_HEADERS_ONLY)).fetchone()
    header_only = admin.post(other_obs, json={
        "endpoint": "/bare", "source": "saved_capture",
        "web_address_id": bare}).raise_for_status().json()
    assert header_only["suggested_product"] == "Cloudflare", header_only
    assert header_only["product"] is None and header_only["provenance"] == "capture"
    assert header_only["capture_provenance"] == "shared", header_only
    print("  PASS  a header-only refusal is suggested too, and still not written down")

    # An exchange on ANOTHER target is not evidence for this one.
    assert admin.post(obs, json={
        "endpoint": "/api/login", "source": "saved_capture",
        "web_address_id": other_wid,
    }).status_code == 422
    print("  PASS  a saved exchange on a different target cannot be cited")

    edited = admin.patch(other_obs + f"/{cited['id']}", json={
        "product": "Cloudflare",
    }).raise_for_status().json()
    assert edited["product"] == "Cloudflare"
    assert edited["suggested_product"] is None, edited
    print("  PASS  once the operator names the product, the suggestion stands down")

    assert admin.patch(other_obs + f"/{cited['id']}", json={
        "source": "observation", "web_address_id": None,
    }).raise_for_status().json()["provenance"] == "recorded"
    assert admin.patch(other_obs + f"/{cited['id']}", json={
        "source": "saved_capture",
    }).status_code == 422
    print("  PASS  an edit cannot leave a saved_capture record with nothing cited")

    # FOCUSED REGRESSION: a source flip must revalidate the EFFECTIVE
    # citation, not only when `web_address_id` changes. The old guard was
    # `source == saved_capture and cited != row.web_address_id`, which is
    # FALSE precisely when the source flips while the id stays the same --
    # so a stored citation that was never this target's could be adopted as
    # `saved_capture` with no check. Stage exactly that: a record that cites
    # an exchange on a DIFFERENT target (written straight in, standing for
    # any legacy row), then flip its source without touching the id.
    other_target = admin.post("/api/targets", params={"project": "OTHER"},
                              json={"host": "elsewhere.acme.example",
                                    "alive": True}).raise_for_status().json()
    with connect() as db:
        (foreign_wid,) = db.execute(
            "INSERT INTO web_addresses (target_id, url, url_hash, "
            "exchange_hash, scheme, path, method, status_code, response, "
            "crawled, has_login, truncated, sources, created_at, "
            "updated_at) VALUES (%s, 'https://elsewhere.acme.example/x', "
            "md5('elsewhere'), md5('elsewhere-exchange'), 'https', '/x', "
            "'GET', 200, '<html></html>', false, false, false, 'root', "
            "now(), now()) RETURNING id", (other_target["id"],)).fetchone()
        (legacy_id,) = db.execute(
            "INSERT INTO target_waf_observations (target_id, project_id, "
            "endpoint, web_address_id, source, note, created_at, updated_at) "
            "VALUES ((SELECT id FROM targets WHERE host="
            "'capture.acme.example' AND project_id=(SELECT id FROM projects "
            "WHERE code='OTHER')), (SELECT id FROM projects WHERE "
            "code='OTHER'), '/flip', %s, 'observation', 'legacy', now(), "
            "now()) RETURNING id", (foreign_wid,)).fetchone()
    flipped = admin.patch(other_obs + f"/{legacy_id}",
                          json={"source": "saved_capture"})
    assert flipped.status_code == 422, (
        "a source flip onto an unchanged, foreign-target citation must be "
        f"revalidated and refused, got {flipped.status_code} {flipped.text[:160]}")
    admin.delete(other_obs + f"/{legacy_id}").raise_for_status()
    print("  PASS  a source flip revalidates the citation even when the id is unchanged")

    # FOCUSED REGRESSION: an explicit `source: null` is refused as a 422,
    # not a 500. `source` is NOT NULL and has no "clear" meaning -- leaving
    # it out already says "keep it" -- so the schema refuses the null rather
    # than let the route write it and turn a constraint violation into a 500.
    nulled = admin.patch(other_obs + f"/{cited['id']}", json={"source": None})
    assert nulled.status_code == 422, (nulled.status_code, nulled.text[:160])
    print("  PASS  an explicit null source is a 422, not a 500")

    # The capture goes away. The record stays, and says so.
    again = admin.patch(other_obs + f"/{cited['id']}", json={
        "source": "saved_capture", "web_address_id": other_wid,
    }).raise_for_status().json()
    assert again["provenance"] == "capture", again
    with connect() as db:
        db.execute("DELETE FROM web_addresses WHERE id = %s", (other_wid,))
    after = admin.get(other_obs).raise_for_status().json()["items"]
    gone = [i for i in after if i["id"] == cited["id"]][0]
    assert gone["provenance"] == "capture_deleted", gone
    assert gone["capture"] is None and gone["web_address_id"] is None, gone
    assert gone["product"] == "Cloudflare" and gone["note"] is None
    print("  PASS  deleting the capture keeps the record and marks the provenance")

    # ------------------------------------------------- sharing a target
    admin.post("/api/projects", json={"code": "PARTNER", "name": "Partner"}).raise_for_status()
    held = admin.post("/api/targets", params={"project": "OTHER"}, json={
        "host": "shared.acme.example", "alive": True,
    }).raise_for_status().json()
    admin.post("/api/targets/OTHER/shared.acme.example/share", json={
        "project": "WAF", "confirm": "OTHER,WAF",
    }).raise_for_status()
    shared = "/api/targets/WAF/shared.acme.example/waf-observations"
    mine = admin.post(shared, json={
        "endpoint": "/checkout", "product": "Partner Edge",
        "observed_result": "partial", "note": "WAF side only.",
    }).raise_for_status().json()
    theirs = "/api/targets/OTHER/shared.acme.example/waf-observations"
    admin.post(theirs, json={
        "endpoint": "/checkout", "product": "Holder Edge",
        "note": "Other engagement's note.",
    }).raise_for_status()
    # Five exchanges on the SHARED target, one per provenance case. All
    # five hang off the SAME target, so target identity settles nothing
    # here; what settles it is a durable record or the absence of any
    # other candidate project.
    #
    #   by_waf    `sources` names root, a DUAL MEMBER (admin on both
    #             projects). The obvious guess is "root's, so both", which
    #             is wrong -- see the assertion below.
    #   by_other  `sources` names holder, OTHER's analyst only.
    #   by_none   `sources` names root, but no `captured_project_id`.
    #   durable   a `captured_project_id` names WAF: the only authoritative
    #             claim in the set.
    #   by_tool   tool-only, on a shared target: nobody to name.
    with connect() as db:
        wids = {}
        pages = {"by_waf": "https://shared.acme.example/by_waf",
                 "by_other": "https://shared.acme.example/by_other",
                 "by_none": "https://shared.acme.example/by_none",
                 "durable": "https://shared.acme.example/durable",
                 "by_tool": "https://shared.acme.example/by_tool"}
        sources = {"by_waf": "root", "by_other": "holder", "by_none": "root",
                   "durable": None, "by_tool": "katana"}
        for key, url in pages.items():
            (wid,) = db.execute(
                "INSERT INTO web_addresses (target_id, url, url_hash, "
                "exchange_hash, scheme, path, method, status_code, response, "
                "crawled, has_login, truncated, sources, created_at, "
                "updated_at) VALUES (%s, %s, md5(%s), %s, 'https', "
                "'/checkout', 'POST', 403, %s, false, false, false, %s, "
                "now(), now()) RETURNING id",
                (held["id"], url, url, _xh(key),
                 CF_BLOCK, sources[key])).fetchone()
            wids[key] = wid
    # The one durable statement: a proxy capture attributed to WAF, by the
    # WRITER setting `WebAddress.captured_project_id` on the exchange it
    # stored, read back by the READER (`wafobs.captures`). The fact is the
    # exchange's OWN row, so nothing here restates a digest that could
    # drift from the writer's.
    asyncio.run(_file_origin(held["id"], "WAF", _xh("durable")))
    with connect() as db:
        # The exchange names a project; `code` is read through a join
        # because the target's `project_id` is the HOLDER's and this is
        # about the capturing project, which need not be the holder.
        filed = [code for (code,) in db.execute(
            "SELECT p.code FROM web_addresses w JOIN projects p "
            "ON p.id = w.captured_project_id WHERE w.target_id = %s AND "
            "w.exchange_hash = %s", (held["id"], _xh("durable"))).fetchall()]
    assert filed == ["WAF"], filed
    waf_wid, other_wid = wids["by_waf"], wids["by_other"]

    holder = httpx.Client(base_url=str(admin.base_url), timeout=30)
    try:
        # Through `admin`, which is signed in: a new client has no session.
        admin.post("/api/users", json={"username": "holder",
                                       "password": "holder-password-1"}).raise_for_status()
        admin.post("/api/projects/OTHER/acl", json={"username": "holder",
                                                    "role": "user"}).raise_for_status()
        holder.post("/api/auth/login", json={
            "username": "holder", "password": "holder-password-1"}).raise_for_status()

        def cite(side, url, wid):
            return side.post(url, json={
                "endpoint": "POST /checkout", "source": "saved_capture",
                "web_address_id": wid})

        # DURABLE ORIGIN: the only thing that names a project. WAF may
        # cite it, OTHER may not, and the same exchange reads the other
        # way round from the other side.
        cited = cite(admin, shared, wids["durable"])
        assert cited.status_code == 201, cited.text
        assert cited.json()["capture_provenance"] == "own", cited.json()
        assert cite(holder, theirs, wids["durable"]).status_code == 422
        print("  PASS  a durable origin names one project, and only it may cite")

        # THE SAME URL, TWO PROJECTS, TWO EXCHANGES. This is the case a
        # URL match gets wrong: `web_addresses` is keyed on
        # (method, url, request, response), so two projects recording
        # "the checkout" is ordinary, and `page_url` says both are the
        # same page. Only the exchange-level row can tell them apart.
        #
        #   theirs_x  OTHER's capture: OTHER wrote it, nobody filed an
        #             origin for it, so on a shared target it is
        #             unknowable and WAF may not read or cite it.
        #   wanchor   WAF's capture AT THE SAME URL, with WAF's origin
        #             row: citable by WAF even though OTHER also
        #             recorded that address.
        #   wrong_x   OTHER's capture with an origin row filed against a
        #             DIFFERENT exchange: the same-URL, wrong-exchange
        #             case, and still not WAF's.
        same = "https://shared.acme.example/same-url"
        with connect() as db:
            ids = {}
            for key, (sources, body) in {
                "theirs_x": ("root", CF_BLOCK),
                "wanchor": ("root", CF_BLOCK),
                "wrong_x": ("root", CF_BLOCK),
            }.items():
                (wid,) = db.execute(
                    "INSERT INTO web_addresses (target_id, url, url_hash, "
                    "exchange_hash, scheme, path, method, status_code, "
                    "response, crawled, has_login, truncated, sources, "
                    "created_at, updated_at) VALUES (%s, %s, md5(%s), %s, "
                    "'https', '/same-url', 'POST', 403, %s, false, false, "
                    "false, %s, now(), now()) RETURNING id",
                    (held["id"], same, same, _xh(key), body,
                     sources)).fetchone()
                ids[key] = wid
            (waf_pid,) = db.execute(
                "SELECT id FROM projects WHERE code='WAF'").fetchone()
            # An ASSET origin on the same page URL, filed by WAF: a page
            # WAF discovered a target on. It is a legitimate discovery row,
            # and it must stay irrelevant to who captured an exchange at
            # that URL -- attribution now reads the exchange's own
            # `captured_project_id`, so a `page_url`/origin match cannot
            # reach it. The 422 below is the regression guard.
            db.execute(
                "INSERT INTO target_origins (project_id, target_id, source, "
                "page_url, origin_hash, created_at, updated_at) VALUES "
                "(%s, %s, 'asset', %s, md5('asset-page'), now(), now())",
                (waf_pid, held["id"], same))
        # Each side's own capture, filed by the production writer.
        asyncio.run(_file_origin(held["id"], "WAF", _xh("wanchor")))
        asyncio.run(_file_origin(held["id"], "OTHER", _xh("theirs_x")))

        # WAF cites its own, at a URL OTHER's capture also sits on.
        mine_same = cite(admin, shared, ids["wanchor"])
        assert mine_same.status_code == 201, mine_same.text
        assert mine_same.json()["capture_provenance"] == "own", mine_same.json()
        # OTHER cites its own, at the same URL. Each side's answer is its
        # own: neither gets the other's exchange from a URL.
        theirs_same = cite(holder, theirs, ids["theirs_x"])
        assert theirs_same.status_code == 201, theirs_same.text
        assert theirs_same.json()["capture_provenance"] == "own", theirs_same.json()
        # And neither may cite the other's.
        assert cite(admin, shared, ids["theirs_x"]).status_code == 422
        assert cite(holder, theirs, ids["wanchor"]).status_code == 422
        assert cite(admin, shared, ids["wrong_x"]).status_code == 422, \
            "an asset origin on the same URL must not make an exchange ours"
        print("  PASS  two projects' exchanges at one URL are told apart; a URL is not ownership")

        # Both sides now read the SAME URL and see only their own exchange:
        # each resolves to its OWN capture id, and neither record can ever
        # show the other's -- the exchange ids differ, which is what the
        # URL could not tell apart.
        waf_same = [r for r in admin.get(shared).raise_for_status().json()["items"]
                    if r["capture"] is not None and r["capture"]["url"] == same]
        their_same = [r for r in holder.get(theirs).raise_for_status().json()["items"]
                      if r["capture"] is not None and r["capture"]["url"] == same]
        assert [r["id"] for r in waf_same] == [mine_same.json()["id"]], waf_same
        assert [r["id"] for r in their_same] == [theirs_same.json()["id"]], their_same
        assert waf_same[0]["capture"]["id"] != their_same[0]["capture"]["id"]
        assert mine_same.json()["capture"]["id"] != theirs_same.json()["capture"]["id"]
        print("  PASS  each side reads its own exchange at the shared URL, not the other's")

        # REGRESSION: the WAF change must leave `/api/targets/origins`
        # and the detail view's `origins` to the DISCOVERY subsystem. Every
        # exchange above is a capture, not a discovery, so none of their
        # URLs may appear as an origin, under any project. The one asset
        # origin written earlier (on `same`) is the sole entry, and it is
        # `asset`, never a capture.
        cap_urls = set(pages.values()) | {same}
        waf_detail = admin.get(
            "/api/targets/WAF/shared.acme.example/detail").raise_for_status().json()
        origin_pages = {p for o in waf_detail["target"].get("origins", [])
                        for p in (o.get("pages") or [])}
        leaked = cap_urls & origin_pages
        assert not leaked, f"capture URL(s) surfaced as target origins: {leaked}"
        assert all(o["source"] == "asset"
                   for o in waf_detail["target"].get("origins", [])), \
            waf_detail["target"].get("origins")
        # And the project-wide origins listing for this target carries no
        # proxy/capture source either.
        listed = admin.get("/api/targets/origins",
                           params={"project": "WAF"}).raise_for_status().json()
        for _tid, rows in listed.items():
            for o in rows:
                assert o["source"] == "asset", o
        print("  PASS  captures never surface as target origins or in /api/targets/origins")

        # DUAL MEMBER: root is admin on BOTH projects and wrote
        # `sources='root'`. Membership would say "ours" from either side,
        # which is the guess this rule refuses. No durable origin, shared
        # target -> ambiguous, refused by both.
        for side, url in ((admin, shared), (holder, theirs)):
            response = cite(side, url, waf_wid)
            assert response.status_code == 422, (response.status_code, response.text)
        print("  PASS  a dual member's capture proves nothing and is refused on both sides")

        # A named analyst on one side is still only a name: Membership is
        # not evidence either way on a shared target.
        assert cite(admin, shared, other_wid).status_code == 422
        assert cite(holder, theirs, other_wid).status_code == 422
        print("  PASS  a named analyst does not make a shared capture attributable")

        # Tool-only and no-origin-on-a-shared-target: refused too.
        for key in ("by_tool", "by_none"):
            assert cite(admin, shared, wids[key]).status_code == 422, key
        print("  PASS  tool-only and sourceless captures on a shared target are refused")

        # What was stored BEFORE the rule existed must never read back
        # granted: membership alone used to make these `own` for the dual
        # member. Written straight to the table to stand for those rows.
        with connect() as db:
            for key in ("by_waf", "by_none", "by_tool"):
                db.execute(
                    "INSERT INTO target_waf_observations (target_id, "
                    "project_id, endpoint, web_address_id, source, note, "
                    "created_at, updated_at) VALUES (%s, "
                    "(SELECT id FROM projects WHERE code='WAF'), "
                    "'POST /checkout', %s, 'saved_capture', 'legacy', "
                    "now(), now())", (held["id"], wids[key]))
        waf_rows = admin.get(shared).raise_for_status().json()["items"]
        for row in waf_rows:
            if row["capture_provenance"] in ("ambiguous", "unattributed"):
                assert row["capture"] is None, row
                assert row["capture_withheld"], row
                # Nothing derived from the response leaked with it.
                assert row["suggested_product"] is None, row
                assert row["suggestion"] is None, row
                assert "Cloudflare" not in json.dumps(row), row
        assert any(i["capture_provenance"] == "own" for i in waf_rows), waf_rows
        print("  PASS  a stored dual-member capture reads back withheld, never granted")

        def visible(side, url):
            return {i["product"] for i in
                    side.get(url).raise_for_status().json()["items"]}

        assert visible(admin, shared) >= {"Partner Edge", None}, visible(admin, shared)
        assert all(i["project_code"] == "WAF" for i in waf_rows)
        assert visible(holder, theirs) == {"Holder Edge", None}, visible(holder, theirs)
        assert holder.get(shared).status_code == 404
        # There is no GET-by-id route: the id path takes PATCH and DELETE
        # only. Without an upstream 404 wrapper (the base the WAF work was
        # written against) FastAPI answers such a GET 405, not 404, and the
        # router behind it never runs. Either way the holder cannot read
        # WAF's record by id -- the point is the id is not a way in, not the
        # exact status word, so both are accepted as the DELETE below does.
        assert holder.get(shared + f"/{mine['id']}").status_code in (404, 405)
        assert holder.patch(shared + f"/{mine['id']}",
                            json={"note": "x"}).status_code == 404
        assert holder.delete(shared + f"/{mine['id']}").status_code in (404, 405)
    finally:
        holder.close()
    print("  PASS  a shared target shows each engagement only its own records")
    assert admin.get("/api/targets/PARTNER/shared.acme.example/waf-observations").status_code == 404
    print("  PASS  and a project that does not hold the target gets a 404")

    # ------------------------------------------------- permissions
    # The reviewer is admin on OTHER and readonly on WAF, granted here so
    # the capture fixtures above were written while they were a member of
    # neither. An ACL grant is evidence of membership (see
    # `wafobs.provenance_of`), so a reviewer holding WAF would make root's
    # captures "theirs" and quietly weaken the attribution assertions.
    admin.post("/api/projects/OTHER/acl", json={
        "username": "reviewer", "role": "admin"}).raise_for_status()
    admin.post("/api/projects/WAF/acl", json={
        "username": "reviewer", "role": "readonly"}).raise_for_status()
    assert admin.get("/api/users").raise_for_status().status_code == 200
    reader = httpx.Client(base_url=str(admin.base_url), timeout=30)
    try:
        reader.post("/api/auth/login", json=login).raise_for_status()
        assert len(reader.get(obs).raise_for_status().json()["items"]) == 3
        assert reader.post(obs, json={"endpoint": "/nope"}).status_code == 403
        assert reader.patch(obs + f"/{first['id']}",
                            json={"note": "no"}).status_code == 403
        assert reader.delete(obs + f"/{first['id']}").status_code == 403
        # A project this account is not in is a 404, and so is a target it
        # cannot see; `watcher` is a member of OTHER through `reviewer`, so
        # the 404 case is PARTNER.
        assert reader.get("/api/targets/PARTNER/portal.acme.example/"
                          "waf-observations").status_code == 404
    finally:
        reader.close()
    print("  PASS  a reader may read but not write, and cannot reach another project")

    # ------------------------------------------------- one query a page
    # The page's captures are fetched once, not once per row: ten records
    # citing the same exchange must not become ten lookups.
    with connect() as db:
        (again,) = db.execute(
            "INSERT INTO web_addresses (target_id, url, url_hash, "
            "exchange_hash, scheme, path, method, status_code, response, "
            "crawled, has_login, truncated, sources, created_at, "
            "updated_at) VALUES (%s, %s, md5(%s), md5(%s), 'https', '/many', "
            "'GET', 403, '', false, false, false, 'root', now(), "
            "now()) RETURNING id",
            (owner["id"], "https://capture.acme.example/many",
             "https://capture.acme.example/many", "many")).fetchone()
        for i in range(10):
            db.execute(
                "INSERT INTO target_waf_observations (target_id, project_id, "
                "endpoint, web_address_id, source, created_at, updated_at) "
                "VALUES (%s, (SELECT id FROM projects WHERE code='OTHER'), "
                "%s, %s, 'saved_capture', now(), now())",
                (owner["id"], f"/many/{i}", again))
    listed = admin.get(other_obs, params={"limit": 100}).raise_for_status().json()
    # Two cited exchanges were written above (the quiet one and the
    # header-only one), then ten records citing one exchange.
    assert listed["total"] == 13 and len(listed["items"]) == 13, listed["total"]
    assert sum(1 for i in listed["items"] if i["capture"]) == 12, listed["items"]
    print("  PASS  a page of records resolves all its captures together")

    # A record already stored on a SINGLE-project target citing a capture
    # with no origin at all. Nobody is named and nothing durable says
    # whose it is, but the target is in exactly one project, so there is
    # no other candidate: it is that project's, and it reads back as an
    # ordinary capture rather than being withheld on a technicality.
    with connect() as db:
        (legacy_wid,) = db.execute(
            "INSERT INTO web_addresses (target_id, url, url_hash, "
            "exchange_hash, scheme, path, method, status_code, response, "
            "crawled, has_login, truncated, sources, created_at, updated_at) "
            "VALUES (%s, 'https://capture.acme.example/legacy', md5('legacy'), "
            "md5('legacy-exchange'), 'https', '/legacy', 'GET', 403, %s, "
            "false, false, false, NULL, now(), now()) RETURNING id",
            (owner["id"], CF_BLOCK)).fetchone()
        (legacy_obs,) = db.execute(
            "INSERT INTO target_waf_observations (target_id, project_id, "
            "endpoint, web_address_id, source, created_at, updated_at) "
            "VALUES (%s, (SELECT id FROM projects WHERE code='OTHER'), "
            "'/legacy', %s, 'saved_capture', now(), now()) RETURNING id",
            (owner["id"], legacy_wid)).fetchone()
    legacy = [i for i in admin.get(other_obs, params={"limit": 100})
              .raise_for_status().json()["items"] if i["id"] == legacy_obs][0]
    assert legacy["provenance"] == "capture", legacy
    assert legacy["capture_provenance"] == "shared", legacy
    assert legacy["capture"] is not None and legacy["capture_withheld"] is None, legacy
    print("  PASS  an unnamed capture on a sole-project target is still that project's")

    # The list does not fan out: captures and membership are resolved with
    # a fixed number of statements for a page of a hundred rows, not one
    # per row. Counted here rather than argued in a comment.
    # Two page sizes over the same rows. If anything fanned out per row
    # these would differ by the number of extra rows, not stay level.
    small = _count_statements(lambda: admin.get(other_obs, params={"limit": 1})
                              .raise_for_status())
    big = _count_statements(lambda: admin.get(other_obs, params={"limit": 100})
                            .raise_for_status())
    if big is None:
        print("  SKIP  statement counts: pg_stat_statements is not loaded")
    else:
        # 24 is what it measures. The ceiling is double that, so ordinary
        # drift does not fail the build but a page that fetched per row --
        # which for a hundred rows is a hundred more -- cannot pass.
        assert big <= 48 and big == small, f"{small} vs {big} statements"
        print(f"  PASS  1 row and 100 rows both take {big} statements, so nothing fans out")

    # ------------------------------------------------- edits and removal
    before = admin.get(host + "/detail").raise_for_status().json()["target"]
    changed = admin.patch(obs + f"/{first['id']}", json={
        "product": "Example Edge (confirmed)", "observed_result": "partial",
    }).raise_for_status().json()
    assert changed["product"] == "Example Edge (confirmed)"
    assert changed["observed_result"] == "partial"
    assert changed["recorded_by"] == "root" and changed["id"] == first["id"]
    assert changed["project_code"] == "WAF"
    print("  PASS  a record can be corrected and keeps its author and its project")

    assert admin.delete(obs + f"/{first['id']}").status_code == 204
    # No GET-by-id route, so a GET is 405 on this tree, not 404; the DELETEs
    # that DO exist find nothing, which is the real check that it is gone.
    assert admin.get(obs + f"/{first['id']}").status_code in (404, 405)
    assert admin.delete(obs + f"/{first['id']}").status_code == 404
    after = admin.get(host + "/detail").raise_for_status().json()["target"]
    assert (after["observed_waf"], after["reachability"]) == (before["observed_waf"],
                                                              before["reachability"])
    print("  PASS  a record can be withdrawn, and the target keeps its conclusion")

    with connect() as db:
        kinds = [k for (k,) in db.execute(
            "SELECT kind FROM events WHERE target_id = "
            "(SELECT id FROM targets WHERE host = 'capture.acme.example') "
            "ORDER BY id").fetchall()]
        acts = {a for (a,) in db.execute(
            "SELECT action FROM audit_events WHERE action LIKE 'target.waf.%'").fetchall()}
        (left,) = db.execute(
            "SELECT count(*) FROM target_waf_observations WHERE id = %s",
            (first["id"],)).fetchone()
        (shared_left,) = db.execute(
            "SELECT count(*) FROM target_waf_observations WHERE id = %s",
            (mine["id"],)).fetchone()
    # What this target's timeline held before any WAF record: its own
    # creation and the fact that it was shared. `PASS` above says `change`
    # is present, which is the SHARE, not a WAF entry -- so the test that
    # matters is the later one, that a WAF write changes no timeline row
    # at all. Asserted here so the two are not confused.
    assert set(kinds) <= {"discovered", "change"}, kinds
    assert {"target.waf.observe", "target.waf.edit",
            "target.waf.delete"} <= acts, acts
    assert left == 0 and shared_left == 1
    print("  PASS  writes and withdrawals are audited, and the record table agrees")

    test_timeline_is_shared_evidence_is_private(admin)


#: The endpoints and notes the timeline test writes. They are checked
#: against every shared timeline row verbatim, so they must not appear in
#: any other fixture either.
PRIVATE_ENDPOINT = "/private-only-endpoint"
PRIVATE_PRODUCT = "Private Edge Product"
PRIVATE_NOTE = "Asked the client directly; do not share"


def test_timeline_is_shared_evidence_is_private(admin):
    """A shared timeline must not carry one engagement's WAF evidence.

    `events` is keyed on the TARGET, and a shared target's timeline is read
    by every project in it. A WAF record is project-private, so the
    timeline gets NOTHING for it -- not the endpoint, not the project, not
    the record id. A pointer was tried and removed: "recorded in WAF,
    record #12" still tells the other engagement that work happened, in a
    named project, at a known time, on a shared host. The project-scoped
    audit trail is the whole record of it, with ids and field names only.
    """
    target = "/api/targets/WAF/shared.acme.example"
    obs = target + "/waf-observations"
    with connect() as db:
        (tid,) = db.execute(
            "SELECT id FROM targets WHERE host = 'shared.acme.example'").fetchone()
        before = _event_fingerprint(db, tid)
    row = admin.post(obs, json={
        "endpoint": PRIVATE_ENDPOINT, "product": PRIVATE_PRODUCT,
        "note": PRIVATE_NOTE, "observed_result": "blocked",
    }).raise_for_status().json()
    with connect() as db:
        created = _event_fingerprint(db, tid)
    assert created == before, (before, created)
    admin.patch(obs + f"/{row['id']}", json={"note": PRIVATE_NOTE + " (edited)"}
                ).raise_for_status()

    with connect() as db:
        blob = " ".join(
            " ".join(str(x) for x in r) for r in db.execute(
                "SELECT summary, detail, actor, source FROM events "
                "WHERE target_id = %s", (tid,)).fetchall())
        # Matched on the record id, not on the project name: "shared with
        # WAF" is on this target's own share entry and is not an audit row.
        audits = db.execute(
            "SELECT project_code, detail FROM audit_events WHERE action = %s "
            "AND detail LIKE %s", ("target.waf.observe",
                                   f"%#{row['id']}%")).fetchall()
        after = _event_fingerprint(db, tid)
    # Not `"WAF"` on its own: this target was shared INTO WAF, so its own
    # share entry says so and always will. What must not appear is the
    # record: its endpoint, product, note or id.
    for secret in (PRIVATE_ENDPOINT, PRIVATE_PRODUCT, PRIVATE_NOTE,
                   f"#{row['id']}"):
        assert secret not in blob, (secret, blob[:400])
    # A create AND an edit, neither of which added a row.
    assert after == before, (before, after)
    assert audits and all(code == "WAF" for code, _ in audits), audits
    print("  PASS  a create writes nothing at all to the shared timeline")

    # And the other side reads that timeline without seeing any of it,
    # through the route people actually use.
    holder = httpx.Client(base_url=str(admin.base_url), timeout=30)
    try:
        holder.post("/api/auth/login", json={
            "username": "holder", "password": "holder-password-1"}).raise_for_status()
        seen = holder.get("/api/targets/OTHER/shared.acme.example/timeline",
                          params={"limit": 200}).raise_for_status().json()
        # The other engagement's timeline is byte for byte unchanged: no
        # endpoint, no product, no note, no project name, no record id,
        # and no "something happened" line either.
        text = json.dumps(seen)
        for secret in (PRIVATE_ENDPOINT, PRIVATE_PRODUCT, PRIVATE_NOTE,
                       "WAF observation", f"#{row['id']}"):
            assert secret not in text, (secret, text[:400])
        assert holder.patch(target, json={
            "observed_waf": "Should never reach a timeline",
            "reachability": "blocked"}).status_code in (404, 403)
    finally:
        holder.close()
    print("  PASS  the other engagement's timeline is unchanged by a WAF record")

    # Editing the target's own WAF summary is project-private too: the
    # field diff would otherwise publish it on the shared timeline.
    admin.patch(target, json={"observed_waf": "Summary Edge Product",
                              "waf_notes": "Summary note, private"}).raise_for_status()
    with connect() as db:
        blob = " ".join(
            " ".join(str(x) for x in r) for r in db.execute(
                "SELECT summary, detail FROM events WHERE target_id = "
                "(SELECT id FROM targets WHERE host = 'shared.acme.example')"
            ).fetchall())
        (moved,) = db.execute(
            "SELECT count(*) FROM audit_events WHERE "
            "action = 'target.waf.summary'").fetchone()
    assert "Summary Edge Product" not in blob and "Summary note" not in blob, blob
    assert moved >= 1, moved
    # The target-wide summary keeps its own behaviour: one entry saying the
    # summary moved. It names no value -- without it, a reader of the
    # timeline would see the columns change with nothing to explain it.
    assert "WAF summary updated" in blob, blob
    print("  PASS  a target-level WAF summary edit is audited, and only says it moved")

    # A withdrawal is the case a pointer cannot help with: the row it would
    # point at is being deleted. Nothing appears on the shared timeline.
    with connect() as db:
        (tid,) = db.execute(
            "SELECT id FROM targets WHERE host = 'shared.acme.example'").fetchone()
        before = _event_fingerprint(db, tid)
    assert admin.delete(obs + f"/{row['id']}").status_code == 204
    with connect() as db:
        after = _event_fingerprint(db, tid)
        withdrawn = db.execute(
            "SELECT project_code, detail FROM audit_events WHERE "
            "action = %s AND detail LIKE %s", ("target.waf.delete",
                                               f"%#{row['id']}%")).fetchall()
        blob = " ".join(" ".join(str(x) for x in r) for r in db.execute(
            "SELECT summary, detail FROM events WHERE target_id = %s",
            (tid,)).fetchall())
    assert after == before, (before, after)
    assert PRIVATE_ENDPOINT not in blob, blob
    assert withdrawn and all(code == "WAF" for code, _ in withdrawn), withdrawn
    print("  PASS  a withdrawal writes nothing to the timeline and stays in the audit")


def test_attribution_rule():
    """The rule itself, with no database in the way.

    Every case here is one the request asked for by name. They run as
    pure data because each is a statement about `app/wafattrib.py` and not
    about a target, a share or an ACL -- and a rule whose cases are only
    reachable through four fixtures is a rule nobody can audit.
    """
    from app.wafattrib import Facts, attribute

    def at(durable=(), shared=False, holder=1, me=1):
        return attribute(Facts(durable=frozenset(durable), shared=shared,
                               holder=holder), me)

    # Sole-project: no other candidate, so it is that project's -- even
    # with nothing naming anybody.
    assert at() == "shared"
    assert at(me=2) == "unattributed"          # not the holder, not anyone

    # Shared target, no durable fact: unknowable, for EVERYBODY. This is
    # the dual-member case -- whoever asks, the answer is the same.
    assert at(shared=True) == "ambiguous"
    assert at(shared=True, me=2) == "ambiguous"
    assert at(shared=True, holder=2, me=2) == "ambiguous"

    # A durable fact names a project, full stop.
    assert at(durable=(1,), shared=True) == "own"
    assert at(durable=(2,), shared=True, me=1, holder=2) == "other"
    assert at(durable=(2,), me=2, holder=2) == "own"
    # Two durable rows on two projects: each side sees its own.
    assert at(durable=(1, 2), shared=True, me=1) == "own"
    assert at(durable=(1, 2), shared=True, me=2, holder=2) == "own"

    # The durable fact is per EXCHANGE: `captured_project_id` lives on the
    # one `web_addresses` row that is that exchange, so the same URL never
    # answers for a different exchange's capture. There is no digest for a
    # second opinion to disagree with -- the old `origin_key(source,
    # exchange_hash)` lookup is gone with the `target_origins` misuse, and
    # the key being the row's own id is what replaces it.

    # Membership never appears as an input at all: `Facts` has no field a
    # username could reach. That is the point, and it is asserted rather
    # than commented.
    assert set(Facts.__dataclass_fields__) == {"durable", "shared", "holder"}
    print("  PASS  the attribution rule fails closed on shared targets")


def _xh(key: str) -> str:
    """A 64-hex exchange hash for a fixture, the shape the column holds.

    Derived from a readable key so a failing assertion names the fixture
    it is about; `md5()` of the key was the old spelling and a `page_url`
    match did not need a real digest, an `origin_hash` does.
    """
    return hashlib.sha256(key.encode()).hexdigest()


async def _file_origin(target_id: int, project_code: str,
                       exchange_hash: str) -> None:
    """File a capture's attribution the way the proxy writer files one.

    The production writer (`app/proxycapture.py`) sets
    `captured_project_id` on the `WebAddress` it is creating, in the same
    transaction as the exchange. The fixture cannot run the whole proxy
    write (it needs a Ghost and a relayed `Exchange`), so this makes the
    SAME one write on the stored row: the column that the reader
    (`wafobs.captures`) reads. No digest, no secondary table, and nothing
    the reader must agree with by a restated rule -- which is exactly the
    failure the old origin-hash helper was there to avoid.

    A coroutine, not a wrapper with its own `asyncio.run`: the suite runs
    in-process and is already inside one, and a nested `asyncio.run`
    raises. The suite process uses the null pool (`ODDJOB_DB_NULLPOOL`),
    so no connection has to survive a loop boundary.
    """
    with connect() as db:
        found = db.execute(
            "SELECT id FROM web_addresses WHERE target_id = %s "
            "AND exchange_hash = %s", (target_id, exchange_hash)).fetchone()
    assert found is not None, f"no exchange {exchange_hash!r} on target {target_id}"

    from sqlalchemy import select

    from app.db import SessionLocal
    from app.models import Project, WebAddress

    async with SessionLocal() as session:
        pid = (await session.execute(select(Project.id).where(
            Project.code == project_code))).scalar_one()
        row = await session.get(WebAddress, found[0])
        row.captured_project_id = pid
        await session.commit()


def _event_fingerprint(db, target_id: int) -> str:
    """Every timeline row on the target, as one comparable string."""
    rows = db.execute(
        "SELECT kind, summary, coalesce(detail, ''), coalesce(actor, '') "
        "FROM events WHERE target_id = %s ORDER BY id", (target_id,)).fetchall()
    return repr(rows)


def _count_statements(call) -> int | None:
    """How many statements the SERVER ran for one request, or None.

    Read from `pg_stat_statements` deltas around the call. An in-process
    SQLAlchemy event cannot answer this: the query runs in the suite's
    uvicorn process and this one is only the client.

    `sum(calls)` is per USER, not per database -- the view has no database
    column and shared_preload_libraries is server-wide -- so the delta is
    this suite's own traffic plus whatever else on that server moved at the
    same moment. That is why the caller compares two page SIZES: anything
    that fanned out per row would show up as a difference, while constant
    background noise cancels out of the comparison.

    None means "not measured": the extension is loaded per database and
    the throwaway server has not created it, so this SKIPS rather than
    passing on a count of zero, which would be an assertion about nothing.
    """
    query = "SELECT coalesce(sum(calls), 0) FROM pg_stat_statements"
    with connect() as db:
        try:
            before = db.execute(query).fetchone()[0]
        except Exception:                        # noqa: BLE001
            return None
        call()
        after = db.execute(query).fetchone()[0]
    return int(after) - int(before)


class _Pass:
    """A stand-in for stdout that counts the PASS lines as they go.

    `runtests.py` reads the count line, not the exit code, and a number
    typed by hand is one that drifts the next time somebody adds a check
    -- this suite already reported 27 while printing 29. Counting the
    lines the suite actually printed cannot disagree with itself.
    """

    def __init__(self, real):
        self.real = real
        self.count = 0

    def write(self, text):
        self.count += text.count("  PASS  ")
        return self.real.write(text)

    def flush(self):
        return self.real.flush()


if __name__ == "__main__":
    _real, sys.stdout = sys.stdout, _Pass(sys.stdout)
    try:
        test_attribution_rule()
        test_observations()
    finally:
        _passes, sys.stdout = sys.stdout.count, _real
    print(f"\n{_passes} passed, 0 failed")
