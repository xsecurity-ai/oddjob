"""Tag lists are several products; vendor answers are untrusted."""
from app.agent.vendorworker import parse_vendors
from app.software import split_products


def test_tag_lists_are_split_and_written_names_are_not():
    assert split_products("bigip, hugo, wordpress passive") == ["bigip", "hugo", "wordpress"]
    assert split_products("aws-cloudfront, aws cloudfront service, s") == ["cloudfront"]
    assert split_products("Apache httpd") == ["Apache httpd"]
    assert split_products("Apache Tomcat, nginx") == ["Apache Tomcat", "nginx"]
    assert split_products("Acme Server, Inc") == ["Acme Server, Inc"]


def test_only_plain_names_for_asked_products_are_kept():
    answer = ('<think>x</think>```json\n{"nginx": "F5", "hugo": "", '
              '"other": "X", "evil": "<script>"}\n```')
    assert parse_vendors(answer, {"nginx", "hugo", "evil"}) == {"nginx": "F5"}
    assert parse_vendors("no idea", {"nginx"}) == {}


def test_a_fresh_import_is_prunable_despite_its_blank_readme():
    from app.software import Deployment, _untouched

    fresh = Deployment(id="d1", endpoint="a.acme.example:443/tcp",
                       basis="Imported inventory · unverified")
    assert fresh.intelligence.artifacts and _untouched(fresh)
    fresh.reasoning = "Seen on the login page."
    assert not _untouched(fresh)
    fresh.reasoning = ""
    fresh.intelligence.artifacts[0].content = "Notes."
    assert not _untouched(fresh)


def test_a_corrected_version_protects_the_row():
    from app.software import Deployment, Dossier, _as_imported, add_observation, utcnow

    doc = Dossier(name="accordion")
    add_observation(doc, "https://a.acme.example/a.js", "1.2", "Web asset 1", utcnow(), "x")
    by_id = {e.id: e for e in doc.evidence}
    row: Deployment = doc.deployments[0]
    assert _as_imported(row, by_id)
    row.version = "9.9"
    assert not _as_imported(row, by_id)


def test_only_what_the_importer_wrote_is_prunable():
    from app.software import (
        Dossier,
        _as_imported,
        _pristine,
        add_observation,
        utcnow,
    )

    doc = Dossier(name="accordion")
    add_observation(doc, "https://a.acme.example/a.js", None, "Web asset 1", utcnow(), "seen")
    doc = Dossier.model_validate_json(doc.model_dump_json())    # as stored
    evidence, row = doc.evidence[0], doc.deployments[0]
    by_id = {evidence.id: evidence}
    assert _pristine(evidence, doc.name) and _as_imported(row, by_id)
    imported = evidence.claim
    evidence.claim += " Research: seen on the sign-in page."    # not in the id
    assert not _pristine(evidence, doc.name)
    evidence.claim = imported.replace("unknown", "4.2, confirmed by hand")
    assert not _pristine(evidence, doc.name)
    evidence.claim = imported
    evidence.detail += " Confirmed by hand."
    assert not _pristine(evidence, doc.name)
    row.endpoint = "https://b.acme.example/a.js"
    assert not _as_imported(row, by_id)


def test_a_described_readme_is_work():
    from app.software import Dossier, _untouched, add_observation, utcnow

    doc = Dossier(name="accordion")
    add_observation(doc, "https://a.acme.example/a.js", None, "Web asset 1", utcnow(), "seen")
    row = Dossier.model_validate_json(doc.model_dump_json()).deployments[0]
    assert _untouched(row)
    row.intelligence.artifacts[0].description = "Seen on the sign-in page"
    assert not _untouched(row)
