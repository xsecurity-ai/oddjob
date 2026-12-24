"""Tag lists are several products; vendor answers are untrusted."""
from app.agent.vendorworker import parse_vendors
from app.software import split_products


def test_tag_lists_are_split_and_written_names_are_not():
    assert split_products("bigip, hugo, wordpress passive") == ["bigip", "hugo", "wordpress"]
    assert split_products("aws-cloudfront, aws cloudfront service, s") == ["cloudfront"]
    assert split_products("Apache httpd") == ["Apache httpd"]
    assert split_products("Acme Server, Inc") == ["Acme Server, Inc"]


def test_only_plain_names_for_asked_products_are_kept():
    answer = ('<think>x</think>```json\n{"nginx": "F5", "hugo": "", '
              '"other": "X", "evil": "<script>"}\n```')
    assert parse_vendors(answer, {"nginx", "hugo", "evil"}) == {"nginx": "F5"}
    assert parse_vendors("no idea", {"nginx"}) == {}
