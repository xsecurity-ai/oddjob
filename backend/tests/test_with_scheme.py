"""A proof target without a scheme is never requested."""
import pytest

from app.hosts import url_args, with_scheme


@pytest.mark.parametrize("raw,want", [
    ("app.acme.example", "https://app.acme.example"),
    ("app.acme.example:8443", "https://app.acme.example:8443"),
    ("app.acme.example:80", "http://app.acme.example:80"),
    ("app.acme.example:8080/x", "http://app.acme.example:8080/x"),
    ("2001:db8::10", "https://[2001:db8::10]"),
    ("[2001:db8::10]:80", "http://[2001:db8::10]:80"),
    ("http://app.acme.example", "http://app.acme.example"),
    ("app.acme.example/a?next=https://b.acme.example/",
     "https://app.acme.example/a?next=https://b.acme.example/"),
    ("app.acme.example:80?probe=1", "http://app.acme.example:80?probe=1"),
    ("", ""),
])
def test_with_scheme(raw, want):
    assert with_scheme(raw) == want


@pytest.mark.parametrize("raw,inferred", [
    ("app.acme.example", True),
    ("2001:db8::10", True),
    ("app.acme.example:80", False),
    ("https://app.acme.example", False),
])
def test_only_a_guessed_scheme_is_flagged(raw, inferred):
    assert url_args(raw).get("scheme_inferred", False) is inferred
