"""A proof target without a scheme is never requested."""
import pytest

from app.hosts import with_scheme


@pytest.mark.parametrize("raw,want", [
    ("app.acme.example", "https://app.acme.example"),
    ("app.acme.example:8443", "https://app.acme.example:8443"),
    ("app.acme.example:80", "http://app.acme.example:80"),
    ("app.acme.example:8080/x", "http://app.acme.example:8080/x"),
    ("2001:db8::10", "https://[2001:db8::10]"),
    ("[2001:db8::10]:80", "http://[2001:db8::10]:80"),
    ("http://app.acme.example", "http://app.acme.example"),
    ("", ""),
])
def test_with_scheme(raw, want):
    assert with_scheme(raw) == want
