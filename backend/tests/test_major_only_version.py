"""A major-only version must not satisfy a minor or patch bound."""
import pytest

from app import softwarenorm as norm

CPE = (("acme", "cms"),)


def verdict(version, **bounds):
    return norm.entry_verdict({"c": "cpe:2.3:a:acme:cms:*:*:*:*:*:*:*:*", **bounds},
                              CPE, version)


@pytest.mark.parametrize("version,bounds,want", [
    ("10", {"si": "10.0.0", "ee": "10.2.5"}, norm.INDETERMINATE),
    ("10", {"si": "10.3.0", "ee": "10.3.6"}, norm.INDETERMINATE),
    ("10", {"ee": "10.1.0"}, norm.INDETERMINATE),
    # The whole major is inside, or outside: still an answer.
    ("10", {"si": "8.0", "ee": "11.0.0"}, norm.AFFECTED),
    ("10", {"si": "9.0", "ee": "9.5.1"}, norm.NOT_AFFECTED),
    ("10", {"si": "11.1", "ee": "11.2"}, norm.NOT_AFFECTED),
    ("10.1", {"ee": "10.2.5"}, norm.AFFECTED),
])
def test_bounds(version, bounds, want):
    assert verdict(version, **bounds) == want


def test_exact_cpe():
    exact = "cpe:2.3:a:acme:cms:10.2.1:*:*:*:*:*:*:*"
    assert norm.entry_verdict({"c": exact}, CPE, "10") == norm.INDETERMINATE
    assert norm.legacy_verdict(exact, CPE, "10") == norm.INDETERMINATE
