"""A major-only version must not satisfy a minor or patch bound."""
from datetime import datetime, timedelta
from types import SimpleNamespace

import pytest

from app import softwareexposure as sx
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


@pytest.mark.parametrize("version,bounds,want", [
    ("10", {"ei": "10.0.0"}, norm.INDETERMINATE),
    ("10", {"se": "10.0.0"}, norm.INDETERMINATE),
    ("10", {"si": "10.0.0"}, norm.AFFECTED),
    ("10", {"ee": "10.0.0"}, norm.NOT_AFFECTED),
    ("10", {"ee": "10.0.0k"}, norm.INDETERMINATE),
    ("7", {"si": "7.0p1"}, norm.AFFECTED),
    ("X15", {"ee": "X15.5.1"}, norm.INDETERMINATE),
    ("\u00b2", {"ee": "2.5"}, norm.INDETERMINATE),
    ("\uff11\uff10", {"ee": "10.2.5"}, norm.INDETERMINATE),
    ("10", {"ei": "10"}, norm.INDETERMINATE),
    ("10", {"se": "10"}, norm.INDETERMINATE),
    ("10,", {"ee": "10.2.5"}, norm.INDETERMINATE),
    ("7p1", {"ee": "7.4"}, norm.INDETERMINATE),
    ("10", {"si": "10.0.0rc1", "ee": "11.0.0"}, norm.AFFECTED),
    ("10", {"ee": "10.0.0rc1"}, norm.NOT_AFFECTED),
    ("10.0", {"si": "10.0.0rc1", "ee": "11.0.0"}, norm.AFFECTED),
    ("1", {"si": "1.0.0a"}, norm.INDETERMINATE),
    ("10.0", {"si": "10.0rc1", "ee": "11.0"}, norm.AFFECTED),
    ("10.0.0", {"si": "10.0rc1", "ee": "11.0"}, norm.AFFECTED),
    ("10.0.1", {"si": "10.0rc1", "ee": "11.0"}, norm.AFFECTED),
    ("10", {"si": "10.1.0rc1", "ee": "11.0.0"}, norm.INDETERMINATE),
    ("P10", {"si": "P9.0", "ee": "P11.0"}, norm.AFFECTED),
])
def test_edges(version, bounds, want):
    assert verdict(version, **bounds) == want


def test_exact_cpe_naming_the_first_release():
    exact = "cpe:2.3:a:acme:cms:10.0.0:*:*:*:*:*:*:*"
    assert norm.entry_verdict({"c": exact}, CPE, "10") == norm.INDETERMINATE
    assert norm.legacy_verdict(exact, CPE, "10") == norm.INDETERMINATE


def test_bounds_beside_a_named_version_still_apply():
    cpe = (("acme", "widget"),)
    entry = {"c": "cpe:2.3:a:acme:widget:10:*:*:*:*:*:*:*", "ee": "10.2.5"}
    assert norm.entry_verdict(entry, cpe, "10") == norm.INDETERMINATE


def test_an_equal_exact_entry_does_not_confirm_a_bare_major():
    cpe = (("acme", "widget"),)
    c = "cpe:2.3:a:acme:widget:10:*:*:*:*:*:*:*"
    assert norm.entry_verdict({"c": c}, cpe, "10") == norm.INDETERMINATE
    assert norm.legacy_verdict(c, cpe, "10") == norm.INDETERMINATE


def _exact(named, version, **bounds):
    cpe = (("acme", "widget"),)
    c = f"cpe:2.3:a:acme:widget:{named}:*:*:*:*:*:*:*"
    return norm.entry_verdict({"c": c, **bounds}, cpe, version)


def test_exact_entries_with_prereleases_and_letters():
    assert _exact("10.0.0rc1", "10") == norm.NOT_AFFECTED
    assert _exact("1.0.2k", "1.0.2.0", se="1.0.2") == norm.NOT_AFFECTED
    assert _exact("1.0.2k", "1.0.2.0") == norm.INDETERMINATE


def test_release_numbers_decide_before_prerelease_tags():
    assert norm.compare("10.0.1rc1", "10.0rc9") == 1
    assert norm.compare("10.0.0rc1", "10.0rc2") == -1
    assert norm.compare("10.1.2", "rc20") is None


def test_an_exact_report_refines_a_bare_major():
    def seen(version, days, kind="web", confidence="reported"):
        return SimpleNamespace(version=SimpleNamespace(clean=version), kind=kind,
                               confidence=confidence,
                               observed=datetime(2026, 1, 1) + timedelta(days=days))

    assert sx._refines(seen("10.1.2", 0), seen("10", 1))
    assert not sx._refines(seen("11.1.2", 0), seen("10", 1))
    assert not sx._refines(seen("10.1.2", 0), seen("10", 90))
    assert not sx._refines(seen("10.0.0rc1", 0), seen("10", 1))
    assert not sx._refines(seen("10.1", 0, confidence="family"), seen("10", 1))
    assert not sx._refines(seen("10.1", 0), seen("10", 1, confidence="distro build"))
    assert sx._refines(seen("10.1.2", 0), seen("10,", 1))


def test_trains_and_other_suffixes():
    assert norm.compare("X15.0.0", "X15.0rc1") == 1
    assert norm.compare("10.0a1", "10.0beta1") == -1
    assert norm.compare("1.0.2k", "1.0.2.1rc1") is None


def test_same_stage_tags_compare_their_numbers():
    assert norm.compare("10.0pre1", "10.0.0rc9") == -1
