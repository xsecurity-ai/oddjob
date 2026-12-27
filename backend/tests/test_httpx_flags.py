"""An httpx flag the Ghost would refuse is refused when the task is queued."""
import pathlib
import re

import pytest

from app import httpxargs

GO = pathlib.Path(__file__).resolve().parents[2] / "ghost/internal/tasks/httpx.go"


def test_the_two_lists_are_the_same():
    body = GO.read_text().split("func applyHTTPXExtra(")[1].split("\n\tfor i := 0")[1]
    body = body.split("\n\t\tdefault:")[0]
    alone, valued = set(), set()
    for case in re.split(r"\n\t\tcase ", body)[1:]:
        names, _, code = case.partition(":\n")
        takes = "&i, flag" in code
        (valued if takes else alone).update(re.findall(r'"([^"]+)"', names))
    assert len(alone) > 40 and len(valued) > 20
    assert alone == httpxargs.ALONE
    assert valued == httpxargs.WITH_VALUE


def test_the_two_hints_are_for_the_same_flags():
    body = GO.read_text().split("\nfunc httpxFlagHint(")[1].split("\n}")[0]
    names = set()
    for line in re.findall(r"case (.*):", body):
        names |= set(re.findall(r'"([^"]+)"', line))
    assert names == set(httpxargs.INSTEAD)


@pytest.mark.parametrize("extra", ["-mc 200,302 -title", "-p=8443 -http2", "", "--path /a"])
def test_known_flags_pass(extra):
    assert httpxargs.prepare("httpx", {"extra": extra})["extra"] == extra


@pytest.mark.parametrize("extra,say", [
    ("-title -H X:1", "headers"), ("-zz", "no flag '-zz'"), ("-mc", "needs a value"),
    ("https://app.acme.example", "no flag")])
def test_others_say_why(extra, say):
    with pytest.raises(httpxargs.HttpxArgError, match=re.escape(say)):
        httpxargs.prepare("httpx", {"extra": extra})


def test_other_kinds_are_left_alone():
    assert httpxargs.prepare("nmap", {"extra": "-H"}) == {"extra": "-H"}
