"""A saved table naming the retired verification column still loads."""
import json

from app.routers.findings import _without_retired


def test_retired_filters_are_dropped():
    keep = {"field": "severity", "op": "equals", "value": "high"}
    raw = json.dumps([{"field": "verification_status", "op": "equals", "value": "verified"}, keep])
    assert json.loads(_without_retired(raw)) == [keep]
    assert _without_retired("not json verification_status") == "not json verification_status"
