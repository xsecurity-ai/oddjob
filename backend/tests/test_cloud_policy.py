"""The IAM policy, in the docs and in the app, allows every EC2 and quota call the code makes."""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]


def test_documented_policy_covers_the_calls():
    doc = (ROOT / "docs/cloud-permissions.md").read_text()
    block = doc.split("Create an IAM user for Oddjob")[1].split("```json")[1].split("```")[0]
    assert json.loads(block) == json.loads(
        (ROOT / "frontend/src/lib/awsPolicy.json").read_text()), "the app shows another policy"
    allowed = set()
    for s in json.loads(block)["Statement"]:
        allowed |= set([s["Action"]] if isinstance(s["Action"], str) else s["Action"])
    code = (ROOT / "backend/app/cloudaws.py").read_text()
    calls = {("ec2", m) for m in re.findall(r"(?:_ec2|ec2\(\))\.([a-z_]+)\(", code)}
    calls |= {("servicequotas", m) for m in re.findall(r"\bsq\.([a-z_]+)\(", code)}
    assert len(calls) > 10
    names = {f"{svc}:" + "".join(w.capitalize() for w in m.split("_")).replace("Aws", "AWS")
             for svc, m in calls if m != "get_waiter"}
    assert names <= allowed, sorted(names - allowed)
