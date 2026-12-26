"""The IAM policies, in the docs and in the app, allow every EC2 and quota call the code makes."""
import json
import pathlib
import re

ROOT = pathlib.Path(__file__).resolve().parents[2]
#: The IPv6 part of AwsFleet, from its heading to the next method.
IPV6 = re.compile(r"    # -+ IPv6\n.*?(?=    def _vpc_for)", re.S)


def policy(heading: str, app_file: str) -> set[str]:
    doc = (ROOT / "docs/cloud-permissions.md").read_text()
    block = doc.split(heading)[1].split("```json")[1].split("```")[0]
    assert json.loads(block) == json.loads(
        (ROOT / f"frontend/src/lib/{app_file}").read_text()), "the app shows another policy"
    out = set()
    for s in json.loads(block)["Statement"]:
        out |= {s["Action"]} if isinstance(s["Action"], str) else set(s["Action"])
    return out


def calls(code: str) -> set[str]:
    found = {("ec2", m) for m in re.findall(r"(?:_ec2|ec2\(\))\.([a-z_]+)\(", code)}
    found |= {("servicequotas", m) for m in re.findall(r"\bsq\.([a-z_]+)\(", code)}
    return {f"{svc}:" + "".join(w.capitalize() for w in m.split("_")).replace("Aws", "AWS")
            for svc, m in found if m != "get_waiter"}


def test_documented_policies_cover_the_calls():
    allowed = policy("Create an IAM user for Oddjob", "awsPolicy.json")
    ipv6 = policy("### AWS: IPv6", "awsPolicyIpv6.json")
    code = (ROOT / "backend/app/cloudaws.py").read_text()
    part, = IPV6.findall(code)
    names, names6 = calls(code.replace(part, "")), calls(part)
    assert len(names) > 10 and len(names6) > 5
    # The basic policy stays enough while IPv6 is off.
    assert names <= allowed, sorted(names - allowed)
    assert names6 <= allowed | ipv6, sorted(names6 - allowed - ipv6)
    assert ipv6 - {"ec2:CreateTags"} <= names6, "a permission nothing uses"
