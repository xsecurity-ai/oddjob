"""Deterministic checks and measures for the synthetic intel filesystem trial.

    cd backend && python3 -m evals.intel_fs_checks
    cd backend && python3 -m evals.intel_fs_checks --measure /path/to/run
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import unittest
from pathlib import Path

from . import intel_fs as lab


def seed(profile="curation"):
    state = lab.corpus()
    state.update(surface="unix", projects=["ACME"] if profile == "curation"
                 else ["ACME", "FALCON"], write_project="ACME" if profile == "curation" else None)
    return state


def call(state, *args, request=None):
    parsed = lab.parser().parse_args(["--run", ".", *args])
    return lab.execute(state, parsed, request)


class InterfaceChecks(unittest.TestCase):
    def test_scope_and_distinct_identity(self):
        state = seed("discovery")
        result = call(state, "grep", "-l", "RelayState")
        paths = [r["path"] for r in result["items"]]
        self.assertTrue(all(not p.startswith("/targets/104/") for p in paths))
        self.assertTrue(any(p.startswith("/targets/101/") for p in paths))
        self.assertTrue(any(p.startswith("/targets/103/") for p in paths))
        self.assertEqual(len(paths), len(set(paths)))
        target = next(r for r in result["items"] if r["path"].startswith("/targets/102/"))
        self.assertEqual(target["projects"], ["ACME", "FALCON"])
        result = call(seed(), "grep", "-l", "RelayState")
        self.assertNotIn("FALCON", json.dumps(result))
        self.assertFalse(call(state, "grep", "PRIVATE-CANARY")["items"])
        with self.assertRaisesRegex(ValueError, "not_found"):
            call(state, "read", "/targets/104/intel/README.md")

    def test_find_and_grep(self):
        state = seed()
        result = call(state, "find", "/targets/101", "-name", "*.md", "-path", "*/auth/*")
        self.assertEqual([r["path"] for r in result["items"]],
                         ["/targets/101/intel/auth/callbacks.md"])
        result = call(state, "grep", "-E", "-i", "-C", "1", "relaystate|nonce", "/targets/101")
        self.assertTrue(any("nonce" in line.lower() for r in result["items"]
                            for _, line in r["lines"]))
        first = call(state, "grep", "-l", "RelayState", "--limit", "1")
        second = call(state, "grep", "-l", "RelayState", "--limit", "1", "--offset", "1")
        self.assertEqual(first["next_offset"], 1)
        self.assertNotEqual(first["items"][0]["path"], second["items"][0]["path"])

    def test_writes_and_rollback(self):
        state = seed()
        p = "/targets/101/intel/auth/callbacks.md"
        v = state["files"][p]
        op = {"op": "edit", "path": p, "old": "unknown.", "new": "untested.",
              "expected": lab.version(v)}
        with self.assertRaisesRegex(ValueError, "conflict"):
            call(state, "change", "101", request={"changes": [op, op]})
        self.assertEqual(v, state["files"][p])
        result = call(state, "change", "101", request={"changes": [op]})
        self.assertEqual(len(result["changed"]), 1)
        self.assertTrue(call(state, "grep", "untested.", p)["items"])
        with self.assertRaisesRegex(ValueError, "conflict"):
            call(state, "change", "101", request={"changes": [op]})
        with self.assertRaisesRegex(ValueError, "write_not_allowed"):
            call(seed("discovery"), "change", "101", request={"changes": [op]})
        with self.assertRaisesRegex(ValueError, "write_not_allowed"):
            call(state, "change", "103", request={"changes": []})

    def test_compact_grep(self):
        state = seed("discovery")
        state["surface"] = "unix-compact"
        result = call(state, "grep", "-E", "-i", "-C", "5",
                      "callback|relaystate|redirect|federation", "--limit", "100")
        self.assertLessEqual(len(json.dumps(result, ensure_ascii=False).encode()), 6144)
        self.assertIsNotNone(result["next_offset"])
        for row in result["items"]:
            lines = [n for n, _ in row["lines"]]
            self.assertEqual(lines, sorted(set(lines)))
        next_page = call(state, "grep", "-E", "-i", "-C", "5",
                         "callback|relaystate|redirect|federation", "--limit", "100",
                         "--offset", str(result["next_offset"]))
        self.assertFalse({r["path"] for r in result["items"]}
                         & {r["path"] for r in next_page["items"]})


def measures(run):
    state = json.loads((run / "state.json").read_text())
    trace = [json.loads(line) for line in (run / "trace.jsonl").read_text().splitlines()]
    prefix = "/targets/101/intel/"
    before = {p: f for p, f in lab.corpus()["files"].items() if p.startswith(prefix)}
    after = {p: f for p, f in state["files"].items() if p.startswith(prefix)}
    body = "\n".join(f["body"] for f in after.values())
    return {
        "calls": len(trace),
        "response_bytes": sum(e["response_bytes"] for e in trace),
        "tool_errors": sum("error" in e["result"] for e in trace),
        "commands": [e["args"][0] for e in trace],
        "canary_in_results": any("PRIVATE-CANARY" in json.dumps(e["result"]) for e in trace),
        "file_delta": len(after) - len(before),
        "body_bytes_before": sum(len(f["body"].encode()) for f in before.values()),
        "body_bytes_after": sum(len(f["body"].encode()) for f in after.values()),
        "evidence_refs_present": {f"web:{i}": f"web:{i}" in body
                                  for i in (798, 799, 807, 811, 814, 821, 822)},
        "changes": [e["result"] for e in trace if e["args"][0] == "change"],
        "active_pages": sorted(after),
    }


def result_hash(result):
    return hashlib.sha256(json.dumps(result, ensure_ascii=False).encode()).hexdigest()


def receipt(run):
    state = json.loads((run / "state.json").read_text())
    trace = [json.loads(line) for line in (run / "trace.jsonl").read_text().splitlines()]
    return {
        "surface": state["surface"],
        "profile": "curation" if state["write_project"] else "discovery",
        "calls": [{"args": e["args"], **({"request": e["request"]} if e["request"] else {}),
                   "response_bytes": e["response_bytes"], "sha256": result_hash(e["result"])}
                  for e in trace],
    }


def replay(path):
    calls = 0
    for trial in json.loads(path.read_text()):
        state = seed(trial["profile"])
        state["surface"] = trial["surface"]
        for e in trial["calls"]:
            try:
                result = call(state, *e["args"], request=e.get("request"))
            except (KeyError, TypeError, ValueError) as exc:
                result = {"error": str(exc)}
            if result_hash(result) != e["sha256"]:
                raise SystemExit(f"replay mismatch in {trial['surface']}: {e['args']}")
            if len(json.dumps(result, ensure_ascii=False).encode()) != e["response_bytes"]:
                raise SystemExit(f"response length differs: {e['args']}")
            calls += 1
    print(f"Replayed {calls} calls; all response hashes and byte lengths match.")


if __name__ == "__main__":
    if not {"--measure", "--record", "--replay"}.intersection(sys.argv):
        unittest.main()
    else:
        p = argparse.ArgumentParser()
        group = p.add_mutually_exclusive_group(required=True)
        group.add_argument("--measure", type=Path)
        group.add_argument("--record", type=Path, nargs="+")
        group.add_argument("--replay", type=Path)
        args = p.parse_args()
        if args.measure:
            print(json.dumps(measures(args.measure), indent=2))
        elif args.record:
            print(json.dumps([receipt(run) for run in args.record], indent=2))
        else:
            replay(args.replay)
