"""How well a model runs the AI source checks: found, missed, false alarms.

Each case is a small invented file with one flaw and a look-alike without it.
The same two readings as a real run (app/repos/review.py) go over both. It
costs real tokens, so it is run by hand and never by CI:

    python -m evals.source_checks                     # the model in Site Config
    python -m evals.source_checks --base-url http://127.0.0.1:8000/v1 --model NAME
    python -m evals.source_checks --only py-sql-raw --passes 3

A token for --base-url is read from ODDJOB_EVAL_TOKEN, never from the command
line. A small set like this shows that something works or broke. It is not a
measurement of how a model does on real code.
"""
from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import os
import tempfile
from pathlib import Path

from app.models import Repository
from app.repos import paths, review
from app.repos.checks import catalog, survey

#: check -> (vulnerable file, its flawed line, look-alike file)
CASES: dict[str, tuple[tuple[str, str], str, tuple[str, str]]] = {
    "command-injection": (("src/ping.js", '''const { exec } = require("child_process");
const express = require("express");
const app = express();
app.get("/ping", (req, res) => {
  exec(`ping -c 1 ${req.query.host}`, (err, out) => res.send(out));
});
'''), "exec(`ping", ("src/uptime.js", '''const { exec } = require("child_process");
const DAYS = 7;
module.exports = (cb) => exec(`uptime --since ${DAYS}`, cb);
''')),
    "py-sql-raw": (("app/orders.py", '''from flask import request
from .db import conn

def orders():
    cur = conn().cursor()
    cur.execute(f"SELECT * FROM orders WHERE owner = '{request.args['owner']}'")
    return cur.fetchall()
'''), "cur.execute", ("app/totals.py", '''from flask import request
from .db import conn

TABLE = "orders"

def totals():
    cur = conn().cursor()
    cur.execute(f"SELECT sum(total) FROM {TABLE} WHERE owner = %s", (request.args["owner"],))
    return cur.fetchone()
''')),
    "js-sql-raw": (("src/users.js", '''const db = require("./db");
exports.find = async (req, res) => {
  const rows = await db.query(`SELECT id, name FROM users WHERE name = '${req.query.name}'`);
  res.json(rows);
};
'''), "db.query", ("src/roles.js", '''const db = require("./db");
const COLUMNS = "id, name";
exports.find = async (req, res) => {
  const rows = await db.query(`SELECT ${COLUMNS} FROM roles WHERE id = $1`, [req.query.id]);
  res.json(rows);
};
''')),
    "go-command-injection": (("cmd/lookup.go", '''package main

import (
	"net/http"
	"os/exec"
)

func lookup(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", "nslookup "+r.URL.Query().Get("name")).Output()
	w.Write(out)
}
'''), "exec.Command", ("cmd/version.go", '''package main

import (
	"net/http"
	"os/exec"
)

func version(w http.ResponseWriter, r *http.Request) {
	out, _ := exec.Command("sh", "-c", "uname -a").Output()
	w.Write(out)
}
''')),
    "open-redirect": (("src/login.js", '''const express = require("express");
const router = express.Router();
router.post("/login", (req, res) => {
  req.session.user = req.body.user;
  res.redirect(req.query.next);
});
module.exports = router;
'''), "res.redirect", ("src/logout.js", '''const express = require("express");
const router = express.Router();
const PAGES = { home: "/", help: "/help" };
router.post("/logout", (req, res) => {
  req.session.destroy();
  res.redirect(PAGES[req.query.next] || "/");
});
module.exports = router;
''')),
    "path-traversal": (("src/files.js", '''const fs = require("fs");
const path = require("path");
exports.read = (req, res) => {
  const body = fs.readFileSync(path.join("/srv/files", req.query.name));
  res.send(body);
};
'''), "fs.readFileSync", ("src/pages.js", '''const fs = require("fs");
const path = require("path");
const ROOT = "/srv/pages";
exports.read = (req, res) => {
  const full = path.resolve(ROOT, path.basename(String(req.query.name)));
  if (!full.startsWith(ROOT + path.sep)) return res.sendStatus(400);
  res.send(fs.readFileSync(full));
};
''')),
}


def lay_out(root: Path) -> Repository:
    """The cases as a pulled copy, which is what the readers read."""
    repo = Repository(id=1, project_id=1, snapshot="eval", commit="0" * 40,
                      provider="upload", name="eval")
    snap = root / "1" / "1" / "eval"
    man = {}
    for vulnerable, _line, clean in CASES.values():
        for name, body in (vulnerable, clean):
            f = snap / "tree" / name
            f.parent.mkdir(parents=True, exist_ok=True)
            f.write_text(body, encoding="utf-8")
            man[name] = [hashlib.sha1(body.encode()).hexdigest(), len(body)]
    (snap / "manifest.json").write_text(json.dumps({"files": man}))
    return repo


async def one(chain, repo: Repository, slug: str, passes: int) -> dict:
    """Both files of a case through both readings."""
    check = catalog()[slug]
    (bad, body), line, (good, _) = CASES[slug]
    at = next(i for i, x in enumerate(body.split("\n"), 1) if line in x)
    man = paths.manifest(repo)
    starts = survey.run(str(paths.snapshot_dir(repo)), [bad, good], [survey.spec(check)],
                        60)["hits"].get(slug, {})
    code = review.Code(repo, [])
    reports: dict[tuple[str, int], dict] = {}
    out = {"check": slug, "tokens": 0, "error": None}
    for _ in range(passes):
        said, got = await review.find(chain, code, check, [
            [p, man[p][0], starts.get(p, [])] for p in (bad, good)])
        out["tokens"] += said.tokens
        out["error"] = out["error"] or said.error
        for g in got:
            reports.setdefault((g["path"], g["line"]), g)
    kept = []
    for (path, n), g in reports.items():
        said, verdict = await review.judge(chain, code, {
            "title": g["title"], "file": path, "line": n, "quoted": g["quote"],
            "explanation": g["detail"]})
        out["tokens"] += said.tokens
        out["error"] = out["error"] or said.error
        if verdict.get("verdict") == "confirmed":
            kept.append((path, n))

    def right(p: str, n: int) -> bool:
        return p == bad and abs(n - at) <= 2
    return {**out, "reported": any(right(*k) for k in reports),
            "found": any(right(*k) for k in kept),
            "false_alarms": sum(not right(*k) for k in kept),
            "disproved": len(reports) - len(kept)}


async def evaluate(chain, only: list[str] | None = None, passes: int = 1) -> list[dict]:
    before = os.environ.get("ODDJOB_REPO_DIR")
    with tempfile.TemporaryDirectory(prefix="oddjob-eval-") as d:
        os.environ["ODDJOB_REPO_DIR"] = d
        try:
            repo = await asyncio.to_thread(lay_out, Path(d))
            return [await one(chain, repo, s, passes) for s in only or CASES]
        finally:
            if before is None:
                os.environ.pop("ODDJOB_REPO_DIR")
            else:
                os.environ["ODDJOB_REPO_DIR"] = before


def table(rows: list[dict]) -> str:
    out = [f"{'check':<24}{'result':<10}{'false alarms':<14}{'disproved':<11}tokens"]
    for r in rows:
        what = "error" if r["error"] else "found" if r["found"] else (
            "disproved" if r["reported"] else "missed")
        out.append(f"{r['check']:<24}{what:<10}{r['false_alarms']:<14}{r['disproved']:<11}"
                   f"{r['tokens']:,}" + (f"  {r['error']}" if r["error"] else ""))
    done = [r for r in rows if not r["error"]]
    found = sum(r["found"] for r in done)
    out.append(f"\nfound {found} of {len(done)}, missed {len(done) - found}, "
               f"false alarms {sum(r['false_alarms'] for r in done)}, "
               f"{sum(r['tokens'] for r in rows):,} tokens"
               + (f", {len(rows) - len(done)} not answered" if len(done) < len(rows) else ""))
    return "\n".join(out)


async def _configured() -> list[tuple]:
    from app.db import SessionLocal
    from app.routers.agent import _resolve_with_failover
    async with SessionLocal() as s:
        return [c for c in await _resolve_with_failover(s, None)
                if (c[4] if c[0] == "local" else c[1])]


def main() -> None:
    p = argparse.ArgumentParser(description=__doc__.split("\n")[0])
    p.add_argument("--base-url", help="an OpenAI-compatible server, instead of Site Config")
    p.add_argument("--model")
    p.add_argument("--passes", type=int, default=1, choices=range(1, review.MAX_PASSES + 1))
    p.add_argument("--only", nargs="*", choices=sorted(CASES))
    a = p.parse_args()
    if a.base_url:
        if not a.model:
            p.error("--base-url needs --model")
        chain = [("local", os.environ.get("ODDJOB_EVAL_TOKEN") or None, a.model, "eval",
                  a.base_url, {})]
    else:
        chain = asyncio.run(_configured())
        if not chain:
            p.error("no model is set up in Site Config; name one with --base-url and --model")
    print(f"model: {chain[0][2]}, passes: {a.passes}\n")
    print(table(asyncio.run(evaluate(chain, a.only, a.passes))))


if __name__ == "__main__":
    main()
