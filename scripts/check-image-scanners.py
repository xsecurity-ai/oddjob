"""Run the shipped scanners for real, the way the asset sweep runs them.

    docker compose exec -T app /opt/venv/bin/python - < scripts/check-image-scanners.py

Exits non-zero unless opengrep reports a finding and every scanner finishes.
"""
import asyncio
import sys

from app import assetscan
from app.assetwork import scan_batch

SAMPLE = """
function run(req, res) {
  eval(req.query.code);
  document.getElementById("x").innerHTML = req.query.html;
}
"""


async def main() -> None:
    have = assetscan.available()
    if missing := [name for name, there in have.items() if not there]:
        sys.exit(f"not in the image: {missing}")
    found, finished = await scan_batch([(1, "sample.js", SAMPLE)])
    rules = sorted({f.rule for f in found[1] if f.scanner == "opengrep"})
    print("finished:", finished, "opengrep rules that matched:", rules)
    if not finished:
        sys.exit("a scanner failed or timed out")
    if not rules:
        sys.exit("opengrep ran and found nothing in a file with an eval of user input")


asyncio.run(main())
