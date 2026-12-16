"""The vendored User-Agent pool a project rotates through.

No server, no database -- `app.useragents` loads a vendored file into a
tuple at import. What matters here is not the happy path but the two
ways it could be unsafe: a bad line in the data file reaching a header,
and an empty pool being read as "send a blank User-Agent" rather than
"fall back".
"""
import pathlib
import sys

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))

from app import useragents  # noqa: E402

passed = failed = 0


def check(label, cond, got=None):
    global passed, failed
    if cond:
        passed += 1
        print(f"  PASS  {label}" + (f" {got}" if got is not None else ""))
    else:
        failed += 1
        print(f"  FAIL  {label}" + (f" {got}" if got is not None else ""))


print("== the vendored pool loads ==")
check("the pool is non-empty", len(useragents.POOL) > 0, len(useragents.POOL))
check("have_pool() agrees", useragents.have_pool() is True)
# It is meant to be a "top N"; the exact number floats with the source,
# but a pool of five would mean the file got truncated.
check("it is a real pool, not a stub", len(useragents.POOL) >= 20,
      len(useragents.POOL))

print("== every entry is a usable, single header line ==")
for ua in useragents.POOL:
    bad = [c for c in ua if ord(c) < 0x20 or ord(c) == 0x7F]
    if bad or not ua.strip() or len(ua) > 200 or ua != ua.strip():
        check("a bad entry survived into the pool", False, repr(ua)[:120])
        break
else:
    check("no control bytes, blanks, over-long or untrimmed entries", True)

check("the entries are deduplicated",
      len(set(useragents.POOL)) == len(useragents.POOL),
      f"{len(set(useragents.POOL))} unique of {len(useragents.POOL)}")

print("== random_user_agent picks from the pool ==")
picks = {useragents.random_user_agent() for _ in range(200)}
check("every pick is a pool member", picks and picks <= set(useragents.POOL),
      len(picks))
# 200 draws from a pool of dozens: one distinct value would mean it is
# not actually random. Astronomically unlikely to flake.
check("it actually varies across draws", len(picks) > 1, len(picks))

print("== an empty pool falls back, never to a blank header ==")
_saved = useragents.POOL
try:
    useragents.POOL = ()
    check("have_pool() is False with no entries",
          useragents.have_pool() is False)
    check("random_user_agent() returns None, not '' ",
          useragents.random_user_agent() is None)
finally:
    useragents.POOL = _saved

print("== a bad line in the data file is dropped, not carried ==")
check("CRLF line is rejected by the cleaner",
      useragents._clean("Acme\r\nX-Injected: 1") is None)
check("NUL line is rejected", useragents._clean("Acme\x00x") is None)
check("over-long line is rejected", useragents._clean("x" * 201) is None)
check("a real one is kept and trimmed",
      useragents._clean("  Mozilla/5.0 (ok)  ") == "Mozilla/5.0 (ok)")

print(f"\n{passed} passed, {failed} failed")
sys.exit(1 if failed else 0)
