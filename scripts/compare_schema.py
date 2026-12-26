#!/usr/bin/env python3
"""What differs between a live database's schema and the baseline migration.

    pg_dump --schema-only --no-owner --no-privileges -d "$URL" > live.sql
    scripts/compare_schema.py live.sql

Reads two files and connects to nothing. A migration only ever adds what it
names, so a column or an index somebody added to a database by hand stays
invisible until a restore or a fresh install lacks it. This lists every one.

Exit code: 0 the same, 1 differences, 2 the file could not be compared.
"""
from __future__ import annotations

import argparse
import re
import sys
from pathlib import Path

VERSIONS = Path(__file__).resolve().parents[1] / "backend" / "alembic" / "versions"

_TOKEN = re.compile(r"""
    (?P<comment>--[^\n]*\n?)
  | (?P<dollar>\$(?P<tag>\w*)\$.*?\$(?P=tag)\$)
  | (?P<string>'(?:[^']|'')*')
  | (?P<ident>"(?:[^"]|"")*")
  | (?P<end>;)
""", re.X | re.S)

#: Session settings, ownership and grants: not the schema. The extension's
#: comment comes from its own control file, and only its owner may set it.
_NOISE = re.compile(
    r"SET |SELECT pg_catalog\.set_config|COMMENT ON EXTENSION |GRANT |REVOKE |"
    r"ALTER DEFAULT PRIVILEGES |ALTER [A-Z ]+ \S+(\(.*\))? OWNER TO ", re.S)


def statements(sql: str) -> list[str]:
    """The statements in a `pg_dump` file, without comments or noise."""
    # \restrict and \unrestrict are psql commands with a random token.
    sql = re.sub(r"^\\(un)?restrict .*\n?", "", sql, flags=re.M)
    out, buf, at = [], [], 0
    for m in _TOKEN.finditer(sql):
        buf.append(sql[at:m.start()])
        at = m.end()
        if m["end"]:
            out.append("".join(buf).strip())
            buf = []
        elif not m["comment"]:
            buf.append(m[0])
    out.append(("".join(buf) + sql[at:]).strip())
    return [s for s in out if s and not _NOISE.match(s)]


#: `col IN ('a', 'b')` on a varchar column, in the two ways PostgreSQL prints
#: it: as it was first created, and after a dump and restore. They mean the same.
_IN_LIST = re.compile(
    r"(\(\w+\)::text) = ANY \((?:"
    r"\(ARRAY\[((?:'[^']*'::character varying(?:, )?)+)\]\)::text\[\]"
    r"|ARRAY\[((?:\('[^']*'::character varying\)::text(?:, )?)+)\])\)")


def as_written(sql: str) -> str:
    """`sql` with those lists put back to `col IN ('a', 'b')`.

    PostgreSQL turns that into the first form again, so a database built from
    the result dumps exactly like the original.
    """
    def back(m: re.Match) -> str:
        return f"{m[1][1:-7]} IN ({', '.join(re.findall(r"'[^']*'", m[2] or m[3]))})"
    return _IN_LIST.sub(back, sql)


_NAME = r'(?:"[^"]+"|[\w]+)(?:\.(?:"[^"]+"|[\w]+))?'
_KEYED = [
    (kind, re.compile(pattern, re.S)) for kind, pattern in (
        ("index", rf"CREATE (?:UNIQUE )?INDEX ({_NAME}) "),
        ("function", r"CREATE (?:OR REPLACE )?FUNCTION (\S+?\(.*?\)) RETURNS"),
        ("trigger", rf"CREATE (?:CONSTRAINT )?TRIGGER ({_NAME}) "),
        ("sequence owner", rf"ALTER SEQUENCE ({_NAME}) OWNED BY"),
        ("sequence", rf"CREATE (?:UNLOGGED )?SEQUENCE ({_NAME})"),
        ("extension", rf"CREATE EXTENSION (?:IF NOT EXISTS )?({_NAME})"),
        ("type", rf"CREATE TYPE ({_NAME})"),
        ("view", rf"CREATE (?:MATERIALIZED )?VIEW ({_NAME})"),
    )]
_CONSTRAINT = re.compile(rf"ALTER TABLE (?:ONLY )?({_NAME})\s+ADD CONSTRAINT ({_NAME}) (.*)", re.S)
_DEFAULT = re.compile(rf"ALTER TABLE (?:ONLY )?({_NAME}) ALTER COLUMN ({_NAME}) SET DEFAULT (.*)", re.S)
_TABLE = re.compile(rf"CREATE (?:UNLOGGED )?TABLE ({_NAME}) \(\n(.*)\n\)(.*)", re.S)
_NOT_NULL_NAME = re.compile(rf" CONSTRAINT {_NAME} NOT NULL")


def _short(name: str) -> str:
    return name.removeprefix("public.")


def objects(sql: str) -> tuple[dict[tuple[str, str], str], dict[str, list[str]]]:
    """-> {(kind, name): definition}, {table: its columns in order}."""
    found: dict[tuple[str, str], str] = {}
    order: dict[str, list[str]] = {}
    for s in map(as_written, statements(sql)):
        if m := _TABLE.fullmatch(s):
            table = _short(m[1])
            found["table", table] = m[3].strip()
            order[table] = []
            for line in re.split(r",\n(?=    \S)", m[2]):
                name, _, rest = line.strip().partition(" ")
                if name == "CONSTRAINT":
                    name, _, rest = rest.partition(" ")
                    found["constraint", f"{table}.{name}"] = rest
                else:
                    found["column", f"{table}.{name}"] = rest
                    order[table].append(name)
        elif m := _CONSTRAINT.fullmatch(s):
            found["constraint", f"{_short(m[1])}.{m[2]}"] = m[3]
        elif m := _DEFAULT.fullmatch(s):
            found["default", f"{_short(m[1])}.{m[2]}"] = m[3]
        else:
            for kind, pattern in _KEYED:
                if m := pattern.match(s):
                    found[kind, _short(m[1])] = s
                    break
            else:
                # Not a shape listed above. Compared whole, never skipped.
                found["statement", s] = s
    # Alembic makes its own table, so the baseline does not.
    return {k: v for k, v in found.items()
            if k[1].split(".")[0] != "alembic_version"}, order


def compare(live: str, baseline: str) -> tuple[list[str], list[str]]:
    """-> (differences that matter, differences in name or order only)."""
    have, have_order = objects(live)
    want, want_order = objects(baseline)
    real, cosmetic = [], []
    lost = {n for k, n in want if k == "table"} - {n for k, n in have if k == "table"}
    extra = {n for k, n in have if k == "table"} - {n for k, n in want if k == "table"}

    def inside(name: str, tables: set[str]) -> bool:
        return "." in name and name.split(".")[0] in tables

    for kind, name in sorted(want.keys() - have.keys()):
        if not inside(name, lost):       # the missing table is one line, not forty
            real.append(f"missing from the live database: {kind} {name}: {want[kind, name]}")
    for kind, name in sorted(have.keys() - want.keys()):
        if not inside(name, extra):
            real.append(f"only in the live database: {kind} {name}: {have[kind, name]}")
    for kind, name in sorted(want.keys() & have.keys()):
        w, h = want[kind, name], have[kind, name]
        if w == h:
            continue
        # PostgreSQL 18 names NOT NULL constraints. The name records what the
        # column was called when it was made, and a restore can change it.
        same = _NOT_NULL_NAME.sub(" NOT NULL", " " + w) == _NOT_NULL_NAME.sub(" NOT NULL", " " + h)
        (cosmetic if same else real).append(
            f"different: {kind} {name}\n    live:     {h}\n    baseline: {w}")
    for table in sorted(want_order.keys() & have_order.keys()):
        both = set(want_order[table]) & set(have_order[table])
        if [c for c in want_order[table] if c in both] != [c for c in have_order[table] if c in both]:
            cosmetic.append(f"column order differs: table {table}")
    return real, cosmetic


def baseline_file() -> Path:
    files = list(VERSIONS.glob("*_baseline.sql"))
    if len(files) != 1:
        raise SystemExit(f"expected one *_baseline.sql in {VERSIONS}, found {len(files)}")
    return files[0]


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__.split("\n\n")[0])
    ap.add_argument("dump", type=Path, help="pg_dump --schema-only of the live database")
    ap.add_argument("--baseline", type=Path, help="compare with this file instead")
    a = ap.parse_args()
    live = a.dump.read_text()
    # A dump cut short reads as a database that lacks things.
    if "CREATE TABLE" not in live or "PostgreSQL database dump complete" not in live:
        print(f"{a.dump} is not a complete plain-text schema dump", file=sys.stderr)
        return 2
    path = a.baseline or baseline_file()
    real, cosmetic = compare(live, path.read_text())
    print(f"baseline: {path.name}\n\n{len(real)} difference(s)")
    for line in real:
        print(f"  {line}")
    if cosmetic:
        print(f"\n{len(cosmetic)} in names or order only, with no effect on the app")
        for line in cosmetic:
            print(f"  {line}")
    return 1 if real else 0


if __name__ == "__main__":
    raise SystemExit(main())
