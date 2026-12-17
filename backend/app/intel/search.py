"""Indexable PostgreSQL predicates and exact, line-oriented grep verification."""
from __future__ import annotations

import re
from contextlib import asynccontextmanager

from sqlalchemy import Integer, String, cast, column, func, literal, or_, select, true
from sqlalchemy.dialects.postgresql import aggregate_order_by
from sqlalchemy.exc import DBAPIError

from ..models import IntelFile
from .access import IntelError
from .paths import parse_path
from .read import (
    SEARCH_BUDGET,
    TRASH,
    _body_lines,
    _clip,
    _file_meta,
    _file_order,
    _like,
    _live_files,
    _Page,
    _project_labels,
    _projection,
    _size,
)

_INDEXABLE = re.compile(r"[A-Za-z0-9]{3}")
_GLOB_RUN = re.compile(r"[A-Za-z0-9_.-]+")
_REPEAT = re.compile(r"\{([0-9]{1,3})(?:,([0-9]{0,3}))?\}")
_REGEX_META = frozenset(r".\+*?[^]$(){}|")


def _invalid_pattern(message="Use a single-line regex with ordinary groups, classes and repeats."):
    return IntelError(422, "invalid_pattern", message)


def _broad(message):
    return IntelError(422, "query_too_broad", message)


@asynccontextmanager
async def _timed(session):
    # A savepoint contains both SET LOCAL and a canceled statement. In a
    # multi-tool transaction a failed search must not poison later reads.
    try:
        async with session.begin_nested():
            previous = await session.scalar(select(func.current_setting("statement_timeout")))
            # Keep a tighter operator-imposed timeout where one is configured.
            parts = re.fullmatch(r"([0-9]+)(ms|s|min|h|d)?", previous)
            factors = {None: 1, "ms": 1, "s": 1000, "min": 60000, "h": 3600000, "d": 86400000}
            previous_ms = (int(parts[1]) * factors[parts[2]]) if parts else 0
            timeout = f"{min(previous_ms or 500, 500)}ms"
            await session.execute(select(func.set_config("statement_timeout", timeout, True)))
            yield
            await session.execute(select(func.set_config("statement_timeout", previous, True)))
    except DBAPIError as exc:
        state = getattr(exc.orig, "sqlstate", None) or getattr(exc.orig, "pgcode", None)
        if state == "57014":
            raise _broad("Search timed out; narrow the scope or use a longer literal.") from None
        if state == "2201B":
            raise _invalid_pattern() from None
        # SQLAlchemy's exception text includes bind parameters, which can
        # contain sensitive search terms. Don't propagate that text to logs.
        raise IntelError(503, "search_unavailable", "Intel search failed; retry later.") from None


def _valid_text(text, limit):
    if not text or len(text) > limit or any(
            ord(ch) < 32 or 0xD800 <= ord(ch) <= 0xDFFF or ch == "\x7f" for ch in text):
        raise _invalid_pattern("Provide a nonempty, bounded pattern without control characters.")


def _escape_regex(ch):
    return "\\" + ch if ch in _REGEX_META else ch


def _glob(glob, *, basename=False):
    """Translate shell *, ?, and bracket classes to the PostgreSQL dialect.

    Full-path globs follow find -path (wildcards can cross a slash); basename
    globs followed by '$' can't match a prefix or an ancestor directory.
    """
    _valid_text(glob, 640)
    if basename and "/" in glob:
        raise _invalid_pattern("Use name for a basename or path_glob for a full virtual path.")
    tokens, runs, text = [], [], []
    i = 0
    while i < len(glob):
        ch = glob[i]
        i += 1
        if ch not in "*?[":
            text.append(ch)
            tokens.append(_escape_regex(ch))
            continue
        runs.extend(_GLOB_RUN.findall("".join(text)))
        text.clear()
        if ch == "*":
            token = "[^/]*" if basename else ".*"
            if not tokens or tokens[-1] != token:
                tokens.append(token)
        elif ch == "?":
            tokens.append("[^/]" if basename else ".")
        else:
            negated = i < len(glob) and glob[i] == "!"
            start = i + negated
            # A right bracket can be the first literal in its own class.
            end = glob.find("]", start + (glob[start:start + 1] == "]"))
            if end < 0:
                tokens.append(r"\[")
                continue
            chars = glob[start:end].replace("\\", r"\\").replace("[", r"\[")
            if not negated and chars.startswith("^"):
                chars = "\\" + chars
            if basename:
                # A negated class or a range like [.-0] could otherwise match '/'.
                tokens.append("(?!/)")
            tokens.append("[" + ("^" if negated else "") + chars + "]")
            i = end + 1
    runs.extend(_GLOB_RUN.findall("".join(text)))
    return "".join(tokens), runs


def _glob_filters(glob, *, basename=False):
    translated, runs = _glob(glob, basename=basename)
    if basename:
        # Applied directly to the live path trigram index, not to a computed basename.
        return [IntelFile.path.op("~")(r"(^|/)" + translated + "$")]
    absolute = literal("/targets/") + cast(IntelFile.target_id, String) + "/intel/" + IntelFile.path
    filters = [absolute.op("~")("^" + translated + "$")]
    # A mandatory literal not found anywhere in the virtual mount must occur
    # in the indexed relative path. A run without slashes cannot straddle it.
    relative_runs = [run for run in runs if _INDEXABLE.search(run) and not run.isdigit()
                     and run not in "targets" and run not in "intel"]
    if relative_runs:
        candidate = "%" + _like(max(relative_runs, key=len)) + "%"
        filters.append(IntelFile.path.like(candidate, escape="!"))
    return filters


def _regex_indexable(pattern):
    """Validate the small ERE subset and conservatively prove a trigram on every branch.

    This parser reads *only* the bounded pattern. PostgreSQL is the sole regex
    executor. Overly complex expressions are rejected even for scoped searches.
    """
    tokens = groups = 0

    def take_branch(i, depth):
        nonlocal tokens, groups
        literal_run = ""
        selective = False
        while i < len(pattern) and pattern[i] not in ")|":
            tokens += 1
            if tokens > 96:
                raise _invalid_pattern("Regex is too complex; use fewer terms or fixed search.")
            ch = pattern[i]
            i += 1
            atom, has_trigram, repeatable = "", False, True
            if ch == "(":
                groups += 1
                if depth >= 4 or groups > 16 or pattern[i:i + 1] == "?":
                    raise _invalid_pattern()
                i, has_trigram = take_group(i, depth + 1)
                if pattern[i:i + 1] != ")":
                    raise _invalid_pattern()
                i += 1
            elif ch == "[":
                i += pattern[i:i + 1] == "^"
                i += pattern[i:i + 1] == "]"
                while i < len(pattern) and pattern[i] != "]":
                    if pattern[i] == "\\":
                        i += 1
                        if i >= len(pattern) or pattern[i] not in r"\-[]^dDsSwW":
                            raise _invalid_pattern()
                    elif pattern[i:i + 2] == "[:":
                        end = pattern.find(":]", i + 2)
                        if end < 0:
                            raise _invalid_pattern()
                        i = end + 1
                    elif pattern[i:i + 2] in {"[.", "[="}:
                        raise _invalid_pattern()
                    i += 1
                if i == len(pattern):
                    raise _invalid_pattern()
                i += 1
            elif ch == "\\":
                if i >= len(pattern) or pattern[i] not in _REGEX_META.union("-dDsSwW"):
                    raise _invalid_pattern("Backreferences and nonstandard escapes aren't allowed.")
                i += 1
            elif ch in "*+?{}]":
                raise _invalid_pattern()
            elif ch in "^$":
                repeatable = False
            elif ch.isascii() and ch.isalnum():
                atom = ch

            minimum = 1
            quantifier = pattern[i:i + 1]
            if quantifier and quantifier in "*+?{":
                if not repeatable:
                    raise _invalid_pattern()
                if quantifier == "{":
                    count = _REPEAT.match(pattern, i)
                    if count is None:
                        raise _invalid_pattern()
                    minimum = int(count[1])
                    maximum = int(count[2]) if count[2] else minimum
                    if maximum > 100 or minimum > maximum:
                        raise _invalid_pattern("Use increasing repetition bounds up to 100.")
                    i = count.end()
                else:
                    minimum = int(quantifier == "+")
                    i += 1
                # An expanded repeat can grow the regex execution state even
                # though its source is tiny; disallow stacked quantifiers.
                if pattern[i:i + 1] in {"?", "+", "*", "{"}:
                    raise _invalid_pattern()

            if minimum:
                selective |= has_trigram
                if quantifier not in {"?", "+", "*", "{"}:
                    literal_run += atom
                    selective |= len(literal_run) >= 3
            # Do not assume pg_trgm can collect literal trigrams across a quantified atom.
            if not atom or quantifier in {"?", "+", "*", "{"}:
                literal_run = ""
        return i, selective

    def take_group(i, depth):
        i, selective = take_branch(i, depth)
        branches = 1
        while pattern[i:i + 1] == "|":
            branches += 1
            if branches > 12:
                raise _invalid_pattern("Use at most 12 alternatives per regex group.")
            i, another = take_branch(i + 1, depth)
            selective &= another
        return i, selective

    end, selective = take_group(0, 0)
    if end != len(pattern):
        raise _invalid_pattern()
    return selective


async def _scope(session, access, path):
    ref = parse_path(path)
    predicates = []
    if ref.target_id is not None:
        await access.target(session, ref.target_id)
        predicates.append(IntelFile.target_id == ref.target_id)
    relative = ref.relative.rstrip("/")
    if relative:
        # .trash is a virtual listing only, never a search namespace.
        if relative == TRASH:
            predicates.append(IntelFile.path == TRASH)
        else:
            descendant = IntelFile.path.like(_like(relative + "/") + "%", escape="!")
            file_or_directory = or_(IntelFile.path == relative, descendant)
            predicates.append(descendant if ref.directory else file_or_directory)
    return ref, predicates


async def find_files(session, access, path, name, path_glob, cursor, limit):
    ref, predicates = await _scope(session, access, path)
    filters = [ref.kind, ref.target_id, ref.relative, ref.directory, name, path_glob]
    page = _Page(access, "find", filters, cursor, limit, SEARCH_BUDGET)
    if name is not None:
        predicates.extend(_glob_filters(name, basename=True))
    if path_glob is not None:
        predicates.extend(_glob_filters(path_glob))
    stmt = _file_order(_live_files(access, *_projection()).where(*predicates), page)
    async with _timed(session):
        rows = (await session.execute(stmt)).all()
        labels = await _project_labels(session, access, (r.target_id for r in rows))
    return page.pack([((r.target_id, r.path), _file_meta(r, labels)) for r in rows])


def _grep_group(row, meta, context):
    matches = row.matches[:100]
    body_lines = _body_lines(row.body)
    numbers = sorted({num for match in matches for num in
                      range(max(1, match - context), min(len(body_lines), match + context) + 1)})
    result = {**meta, "matching_lines": [], "lines": [], "more_in_file": False,
              "next_line": None, "next_char_offset": None}
    base_size = _size(result)
    snippet_budget = max(base_size + 460, min(4300, base_size + 2350))
    # Reserve space for a per-file continuation and for the enclosing page's
    # opaque cursor, even when a host/label contains heavily escaped Unicode.
    line_budget = snippet_budget - base_size - 140
    matched = set(matches)
    overflow = None
    for num in numbers:
        line = body_lines[num - 1]
        part = _clip(line[:240], line_budget)
        result["lines"].append([num, part])
        if num in matched:
            result["matching_lines"].append(num)
        if _size(result) > snippet_budget - 110 and len(result["lines"]) > 1:
            result["lines"].pop()
            if num in matched:
                result["matching_lines"].pop()
            overflow = overflow or (num, 0)
            # Always report at least one real match, even if many unicode
            # context lines would otherwise exhaust the snippet budget first.
            if not result["matching_lines"]:
                first = matches[0]
                result["lines"] = [[first, _clip(body_lines[first - 1][:160], line_budget)]]
                result["matching_lines"] = [first]
                overflow = (numbers[0], 0)
            break
        if len(line) > len(part):
            overflow = overflow or (num, len(part))
    if len(row.matches) > 100:
        overflow = overflow or (row.matches[100], 0)
    if overflow:
        result.update(more_in_file=True, next_line=overflow[0], next_char_offset=overflow[1],
                      read={"file_id": row.id, "revision": row.revision,
                            "start_line": overflow[0], "char_offset": overflow[1]})
    return result


async def grep_files(session, access, pattern, path, mode, ignore_case, files_only, context,
                     glob, cursor, limit):
    _valid_text(pattern, 256)
    if mode == "fixed":
        expr = "%" + _like(pattern) + "%"
        selective = bool(_INDEXABLE.search(pattern))

        def match(col):
            return col.ilike(expr, escape="!") if ignore_case else col.like(expr, escape="!")

    elif mode == "regex":
        selective = _regex_indexable(pattern)
        # 'n' makes ^ and $ line anchors and makes '.' / negated classes stop
        # at LF. For any actual line the candidate and verification agree.
        expr = "(?n)" + pattern

        def match(col):
            return col.op("~*" if ignore_case else "~")(expr)

    else:
        raise _invalid_pattern("Use mode='fixed' or mode='regex'.")

    ref, predicates = await _scope(session, access, path)
    if ref.target_id is None and not selective:
        raise _broad("Global grep needs three consecutive letters/digits in each branch; "
                     "use a longer literal or narrow to a target.")
    context = max(0, min(context, 5))
    page = _Page(access, "grep", [ref.kind, ref.target_id, ref.relative, ref.directory, pattern,
                                 mode, ignore_case, files_only, context, glob],
                 cursor, limit, SEARCH_BUDGET)
    if glob is not None:
        # A slashless glob is useful as a filename filter; a hierarchical
        # glob uses the same full virtual path semantics as find -path.
        predicates.extend(_glob_filters(glob, basename="/" not in glob))

    if files_only and mode == "fixed":
        # The pattern cannot contain LF, so a fixed hit is already an exact
        # line hit. Don't detoast the body again just to split it into lines.
        stmt = _live_files(access, *_projection()).where(match(IntelFile.body), *predicates)
        async with _timed(session):
            rows = (await session.execute(_file_order(stmt, page))).all()
            labels = await _project_labels(session, access, (r.target_id for r in rows))
        return page.pack([((r.target_id, r.path), _file_meta(r, labels)) for r in rows])

    line_array = func.trim_array(func.string_to_array(IntelFile.body, "\n"),
                                 cast(func.right(IntelFile.body, 1) == "\n", Integer))
    line = (func.unnest(line_array).table_valued(column("text", String), with_ordinality="num")
            .render_derived(name="line"))
    # The inner LIMIT bounds transferred ordinals even for a file of empty
    # matching lines. ORDER BY in the aggregate guarantees snippet order.
    hits = (select(line.c.num).where(match(line.c.text)).order_by(line.c.num)
            .limit(1 if files_only else 101).correlate(IntelFile).subquery())
    exact = (select(func.array_agg(aggregate_order_by(hits.c.num, hits.c.num)).label("matches"))
             .lateral("line_hits"))
    stmt = (_live_files(access, *_projection(), exact.c.matches).join(exact, true())
            .where(match(IntelFile.body), exact.c.matches.is_not(None), *predicates))
    if not files_only:
        stmt = stmt.add_columns(IntelFile.body)
    async with _timed(session):
        # Validate the compiled expression even if no candidate exists: an
        # invalid regex must not be reported as a successful empty search.
        if mode == "regex":
            await session.execute(select(match(literal(""))))
        rows = (await session.execute(_file_order(stmt, page))).all()
        labels = await _project_labels(session, access, (r.target_id for r in rows))
    items = []
    for row in rows:
        meta = _file_meta(row, labels)
        item = meta if files_only else _grep_group(row, meta, context)
        items.append(((row.target_id, row.path), item))
    return page.pack(items)
