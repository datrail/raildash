"""DR-322: whether a SQL text a request carries reads or writes.

An API that takes a query as text (`POST /v1/query {"sql": ...}`) looks the
same from outside whether the statement reads or changes data. This reads
the statement's own words, with string literals, quoted names and comments
taken out first, so text a query searches for is never read as a verb.

The dialect isn't known, and dialects disagree on what a quote or a comment
is, so a text is read twice: as PostgreSQL, SQLite and SQL Server have it,
and as MySQL has it. It writes when either reading writes: a text could
otherwise hide from one what the other runs. It is a first pass, not a
parser: a function that writes (`SELECT setval(...)`) reads as a read.

Pure: no I/O, and nothing here keeps or returns the text. The agent writes
the text, so every pattern matches to its end when what it opens is never
closed: the time is linear in it.
"""

from __future__ import annotations

import re

# What a field's value is: a query that reads from something, a statement
# that says nothing either way (`SELECT 1`, `SHOW TABLES`, `BEGIN`), or a
# write or no SQL at all.
QUERY, NEUTRAL, OTHER = "query", "neutral", "other"
# The longest text read (about 0.1 s), and what `write_verb` answers for a longer one.
MAX_CHARS = 200_000
TOO_LONG = "too long"

# Verbs that write wherever they stand as a statement's own word: SQL Server
# needs no `;` between statements, and a CTE or an IF puts them inside one.
_VERBS = frozenset({
    "insert", "update", "delete", "merge", "drop", "alter", "create", "truncate", "grant", "revoke",
    "exec", "execute",
})
# What writes, or may, as a statement's first word only: elsewhere each can name a column or a function.
_FIRST_VERBS = _VERBS | {
    "replace", "upsert", "rename", "copy", "load", "call", "do", "comment", "refresh", "reassign", "import",
    "prepare", "vacuum", "attach", "detach", "deny", "bulk", "reindex", "optimize", "install", "uninstall",
    "backup", "restore", "dbcc", "kill", "shutdown", "lock",
}
_NEUTRAL_FIRST = frozenset({
    "select", "show", "describe", "desc", "explain", "pragma", "values", "set", "use", "begin", "start",
    "commit", "rollback", "end", "declare",
})
# What the statement EXPLAIN explains starts with; the words before it are options.
_EXPLAINED = _VERBS | {"select", "with", "replace", "table", "values", "declare", "refresh"}
# Words a select list holds between names, so three names in a row are prose.
_LIST_WORDS = frozenset({
    "select", "distinct", "all", "as", "case", "when", "then", "else", "end", "and", "or", "not", "null",
    "is", "in", "like", "ilike", "between", "exists", "interval", "over", "partition", "by", "order", "asc",
    "desc", "rows", "range", "filter", "where", "within", "group", "at", "time", "zone", "date", "timestamp",
    "true", "false", "collate", "percent", "ties", "with", "from",
})

# SQL Server's and SQLite's `[name]`; after a word it is PostgreSQL's subscript.
_QUOTED = r"""(?<![\w\])])\[[^\]\n]*\]? | '(?:[^'{b}]|''{e})*(?P<single>'?) | "(?:[^"{b}]|""{e})*(?P<double>"?) | `[^`]*`?"""
_STANDARD = re.compile(
    r"""(?P<gap>--[^\n]*) | (?P<block>/\*)
      | (?P<tag>\$(?:[A-Za-z_]\w*)?\$).*?(?:(?P=tag)|\Z)
      | """ + _QUOTED.format(b="", e=""), re.X | re.S)
_MYSQL = re.compile(
    r"""(?P<gap>/\*M?!\d* | --(?=\s|\Z)[^\n]* | \#[^\n]* | /\*.*?(?:\*/|\Z))
      | """ + _QUOTED.format(b=r"\\", e=r"|\\.|\\\Z"), re.X | re.S)
_BLOCK = re.compile(r"/\*|\*/")
_TOKEN = re.compile(r"[^\W\d]\w*|\d[\w.]*|[^\w\s]")

_Tokens = list[str]


def _standard(text: str) -> str | None:
    """`text` with what is quoted as ` x ` and comments, which nest, as
    spaces; None when a string is never closed. The servers this reading is
    for refuse such a text whole, so it is only MySQL's to read."""
    out, at = [], 0
    while found := _STANDARD.search(text, at):
        out.append(text[at:found.start()])
        at = found.end()
        if found["block"]:
            depth = 1
            while depth and (mark := _BLOCK.search(text, at)):
                depth += 1 if mark[0] == "/*" else -1
                at = mark.end()
            if depth:
                return None
        elif found["single"] == "" or found["double"] == "":
            return None
        out.append(" " if found["gap"] or found["block"] else " x ")
    return "".join([*out, text[at:]])


def _readings(text: str) -> list[list[_Tokens]]:
    """Each reading's statements, as case-folded words and marks."""
    readings = []
    for bare in (_standard(text), _MYSQL.sub(lambda found: " " if found["gap"] else " x ", text)):
        if bare is None:
            continue
        statements: list[_Tokens] = [[]]
        for token in _TOKEN.findall(bare):
            if token == ";":
                statements.append([])
            else:
                statements[-1].append(token.casefold())
        readings.append([found for found in statements if any(_word(token) for token in found)])
    return readings


def _word(token: str) -> bool:
    return token[0].isalpha() or token[0] == "_"


def _executed(tokens: _Tokens) -> _Tokens:
    """The part of a statement that runs, from its first word: all of it,
    what EXPLAIN ANALYZE explains, and none of a plain EXPLAIN."""
    start = next(at for at, token in enumerate(tokens) if _word(token))
    if tokens[start] != "explain":
        return tokens[start:]
    for at in range(start + 1, len(tokens)):
        if tokens[at] in _EXPLAINED:
            options = tokens[start:at]
            return tokens[at:] if "analyze" in options or "analyse" in options else []
    return []


def _verb(tokens: _Tokens) -> str | None:
    """The verb of a statement that changes data, or that may."""
    tokens = _executed(tokens)
    if not tokens:
        return None
    if tokens[0] in _FIRST_VERBS and tokens[1:2] != ["("]:
        return tokens[0].upper()
    if tokens[0] == "pragma":
        return "PRAGMA" if "=" in tokens else None
    for at, token in enumerate(tokens):
        if token not in _VERBS and token not in ("into", "replace"):
            continue
        before, after = tokens[at - 1] if at else "", tokens[at + 1] if at + 1 < len(tokens) else ""
        if not after or not _word(after) or before == ".":
            continue  # a function, a column, or MySQL's `INTO @variable`
        if token == "into":
            return "SELECT INTO"
        if token == "replace":
            if after == "into":
                return "REPLACE"
            continue
        if before in ("as", "show") or (after == "from" and token != "delete"):
            continue  # an alias, SHOW CREATE TABLE, a column so named
        if token == "update" and (before == "for" or tokens[max(0, at - 2):at] == ["no", "key"]):
            continue  # SELECT ... FOR UPDATE only locks
        if token == "merge" and after in ("join", "union"):
            continue  # SQL Server's join hints
        return token.upper()
    return None


def _prose(tokens: _Tokens) -> bool:
    """Whether what stands before the first FROM has three names in a row,
    as a sentence does and a select list doesn't."""
    run = 0
    for token, after in zip(tokens[1:], tokens[2:]):
        if token == "from":
            return False
        name = _word(token) and token not in _LIST_WORDS and not (token == "top" and (after == "(" or after.isdigit()))
        run = run + 1 if name else 0
        if run == 3:
            return True
    return False


def _statement(tokens: _Tokens) -> str:
    if _verb(tokens) is not None:
        return OTHER
    tokens = _executed(tokens)
    first = tokens[0] if tokens else "explain"
    if first == "with":
        # WITH [RECURSIVE] name [(columns)] AS [[NOT] MATERIALIZED] (
        body = any(token == "as" and after in ("(", "not", "materialized")
                   for token, after in zip(tokens, tokens[1:]))
        return QUERY if body and "select" in tokens and "from" in tokens else OTHER
    if first == "select" and "from" in tokens:
        return OTHER if _prose(tokens) else QUERY
    if first == "select" and "(" not in tokens and any(
            _word(token) and token not in _LIST_WORDS and before != "@" for before, token in zip(tokens, tokens[1:])):
        return OTHER  # "Select one for me": no query without a FROM names a bare word
    return NEUTRAL if first in _NEUTRAL_FIRST else OTHER


def write_verb(text: object) -> str | None:
    """The verb of the first statement of the SQL `text` that changes data,
    or that may (`DELETE`, `SELECT INTO`), `TOO_LONG` for a text past
    `MAX_CHARS`, or None. Text that isn't SQL can hold such words too
    ("Update me"), so ask only of a field known to carry SQL (`kind`)."""
    if not isinstance(text, str):
        return None
    if len(text) > MAX_CHARS:
        return TOO_LONG
    return next((verb for statements in _readings(text) for tokens in statements
                 if (verb := _verb(tokens)) is not None), None)


def kind(text: object) -> str:
    """`QUERY` for SQL that surely reads from something and writes nothing,
    `NEUTRAL` for SQL that does neither, or an empty text, and `OTHER` for
    anything else: a write, prose ("Select a gift for Ann"), or a text too
    long to read."""
    if not isinstance(text, str) or len(text) > MAX_CHARS:
        return OTHER
    kinds = {_statement(tokens) for statements in _readings(text) for tokens in statements}
    if OTHER in kinds:
        return OTHER
    return QUERY if QUERY in kinds else NEUTRAL
