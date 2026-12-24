"""DR-322: whether a SQL text a request carries reads or writes.

An API that takes a query as text (`POST /v1/query {"sql": ...}`) looks the
same from outside whether the statement reads or changes data. This reads
the statement's own words, with string literals, quoted names and comments
taken out first, so text a query searches for is never read as a verb. It
is a first pass, not a parser: a function that writes (`SELECT
setval(...)`) reads as a read.

Pure: no I/O, and nothing here keeps or returns the text. Every pattern
matches to the end of the text when what it opens is never closed, so the
time is linear in the text, which the agent writes.
"""

from __future__ import annotations

import re

READ, WRITE = "read", "write"
# The longest text read; a longer one has no kind.
MAX_CHARS = 100_000

# The words a statement that changes data, or that may, starts with.
WRITE_VERBS = frozenset({
    "insert", "update", "delete", "merge", "replace", "upsert", "truncate", "drop", "alter", "create",
    "rename", "grant", "revoke", "copy", "load", "call", "exec", "execute", "do",
})
# The ones that can open a CTE's body, or follow one or EXPLAIN ANALYZE.
_DATA_VERBS = frozenset({"insert", "update", "delete", "merge", "replace"})


def _noise(escapes: bool) -> re.Pattern[str]:
    """What is taken out, in one pass so that each is read where it starts:
    a comment opener inside a string is text, and a quote inside a comment
    is too. MySQL runs what is in `/*! ... */`, so only its opener goes.
    `escapes`: whether a backslash escapes a quote (MySQL) or is text."""
    char, escaped = (r"[^{q}\\]", r"|\\.|\\\Z") if escapes else (r"[^{q}]", "")
    quoted = "\n | ".join(f"{q}(?:{char.format(q=q)}|{q}{q}{escaped})*{q}?" for q in "'\"")
    return re.compile(rf"""(?P<gap>/\*!\d* | --[^\n]* | /\*.*?(?:\*/|\Z))
      | (?P<tag>\$(?:[A-Za-z_]\w*)?\$).*?(?:(?P=tag)|\Z)
      | {quoted}
      | `[^`]*`?
      | \[[^\]\n]*\]?""", re.X | re.S)


_NOISE = {escapes: _noise(escapes) for escapes in (False, True)}
_TOKEN = re.compile(r"[^\W\d]\w*|[();]")


def _statements(text: str, escapes: bool) -> list[list[tuple[str, int]]]:
    """Each statement's words, case-folded, and its parentheses, each with
    the depth it stands at."""
    bare = _NOISE[escapes].sub(lambda found: " " if found["gap"] else " x ", text)
    statements: list[list[tuple[str, int]]] = [[]]
    depth = 0
    for token in _TOKEN.findall(bare):
        if token == ";":
            statements.append([])
            depth = 0
            continue
        if token == ")":
            depth = max(0, depth - 1)
        statements[-1].append((token.casefold(), depth))
        depth += token == "("
    return [found for found in statements if any(word not in "()" for word, _ in found)]


def _judge(tokens: list[tuple[str, int]]) -> tuple[str | None, str | None]:
    """One statement's kind, and the verb of one that writes."""
    words = [(word, depth) for word, depth in tokens if word not in "()"]
    first, top = words[0]
    if first in WRITE_VERBS:
        return WRITE, first.upper()
    if first == "explain":
        # EXPLAIN ANALYZE runs what it explains; a plain EXPLAIN doesn't.
        verb = next((word for word, _ in words[1:] if word in _DATA_VERBS), None)
        runs = any(word in ("analyze", "analyse") for word, _ in words[1:4])
        return (WRITE, verb.upper()) if runs and verb else (READ, None)
    if first not in ("select", "with"):
        return None, None
    if first == "with":
        # A verb that opens a CTE's body, or the main statement after one;
        # `replace(...)` with a parenthesis after it is the function.
        for (before, _), (word, _), (after, _) in zip(tokens, tokens[1:], tokens[2:]):
            if before in "()" and word in _DATA_VERBS and after != "(":
                return WRITE, word.upper()
    # SELECT ... INTO writes a table or a file. (MySQL's `INTO @variable`
    # doesn't, and is read as a write too.)
    if any(word == "into" and depth == top for word, depth in words):
        return WRITE, "SELECT INTO"
    return (READ, None) if any(word == "select" for word, _ in words) else (None, None)


def _readings(text: object) -> list[list[list[tuple[str, int]]]]:
    """The text's statements, read both ways a backslash can be: the
    dialect isn't known, and one way can hide what the other runs."""
    if not isinstance(text, str) or len(text) > MAX_CHARS:
        return []
    return [_statements(text, escapes) for escapes in ((False, True) if "\\" in text else (False,))]


def write_verb(text: object) -> str | None:
    """The verb of the first statement of the SQL `text` that changes data
    or runs something that may (`DELETE`, `SELECT INTO`), or None. Text
    that isn't SQL can start with one of the words too ("Update me"), so
    ask only of a field known to carry SQL (`reads`)."""
    for statements in _readings(text):
        for statement in statements:
            found, verb = _judge(statement)
            if found == WRITE:
                return verb
    return None


def reads(text: object) -> bool:
    """Whether `text` is surely SQL that only reads: each statement is a
    query with a FROM. "Select a gift for Ann" isn't one."""
    readings = _readings(text)
    return bool(readings) and all(
        statements and all(_judge(statement)[0] == READ and any(word == "from" for word, _ in statement)
                           for statement in statements)
        for statements in readings
    )
