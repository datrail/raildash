"""DR-322: whether a SQL text a request carries reads or writes.

An API that takes a query as text (`POST /v1/query {"sql": ...}`) looks the
same from outside whether the statement reads or changes data. This reads
the statement's own words, with string literals, quoted names and comments
taken out first, so text a query searches for is never read as a verb.

The dialect isn't known, and dialects disagree on what a quote or a comment
is, so a text is read twice: as PostgreSQL, SQLite and SQL Server have it,
and as MySQL has it. It writes when either reading writes, and where the
two differ (a backslash before a quote, a `#`, a `$$`, a comment never
closed) also when it writes with nothing taken out: such a text could hide
from both what one server runs. It is a first pass, not a parser: a
function that writes (`SELECT setval(...)`) reads as a read.

Pure: no I/O, and nothing here keeps or returns the text. The agent writes
the text, so every pattern matches to its end when what it opens is never
closed: the time is linear in it.
"""

from __future__ import annotations

import re
from collections import Counter
from collections.abc import Collection, Iterable, Iterator, Mapping
from typing import Any
from urllib.parse import parse_qsl

# What a field's value is: a query that reads from something, a statement
# that says nothing either way (`SELECT 1`, `SHOW TABLES`, `BEGIN`), or a
# write or no SQL at all.
QUERY, NEUTRAL, OTHER = "query", "neutral", "other"
# The name of a request's whole body, where the body is the statement.
BODY = "(body)"
# The longest text read (under half a second), and what `write_verb` answers for a longer one.
MAX_CHARS = 200_000
TOO_LONG = "too long"
# What one request's texts may cost to read, in characters, the shortest text
# counting as `_TEXT_CHARS`: past it they count as too long.
REQUEST_CHARS = 2 * MAX_CHARS
_TEXT_CHARS = 64
# The longest name of a field a proposal lists, as v12 holds one, and how
# many fields it tells apart.
_MAX_FIELD = 256
_MAX_SEEN = 50_000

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
    "backup", "restore", "dbcc", "kill", "shutdown", "lock", "flush", "disable",
}
_NEUTRAL_FIRST = frozenset({
    "select", "show", "describe", "desc", "explain", "pragma", "values", "set", "use", "begin", "start",
    "commit", "rollback", "end", "declare", "savepoint", "release", "reset", "if",
})
# `SET` that changes the server or an account, not the session.
_SET_WRITES = frozenset({"global", "persist", "persist_only", "password"})
# The `PRAGMA name(value)` forms that read; any other sets.
_PRAGMA_READS = frozenset({
    "table_info", "table_xinfo", "table_list", "index_list", "index_info", "index_xinfo", "foreign_key_list",
    "foreign_key_check", "integrity_check", "quick_check",
})
# First words of upkeep and cursor statements, which change no table's data. Plain
# text starts with them too ("Analyze this quarter's sales"), so such a
# statement is neutral only when all of it matches `_WHOLE`.
_WHOLE_FIRST = frozenset({"analyze", "analyse", "checkpoint", "fetch", "close", "deallocate"})
# What a text that `kind` reads as a query or as neutral starts with, blanks and
# `(` aside: a word of those three, a comment, or nothing.
_MAYBE_SQL = re.compile(
    rf"[\s(;\ufeff]*(?:--|/\*|\#|(?:with|{'|'.join(sorted(_NEUTRAL_FIRST | _WHOLE_FIRST))})\b|\Z)", re.I)
# What the statement EXPLAIN explains starts with; the words before it are options.
_EXPLAINED = _VERBS | {"select", "with", "replace", "table", "values", "declare", "refresh"}
# Words a select list holds between names, so three names in a row are prose.
_LIST_WORDS = frozenset({
    "select", "distinct", "all", "as", "case", "when", "then", "else", "end", "and", "or", "not", "null",
    "is", "in", "like", "ilike", "between", "exists", "interval", "over", "partition", "by", "order", "asc",
    "desc", "rows", "range", "filter", "where", "within", "group", "at", "time", "zone", "date", "timestamp",
    "true", "false", "collate", "percent", "ties", "with", "from", "separator",
    "nulls", "first", "last", "ignore", "respect", "regexp", "rlike", "similar", "to", "div", "mod", "using",
    "double", "precision", "unsigned", "signed", "varying", "distinctrow",
})

# SQL Server's and SQLite's `[name]`; after a name it is PostgreSQL's subscript.
_QUOTED = r"""(?:(?<![\w\])])|(?<=\b(?i:as))|(?<=\b(?i:into|from|join))|(?<=\b(?i:table|merge))
      |(?<=\b(?i:delete|update|insert|select)))\[(?:[^\]\n]|\]\])*\]? | '(?:[^'{b}]|''{e})*(?P<single>'?) | "(?:[^"{b}]|""{e})*(?P<double>"?) | `[^`]*`?"""
_STANDARD = re.compile(
    r"""(?P<gap>--[^\r\n]*) | (?P<block>/\*)
      | (?<![\w$])(?P<tag>\$(?:[A-Za-z_]\w*)?\$).*?(?:(?P=tag)|\Z)
      | """ + _QUOTED.format(b="", e=""), re.X | re.S)
_MYSQL = re.compile(
    r"""(?P<gap>/\*M?!\d* | --(?=\s|\Z)[^\n]* | \#[^\n]* | /\*.*?(?:\*/|\Z))
      | """ + _QUOTED.format(b=r"\\", e=r"|\\.|\\\Z"), re.X | re.S)
_BLOCK = re.compile(r"/\*|\*/")
_TOKEN = re.compile(r"[^\W\d]\w*|\d+|[^\w\s]")
# What stands for something quoted: a name or a value.
_Q = "quoted_"
# The common forms of the `_WHOLE_FIRST` statements, their tokens joined by a space.
_NAME = r"[^\W\d]\w*(?: \. [^\W\d]\w*)*"
_ANALYZED = rf"{_NAME}(?: \( [^()]* \))?"
_WHOLE = re.compile("|".join((
    rf"analy[sz]e(?: verbose| \( verbose \))?(?: table)?(?: {_ANALYZED}(?: , {_ANALYZED})*)?",
    r"fetch(?: (?:next|prior|first|last|all|forward|backward|absolute|relative))?(?:(?: -)? \d+| all)?"
    rf" (?:from|in) {_NAME}(?: into @ \w+(?: , @ \w+)*)?",
    rf"close {_NAME}", rf"deallocate(?: prepare)? {_NAME}", "checkpoint",
)))

_Tokens = list[str]


def _standard(text: str) -> str | None:
    """`text` with what is quoted as `_Q` and comments, which nest, as
    spaces; None when a string or a comment is never closed."""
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
        out.append(" " if found["gap"] or found["block"] else f" {_Q} ")
    return "".join([*out, text[at:]])


def _split(bare: str) -> list[_Tokens]:
    """The statements of a text, as case-folded words and marks."""
    statements: list[_Tokens] = [[]]
    for token in _TOKEN.findall(bare):
        if token == ";":
            statements.append([])
        else:
            statements[-1].append(token.casefold())
    return [found for found in statements if any(_word(token) for token in found)]


def _readings(text: str) -> list[list[_Tokens]]:
    """The statements of each reading of `text` that can be read."""
    standard = _standard(text)
    mysql = _split(_MYSQL.sub(lambda found: " " if found["gap"] else f" {_Q} ", text))
    return [mysql] if standard is None else [_split(standard), mysql]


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


def _sets_server(tokens: _Tokens) -> bool:
    """Whether a `SET` changes the server or an account in any of its
    assignments: `SET GLOBAL a = 1`, `SET @@global.a = 1`, or either after a
    comma. What an assignment reads (`SET @a = @@global.b`) doesn't count."""
    depth = 0
    for at, token in enumerate(tokens):
        if token == "select" and not depth and tokens[at - 1] != "@":
            return False  # SQL Server needs no `;` before the next statement
        depth += (token == "(") - (token == ")")
        if at and (token != "," or depth):
            continue
        variable = tokens[at + 1:at + 3] == ["@", "@"]
        start = at + 3 if variable else at + 1
        scope, after = [*tokens[start:start + 2], "", ""][:2]
        if scope not in _SET_WRITES:
            continue
        # After a comma the word can be a value: `SET search_path = a, global`.
        named = not at or after in ("=", ":") or (after != "" and _word(after))
        if after == "." if variable else named:
            return True
    return False


def _verb(tokens: _Tokens) -> str | None:
    """The verb of a statement that changes data, or that may."""
    tokens = _executed(tokens)
    if not tokens:
        return None
    first = tokens[0]
    if first in _FIRST_VERBS:
        return first.upper()
    if first == "set" and _sets_server(tokens):
        return "SET"
    if first == "pragma":
        reads = "=" not in tokens and ("(" not in tokens or not _PRAGMA_READS.isdisjoint(tokens))
        return None if reads else "PRAGMA"
    for at, token in enumerate(tokens):
        if token not in _VERBS and token not in ("into", "replace"):
            continue
        before, after = tokens[at - 1] if at else "", tokens[at + 1] if at + 1 < len(tokens) else ""
        if before in (".", "@", ":"):
            continue  # a column or a parameter
        if token in ("exec", "execute") and after in ("(", "@"):
            return token.upper()
        if not after or not _word(after):
            continue  # a function, a column, or MySQL's `INTO @variable`
        if token == "into":
            return "SELECT INTO"
        if token == "replace":
            if after == "into":
                return "REPLACE"
            continue
        alias = before == "as" and tokens[at - 2:at - 1] != ["@"]
        if alias or (at == 1 and first == "show") or (after == "from" and token != "delete"):
            continue  # an alias, SHOW CREATE TABLE, a column so named
        if token == "update" and (before == "for" or tokens[max(0, at - 2):at] == ["no", "key"]):
            continue  # SELECT ... FOR UPDATE only locks
        if token == "merge" and after in ("join", "union"):
            continue  # SQL Server's join hints
        return token.upper()
    return None


def _prose(tokens: _Tokens) -> bool:
    """Whether what stands before the first FROM has three names in a row
    outside parentheses, as a sentence does and a select list doesn't."""
    run = depth = 0
    for token, after in zip(tokens[1:], tokens[2:]):
        if token == "from":
            return False
        depth += (token == "(") - (token == ")")
        name = _word(token) and token not in _LIST_WORDS and token != _Q and depth <= 0 and not (
            token == "top" and (after == "(" or after.isdigit()))
        run = run + 1 if name else 0
        if run == 3:
            return True
    return False


def _statement(tokens: _Tokens) -> str:
    if _verb(tokens) is not None:
        return OTHER
    tokens = _executed(tokens)
    if tokens and tokens[0] in ("set", "declare", "begin", "if") and "select" in tokens:
        tokens = tokens[tokens.index("select"):]  # SQL Server needs no `;` after these
    first = tokens[0] if tokens else "explain"
    if first == "with":
        # WITH [RECURSIVE] name [(columns)] AS [[NOT] MATERIALIZED] (
        body = any(token == "as" and after in ("(", "not", "materialized")
                   for token, after in zip(tokens, tokens[1:]))
        return QUERY if body and "select" in tokens and "from" in tokens else OTHER
    if first == "select" and "from" in tokens:
        return OTHER if _prose(tokens) else QUERY
    if first == "select" and "(" not in tokens and any(
            _word(token) and token not in _LIST_WORDS and token != _Q and not token.startswith("current")
            and before not in ("@", ".", "as") for before, token in zip(tokens, tokens[1:])):
        return OTHER  # "Select one for me": no query without a FROM names a bare word
    if first in _WHOLE_FIRST:
        return NEUTRAL if _WHOLE.fullmatch(" ".join(tokens)) else OTHER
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
    readings = _readings(text)
    if len(readings) == 1 or readings[0] != readings[1]:
        readings.append(_split(text))
    return next((verb for statements in readings for tokens in statements
                 if (verb := _verb(tokens)) is not None), None)


def kind(text: object) -> str:
    """`QUERY` for SQL that surely reads from something and writes nothing,
    `NEUTRAL` for SQL that does neither, or an empty text, and `OTHER` for
    anything else: a write, prose ("Select a gift for Ann"), or a text too
    long to read."""
    if not isinstance(text, str) or len(text) > MAX_CHARS:
        return OTHER
    if write_verb(text) is not None:
        return OTHER
    # The reading of the other dialect family can be nonsense (PostgreSQL's
    # `data #>> '{a}'` opens a comment in MySQL): one that reads is enough.
    kinds = [{_statement(tokens) for tokens in statements} for statements in _readings(text)]
    sound = [found for found in kinds if OTHER not in found]
    if not sound:
        return OTHER
    return QUERY if any(QUERY in found for found in sound) else NEUTRAL


def fields(value: Any, only: Collection[str] | None = None) -> dict[str, list[str]]:
    """The strings in a JSON object or array, by the name of their field:
    `sql`, `query.sql` in an object, `batch[].sql` in an array, whose items
    share one name. Two fields can share a name too (`{"a.b": ...}` and
    `{"a": {"b": ...}}`), so a name has every string found under it. `only`
    is the names wanted; without it, all a contract can hold."""
    longest = _MAX_FIELD if only is None else max(map(len, only), default=0)
    found: dict[str, list[str]] = {}
    stack: list[tuple[str, Any]] = [("", value)]
    while stack:
        name, node = stack.pop()
        if isinstance(node, dict):
            lead = f"{name}." if node is not value else ""
            children = ((lead + key, child) for key, child in node.items() if len(lead) + len(key) <= longest)
        elif isinstance(node, list) and len(name) + 2 <= longest:
            children = ((f"{name}[]", child) for child in node)
        else:
            continue
        for at, child in children:
            if isinstance(child, str):
                if only is None or at in only:
                    found.setdefault(at, []).append(child)
            elif isinstance(child, (dict, list)):
                stack.append((at, child))
    return found


def parameters(target: Any, only: Collection[str] | None = None) -> dict[str, list[str]]:
    """The values in the query of a request's target, as sent, by field
    name: `?q` for a parameter `q`, since a body field can be called `q`
    too. A `#` ends nothing: a client doesn't send one, and a server that
    gets one can read what follows it. `only` is as for `fields`."""
    found: dict[str, list[str]] = {}
    query = target.partition("?")[2] if isinstance(target, str) else ""
    for name, value in parse_qsl(query):
        at = f"?{name}"
        if len(at) <= _MAX_FIELD if only is None else at in only:
            found.setdefault(at, []).append(value)
    return found


def form(text: str, only: Collection[str] | None = None) -> dict[str, list[str]]:
    """The values of a form's fields, by their names, from the body's text
    as sent. `only` is as for `fields`."""
    found: dict[str, list[str]] = {}
    for name, value in parse_qsl(text):
        if len(name) <= _MAX_FIELD if only is None else name in only:
            found.setdefault(name, []).append(value)
    return found


def _cost(text: str) -> int:
    """What reading a text takes of `REQUEST_CHARS`: nothing past
    `MAX_CHARS`, since it isn't read."""
    return max(len(text), _TEXT_CHARS) if len(text) <= MAX_CHARS else 0


def _affordable(texts: Iterable[str], budget: list[int]) -> Iterator[str | None]:
    """Each text, or None once `budget`, what is left of the request's
    `REQUEST_CHARS`, is spent. Blank texts say nothing and are left out."""
    for text in texts:
        if not text or text.isspace():
            continue
        budget[0] -= _cost(text)
        yield text if budget[0] >= 0 else None


def first_write(texts: Iterable[str], budget: list[int]) -> str | None:
    """`write_verb` of the first of a field's texts that has one."""
    for text in _affordable(texts, budget):
        verb = TOO_LONG if text is None else write_verb(text)
        if verb is not None:
            return verb
    return None


# A field by what carries it (an operation, a tool) and its name.
Field = tuple[str, str]


def _depth(field: Field) -> int:
    return field[1].count(".") + field[1].count("[]")


def add_kinds(seen: dict[Field, set[str]], texts: Mapping[Field, list[str]]) -> None:
    """Add to each field's kinds in `seen` those of one request's `texts`,
    up to `OTHER`, after which nothing can change what the field is. A
    field that holds anything but SQL is told by its first word and costs
    nothing; of the rest the least nested are read first, then the cheapest."""
    left = []
    for field, found in texts.items():
        # Ids used as keys make a field each: only so many are told apart.
        if field not in seen and len(seen) >= _MAX_SEEN and _depth(field):
            continue
        known = seen.setdefault(field, set())
        if OTHER in known:
            continue
        if all(map(_MAYBE_SQL.match, found)):
            left.append(field)
        else:
            known.add(OTHER)
    budget = [REQUEST_CHARS]
    for field in sorted(left, key=lambda field: (_depth(field), sum(map(_cost, filter(str.strip, texts[field]))))):
        for text in _affordable(texts[field], budget):
            seen[field].add(OTHER if text is None else kind(text))
            if OTHER in seen[field]:
                break


def read_only(seen: Mapping[Field, set[str]]) -> list[Field]:
    """The fields that carried a query and nothing but SQL that only reads.
    The least nested first, then those with the fewest beside them under one
    top-level field: ids used as keys (`queries.<id>.sql`) make a field each,
    and must not crowd out the others when the list is cut."""
    found = [field for field, known in seen.items() if QUERY in known and OTHER not in known]
    tops = {field: (field[0], re.split(r"\.|\[\]", field[1], maxsplit=1)[0]) for field in found}
    beside = Counter(tops.values())
    return sorted(found, key=lambda field: (_depth(field), beside[tops[field]] if _depth(field) else 0, field))
