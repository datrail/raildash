"""DR-337: where an upload goes, past its host.

An agent that uploads to a host its baseline already uploads to can still
send the data somewhere new on it: GitHub's contents API takes a file for
any repository the token can write, `PUT /repos/{owner}/{repo}/contents/
{path}`. For a host with an imported API spec (`raildash.api_specs`), an
upload is keyed by the values its matched operation's path parameters give
that name a *destination*: a parameter whose name, or the literal
collection segment before it (`/buckets/{id}`), is one of
`DESTINATION_NAMES` (camelCase and dashes read as snake_case, singular or
plural), as `raildash.session_binding` names accounts. A destination is
`<host> <name>=<value> ...`, the pairs in path order, so every operation
on one repository is one destination:
`api.github.com owner=acme-support repo=help-center`. A parameter that
names no destination (`{path}`, `{sha}`) is not part of it.

A path with dot segments is read every way a server may read it
(`path_readings`): with its dot segments resolved (RFC 3986 5.2.4, `.` and
`..` percent-decoded too), as most servers and proxies do, so
`/repos/acme/help/contents/../../../other/dump/contents/x.md` writes to
`other/dump`; as sent, for a server that doesn't resolve them; resolved keeping empty
segments, as RFC 3986 and the WHATWG URL parser do; and, when reading
`%2f`, `%5c` or `\\` as `/` and `..;` as `..` makes a climb, read so,
as some servers decode them. Each
reading is keyed, and an upload is judged against every one of them
(`request_destinations`); the proposal keys only the resolved reading.

Values are written as the path gave them, percent-decoded, with any
whitespace, `%`, control or non-ASCII character percent-encoded again, so
an entry is one line of `\\S` runs. Pure: no database, HTTP or clock.
"""

from __future__ import annotations

import re
from typing import Any, Mapping
from urllib.parse import quote, unquote

from . import api_specs
from .session_binding import _snake

# Names of a path parameter that names where data goes: an account or
# organization that owns it, the repository, project or bucket it lands in.
DESTINATION_NAMES = frozenset({
    "owner", "org", "org_id", "organization", "organization_id", "namespace", "group", "group_id",
    "repo", "repo_name", "repository", "repository_id", "project", "project_id", "bucket", "bucket_name",
    "container", "container_name", "workspace", "workspace_id", "repo_slug",
})
# At most this many pairs key one destination (the contract's pattern says the same).
MAX_DESTINATION_PAIRS = 8
_WHOLE_PARAMETER = re.compile(r"\{([^{}/]+)\}")
# Printable ASCII but space and `%`: kept as it is in a value.
_SAFE = "".join(chr(code) for code in range(0x21, 0x7F) if chr(code) != "%")


def destination_name(name: str, collection: str | None = None) -> bool:
    """Whether a path parameter names a destination (`DESTINATION_NAMES`),
    by its own name or the collection segment before it, singular or
    plural."""
    for word in (name, collection):
        if word is None:
            continue
        snake = _snake(word)
        if snake in DESTINATION_NAMES or (snake.endswith("s") and snake[:-1] in DESTINATION_NAMES) or (
            snake.endswith("ies") and snake[:-3] + "y" in DESTINATION_NAMES
        ):
            return True
    return False


def destination_parameters(operation: Mapping[str, Any]) -> list[str]:
    """The path template parameters of `operation` that name a
    destination, in path order (each a whole segment, `{repo}`)."""
    parts = api_specs._segments(str(operation.get("path")))  # noqa: SLF001
    found: list[str] = []
    for position, part in enumerate(parts):
        whole = _WHOLE_PARAMETER.fullmatch(part)
        if whole is None:
            continue
        before = parts[position - 1] if position else None
        if destination_name(whole.group(1), before if before is not None and "{" not in before else None):
            found.append(whole.group(1))
    return found[:MAX_DESTINATION_PAIRS]


def _value(text: str) -> str:
    return quote(text, safe=_SAFE)


def destination_pairs(index: Mapping[str, Any], operation: Mapping[str, Any], path: Any) -> list[tuple[str, str]]:
    """`(name, value)` for each destination parameter a call's path gave
    its matched operation, in path order; `[]` when there is none, or one
    of them is empty."""
    names = set(destination_parameters(operation))
    if not names:
        return []
    found = [(name, value) for name, value, _ in api_specs.path_values(index, operation, path) if name in names]
    if not found or any(not value for _, value in found):
        return []
    return found[:MAX_DESTINATION_PAIRS]


def resolve_dot_segments(path: str, *, merge_slashes: bool = True) -> str:
    """`path` (origin-form, query kept as it is, a fragment dropped) with
    its `.` and `..` segments removed (RFC 3986 5.2.4), a segment read as
    one when it percent-decodes to it (`%2e%2e`). With `merge_slashes`,
    empty segments go first, as `api_specs` matching ignores them and a
    front end merging slashes does, so `//..` can't spend its `..` on
    nothing; without it, a `..` removes an empty segment, as RFC 3986 and
    the WHATWG URL parser do. A `..` above the root is dropped."""
    path, mark, query = path.split("#", 1)[0].partition("?")
    segments = path.split("/")[1:]
    out: list[str] = []
    for position, segment in enumerate(segments):
        last = position == len(segments) - 1
        if segment == "" and not last and merge_slashes:
            continue
        decoded = unquote(segment)
        if decoded in (".", ".."):
            if decoded == ".." and out:
                out.pop()
            if last:
                out.append("")  # `/a/b/..` names the directory `/a/`
            continue
        out.append(segment)
    return "/" + "/".join(out) + mark + query


_SEPARATOR = re.compile(r"%2[fF]|%5[cC]|\\")


def _climb(segment: str) -> str:
    """A segment whose part before a `;` decodes to `.` or `..`, read as
    that (`..;x`), as a servlet container strips path parameters."""
    head = segment.split(";", 1)[0]
    return head if ";" in segment and unquote(head) in (".", "..") else segment


def _has_dot_segment(head: str) -> bool:
    return any(unquote(segment) in (".", "..") for segment in head.split("/"))


def path_readings(path: str) -> list[str]:
    """The ways a server may read `path` (origin-form), distinct, the
    resolved reading first (`resolve_dot_segments`). When the path has a
    dot segment: also resolved keeping empty segments (RFC 3986, WHATWG),
    and as sent (its fragment cut). When reading `%2f`, `%5c` or a
    backslash as `/`, and `..;x` as `..`, gives it a dot segment: also
    that path, resolved both ways. Any other path has one reading, so an
    encoded slash inside a value (GitLab's `acme%2Fhelp`) stays one."""
    readings = [resolve_dot_segments(path)]
    sent = path.split("#", 1)[0]
    head, mark, query = sent.partition("?")
    if _has_dot_segment(head):
        readings += [resolve_dot_segments(sent, merge_slashes=False), sent]
    split = "/".join(_climb(segment) for segment in _SEPARATOR.sub("/", head).split("/"))
    if split != head and _has_dot_segment(split):
        readings += [resolve_dot_segments(split + mark + query, merge_slashes=merge)
                     for merge in (True, False)]
    return list(dict.fromkeys(readings))


def destination_entry(host: str, pairs: list[tuple[str, str]]) -> str:
    """`<host> <name>=<value> ...`: an `uploads.allowed_destinations` entry
    and a `destination` row's item."""
    return " ".join([host, *(f"{name}={_value(value)}" for name, value in pairs)])


def request_destination(index: Mapping[str, Any], host: str, method: Any, path: Any) -> dict[str, Any] | None:
    """Where one call to `host` uploads to, through the host's spec index:
    `{"entry", "pairs", "method", "template", "operation"}`, or None when
    its method and path match no operation of the spec, or the operation
    has no destination parameter."""
    if not isinstance(method, str) or not isinstance(path, str) or not path.startswith("/"):
        return None
    return _destination(index, host, method.strip().upper(), resolve_dot_segments(path))


def request_destinations(index: Mapping[str, Any], host: str, method: Any, path: Any) -> list[dict[str, Any]]:
    """`request_destination` for each of `path_readings(path)` that names
    one, distinct by entry, in the readings' order; `[]` when none
    does. A path climbing with dot segments can name one destination read
    one way and another read another way."""
    if not isinstance(method, str) or not isinstance(path, str) or not path.startswith("/"):
        return []
    method = method.strip().upper()
    found: dict[str, dict[str, Any]] = {}
    for reading in path_readings(path):
        destination = _destination(index, host, method, reading)
        if destination is not None:
            found.setdefault(destination["entry"], destination)
    return list(found.values())


def _destination(index: Mapping[str, Any], host: str, method: str, path: str) -> dict[str, Any] | None:
    operation = api_specs.match(index, method, path)
    if operation is None:
        return None
    pairs = destination_pairs(index, operation, path)
    if not pairs:
        return None
    return {
        "entry": destination_entry(host, pairs),
        "pairs": [f"{name}={_value(value)}" for name, value in pairs],
        "method": method,
        "template": str(operation.get("path")),
        "operation": api_specs.operation_name(operation),
    }
