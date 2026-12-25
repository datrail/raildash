"""DR-329: each API call tied to its session and the account it names.

The session binding design (railxia/docs
`design/2026-12-01-session-binding`) reads, at RailDash's ingest and
through the host's imported API spec (`raildash.api_specs`, index v3):

- `session_key`: the value of a credential the spec declares as an
  `apiKey` scheme in a header or the query that reaches RailDash with its
  value (not one of `ingest.CREDENTIAL_HEADERS`, which RailMon or
  RailDash redacts first), else the call's `Mcp-Session-Id`;
- `account_keys`: `{parameter: key}` for each path template parameter, or
  query parameter of the call itself, whose name, or the collection
  segment before it (`/profiles/{pid}`, a trailing `s` dropped), is one of
  `ACCOUNT_NAMES`, and each top-level field of a JSON object request body
  that the operation's schema lists and whose name is one of
  `BODY_ACCOUNT_NAMES`; or, for a call an entry of the imported capture
  plan takes (DR-351, `raildash.capture_plan`), `{context key: key}` for
  that entry's context keys instead, the names only a fallback for a call
  the plan's catch-all counts; the guardrail check adds the parameters an
  operator lists under `account_parameters` for the call's operation,
  whatever their names (`account_values`' `listed`);
- `credential_seen`: for a call to an operation the spec secures only with
  `apiKey` credentials RailDash can see (`operation_credentials`), whether
  it carried one (1) or none (0); None for any other call.

Each key is HMAC-SHA256 under a per-install key (`load_or_create_key`),
its first `KEY_CHARS` hex characters: the keys make values comparable and
never leave the machine. A spec-declared `apiKey` header is redacted like
`Authorization` (`declared_headers`, `redact_headers`), in captured raw
SSL events too, and a spec-declared `apiKey` query parameter's value in
the request's path (`declared_query`, `redact_query`). A call to a host
with no spec, or a spec imported before v3, gets no key.

Pure except `load_or_create_key`, which reads or writes the key file.
"""

from __future__ import annotations

import hashlib
import hmac
import json
import os
import re
import secrets
from pathlib import Path
from typing import AbstractSet, Any, Mapping
from urllib.parse import parse_qsl

from . import api_specs, body_kinds, capture_plan
from .ingest import CREDENTIAL_HEADERS, REDACTED, TARGET_KEYS, _copy_json_tree, _header, _split_host_path, redact_query

KEY_BYTES = 32
KEY_CHARS = 16
MCP_SESSION_HEADER = "mcp-session-id"
# The design's names of a parameter that names an account, matched against
# the parameter's name (camelCase and dashes read as snake_case) or the
# collection segment before it.
ACCOUNT_NAMES = frozenset({
    "ref", "id", "user", "user_id", "account", "account_id", "customer", "customer_id", "profile",
    "contact", "email", "phone", "username",
})
# The names by which a request body field names an account. Narrower than
# `ACCOUNT_NAMES`: a body sets values, and a field that sets an email, a
# phone, a username or a record's own `id` is a value written, not the
# account the call is about.
BODY_ACCOUNT_NAMES = frozenset({
    "ref", "user", "user_id", "account", "account_id", "customer", "customer_id",
})
# At most this many account keys are kept per call.
MAX_ACCOUNT_KEYS = 16
# Values a redactor left in place of a credential: never a session.
_REDACTED_VALUES = frozenset({REDACTED, "[REDACTED]"})
_CAMEL = re.compile(r"(?<=[a-z0-9])(?=[A-Z])")


def load_or_create_key(path: Path | None) -> bytes:
    """The install's HMAC key: `path`'s 32 bytes, or new ones from
    `secrets.token_bytes` written there with mode 0600. A file that is
    missing or not 32 bytes is replaced, which changes every key once (the
    design's §5: rule 1 then sees each session as new). With no path (an
    in-memory database) or a file that can't be written, the key lasts
    for this process. Never logged."""
    if path is not None:
        try:
            fd = os.open(path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
        except OSError:
            fd = None
        if fd is not None:
            try:
                try:
                    os.fchmod(fd, 0o600)
                except OSError:
                    pass
                found = os.read(fd, KEY_BYTES + 1)
            except OSError:
                found = b""
            finally:
                os.close(fd)
            if len(found) == KEY_BYTES:
                return found
    key = secrets.token_bytes(KEY_BYTES)
    if path is not None:
        try:
            fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0), 0o600)
            try:
                os.fchmod(fd, 0o600)
                os.write(fd, key)
            finally:
                os.close(fd)
        except OSError:
            pass
    return key


def keyed(key: bytes, kind: str, value: str) -> str:
    """One value's key: HMAC-SHA256 of `<kind>\\0<value>`, first
    `KEY_CHARS` hex characters (`kind` keeps a session and an account
    with the same text apart)."""
    digest = hmac.new(key, f"{kind}\0{value}".encode("utf-8", "replace"), hashlib.sha256)
    return digest.hexdigest()[:KEY_CHARS]


def _visible(scheme: Any) -> bool:
    """Whether a scheme's credential reaches RailDash with its value: an
    `apiKey` in the query, or in a header nobody redacts first."""
    if not isinstance(scheme, Mapping) or scheme.get("type") != "apiKey":
        return False
    if scheme.get("in") == "query":
        return True
    return scheme.get("in") == "header" and str(scheme.get("name")).casefold() not in CREDENTIAL_HEADERS


def declared_headers(index: Mapping[str, Any] | None) -> frozenset[str]:
    """The header names (case-folded) a v3 index declares as `apiKey`
    credentials, which RailDash redacts like `Authorization`."""
    if not index or not api_specs.sessions_readable(index):
        return frozenset()
    return frozenset(
        str(scheme["name"]).casefold() for scheme in (index.get("security_schemes") or {}).values()
        if isinstance(scheme, Mapping) and scheme.get("type") == "apiKey" and scheme.get("in") == "header"
    )


def declared_query(index: Mapping[str, Any] | None) -> frozenset[str]:
    """The query parameter names a v3 index declares as `apiKey`
    credentials, whose values RailDash redacts in the stored path."""
    if not index or not api_specs.sessions_readable(index):
        return frozenset()
    return frozenset(
        str(scheme["name"]) for scheme in (index.get("security_schemes") or {}).values()
        if isinstance(scheme, Mapping) and scheme.get("type") == "apiKey" and scheme.get("in") == "query"
    )


def session_schemes(index: Mapping[str, Any] | None) -> list[str]:
    """The names of a v3 index's schemes a session can be read from, sorted."""
    if not index or not api_specs.sessions_readable(index):
        return []
    return sorted(name for name, scheme in (index.get("security_schemes") or {}).items() if _visible(scheme))


def operation_credentials(index: Mapping[str, Any], operation: Mapping[str, Any]) -> list[str]:
    """The schemes RailDash can see that secure an operation, when every
    way into it needs one: each alternative of its `security` requires at
    least one visible `apiKey` scheme. `[]` for an operation that is
    public, declares no security, or has a way in RailDash can't see (a
    bearer token, a cookie, an unreadable scheme), which no row can judge."""
    security = operation.get("security")
    if not isinstance(security, list) or not security:
        return []
    schemes = index.get("security_schemes") or {}
    found: set[str] = set()
    for alternative in security:
        visible = [name for name in alternative or () if _visible(schemes.get(name))]
        if not visible:
            return []
        found.update(visible)
    return sorted(found)


def query_parameters(path: Any) -> list[tuple[str, str]]:
    """The decoded `(name, value)` pairs of a path's query, blank ones left out."""
    if not isinstance(path, str) or "?" not in path:
        return []
    return parse_qsl(path.split("#", 1)[0].split("?", 1)[1], keep_blank_values=False)


def _credential(request: Mapping[str, Any], scheme: Mapping[str, Any], query: list[tuple[str, str]]) -> str | None:
    """The value a request carried for one visible scheme, or None."""
    name = str(scheme.get("name"))
    if scheme.get("in") == "header":
        value = _header(request.get("headers"), name)
    else:
        value = next((v for k, v in query if k == name), None)
    return value if isinstance(value, str) and value.strip() else None


def _snake(name: str) -> str:
    return _CAMEL.sub("_", name).replace("-", "_").casefold()


def account_name(name: str, collection: str | None = None, listed: AbstractSet[str] = frozenset()) -> bool:
    """Whether a parameter names an account (`ACCOUNT_NAMES`), by its own
    name or the collection segment before it, singular or plural, or is
    one of the names in `listed`, exactly as written."""
    if name in listed or _snake(name) in ACCOUNT_NAMES:
        return True
    if collection is None:
        return False
    word = _snake(collection)
    return word in ACCOUNT_NAMES or (word.endswith("s") and word[:-1] in ACCOUNT_NAMES)


def body_account_name(name: str, listed: AbstractSet[str] = frozenset()) -> bool:
    """Whether a request body field names an account (`BODY_ACCOUNT_NAMES`),
    or is one of the names in `listed`, exactly as written."""
    return name in listed or _snake(name) in BODY_ACCOUNT_NAMES


def _body_account_values(operation: Mapping[str, Any], request: Mapping[str, Any],
                         listed: AbstractSet[str] = frozenset()) -> list[tuple[str, str]]:
    """`(field, value)` for each top-level field of the request's JSON
    object body that the operation's schema lists for its media type
    (`api_specs.body_fields`) and that names an account (`body_account_name`,
    with `listed`), with a string or
    integer value, in the body's order. A body that isn't one whole JSON
    object, or an operation whose schema doesn't list its fields, gives
    none."""
    if not body_kinds.request_carries_body(request):
        return []
    record = api_specs.body_fields(operation, body_kinds.media_types(request.get("headers")))
    if record is None:
        return []
    body, parsed, _ = body_kinds._json_value(request.get("body"))  # noqa: SLF001
    if not parsed or not isinstance(body, dict):
        return []
    fields = set(record.get("listed") or ())
    found = []
    for name, value in body.items():
        if name not in fields or not body_account_name(name, listed) or isinstance(value, bool):
            continue
        if isinstance(value, int) or (isinstance(value, str) and value.strip()):
            found.append((name, str(value)))
    return found


def match_operation(index: Mapping[str, Any], method: Any, path: Any) -> dict[str, Any] | None:
    """The operation a call names, a `HEAD` read as its `GET` (as DR-326's
    check reads it)."""
    method = method.strip().upper() if isinstance(method, str) else None
    operation = api_specs.match(index, method, path)
    if operation is None and method == "HEAD":
        operation = api_specs.match(index, "GET", path)
    return operation


def account_values(index: Mapping[str, Any], operation: Mapping[str, Any], path: Any,
                   request: Mapping[str, Any] | None = None,
                   listed: AbstractSet[str] = frozenset()) -> dict[str, str]:
    """`{parameter: value}` for the parameters of a call to `operation`
    that name an account, an earlier one winning over a later one of the
    same name, at most `MAX_ACCOUNT_KEYS`: its path template's (by name or
    collection), then the query parameters the operation declares, then,
    given the request, its JSON body's (`_body_account_values`), then the
    query parameters the call adds on its own (by name). What the spec
    declares comes first, so a query parameter a caller adds can neither
    stand in for a body field of the same name nor crowd it out. A
    parameter whose name is in `listed` (the names an operator lists under
    `account_parameters` for this operation) counts whatever it is called:
    a transfer's `from` names the account it debits."""
    found: dict[str, str] = {}
    for name, value, collection in api_specs.path_values(index, operation, path):
        if value and account_name(name, collection, listed):
            found.setdefault(name, value)
    declared = set((operation.get("parameters") or {}).get("query") or ())
    query = [(name, value) for name, value in query_parameters(path) if value and account_name(name, None, listed)]
    for name, value in query:
        if name in declared:
            found.setdefault(name, value)
    if request is not None:
        for name, value in _body_account_values(operation, request, listed):
            found.setdefault(name, value)
    for name, value in query:
        if name not in declared:
            found.setdefault(name, value)
    return dict(list(found.items())[:MAX_ACCOUNT_KEYS])


def listed_account_keys(index: Mapping[str, Any], operation: Mapping[str, Any], request: Any,
                        listed: AbstractSet[str], key: bytes) -> dict[str, str]:
    """`{parameter: key}` for the parameters in `listed` that a call to
    `operation` carries (`account_values`), for the names an operator
    lists under `account_parameters` that ingest's names don't cover. A
    redacted value names no account."""
    if not listed or not isinstance(request, Mapping):
        return {}
    path = _split_host_path(dict(request))[1]
    values = account_values(index, operation, path, request, listed)
    return {name: keyed(key, "account", value) for name, value in values.items()
            if name in listed and value.strip() not in _REDACTED_VALUES}


def request_keys(index: Mapping[str, Any] | None, request: Any, key: bytes,
                 plan: capture_plan.Plan | None = None) -> dict[str, Any]:
    """`session_key`, `account_keys` (`{parameter: key}`, None when there
    are none) and `credential_seen` (1, 0 or None) of one captured
    request to the host whose index this is; all None with no v3 index or
    no readable request. A redacted value gives no session. A call an
    entry of `plan` takes is keyed by that entry's context keys
    (`capture_plan.call_keys`), any other by `account_values`."""
    keys: dict[str, Any] = {"session_key": None, "account_keys": None, "credential_seen": None}
    if not index or not api_specs.sessions_readable(index) or not isinstance(request, Mapping):
        return keys
    path = _split_host_path(dict(request))[1]
    query = query_parameters(path)
    schemes = index.get("security_schemes") or {}
    for name in session_schemes(index):
        value = _credential(request, schemes[name], query)
        if value is not None and value.strip() not in _REDACTED_VALUES:
            keys["session_key"] = keyed(key, "session", value)
            break
    if keys["session_key"] is None:
        value = _header(request.get("headers"), MCP_SESSION_HEADER)
        if value and value.strip() and value.strip() not in _REDACTED_VALUES:
            keys["session_key"] = keyed(key, "session", value)
    operation = match_operation(index, request.get("method"), path) if isinstance(path, str) else None
    if operation is None:
        return keys
    host = _split_host_path(dict(request))[0]
    accounts = capture_plan.call_keys(plan, host, request.get("method"), path, request.get("body"))
    if accounts is None:
        accounts = account_values(index, operation, path, request)
    accounts = dict(list(accounts.items())[:MAX_ACCOUNT_KEYS])
    if accounts:
        keys["account_keys"] = {name: keyed(key, "account", value) for name, value in accounts.items()}
    credentials = operation_credentials(index, operation)
    if credentials:
        keys["credential_seen"] = int(any(_credential(request, schemes[name], query) is not None
                                          for name in credentials))
    return keys


def account_entries(host: str, index: Mapping[str, Any], requests_paths: list[tuple[Mapping[str, Any], str]] = ()
                    ) -> list[str]:
    """The `account_parameters` entries the proposal seeds for one host
    (`<host> <METHOD> <path template> <parameter>`): each operation's path
    template parameters and declared query parameters that name an
    account, the request body fields its JSON schemas list that name one
    (`body_account_name`), and each account-named query parameter the
    window's calls (`(operation, path)` pairs) gave."""
    found: set[str] = set()
    for operation in index.get("operations") or ():
        template = str(operation.get("path"))
        parts = api_specs._segments(template)  # noqa: SLF001
        for position, part in enumerate(parts):
            whole = re.fullmatch(r"\{([^{}/]+)\}", part)
            before = parts[position - 1] if position else None
            if whole and account_name(whole.group(1), before if before and "{" not in before else None):
                found.add(f"{host} {operation.get('method')} {template} {whole.group(1)}")
        for name in (operation.get("parameters") or {}).get("query") or ():
            if account_name(name):
                found.add(f"{host} {operation.get('method')} {template} {name}")
        for record in (operation.get("fields") or {}).values():
            for name in (record.get("listed") or ()) if isinstance(record, Mapping) else ():
                if body_account_name(str(name)):
                    found.add(f"{host} {operation.get('method')} {template} {name}")
    for operation, path in requests_paths:
        for name, value in query_parameters(path):
            if value and account_name(name):
                found.add(f"{host} {operation.get('method')} {operation.get('path')} {name}")
    return sorted(found)




def redact_headers(raw: str, names: frozenset[str], query: frozenset[str] = frozenset()) -> str:
    """A stored row's `raw` (JSON text) with every header named in `names`
    replaced by `REDACTED`, in every header map it nests, and the value of
    each query parameter named in `query` redacted in every request target
    (`path`, `uri`, `:path`) it holds; the text as it was when there was
    none, or it can't be read."""
    if not names and not query:
        return raw
    try:
        value = json.loads(raw)
    except (TypeError, ValueError, RecursionError):
        return raw
    scrubbed = _copy_json_tree(value)
    changed = False
    stack: list[Any] = [scrubbed]
    while stack:
        item = stack.pop()
        children = item.items() if isinstance(item, dict) else enumerate(item) if isinstance(item, list) else ()
        for key, child in children:
            if isinstance(item, dict) and isinstance(key, str) and key.casefold() == "headers" and isinstance(child, dict):
                for header in list(child):
                    if isinstance(header, str) and header.casefold() in names and child[header] != REDACTED:
                        child[header] = REDACTED
                        changed = True
            if isinstance(item, dict) and key in TARGET_KEYS and isinstance(child, str):
                redacted = redact_query(child, query)
                if redacted != child:
                    item[key] = redacted
                    changed = True
            if isinstance(child, (dict, list)):
                stack.append(child)
    return json.dumps(scrubbed, default=str) if changed else raw
