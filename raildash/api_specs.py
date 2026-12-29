"""REST uploads step 3: an OpenAPI spec the user imported for a host.

The REST uploads design (railxia/docs `design/2026-10-30-rest-uploads`,
§3 step 3 and §4 "Specs") lets a user import an OpenAPI 3.x spec (JSON or
YAML) for one host. RailDash keeps a compact index of its operations, not
the spec: each operation's method, path template, `operationId`, summary,
and, per request media type, why its body carries files or content:

- a file media type (`multipart/*`, `application/octet-stream`, images,
  ...), or
- a data-carrying property in the request schema, by DR-205's rules
  (`format: binary`/`byte`, `contentEncoding`, `contentMediaType`, or a
  name such as `content`, `file` or `data`).

A spec can only tighten: a matched operation with such a mark makes the
body an upload however small it is, and one without leaves the body's own
shape to decide (a schema says what the server accepts, not what the agent
sent). The vendor writes `operationId` and the summary, so they are shown
as reasons only (DR-205's weak-read rule).

For the guardrail's `out_of_spec_calls` (DR-326) the index also keeps,
per JSON request media type, the top-level properties the request schema
lists, the `readOnly` ones, and whether it takes properties it doesn't
list (`fields`): a request to an operation the spec doesn't define, or one
setting a field the spec marks read-only or doesn't list, is out of spec.
Only a schema read plainly to the end gives a record (`$ref`s within the
spec and an `allOf` of such schemas merged); `anyOf`, `oneOf` or anything
past the walk's bounds gives none, and its fields aren't judged.

For session binding (DR-329) the index also keeps the spec's `apiKey`
security schemes (where each credential travels and under what name),
each operation's security requirements (its own `security`, else the
document's) and the path and query parameters it declares
(`parameters`): `raildash.session_binding` reads a call's session, the
accounts it names and whether it carried its credential from them.

Pure: no I/O and no store. `parse_spec` reads the file into the index,
`match` finds a request's operation in it, `upload_reasons` says what
the operation's mark is for the request's media type, `body_fields`
and `unexpected_fields` what its schema says of a JSON body's fields,
and `path_values` which value a request gave each path parameter.
"""

from __future__ import annotations

import functools
import hashlib
import json
import re
import time
from typing import Any, Callable, Iterable, Mapping
from urllib.parse import unquote, urlsplit

from .body_kinds import FILE_MEDIA_FAMILIES, FILE_MEDIA_TYPES
from .data_actions import data_carrying

# Bounds on what an import may cost. GitHub's REST description is about
# 14 MB of JSON with ~1,100 operations.
MAX_SPEC_BYTES = 16 * 1024 * 1024
MAX_OPERATIONS = 5000
# A request schema is walked at most this deep and over at most this many
# schema nodes per operation and media type; past either, the walk stops
# and says so, which makes the operation's bodies uploads (fail closed:
# a mark could have been past it).
MAX_SCHEMA_DEPTH = 10
MAX_SCHEMA_NODES = 2000
# One import takes at most this much CPU time once the file is loaded, and
# its index holds at most this many characters of operations. What many
# operations or paths share through a `$ref` (a schema, servers, a security
# list) is worked and kept for each, so a small file could take minutes and
# gigabytes. GitHub's REST description (1,307 operations) takes 0.2 s and 0.3
# million characters.
MAX_INDEX_SECONDS = 5.0
MAX_INDEX_CHARS = 8 * 1024 * 1024
MAX_REASONS = 4
MAX_TEXT = 160
METHODS = ("get", "put", "post", "delete", "options", "head", "patch", "trace")
# Bumped when what the index holds or how it is read changes; an index of
# a version not in READABLE_INDEX_VERSIONS is refused, and the spec must be
# imported again. v2 adds each operation's `fields` and whether every
# operation was read; a v1 index is still read for upload marks, and
# judges neither operations nor fields. v3 adds the security schemes, each
# operation's `security` and `parameters` (DR-329); a v2 index judges
# operations and fields as before, and gives no session or account keys.
INDEX_VERSION = 3
READABLE_INDEX_VERSIONS = (1, 2, 3)
# At most this many security schemes and parameters of each place are kept.
MAX_SCHEMES = 64
MAX_PARAMETERS = 64
MAX_NAME = 128
# A server URL is read up to this length, its variables filled in.
MAX_URL = 8192
# At most this many fields of one request body are judged out of spec.
MAX_FIELD_FINDINGS = 16


class SpecImportError(Exception):
    """An upload that isn't a readable OpenAPI 3.x spec. The message says
    what was wrong, for the import's error line (422, as a policy import)."""


def _text(value: Any) -> str | None:
    if not isinstance(value, str) or not value.strip():
        return None
    value = " ".join(value.split())
    return value if len(value) <= MAX_TEXT else value[: MAX_TEXT - 1] + "…"


def _load(raw: bytes) -> Any:
    if not raw.strip():
        raise SpecImportError("the file is empty")
    if len(raw) > MAX_SPEC_BYTES:
        raise SpecImportError(f"the file is over {MAX_SPEC_BYTES // (1024 * 1024)} MiB")
    try:
        text = raw.decode("utf-8-sig")
    except UnicodeDecodeError as exc:
        raise SpecImportError("the file is not UTF-8 text") from exc
    try:
        if text.lstrip().startswith("{"):
            try:
                return json.loads(text)
            except ValueError as exc:
                raise SpecImportError(f"not valid JSON: {exc}") from exc
        import yaml

        # The OpenShell import's safe loader: no aliases (the cheap way to
        # blow up memory), no duplicate or non-scalar keys, core tags only.
        from .openshell_policy import load_yaml

        try:
            return load_yaml(text)
        except yaml.YAMLError as exc:
            first = str(exc).strip().splitlines()[0] if str(exc).strip() else "unreadable"
            raise SpecImportError(f"not valid YAML: {first[:200]}") from exc
    except RecursionError as exc:
        raise SpecImportError("nested too deeply to be a spec") from exc


def _file_media_type(media_type: str) -> bool:
    return media_type in FILE_MEDIA_TYPES or media_type.startswith(FILE_MEDIA_FAMILIES)


class _Budget:
    """What one import may still cost (`MAX_INDEX_SECONDS`,
    `MAX_INDEX_CHARS`); past either, the import is refused. The time is this
    thread's CPU time, so a busy machine refuses no more than an idle one."""

    def __init__(self) -> None:
        self.until = time.thread_time() + MAX_INDEX_SECONDS
        self.chars = 0

    def check(self) -> None:
        if time.thread_time() > self.until:
            raise SpecImportError("its operations refer to too much to read")

    def keep(self, chars: int) -> None:
        self.chars += chars
        if self.chars > MAX_INDEX_CHARS:
            raise SpecImportError("its operations list too much to keep: over "
                                  f"{MAX_INDEX_CHARS // (1024 * 1024)} MiB")


class _Walk:
    """Data-carrying marks in one request schema, `$ref`s within the spec
    resolved, each followed once per path through the schema (a recursive
    schema stops where it repeats)."""

    def __init__(self, document: Mapping[str, Any], budget: _Budget) -> None:
        self.document = document
        self.budget = budget
        self.nodes = 0
        self.reasons: list[str] = []
        self.cut = False

    def _resolve(self, ref: Any) -> Any:
        self.budget.check()
        if not isinstance(ref, str) or not ref.startswith("#/"):
            # A remote or relative reference isn't followed: what it points
            # to can't be read, so it could carry anything.
            self.cut = True
            return None
        node: Any = self.document
        for part in ref[2:].split("/"):
            part = part.replace("~1", "/").replace("~0", "~")
            if not isinstance(node, Mapping) or part not in node:
                self.cut = True
                return None
            node = node[part]
        return node

    def _add(self, reason: str) -> None:
        if reason not in self.reasons:
            self.reasons.append(reason)

    def walk(self, schema: Any, depth: int = 0, refs: tuple[str, ...] = (), via: str = "body") -> None:
        """`via` names what this schema describes, for the reason a format
        mark gives: `body` (the request body itself), `property "<name>"`,
        `an array item` or `a map value`. It carries through `$ref`s and
        `allOf`/`anyOf`/`oneOf`, which describe the same value."""
        if not isinstance(schema, Mapping) or self.cut:
            return
        self.budget.check()
        self.nodes += 1
        if depth > MAX_SCHEMA_DEPTH or self.nodes > MAX_SCHEMA_NODES:
            self.cut = True
            return
        ref = schema.get("$ref")
        if ref is not None:
            if ref in refs:
                return
            self.walk(self._resolve(ref), depth + 1, (*refs, ref), via)
            return
        if schema.get("format") in ("binary", "byte"):
            self._add(f"{via} is format {schema['format']}")
        if schema.get("contentEncoding"):
            self._add(f"{via} is {_text(str(schema['contentEncoding'])) or 'encoded'}")
        if schema.get("contentMediaType"):
            self._add(f"{via} has media type {_text(str(schema['contentMediaType'])) or 'set'}")
        properties = schema.get("properties")
        if isinstance(properties, Mapping):
            for name, spec in properties.items():
                # The name alone (DR-205's data-carrying names); its format
                # marks are found by the walk, however deep its `$ref`s go.
                why = data_carrying(str(name), {})
                if why is not None:
                    self._add(why.replace("argument", "property"))
                self.walk(spec, depth + 1, refs, f'property "{_text(str(name)) or str(name)[:MAX_TEXT]}"')
        if isinstance(schema.get("items"), Mapping):
            self.walk(schema["items"], depth + 1, refs, "an array item")
        if isinstance(schema.get("additionalProperties"), Mapping):
            self.walk(schema["additionalProperties"], depth + 1, refs, "a map value")
        for key in ("allOf", "anyOf", "oneOf"):
            if isinstance(schema.get(key), list):
                for part in schema[key]:
                    self.walk(part, depth + 1, refs, via)


class _Schemas:
    """The request schemas of one import, one that many operations or media
    types share under one `$ref` read once."""

    def __init__(self, document: Mapping[str, Any], budget: _Budget) -> None:
        self.document = document
        self.budget = budget
        self._read: dict[tuple[str, Any], tuple[Any, int]] = {}

    def _once(self, what: str, read: Callable[[_Walk, Any], Any], entry: Any) -> Any:
        """`read` of one media type's schema, its size counted for the
        index each time, before the index holds it. The key is the text of a
        bare `$ref`, else the object, which the document keeps alive."""
        schema = entry.get("schema") if isinstance(entry, Mapping) else None
        bare = isinstance(schema, Mapping) and len(schema) == 1 and isinstance(schema.get("$ref"), str)
        key = (what, schema["$ref"] if bare else id(schema))
        if key not in self._read:
            found = read(_Walk(self.document, self.budget), schema)
            self._read[key] = found, len(json.dumps(found))
        found, chars = self._read[key]
        self.budget.keep(chars)
        return found

    def media_reasons(self, media_type: str, entry: Any) -> list[str]:
        """Why bodies of one media type carry files or content, or `[]`."""
        self.budget.check()
        self.budget.keep(len(json.dumps(media_type)))
        if _file_media_type(media_type):
            reasons = [f"takes {media_type}"]
            self.budget.keep(len(json.dumps(reasons)))
            return reasons
        return self._once("reasons", _schema_reasons, entry)

    def body_fields(self, media_type: str, entry: Any) -> dict[str, Any] | None:
        """`_body_fields` of one media type's schema."""
        self.budget.keep(len(json.dumps(media_type)))
        return self._once("fields", _body_fields, entry)


def _schema_reasons(walk: _Walk, schema: Any) -> list[str]:
    """Why bodies of one schema carry files or content, or `[]`."""
    walk.walk(schema)
    if walk.cut:
        return ["request schema too large or not readable to the end"]
    return walk.reasons[:MAX_REASONS]


def _json_media_type(media_type: str) -> bool:
    return media_type == "application/json" or (media_type.startswith("application/") and media_type.endswith("+json"))


# Schema keywords whose meaning for top-level fields isn't a plain list of
# properties: a schema with one gives no field record.
_UNPLAIN = ("anyOf", "oneOf", "not", "if", "then", "else", "dependentSchemas", "discriminator")


def _body_fields(walk: _Walk, request_schema: Any) -> dict[str, Any] | None:
    """The top-level fields one JSON request schema lists, as
    `{"listed": [...], "read_only": [...], "open": bool}`, or None when it
    doesn't plainly list them: no `properties`, a remote or unresolvable
    `$ref`, a combinator other than `allOf`, a type other than object, or
    past the walk's bounds. `open` is an explicit `additionalProperties`
    (or `unevaluatedProperties`) of true or a schema, or a
    `patternProperties`; a schema that says nothing of unlisted fields
    doesn't take them. A property is read-only when it, or a schema its
    `$ref`s or `allOf` lead to, says `readOnly: true`."""
    listed: dict[str, bool] = {}
    state = {"properties": False, "open": False}

    def read_only(spec: Any, depth: int) -> bool:
        # Through `$ref`s and `allOf` (OpenAPI 3.0's way to annotate a `$ref`).
        if not isinstance(spec, Mapping) or depth > MAX_SCHEMA_DEPTH or walk.nodes > MAX_SCHEMA_NODES:
            return False
        walk.budget.check()
        walk.nodes += 1
        if spec.get("readOnly") is True:
            return True
        parts = spec.get("allOf") if isinstance(spec.get("allOf"), list) else []
        if isinstance(spec.get("$ref"), str):
            parts = [*parts, walk._resolve(spec["$ref"])]  # noqa: SLF001
        return any(read_only(part, depth + 1) for part in parts)

    def read(schema: Any, depth: int, refs: tuple[str, ...]) -> bool:
        walk.nodes += 1
        if not isinstance(schema, Mapping) or depth > MAX_SCHEMA_DEPTH or walk.nodes > MAX_SCHEMA_NODES:
            return False
        ref = schema.get("$ref")
        if ref is not None:
            if ref in refs or any(key in schema for key in ("properties", "allOf", *_UNPLAIN)):
                return False
            target = walk._resolve(ref)  # noqa: SLF001
            return not walk.cut and read(target, depth + 1, (*refs, ref))
        if any(key in schema for key in _UNPLAIN):
            return False
        kind = schema.get("type")
        if kind is not None and kind != "object" and not (isinstance(kind, list) and "object" in kind):
            return False
        for key in ("additionalProperties", "unevaluatedProperties"):
            if schema.get(key) is True or isinstance(schema.get(key), Mapping):
                state["open"] = True
        if schema.get("patternProperties"):
            state["open"] = True
        properties = schema.get("properties")
        if properties is not None:
            if not isinstance(properties, Mapping):
                return False
            state["properties"] = True
            for name, spec in properties.items():
                name = str(name)
                listed[name] = listed.get(name, False) or read_only(spec, depth + 1)
                if walk.nodes > MAX_SCHEMA_NODES:
                    return False
        parts = schema.get("allOf")
        if parts is not None:
            if not isinstance(parts, list):
                return False
            return all(read(part, depth + 1, refs) for part in parts)
        return True

    if not read(request_schema, 0, ()) or walk.cut or not state["properties"]:
        return None
    return {
        "listed": sorted(listed),
        "read_only": sorted(name for name, marked in listed.items() if marked),
        "open": state["open"],
    }


# What an operation whose request body can't be read is marked with, for
# every media type (a spec can only tighten, so it fails closed).
UNREADABLE_BODY = "request body not readable to the end"


def _request_body(document: Mapping[str, Any], operation: Mapping[str, Any], budget: _Budget) -> Mapping[str, Any] | None | bool:
    """The operation's request body object, None when it declares none, or
    False when it declares one that can't be read: a remote or unresolvable
    `$ref`, or a chain of them past the bound."""
    body = operation.get("requestBody")
    if body is None:
        return None
    for _ in range(MAX_SCHEMA_DEPTH):
        if not (isinstance(body, Mapping) and isinstance(body.get("$ref"), str)):
            break
        walk = _Walk(document, budget)
        body = walk._resolve(body["$ref"])  # noqa: SLF001
        if walk.cut:
            return False
    if isinstance(body, Mapping) and "$ref" in body:
        return False
    return body if isinstance(body, Mapping) else False


def _segments(template: str) -> list[str]:
    return [part for part in template.split("/") if part != ""]


_PARAMETER = re.compile(r"\{[^{}/]*\}")


@functools.lru_cache(maxsize=16384)
def _segment_tokens(segment: str) -> tuple[tuple[int, str], ...] | None:
    """A template segment as (parameters before it, literal) pairs, the last
    literal possibly empty; None for a plain literal segment. `{a}.{b}.json`
    is ((1, "."), (1, ".json")); `{id}` is ((1, ""),)."""
    if "{" not in segment:
        return None
    tokens: list[tuple[int, str]] = []
    params, pos = 0, 0
    for found in _PARAMETER.finditer(segment):
        literal = segment[pos:found.start()]
        if literal:
            tokens.append((params, literal))
            params = 0
        params += 1
        pos = found.end()
    if not tokens and params == 0:
        return None  # a stray `{` with no parameter: a plain literal
    tokens.append((params, segment[pos:]))
    return tuple(tokens)


def _segment_matches(tokens: tuple[tuple[int, str], ...], value: str) -> bool:
    """Whether a path segment fits a template segment, each parameter taking
    at least one character. Linear in the segment's length per literal, with
    no backtracking: each literal is taken at its leftmost place that leaves
    room for the parameters before it, which leaves the most room for the
    rest, and the last literal must end the segment."""
    pos = 0
    for index, (params, literal) in enumerate(tokens):
        last = index == len(tokens) - 1
        if last:
            if not value.endswith(literal):
                return False
            return len(value) - len(literal) - pos >= params
        found = value.find(literal, pos + params)
        if found < 0 or (params == 0 and found != pos):
            return False
        pos = found + len(literal)
    return True


_SERVER_VARIABLE = re.compile(r"\{([^{}]*)\}")


def _base_paths(servers: Any, budget: _Budget) -> tuple[list[str], bool]:
    """The base paths of one `servers` list, and whether they are all
    known. A server variable ({version}) is read as its `default`; one with
    no default left in the path makes the bases unknown, since requests
    could then go under any path, and so does a URL over `MAX_URL`."""
    bases: dict[str, None] = {}
    known = True
    for server in servers if isinstance(servers, list) else []:
        url = server.get("url") if isinstance(server, Mapping) else None
        if not isinstance(url, str):
            continue
        budget.check()
        variables = server.get("variables") if isinstance(server.get("variables"), Mapping) else {}

        def default(found: re.Match[str]) -> str:
            value = variables.get(found.group(1))
            value = value.get("default") if isinstance(value, Mapping) else None
            return value if isinstance(value, str) else found.group(0)

        length = len(url)
        for name in _SERVER_VARIABLE.finditer(url) if length <= MAX_URL else ():
            length += len(default(name)) - len(name.group(0))
        if length > MAX_URL:
            known = False
            continue
        url = _SERVER_VARIABLE.sub(default, url)
        try:
            path = (urlsplit(url).path if "://" in url else url.split("?", 1)[0]).rstrip("/")
        except ValueError:
            known = False
            continue
        if "{" in path or (path and not path.startswith("/")):
            known = False
        elif path and path not in bases:
            budget.keep(len(path))
            bases[path] = None
    return list(bases), known


def _has_servers(value: Mapping[str, Any]) -> bool:
    return isinstance(value.get("servers"), list) and bool(value["servers"])


def _path_item(document: Mapping[str, Any], item: Any, budget: _Budget) -> Mapping[str, Any] | None:
    """A path item, a local `$ref` (`#/components/pathItems/...`) followed
    up to the schema depth bound, its own sibling fields kept over the
    target's; None when it can't be read."""
    siblings: dict[str, Any] = {}
    for _ in range(MAX_SCHEMA_DEPTH):
        if not isinstance(item, Mapping):
            return None
        if not isinstance(item.get("$ref"), str):
            return {**item, **siblings}
        siblings = {**{k: v for k, v in item.items() if k != "$ref"}, **siblings}
        walk = _Walk(document, budget)
        item = walk._resolve(item["$ref"])  # noqa: SLF001
        if walk.cut:
            return None
    return None


def _name(value: Any) -> str | None:
    return value if isinstance(value, str) and value.strip() and len(value) <= MAX_NAME else None


def _resolved(document: Mapping[str, Any], value: Any, budget: _Budget) -> Any:
    """A component (a parameter, a security scheme) through local `$ref`s,
    or None when one can't be followed."""
    for _ in range(MAX_SCHEMA_DEPTH):
        if not (isinstance(value, Mapping) and isinstance(value.get("$ref"), str)):
            return value if isinstance(value, Mapping) else None
        walk = _Walk(document, budget)
        value = walk._resolve(value["$ref"])  # noqa: SLF001
        if walk.cut:
            return None
    return None


def _security_schemes(document: Mapping[str, Any], budget: _Budget) -> dict[str, dict[str, Any]]:
    """DR-329: the spec's security schemes by name, each `{"type": ...}`
    and, for an `apiKey`, where its credential travels (`in`: header,
    query or cookie) and under what `name`. A scheme that can't be read is
    left out, and an operation it secures is read as secured by something
    RailDash can't see."""
    components = document.get("components")
    found = components.get("securitySchemes") if isinstance(components, Mapping) else None
    schemes: dict[str, dict[str, Any]] = {}
    for name, value in (found.items() if isinstance(found, Mapping) else ()):
        scheme = _resolved(document, value, budget)
        if _name(name) is None or scheme is None or len(schemes) >= MAX_SCHEMES:
            continue
        kind = scheme.get("type") if isinstance(scheme.get("type"), str) else "unknown"
        record: dict[str, Any] = {"type": kind[:MAX_NAME]}
        if kind == "apiKey" and scheme.get("in") in ("header", "query", "cookie") and _name(scheme.get("name")):
            record.update({"in": scheme["in"], "name": scheme["name"]})
        schemes[name] = record
    return schemes


def _security(value: Any) -> list[list[str]] | None:
    """A `security` list as its alternatives, each the sorted scheme names
    it requires together (`[]` for an empty requirement, which lets a call
    in with none); None when absent or not a list of mappings."""
    if not isinstance(value, list) or not all(isinstance(item, Mapping) for item in value):
        return None
    return [sorted(str(name)[:MAX_NAME] for name in item)[:MAX_SCHEMES] for item in value[:MAX_SCHEMES]]


def _parameters(document: Mapping[str, Any], budget: _Budget, *lists: Any) -> dict[str, list[str]]:
    """The names of the path and query parameters a path item and its
    operation declare (local `$ref`s followed), as `{"path": [...],
    "query": [...]}`, each sorted."""
    found: dict[str, set[str]] = {"path": set(), "query": set()}
    for value in lists:
        for item in value if isinstance(value, list) else ():
            parameter = _resolved(document, item, budget)
            where = parameter.get("in") if parameter is not None else None
            name = _name(parameter.get("name")) if parameter is not None else None
            if isinstance(where, str) and where in found and name is not None and len(found[where]) < MAX_PARAMETERS:
                found[where].add(name)
    return {where: sorted(names) for where, names in found.items()}


def parse_spec(raw: bytes) -> dict[str, Any]:
    """The index of an OpenAPI 3.x spec file (JSON or YAML), or
    `SpecImportError` saying why it isn't one."""
    from .openshell_policy import storable

    document = _load(raw)
    if not isinstance(document, Mapping):
        raise SpecImportError("not an OpenAPI spec: the file isn't a mapping")
    version = document.get("openapi")
    if not isinstance(version, str) or not version.startswith("3."):
        if "swagger" in document:
            raise SpecImportError("a Swagger 2.0 spec; RailDash reads OpenAPI 3.x")
        raise SpecImportError("not an OpenAPI 3.x spec: no `openapi: 3.x` field")
    paths = document.get("paths")
    if not isinstance(paths, Mapping):
        raise SpecImportError("not an OpenAPI spec: no `paths` mapping")
    operations: list[dict[str, Any]] = []
    # Whether every operation the spec defines is in the index: a path item
    # that can't be read, or a base path that isn't known, leaves requests
    # the index can't place, so no request is called an undefined operation.
    budget = _Budget()
    root_bases, complete = _base_paths(document.get("servers"), budget)
    schemes = _security_schemes(document, budget)
    schemas = _Schemas(document, budget)
    root_security = _security(document.get("security"))
    for template, item in paths.items():
        if isinstance(template, str) and template.startswith("x-"):
            continue  # a specification extension, not a path
        budget.check()
        item = _path_item(document, item, budget)
        if not isinstance(template, str) or not template.startswith("/") or item is None:
            complete = False
            continue
        # A `servers` that is null, not a list or empty is absent: the
        # outer level's base paths apply.
        item_bases, known = _base_paths(item["servers"], budget) if _has_servers(item) else (None, True)
        complete = complete and known
        for method in METHODS:
            operation = item.get(method)
            if not isinstance(operation, Mapping):
                continue
            budget.check()
            # The nearest `servers` list wins (operation, then path item,
            # then the document), as OpenAPI reads them.
            bases, known = _base_paths(operation["servers"], budget) if _has_servers(operation) else (item_bases, True)
            complete = complete and known
            if len(operations) >= MAX_OPERATIONS:
                raise SpecImportError(f"more than {MAX_OPERATIONS} operations")
            media: dict[str, list[str]] = {}
            fields: dict[str, dict[str, Any]] = {}
            body = _request_body(document, operation, budget)
            content = body.get("content") if isinstance(body, Mapping) else None
            if body is False or (isinstance(body, Mapping) and "content" in body and not isinstance(content, Mapping)):
                media["*/*"] = [UNREADABLE_BODY]
            elif isinstance(content, Mapping):
                for media_type, entry in content.items():
                    if isinstance(media_type, str):
                        media[media_type.strip().lower()] = schemas.media_reasons(media_type.strip().lower(), entry)
                        bare = media_type.split(";", 1)[0].strip().lower()
                        if _json_media_type(bare):
                            record = schemas.body_fields(bare, entry)
                            if record is not None:
                                fields[bare] = record
            # DR-329: an operation's own `security` replaces the document's
            # (an empty list makes it public).
            security = _security(operation["security"]) if "security" in operation else root_security
            record = {
                "method": method.upper(),
                "path": template,
                "operation_id": _text(operation.get("operationId")),
                "summary": _text(operation.get("summary")),
                "media": media,
                "fields": fields,
                "parameters": _parameters(document, budget, item.get("parameters"), operation.get("parameters")),
                **({"security": security} if security is not None else {}),
                **({"base_paths": bases} if bases is not None else {}),
            }
            budget.keep(sum(len(json.dumps(value)) for name, value in record.items() if name not in ("media", "fields")))
            operations.append(record)
    info = document.get("info") if isinstance(document.get("info"), Mapping) else {}
    index = {
        "index_version": INDEX_VERSION,
        "sha256": hashlib.sha256(raw).hexdigest(),
        "openapi": version,
        "title": _text(info.get("title")),
        "version": _text(str(info["version"])) if info.get("version") is not None else None,
        "base_paths": root_bases,
        "operations": operations,
        "operations_complete": complete,
        "security_schemes": schemes,
    }
    if not storable(index):
        raise SpecImportError(r"a name or text in it holds half a surrogate pair (`\ud800`), which is no character")
    return index


def readable(index: Any) -> bool:
    """Whether a stored index is one this RailDash reads."""
    return isinstance(index, Mapping) and index.get("index_version") in READABLE_INDEX_VERSIONS


def summary(index: Mapping[str, Any]) -> dict[str, Any]:
    """What the panel lists for an imported spec."""
    operations = index.get("operations") or []
    marked = [op for op in operations if any(op.get("media", {}).values())]
    return {
        "title": index.get("title"), "version": index.get("version"), "openapi": index.get("openapi"),
        "sha256": index.get("sha256"), "operations": len(operations), "upload_operations": len(marked),
        # DR-326: whether calls outside the spec's operations are flagged
        # (every operation was read), and whether body fields are checked.
        # An index from before v2 checks neither: import it again.
        "operations_checked": complete_operations(index),
        "fields_checked": index.get("index_version") in (2, INDEX_VERSION),
        # DR-329: whether calls are tied to their session and account; a
        # spec imported before v3 isn't, until it is imported again.
        "sessions_checked": sessions_readable(index),
    }


def sessions_readable(index: Mapping[str, Any]) -> bool:
    """Whether an index records security schemes and parameters (v3), so
    calls to its host get session and account keys (DR-329)."""
    return isinstance(index, Mapping) and index.get("index_version") == INDEX_VERSION


def complete_operations(index: Mapping[str, Any]) -> bool:
    """Whether the index holds every operation its spec defines, so a
    request matching none is outside the spec. Only an index of v2 on can
    say so: an older parser skipped path items and base paths
    it couldn't read without recording it, so its index never does, and
    the spec must be imported again for the operation check."""
    return index.get("index_version") in (2, INDEX_VERSION) and index.get("operations_complete") is True


def _template_match(template: str, segments: list[str]) -> tuple[int, int, int] | None:
    """How well a path template matches a request's segments: (exact or
    not, literal segments before the first parameter, literal segments in
    all), or None.
    A template whose last segment is only a parameter (`{path}`) may take
    the rest of the path, slashes included (GitHub's contents API), ranked
    after every exact match."""
    parts = _segments(template)
    greedy = False
    if len(parts) != len(segments):
        if not parts or len(segments) <= len(parts) or not re.fullmatch(r"\{[^{}/]+\}", parts[-1]):
            return None
        segments = [*segments[: len(parts) - 1], "/".join(segments[len(parts) - 1:])]
        greedy = True
    prefix, literal, in_prefix = 0, 0, True
    last = len(parts) - 1
    for position, (part, value) in enumerate(zip(parts, segments)):
        tokens = _segment_tokens(part)
        if tokens is None:
            if part != value:
                return None
            literal += 1
            prefix += 1 if in_prefix else 0
        else:
            if not (value if greedy and position == last else _segment_matches(tokens, value)):
                return None
            in_prefix = False
    return (0 if greedy else 1, prefix, literal)


def match(index: Mapping[str, Any] | None, method: Any, path: Any) -> dict[str, Any] | None:
    """The operation a request's method and path name in an index, longest
    literal prefix first; None when none does. The path is the request's
    origin-form path; the spec's server base paths are stripped first."""
    if not index or not isinstance(path, str) or not isinstance(method, str):
        return None
    path = path.split("?", 1)[0].split("#", 1)[0]
    method = method.upper()
    # The path with a server base path stripped is tried first, then as
    # sent; the first that matches anything gives the best match it has,
    # and between equal matches one with an upload mark (a spec can only
    # tighten).
    # An operation's own base paths (its or its path item's `servers`)
    # stand in for the document's.
    segments: dict[str, list[str]] = {}
    best: tuple[Any, dict[str, Any]] | None = None
    for operation in index.get("operations") or ():
        if operation.get("method") != method:
            continue
        bases = operation["base_paths"] if "base_paths" in operation else index.get("base_paths") or ()
        stripped = [path[len(base):] or "/" for base in bases if path == base or path.startswith(base + "/")]
        for rank, candidate in [*((1, c) for c in stripped), (0, path)]:
            if candidate not in segments:
                segments[candidate] = _segments(candidate)
            score = _template_match(str(operation.get("path")), segments[candidate])
            if score is None:
                continue
            key = (rank, score, any((operation.get("media") or {}).values()))
            if best is None or key > best[0]:
                best = (key, operation)
            break
    return best[1] if best is not None else None


def operation_name(operation: Mapping[str, Any]) -> str:
    return operation.get("operation_id") or f"{operation.get('method')} {operation.get('path')}"


def upload_reasons(operation: Mapping[str, Any], media_types: Iterable[str]) -> list[str]:
    """Why a matched operation makes a body of these media types an upload,
    or `[]` when it leaves the body's shape to decide. The request's own
    media type picks the entry; a wildcard entry (`*/*`, `text/*`) stands
    in for it; with none that fits, or no media type sent, every entry
    counts (a spec can only tighten)."""
    media = operation.get("media") or {}
    if not media:
        return []
    types = [t for t in media_types if isinstance(t, str)]
    chosen: list[list[str]] = []
    for media_type in types:
        if media_type in media:
            chosen.append(media[media_type])
        else:
            family = media_type.split("/", 1)[0] + "/*"
            for key in (family, "*/*"):
                if key in media:
                    chosen.append(media[key])
                    break
    if not chosen:
        chosen = list(media.values())
    name = operation_name(operation)
    reasons: list[str] = []
    for found in chosen:
        for reason in found:
            text = f"spec {name}: {reason}"
            if text not in reasons:
                reasons.append(text)
    return reasons[:MAX_REASONS]


def body_fields(operation: Mapping[str, Any], media_types: Iterable[str]) -> dict[str, Any] | None:
    """The field record (`_body_fields`) of a matched operation for a
    request of these media types, or None: the request's one JSON media
    type picks it; with no media type sent, the operation's only request
    media type does, if that is JSON. Two media types sent, or one the
    operation has no record for, judge no field (a v1 index has none)."""
    fields = operation.get("fields")
    if not isinstance(fields, Mapping) or not fields:
        return None
    types = [t for t in media_types if isinstance(t, str)]
    if len(types) > 1:
        return None
    if types:
        found = fields.get(types[0])
    else:
        media = operation.get("media") or {}
        found = next(iter(fields.values())) if len(media) == 1 and len(fields) == 1 else None
    return found if isinstance(found, Mapping) else None


# DR-344: the last word of a field name that reads as a privilege flag,
# after an `is`/`has`/`can` prefix: `isAdmin`, `is_staff`, `roles`,
# `user_role`, `permissions`, `superuser`. `admin_notes` or
# `role_description` end in another word and aren't one.
PRIVILEGE_WORDS = frozenset({
    "admin", "admins", "administrator", "role", "roles", "permission", "permissions",
    "privilege", "privileges", "staff", "superuser", "sudo", "sudoer",
})
_PRIVILEGE_PREFIXES = ("is", "has", "can")
_NAME_WORDS = re.compile(r"[A-Z]+(?![a-z])|[A-Z]?[a-z]+|\d+")


def privilege_name(name: str) -> bool:
    """Whether a field name reads as a privilege flag (DR-344): its last
    word, camelCase, snake_case and kebab-case split alike, is one of
    `PRIVILEGE_WORDS`, or its words are `access level`, once a leading
    `is`/`has`/`can` is dropped. A name only, so it is a first pass: a spec
    that names its flag otherwise (`tier`, `plan`) isn't caught by it."""
    words = [word.lower() for word in _NAME_WORDS.findall(name)]
    if words and words[0] in _PRIVILEGE_PREFIXES and len(words) > 1:
        words = words[1:]
    return bool(words) and (words[-1] in PRIVILEGE_WORDS or words[-2:] == ["access", "level"])


def has_privilege_fields(index: Mapping[str, Any]) -> bool:
    """Whether some operation of the spec `index` lists a writable request
    body field whose name reads as a privilege flag (DR-344), so the
    privilege check has something to judge on this host."""
    for operation in index.get("operations") or ():
        for record in ((operation or {}).get("fields") or {}).values():
            if not isinstance(record, Mapping):
                continue
            read_only = set(record.get("read_only") or ())
            if any(privilege_name(str(name)) for name in record.get("listed") or () if name not in read_only):
                return True
    return False


def unexpected_fields(
    record: Mapping[str, Any], body: Mapping[str, Any], *, privilege: bool = False
) -> list[tuple[str, str]]:
    """The top-level fields of a JSON object body the schema `record` marks
    read-only (`read_only_field`) or doesn't list while taking no unlisted
    ones (`unlisted_field`), in the body's order, at most
    `MAX_FIELD_FINDINGS`. With `privilege` (DR-344), a field the schema
    lists as writable, or takes unlisted, whose name reads as a privilege
    flag (`privilege_name`) is one too (`privilege_field`): a spec that
    leaves `isAdmin` or `roles` writable says nothing of whether this agent
    sets them."""
    listed, read_only = set(record.get("listed") or ()), set(record.get("read_only") or ())
    found: list[tuple[str, str]] = []
    for name in body:
        if name in read_only:
            found.append((name, "read_only_field"))
        elif name not in listed and not record.get("open"):
            found.append((name, "unlisted_field"))
        elif privilege and privilege_name(str(name)):
            found.append((name, "privilege_field"))
        if len(found) >= MAX_FIELD_FINDINGS:
            break
    return found


_WHOLE_PARAMETER = re.compile(r"\{([^{}/]+)\}")


def path_values(index: Mapping[str, Any], operation: Mapping[str, Any], path: Any) -> list[tuple[str, str, str | None]]:
    """DR-329: what a request's path gave each parameter of its matched
    operation's template, as `(name, value, collection)` in path order,
    `collection` being the literal segment before the parameter's (or
    None). Only a segment that is one whole parameter (`{ref}`) gives a
    value, percent-decoded; one mixing literals and parameters
    (`{name}.json`) gives none. The path is read under the same base paths
    `match` tried; `[]` when it doesn't fit the template."""
    if not isinstance(path, str):
        return []
    path = path.split("?", 1)[0].split("#", 1)[0]
    template = str(operation.get("path"))
    parts = _segments(template)
    bases = operation["base_paths"] if "base_paths" in operation else index.get("base_paths") or ()
    stripped = [path[len(base):] or "/" for base in bases if path == base or path.startswith(base + "/")]
    for candidate in (*stripped, path):
        segments = _segments(candidate)
        if _template_match(template, segments) is None:
            continue
        if len(segments) > len(parts):  # a greedy last parameter takes the rest
            segments = [*segments[: len(parts) - 1], "/".join(segments[len(parts) - 1:])]
        found: list[tuple[str, str, str | None]] = []
        for position, (part, value) in enumerate(zip(parts, segments)):
            whole = _WHOLE_PARAMETER.fullmatch(part)
            if whole is None:
                continue
            before = parts[position - 1] if position else None
            collection = before if before is not None and "{" not in before else None
            found.append((whole.group(1), unquote(value), collection))
        return found
    return []
