"""Pure ASP v1 validation, identity binding, and deterministic comparison.

This module deliberately has no database, HTTP, or UI dependency.  RailDash's
later custody layer can therefore validate exact RailMon bytes and compare two
immutable observations without making an unauthenticated mutation surface part
of the contract.
"""

from __future__ import annotations

import hashlib
import json
import re
from datetime import datetime, timedelta
from pathlib import Path
from typing import Any, Iterable

from jsonschema import Draft202012Validator, FormatChecker

from .asp_normalize import ScopeConflict, normalized, normalized_attribute
from .asp_spelling import SPELLING_VERSION, canonical
from .json_safety import check_json_structure

# The published v1 and v2 schemas, vendored byte-for-byte from the pinned
# RailMon version (tests/test_asp.py asserts neither copy has drifted). They
# are the single source of truth for the evidence bundle's structure; only
# the rules they cannot express live in code below (`_semantic_problems`,
# `_semantic_problems_v2`).
SCHEMA_PATH = Path(__file__).resolve().parent / "schemas" / "evidence-bundle-v1.schema.json"
SCHEMA: dict[str, Any] = json.loads(SCHEMA_PATH.read_text())
_VALIDATOR = Draft202012Validator(SCHEMA, format_checker=FormatChecker())

# RailMon's grouping of attributes into static and dynamic agent data
# (DR-193), vendored the same way. A dynamic attribute says where this copy
# runs now, so its value is left out of every comparison: a restart, move or
# recreate is not drift (`_comparison_attributes`). The producer sends it;
# leaving it out is ours.
ATTRIBUTE_GROUPS_PATH = Path(__file__).resolve().parent / "schemas" / "attribute-groups.json"
DYNAMIC_ATTRIBUTES = frozenset(json.loads(ATTRIBUTE_GROUPS_PATH.read_text())["dynamic"])

SCHEMA_V2_PATH = Path(__file__).resolve().parent / "schemas" / "evidence-bundle-v2.schema.json"
SCHEMA_V2: dict[str, Any] = json.loads(SCHEMA_V2_PATH.read_text())
_VALIDATOR_V2 = Draft202012Validator(SCHEMA_V2, format_checker=FormatChecker())
# v2's generic attribute definition leaves an ANSWERED `deployment` value
# unconstrained; it is held to v1's shape, because it is the same identity.
_DEPLOYMENT_VALUE_VALIDATOR = Draft202012Validator(
    {**SCHEMA["$defs"]["deployment_value"], "$schema": SCHEMA["$schema"]}
)
# DR-154: the same holds for `observed_file_access`, which v1 publishes as
# `file_access_value` and v2 carries sandbox-scoped with no shape of its own.
_FILE_ACCESS_VALUE_VALIDATOR = Draft202012Validator(
    {**SCHEMA["$defs"]["file_access_value"], "$schema": SCHEMA["$schema"]}
)
# DR-207: and for `egress_containment` (`egress_containment_value`), wherever
# a v2 bundle carries it: RailMon writes it sandbox-scoped, and the guardrail
# reads a lone agent's scope under the sandbox's.
_EGRESS_VALUE_VALIDATOR = Draft202012Validator(
    {**SCHEMA["$defs"]["egress_containment_value"], "$schema": SCHEMA["$schema"]}
)
EGRESS_ATTRIBUTE = "egress_containment"
FILE_ACCESS_ATTRIBUTE = "observed_file_access"
FILE_ACCESS_VALUED_STATUSES = frozenset({"ANSWERED", "PARTIAL"})
# The bound the v1 schema's top-level `$comment` names as code-only: the value
# as compact JSON with non-ASCII escaped, which is how RailMon writes it.
FILE_ACCESS_VALUE_MAX_BYTES = 256 * 1024

BUNDLE_VERSION = SCHEMA["properties"]["bundle_version"]["const"]
BUNDLE_VERSION_V2 = SCHEMA_V2["properties"]["bundle_version"]["const"]
DEFAULT_AGENT_KEY = "default"
ALIGNMENT_CONTRACT_VERSION = 1
DRIFT_CONTRACT_VERSION = 1
# DR-109: comparing two evidence-bundle v2 collections. Contract v1 stays
# exactly what a v1 comparison emits; v2 adds the `agent_key` scope every
# change carries (null for the shared sandbox scope) and the AGENT_* changes.
# DR-169's window lists change when `value` counts as changed, not the shape.
DRIFT_CONTRACT_VERSION_V2 = 2
# DR-242: values are compared in their one spelling (`asp_spelling`, vendored
# byte-for-byte from RailMon, the module Rail Center reads ASP values with
# too), with every list in one order and by canonical JSON. A result computed
# that way names the spelling it used, so v3 is v1 and v4 is v2, each with
# `spelling_version`. Comparisons now emit v3 or v4; stored v1 and v2 results
# stay readable as they are.
DRIFT_CONTRACT_VERSION_V3 = 3
DRIFT_CONTRACT_VERSION_V4 = 4
# DR-367: a comparison across rule packs RailMon declared comparable. v5 is v3
# and v6 is v4, each with `rule_packs` naming both packs and what only the
# newer bundle carries, and `pack_changed` on an attribute or source the
# baseline doesn't carry at all.
# Used only across packs: a comparison within one pack still emits v3 or v4.
DRIFT_CONTRACT_VERSION_V5 = 5
DRIFT_CONTRACT_VERSION_V6 = 6
# The shipped redacted RailMon sample is about 5 KiB.  The contract suite's
# valid 1,000-attribute high-cardinality bundle is about 432 KiB, so 1 MiB gives
# it more than 2x headroom while avoiding the webhook's much larger interaction
# allowance.  That allowance exists for escaped request/response payloads that
# ASPs do not contain.
MAX_ASP_BUNDLE_BYTES = 1 * 1024 * 1024
MAX_DRIFT_CHANGES = 500
MAX_DRIFT_RESULT_BYTES = 256 * 1024
DEFAULT_DRIFT_PAGE_SIZE = 100
MAX_DRIFT_PAGE_SIZE = 500
MAX_AGENT_KEY_CHARS = 128

DEPLOYMENT_ENV_KEYS = ("RAIL_DEPLOYMENT", "RAIL_NAMESPACE")
DEPLOYMENT_COMPOSE_KEYS = (
    "com.docker.compose.project",
    "com.docker.compose.service",
)
DEPLOYMENT_KEYS = frozenset((*DEPLOYMENT_ENV_KEYS, *DEPLOYMENT_COMPOSE_KEYS))
DEPLOYMENT_VALUE_MAX_BYTES = 253
IDENTITY_KINDS = frozenset(
    {"deployment_environment", "deployment_compose", "local_agent_key", "local_agent_keys"}
)
_V2_AGENT_KEY = re.compile(r"^[a-z0-9][a-z0-9._-]{0,63}$")
NON_COMPARABLE_REASONS = frozenset(
    {
        "IDENTITY_MISMATCH",
        "CONTRACT_MISMATCH",
        "INVALID_BUNDLE",
        "ALIGNMENT_INTEGRITY_FAILED",
        "NO_ACTIVE_ALIGNMENT",
    }
)
AGENT_FIELD_ORDER = ("discovery_status",)
ATTRIBUTE_FIELD_ORDER = (
    "value",
    "status",
    "reason",
    "tier",
    "authored_by",
    "method",
    "note",
    "attestation_ref",
)
SOURCE_FIELD_ORDER = ("attempted", "reached", "reason", "window_seconds")
# How long a runtime source watched is not something the agent did (DR-296):
# RailMon's window grows on every scan while the agent runs, and a list
# marked with a `window` already reads an item a shorter window missed as
# unseen, not removed. So a source whose window length alone changed is no
# change. The bundle keeps it, so the full objects the drift-explained
# route serves for a source that changed otherwise still carry it.
SOURCE_IGNORED_FIELDS = frozenset({"window_seconds"})
ATTESTATION_FIELD_ORDER = (
    "root",
    "claim",
    "subject",
    "verified_at",
    "verifier_version",
)
_DIGEST = re.compile(r"^sha256:[0-9a-f]{64}$")


class BundleValidationError(ValueError):
    """The received bytes are not one Evidence Bundle Schema v1 or v2 document."""

    def __init__(self, problems: list[str]):
        self.problems = problems
        super().__init__("invalid evidence bundle: " + "; ".join(problems[:5]))


class IdentityRequiredError(ValueError):
    """An unkeyed bundle needs the local operator's explicit identity claim."""


MULTI_AGENT_KEY_REQUIRED = "MULTI_AGENT_KEY_REQUIRED"


class MultiAgentKeyRequiredError(IdentityRequiredError):
    """An unkeyed v1 bundle for a sandbox that already has keyed v2 history.

    The multi-agent design (§5) names a partially configured multi-agent
    container falling back to one identity as the failure that most
    resembles success, and has an unkeyed evidence upload for that sandbox
    rejected with `MULTI_AGENT_KEY_REQUIRED` (DR-234)."""

    code = MULTI_AGENT_KEY_REQUIRED

    def __init__(self, host_id: str, sandbox_name: str):
        super().__init__(
            f"{MULTI_AGENT_KEY_REQUIRED}: sandbox {sandbox_name!r} on host {host_id!r} "
            "already has keyed multi-agent (evidence bundle v2) history; an unkeyed v1 "
            "bundle for it is refused rather than filed as another agent. Send a v2 "
            "collection, or this v1 bundle with an explicit non-default agent_key"
        )


def is_explicit_agent_key(agent_key: str | None) -> bool:
    """Whether a caller-supplied key names one agent: non-empty and not the
    reserved compatibility key `default` (design §4.1)."""
    return isinstance(agent_key, str) and bool(agent_key.strip()) and (
        agent_key.strip() != DEFAULT_AGENT_KEY
    )


def bundle_digest(raw: bytes) -> str:
    """SHA-256 over the exact bytes received, without JSON reserialization."""
    return f"sha256:{hashlib.sha256(raw).hexdigest()}"


def parse_bundle(raw: bytes) -> dict[str, Any]:
    """Bound, decode, parse, and validate one exact evidence-bundle payload."""
    if not isinstance(raw, bytes):
        raise TypeError("evidence bundle must be bytes")
    if len(raw) > MAX_ASP_BUNDLE_BYTES:
        raise BundleValidationError(
            [f"bundle exceeds the {MAX_ASP_BUNDLE_BYTES}-byte input bound"]
        )
    try:
        check_json_structure(raw)
        value = json.loads(raw.decode("utf-8", "strict"))
    except (UnicodeDecodeError, ValueError, RecursionError) as exc:
        raise BundleValidationError([f"bundle is not bounded UTF-8 JSON: {exc}"]) from exc
    problems = bundle_problems(value)
    if problems:
        raise BundleValidationError(problems)
    return value


def bundle_problems(bundle: Any) -> list[str]:
    """Validate the published v1 or v2 schema plus the rules it cannot express.

    `bundle_version` is checked before either schema runs, not by them: a v2
    body run through the v1 validator (or vice versa) fails every top-level
    field at once — `sandbox`/`agents` as unknown properties on one side,
    `inputs_attempted`/`attributes` as missing ones on the other — which
    buries the one fact that matters (the version this sink does not
    support) under noise that looks like a malformed bundle of the wrong
    version rather than an unsupported one.
    """
    if not isinstance(bundle, dict):
        return ["bundle must be an object"]
    version = bundle.get("bundle_version")
    if version == BUNDLE_VERSION:
        return _schema_problems(_VALIDATOR, bundle) + _semantic_problems(bundle)
    if version == BUNDLE_VERSION_V2:
        problems = _schema_problems(_VALIDATOR_V2, bundle) + _semantic_problems_v2(bundle)
        return problems or _scope_conflict_problems(bundle)
    return [
        f"bundle_version: this RailDash only accepts evidence bundle v{BUNDLE_VERSION} "
        f"or v{BUNDLE_VERSION_V2}, got {version!r}"
    ]


def _scope_conflict_problems(bundle: dict[str, Any]) -> list[str]:
    """A v2 bundle whose sandbox scope and an agent scope give different
    readings of one attribute (DR-225, `asp_normalize`), as Rail Center
    refuses it. RailMon gives each attribute to one scope, so this is a
    producer bug, and no rule for picking one reading is safe. Run only on a
    bundle the schema and the other rules already admit."""
    try:
        normalized(bundle)
    except ScopeConflict as conflict:
        return [
            f"agents.{agent_key}.attributes.{name}: the sandbox scope gives a different reading"
            for agent_key, name in conflict.conflicts
        ]
    return []


def _schema_problems(validator: Draft202012Validator, bundle: Any) -> list[str]:
    return [
        f"{'.'.join(str(part) for part in error.path) or 'bundle'}: {error.message}"
        for error in sorted(validator.iter_errors(bundle), key=str)
    ]


def _common_semantic_problems(bundle: dict[str, Any]) -> tuple[list[str], set[str]]:
    """The checks v1 and v2 share: `collected_at` is UTC, and no two
    attestations share an id. Returns the problems and the attestation ids."""
    problems: list[str] = []
    collected_at = bundle.get("collected_at")
    if isinstance(collected_at, str):
        try:
            parsed = datetime.fromisoformat(collected_at.replace("Z", "+00:00"))
        except ValueError:
            parsed = None
        if parsed is not None and (parsed.tzinfo is None or parsed.utcoffset() != timedelta(0)):
            problems.append("collected_at: date-time must be UTC")
    attestations = bundle.get("attestations")
    attestation_ids: set[str] = set()
    for index, entry in enumerate(attestations if isinstance(attestations, list) else []):
        if not isinstance(entry, dict):
            continue
        identifier = entry.get("id")
        if not isinstance(identifier, str):
            continue
        if identifier in attestation_ids:
            problems.append(f"attestations[{index}].id: duplicate attestation id")
        else:
            attestation_ids.add(identifier)
    return problems, attestation_ids


def _deployment_byte_problems(value: Any, where: str) -> list[str]:
    """A deployment value's strings, measured in UTF-8 bytes (`maxLength`
    counts code points)."""
    if not isinstance(value, dict):
        return []
    return [
        f"{where}.{key}: exceeds byte bound"
        for key, item in value.items()
        if isinstance(item, str) and len(item.encode("utf-8")) > DEPLOYMENT_VALUE_MAX_BYTES
    ]


def _semantic_problems(bundle: dict[str, Any]) -> list[str]:
    """The rules the published schema cannot express, or deliberately
    doesn't: every attestation_ref names a real attestation; two attestations
    never share an id (`uniqueItems` checks whole-item equality, not one
    field); a deployment value's byte length is measured in UTF-8 bytes,
    which `maxLength` cannot — it counts Unicode code points;
    `collected_at` must be UTC, which RailDash requires but the shared
    schema's `format: date-time` (any offset, per RFC 3339) does not — this
    predates the shared schema and is kept for the same reason `_date_time`
    still enforces it on `locked_at`; and an `observed_file_access` value's
    byte bound (its shape is the schema's own `file_access_value`)."""
    problems, attestation_ids = _common_semantic_problems(bundle)
    attributes = bundle.get("attributes")
    attributes = attributes if isinstance(attributes, dict) else {}
    problems.extend(_attestation_ref_problems("attributes", attributes, attestation_ids))
    deployment = attributes.get("deployment")
    if isinstance(deployment, dict) and deployment.get("status") == "ANSWERED":
        problems.extend(
            _deployment_byte_problems(deployment.get("value"), "attributes.deployment.value")
        )
    problems.extend(
        _file_access_byte_problems(attributes.get(FILE_ACCESS_ATTRIBUTE), "attributes")
    )
    return problems


def _file_access_byte_problems(attribute: Any, where: str) -> list[str]:
    """An ANSWERED or PARTIAL `observed_file_access` value's byte bound."""
    if not isinstance(attribute, dict) or attribute.get("status") not in FILE_ACCESS_VALUED_STATUSES:
        return []
    size = len(json.dumps(attribute.get("value"), separators=(",", ":")))
    if size > FILE_ACCESS_VALUE_MAX_BYTES:
        return [f"{where}.{FILE_ACCESS_ATTRIBUTE}.value: exceeds byte bound"]
    return []


def _attestation_ref_problems(
    where: str, attributes: Any, attestation_ids: set[str]
) -> list[str]:
    """Every `attestation_ref` in one attribute map must name a real attestation."""
    problems: list[str] = []
    attributes = attributes if isinstance(attributes, dict) else {}
    for name, attribute in attributes.items():
        if not isinstance(attribute, dict):
            continue
        reference = attribute.get("attestation_ref")
        if reference is not None and reference not in attestation_ids:
            problems.append(f"{where}.{name}.attestation_ref: does not resolve")
    return problems


def _egress_value_problems(where: str, attributes: Any) -> list[str]:
    """An ANSWERED or PARTIAL `egress_containment` value in a v2 scope, held
    to v1's `egress_containment_value` (DR-207)."""
    attribute = attributes.get(EGRESS_ATTRIBUTE) if isinstance(attributes, dict) else None
    if not isinstance(attribute, dict) or attribute.get("status") not in FILE_ACCESS_VALUED_STATUSES:
        return []
    return [
        f"{where}.{EGRESS_ATTRIBUTE}.value"
        + "".join(f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.path)
        + f": {error.message}"
        for error in _EGRESS_VALUE_VALIDATOR.iter_errors(attribute.get("value"))
    ]


def _semantic_problems_v2(bundle: dict[str, Any]) -> list[str]:
    """The rules the published v2 schema cannot express (per its own
    `$comment`): every `attestation_ref`, in `sandbox.attributes` or any
    agent's `attributes`, names a real attestation; two attestations never
    share an id; `agents[].agent_key` is sorted ascending, unique, and never
    the reserved `"default"` (kept for the unkeyed v1-compatible path); and
    `collected_at` must be UTC, for the same reason v1 requires it (see
    `_semantic_problems`); and an ANSWERED sandbox `deployment` value has
    v1's shape and byte bound, since it resolves to the same identity; and
    an ANSWERED or PARTIAL sandbox `observed_file_access` value has v1's
    `file_access_value` shape and its byte bound (DR-154); and an ANSWERED
    or PARTIAL `egress_containment` value, in any scope, has v1's
    `egress_containment_value` shape (DR-207)."""
    problems, attestation_ids = _common_semantic_problems(bundle)

    sandbox = bundle.get("sandbox")
    sandbox_attributes = sandbox.get("attributes") if isinstance(sandbox, dict) else None
    problems.extend(_attestation_ref_problems("sandbox.attributes", sandbox_attributes, attestation_ids))
    deployment = (sandbox_attributes or {}).get("deployment") if isinstance(sandbox_attributes, dict) else None
    if isinstance(deployment, dict) and deployment.get("status") == "ANSWERED":
        value = deployment.get("value")
        for error in _DEPLOYMENT_VALUE_VALIDATOR.iter_errors(value):
            problems.append(f"sandbox.attributes.deployment.value: {error.message}")
        problems.extend(_deployment_byte_problems(value, "sandbox.attributes.deployment.value"))
    file_access = (
        sandbox_attributes.get(FILE_ACCESS_ATTRIBUTE)
        if isinstance(sandbox_attributes, dict)
        else None
    )
    if isinstance(file_access, dict) and file_access.get("status") in FILE_ACCESS_VALUED_STATUSES:
        for error in _FILE_ACCESS_VALUE_VALIDATOR.iter_errors(file_access.get("value")):
            location = "".join(f"[{part}]" if isinstance(part, int) else f".{part}" for part in error.path)
            problems.append(
                f"sandbox.attributes.{FILE_ACCESS_ATTRIBUTE}.value{location}: {error.message}"
            )
        problems.extend(_file_access_byte_problems(file_access, "sandbox.attributes"))
    problems.extend(_egress_value_problems("sandbox.attributes", sandbox_attributes))

    agents = bundle.get("agents")
    agent_keys: list[str] = []
    for index, agent in enumerate(agents if isinstance(agents, list) else []):
        if not isinstance(agent, dict):
            continue
        agent_key = agent.get("agent_key")
        if isinstance(agent_key, str):
            agent_keys.append(agent_key)
            # The schema's `pattern` is a search, where `$` also matches
            # before a trailing newline; the key becomes an identity.
            if not _V2_AGENT_KEY.fullmatch(agent_key):
                problems.append(f"agents[{index}].agent_key: invalid agent_key")
        problems.extend(
            _attestation_ref_problems(
                f"agents[{index}].attributes", agent.get("attributes"), attestation_ids
            )
        )
        problems.extend(_egress_value_problems(f"agents[{index}].attributes", agent.get("attributes")))
    if agent_keys != sorted(agent_keys):
        problems.append("agents: agent_key values must be sorted ascending")
    if len(set(agent_keys)) != len(agent_keys):
        problems.append("agents: agent_key values must be unique")
    if DEFAULT_AGENT_KEY in agent_keys:
        problems.append(
            f"agents: agent_key must not be {DEFAULT_AGENT_KEY!r} "
            "(reserved for the unkeyed v1-compatible path)"
        )
    return problems


def resolve_identity(
    bundle: dict[str, Any],
    agent_key: str | None = None,
    *,
    multi_agent: bool = False,
) -> dict[str, Any]:
    """Resolve identity by contract precedence, never by resemblance.

    `multi_agent` says the bundle's sandbox is multi-agent (the store has v2
    history for its host_id + sandbox_name, DR-234). There an explicit
    non-default `agent_key` on a v1 bundle wins over its deployment identity
    (DR-243): RailMon's per-agent fallback sends each agent of one container
    its own keyed v1 bundle, and the container's deployment identity, shared
    by all of them, would interleave their ASPs. Otherwise (every
    single-agent sandbox) the deployment identity wins as before, so no
    locked baseline moves.

    v2's shared `deployment` fact (when present) lives in `sandbox.attributes`
    rather than the bundle's own top-level `attributes` (see the v2 schema's
    `$comment`), so the deployment-identity precedence below reads from
    whichever the bundle's version actually carries. Below deployment
    identity, a v2 bundle never needs the caller's `agent_key` fallback:
    every one of its agents already carries its own `agent_key` (validated
    sorted, unique, and non-default by `_semantic_problems_v2`), so the whole
    bundle's identity is that keyed set — distinct from v1's single unkeyed
    `local_agent_key`, which is why it is a separate identity kind rather than
    a single-item case of it.
    """
    is_v2 = bundle.get("bundle_version") == BUNDLE_VERSION_V2
    if multi_agent and not is_v2 and is_explicit_agent_key(agent_key):
        return _local_agent_key_identity(agent_key)
    attributes = bundle["sandbox"]["attributes"] if is_v2 else bundle["attributes"]
    deployment = attributes.get("deployment") or {}
    value = deployment.get("value") if deployment.get("status") == "ANSWERED" else {}
    value = value if isinstance(value, dict) else {}
    if all(key in value for key in DEPLOYMENT_ENV_KEYS):
        return {
            "kind": "deployment_environment",
            "value": {
                "deployment": value["RAIL_DEPLOYMENT"],
                "namespace": value["RAIL_NAMESPACE"],
            },
        }
    if all(key in value for key in DEPLOYMENT_COMPOSE_KEYS):
        return {
            "kind": "deployment_compose",
            "value": {
                "host_id": bundle["host_id"],
                "project": value["com.docker.compose.project"],
                "service": value["com.docker.compose.service"],
            },
        }
    if is_v2:
        return {
            "kind": "local_agent_keys",
            "value": [agent["agent_key"] for agent in bundle["agents"]],
        }
    return _local_agent_key_identity(agent_key)


def _local_agent_key_identity(agent_key: str | None) -> dict[str, Any]:
    """v1's caller-keyed identity, for a bundle no deployment identity keys
    (or, in a multi-agent sandbox, one with an explicit key)."""
    if not isinstance(agent_key, str) or not agent_key:
        raise IdentityRequiredError("unkeyed bundle requires a local agent_key")
    if agent_key != agent_key.strip():
        raise IdentityRequiredError("agent_key must not have surrounding whitespace")
    if len(agent_key) > MAX_AGENT_KEY_CHARS:
        raise IdentityRequiredError(
            f"agent_key exceeds {MAX_AGENT_KEY_CHARS} characters"
        )
    return {"kind": "local_agent_key", "value": agent_key}


def alignment_problems(alignment: Any) -> list[str]:
    """Validate the closed alignment-version v1 object used by comparison.

    Contract v1 of the alignment object covers both evidence-bundle
    versions: only `contract.bundle_version` and the identity kind differ.
    """
    if not isinstance(alignment, dict):
        return ["alignment version must be an object"]
    required = {
        "alignment_contract_version",
        "alignment_version_id",
        "version",
        "locked_at",
        "agent_identity",
        "contract",
        "asp",
    }
    problems: list[str] = []
    if set(alignment) != required:
        problems.append("alignment version fields do not match contract v1")
    if alignment.get("alignment_contract_version") != ALIGNMENT_CONTRACT_VERSION:
        problems.append("alignment_contract_version: must be 1")
    for key in ("alignment_version_id", "version"):
        _non_empty_string(alignment.get(key), key, problems)
    _date_time(alignment.get("locked_at"), "locked_at", problems)
    problems.extend(identity_problems(alignment.get("agent_identity")))
    contract = alignment.get("contract")
    if not isinstance(contract, dict) or set(contract) != {
        "bundle_version",
        "rule_pack_version",
    }:
        problems.append("contract: must contain only bundle_version and rule_pack_version")
    elif contract.get("bundle_version") not in (
        BUNDLE_VERSION,
        BUNDLE_VERSION_V2,
    ) or not _positive_integer(
        contract.get("rule_pack_version")
    ):
        problems.append("contract: unsupported bundle or rule-pack version")
    asp = alignment.get("asp")
    if not isinstance(asp, dict) or set(asp) != {"asp_id", "digest"}:
        problems.append("asp: must contain only asp_id and digest")
    else:
        _non_empty_string(asp.get("asp_id"), "asp.asp_id", problems)
        if not isinstance(asp.get("digest"), str) or not _DIGEST.fullmatch(
            asp["digest"]
        ):
            problems.append("asp.digest: must be a lowercase sha256 digest")
    return problems


def compare_alignment(
    alignment: dict[str, Any],
    baseline_raw: bytes,
    current_raw: bytes,
    *,
    current_agent_key: str | None = None,
) -> dict[str, Any]:
    """Compare exact bytes to one active alignment, returning a redacted result."""
    problems = alignment_problems(alignment)
    if problems:
        raise ValueError("invalid alignment version: " + "; ".join(problems[:5]))
    is_v2 = alignment["contract"]["bundle_version"] == BUNDLE_VERSION_V2
    contract_version = DRIFT_CONTRACT_VERSION_V4 if is_v2 else DRIFT_CONTRACT_VERSION_V3

    def not_comparable(reason: str) -> dict[str, Any]:
        return _not_comparable(reason, contract_version)

    if bundle_digest(baseline_raw) != alignment["asp"]["digest"]:
        return not_comparable("ALIGNMENT_INTEGRITY_FAILED")
    try:
        baseline = parse_bundle(baseline_raw)
        current = parse_bundle(current_raw)
    except BundleValidationError:
        return not_comparable("INVALID_BUNDLE")

    expected_contract = alignment["contract"]
    if (
        baseline["bundle_version"] != expected_contract["bundle_version"]
        or baseline["rule_pack_version"] != expected_contract["rule_pack_version"]
        or current["bundle_version"] != expected_contract["bundle_version"]
    ):
        return not_comparable("CONTRACT_MISMATCH")
    if sanitization_changed(baseline, current):
        return not_comparable("CONTRACT_MISMATCH")
    added = None
    if current["rule_pack_version"] != expected_contract["rule_pack_version"]:
        # DR-367: across packs only when the current bundle declares the
        # baseline's pack comparable; anything else is today's mismatch.
        # What only the newer side carries is the pack's.
        if not rule_pack_comparable(expected_contract["rule_pack_version"], current):
            return not_comparable("CONTRACT_MISMATCH")
        added = pack_additions(baseline, current)

    expected_identity = alignment["agent_identity"]
    baseline_key = (
        expected_identity["value"]
        if expected_identity["kind"] == "local_agent_key"
        else None
    )
    # A keyed alignment's bundles were filed under their key, which in a
    # multi-agent sandbox wins over a deployment identity they also carry
    # (DR-243); a key comes only from that identity, so this is exact.
    keyed = baseline_key is not None
    try:
        baseline_identity = resolve_identity(baseline, baseline_key, multi_agent=keyed)
        current_identity = resolve_identity(current, current_agent_key, multi_agent=keyed)
    except IdentityRequiredError:
        return not_comparable("IDENTITY_MISMATCH")
    if baseline_identity != expected_identity:
        return not_comparable("ALIGNMENT_INTEGRITY_FAILED")
    if current_identity != expected_identity:
        return not_comparable("IDENTITY_MISMATCH")

    if added is None:
        changes = _bundle_changes_v2(baseline, current) if is_v2 else _bundle_changes(baseline, current)
        result = {
            "drift_contract_version": contract_version,
            "spelling_version": SPELLING_VERSION,
            "comparable": True,
            "has_drift": bool(changes),
            "reason": None,
            "change_count": len(changes),
            "changes": [],
            "truncated": False,
        }
    else:
        changes = (
            _bundle_changes_v2(baseline, current, added)
            if is_v2
            else _bundle_changes(baseline, current, added)
        )
        # An attribute or source the baseline doesn't carry in any scope is
        # the pack's, in every scope of a v2 collection.
        packs_own = {
            *(("ATTRIBUTE_ADDED", name) for name in added["attributes"]),
            *(("SOURCE_ADDED", name) for name in added["sources"]),
        }
        for change in changes:
            if (change["type"], change["name"]) in packs_own:
                change["pack_changed"] = True
        result = {
            "drift_contract_version": (
                DRIFT_CONTRACT_VERSION_V6 if is_v2 else DRIFT_CONTRACT_VERSION_V5
            ),
            "spelling_version": SPELLING_VERSION,
            "rule_packs": {
                "baseline": expected_contract["rule_pack_version"],
                "current": current["rule_pack_version"],
                "added": {
                    "attributes": sorted(added["attributes"]),
                    "sources": sorted(added["sources"]),
                    "item_fields": {
                        name: sorted(fields) for name, fields in sorted(added["item_fields"].items())
                    },
                },
            },
            "comparable": True,
            # What only the newer pack carries is listed, not drift.
            "has_drift": any(not change.get("pack_changed") for change in changes),
            "reason": None,
            "change_count": len(changes),
            "changes": [],
            "truncated": False,
        }
    total = len(changes)
    for change in changes[:MAX_DRIFT_CHANGES]:
        result["changes"].append(change)
        if _serialized_size(result) > MAX_DRIFT_RESULT_BYTES:
            result["changes"].pop()
            break
    result["truncated"] = len(result["changes"]) < total
    return result


def sanitization_changed(baseline: dict[str, Any], current: dict[str, Any]) -> bool:
    """Whether the two bundles passed different sanitization policies.

    DR-345: RailMon states in `sanitization` the policy a bundle passed, or
    that it passed none. Under another, the same value is written another way
    (`/home/alice` or `/home/[pseudonym:...]`), so a comparison would read each
    one as the agent's change. A scope with no attributes at all is a scan
    that failed, not a policy: its missing attributes are reported as such.
    """
    before, after = (
        (value["sandbox"] if "sandbox" in value else value)["attributes"]
        for value in (baseline, current)
    )
    if not before or not after:
        return False
    return _sanitization_statement(before) != _sanitization_statement(after)


def _sanitization_statement(attributes: dict[str, Any]) -> Any:
    attribute = attributes.get("sanitization")
    return attribute.get("value") if isinstance(attribute, dict) else None


def contract_change(baseline_raw: bytes, current_raw: bytes) -> str | None:
    """What a `CONTRACT_MISMATCH` between two stored bundles comes from.

    `bundle_version`, `rule_pack` or `sanitization`. A newer pack that
    declares the older one comparable is not the cause: under it, what is left
    is the sanitization policy. None if nothing differs or a bundle no longer
    parses.
    """
    try:
        baseline, current = parse_bundle(baseline_raw), parse_bundle(current_raw)
    except BundleValidationError:
        return None
    if baseline["bundle_version"] != current["bundle_version"]:
        return "bundle_version"
    pack = baseline["rule_pack_version"]
    if pack != current["rule_pack_version"] and not rule_pack_comparable(pack, current):
        return "rule_pack"
    return "sanitization" if sanitization_changed(baseline, current) else None


def rule_pack_comparable(baseline_pack: int, current: dict[str, Any]) -> bool:
    """Whether `current` may be compared with a baseline from `baseline_pack`.

    DR-367: RailMon declares in each bundle the oldest pack it can be
    compared with (`rule_pack_compatible_from`, F): from F on a name keeps
    its meaning and every bundle carries every attribute and source its pack
    knows. A baseline from pack B is comparable with a bundle from pack C when
    F <= B < C. A missing or malformed F, a downgrade or a breaking bump is a
    contract mismatch.
    """
    pack = current.get("rule_pack_version")
    compatible_from = current.get("rule_pack_compatible_from")
    return bool(
        _positive_integer(pack)
        and _positive_integer(baseline_pack)
        and _positive_integer(compatible_from)
        and compatible_from <= baseline_pack < pack
    )


def _bundle_scopes(value: dict[str, Any]) -> list[dict[str, Any]]:
    """A v1 bundle's one scope, or a v2 collection's sandbox and agents."""
    if "sandbox" in value:
        return [value["sandbox"], *value["agents"]]
    return [value]


def _list_items(scopes: list[dict[str, Any]], name: str) -> list[dict[str, Any]]:
    """The dict items of attribute `name`'s list value, in every scope."""
    items: list[dict[str, Any]] = []
    for scope in scopes:
        attribute = scope["attributes"].get(name)
        if isinstance(attribute, dict) and isinstance(attribute.get("value"), list):
            items.extend(item for item in attribute["value"] if isinstance(item, dict))
    return items


def _scopes_found_on_both_sides(baseline: dict[str, Any], current: dict[str, Any]) -> list[dict[str, Any]]:
    """The newer bundle's scopes whose counterpart the baseline also found.

    A v2 agent RailMon couldn't find is written with no attributes, so an
    agent new to the collection, or one `available` on only one side, says
    nothing about what the pack carries: its names would read as the pack's.
    """
    if "sandbox" not in current:
        return [current]
    found = {
        agent["agent_key"]
        for agent in baseline["agents"]
        if agent.get("discovery_status") == "available"
    }
    return [
        current["sandbox"],
        *(
            agent
            for agent in current["agents"]
            if agent.get("discovery_status") == "available" and agent["agent_key"] in found
        ),
    ]


def pack_additions(baseline: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """What only the newer bundle carries, in a comparison across packs.

    DR-367 (docs#216 §4): an attribute or source the baseline doesn't carry
    in any scope is the pack's. An item field that no baseline item of the
    same attribute carries is left out of the newer side's items. An
    attribute whose baseline has no item has no field to read that from, so
    its items are compared whole. The newer side is read only in scopes the
    baseline found too (`_scopes_found_on_both_sides`). Returns
    `{"attributes": set, "sources": set, "item_fields": {attribute: set}}`.
    """
    before, after = _bundle_scopes(baseline), _scopes_found_on_both_sides(baseline, current)
    attributes_before = {name for scope in before for name in scope["attributes"]}
    sources_before = {name for scope in before for name in scope["inputs_attempted"]}
    item_fields: dict[str, set[str]] = {}
    for name in sorted({name for scope in after for name in scope["attributes"]} & attributes_before):
        items_before = _list_items(before, name)
        if not items_before:
            continue
        carried = {field for item in items_before for field in item}
        extra = {field for item in _list_items(after, name) for field in item} - carried
        if extra:
            item_fields[name] = extra
    return {
        "attributes": {name for scope in after for name in scope["attributes"]} - attributes_before,
        "sources": {name for scope in after for name in scope["inputs_attempted"]} - sources_before,
        "item_fields": item_fields,
    }


def _without_item_fields(
    attributes: dict[str, Any], item_fields: dict[str, set[str]]
) -> dict[str, Any]:
    """Each named attribute with the named fields left out of its list's
    items (DR-367): a field no baseline item carries, across rule packs, is no drift,
    as a window's `ignore` keys are not. A copy; the bundle is untouched."""
    projected = dict(attributes)
    for name, fields in item_fields.items():
        attribute = projected.get(name)
        if isinstance(attribute, dict) and isinstance(attribute.get("value"), list):
            projected[name] = {
                **attribute,
                "value": [_without(item, fields) for item in attribute["value"]],
            }
    return projected


def _serialized_size(value: dict[str, Any]) -> int:
    """Return the compact UTF-8 wire size used for the public JSON result."""
    return len(
        json.dumps(value, ensure_ascii=False, separators=(",", ":")).encode("utf-8")
    )


def _not_comparable(reason: str, contract_version: int) -> dict[str, Any]:
    if reason not in NON_COMPARABLE_REASONS:
        raise ValueError(f"unknown non-comparable reason: {reason}")
    return {
        "drift_contract_version": contract_version,
        "spelling_version": SPELLING_VERSION,
        "comparable": False,
        "has_drift": None,
        "reason": reason,
        "change_count": 0,
        "changes": [],
        "truncated": False,
    }


def _bundle_changes(
    baseline: dict[str, Any],
    current: dict[str, Any],
    added: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    item_fields = (added or {}).get("item_fields") or {}
    # The producer repeats copy identity in container_identity's value, and a
    # dynamic attribute's value is where this copy runs. Preserve their
    # evidence qualifiers as drift, but omit only those copy-specific values
    # after the explicit logical-identity gate (`_comparison_attributes`).
    baseline_attributes, current_attributes = _window_attributes(
        _comparison_attributes(_without_item_fields(baseline["attributes"], item_fields)),
        _comparison_attributes(_without_item_fields(current["attributes"], item_fields)),
        implied=_V1_IMPLIED_WINDOWS,
    )
    changes.extend(
        _map_changes(
            baseline_attributes,
            current_attributes,
            "ATTRIBUTE",
            ATTRIBUTE_FIELD_ORDER,
        )
    )
    changes.extend(
        _map_changes(
            baseline["inputs_attempted"],
            current["inputs_attempted"],
            "SOURCE",
            SOURCE_FIELD_ORDER,
            ignored_fields=SOURCE_IGNORED_FIELDS,
        )
    )
    changes.extend(_attestation_changes(baseline, current))
    return changes


def _attestation_changes(
    baseline: dict[str, Any], current: dict[str, Any]
) -> list[dict[str, Any]]:
    """Changes to the bundle's attestations, matched by id."""
    return _map_changes(
        {entry["id"]: entry for entry in baseline.get("attestations", [])},
        {entry["id"]: entry for entry in current.get("attestations", [])},
        "ATTESTATION",
        ATTESTATION_FIELD_ORDER,
        ignored_fields={"id"},
    )


def _scope_changes(
    scope: dict[str, Any],
    baseline: dict[str, Any],
    current: dict[str, Any],
    added: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """One v2 scope's attribute and source changes, each tagged with the
    scope's `agent_key` (null for the shared sandbox scope)."""
    item_fields = (added or {}).get("item_fields") or {}
    changes = _map_changes(
        *_window_attributes(
            _comparison_attributes(_without_item_fields(baseline["attributes"], item_fields)),
            _comparison_attributes(_without_item_fields(current["attributes"], item_fields)),
        ),
        "ATTRIBUTE",
        ATTRIBUTE_FIELD_ORDER,
    )
    changes.extend(
        _map_changes(
            baseline["inputs_attempted"],
            current["inputs_attempted"],
            "SOURCE",
            SOURCE_FIELD_ORDER,
            ignored_fields=SOURCE_IGNORED_FIELDS,
        )
    )
    return [{**scope, **change} for change in changes]


def _bundle_changes_v2(
    baseline: dict[str, Any],
    current: dict[str, Any],
    added: dict[str, Any] | None = None,
) -> list[dict[str, Any]]:
    """Compare two evidence-bundle v2 collections scope by scope (DR-109).

    The shared sandbox scope comes first, then every agent in `agent_key`
    order, then the collection's attestations -- the same per-scope order v1
    uses for its one scope. An agent present on only one side is one
    AGENT_ADDED/AGENT_REMOVED change, not a removal of each of its
    attributes; an agent whose `discovery_status` moved (an `available`
    agent RailMon can no longer find is `not_found`) is AGENT_CHANGED,
    followed by whatever its attributes and sources did as a result.
    """
    changes = _scope_changes({"agent_key": None}, baseline["sandbox"], current["sandbox"], added)
    baseline_agents = {agent["agent_key"]: agent for agent in baseline["agents"]}
    current_agents = {agent["agent_key"]: agent for agent in current["agents"]}
    for key in sorted(baseline_agents.keys() - current_agents.keys()):
        changes.append({"agent_key": key, "type": "AGENT_REMOVED", "name": key, "fields": []})
    for key in sorted(current_agents.keys() - baseline_agents.keys()):
        changes.append({"agent_key": key, "type": "AGENT_ADDED", "name": key, "fields": []})
    for key in sorted(baseline_agents.keys() & current_agents.keys()):
        before, after = baseline_agents[key], current_agents[key]
        fields = [field for field in AGENT_FIELD_ORDER if before[field] != after[field]]
        if fields:
            changes.append(
                {"agent_key": key, "type": "AGENT_CHANGED", "name": key, "fields": fields}
            )
        changes.extend(_scope_changes({"agent_key": key}, before, after, added))
    changes.extend(
        {"agent_key": None, **change} for change in _attestation_changes(baseline, current)
    )
    return changes


# The lists RailMon's composer windows in v2 (`compose_evidence_bundle_v2.
# WINDOW_LISTS`, which says consumers hard-code it; Rail Center's
# `alignment._WINDOW_LISTS` is the same table). A v1 bundle carries the same
# lists from the same collector but its schema has no `window` member, so a
# v1 comparison reads them by this table: otherwise a re-scan of an unchanged
# agent that saw fewer hosts, or the same hosts a different number of times,
# would be drift (DR-217, found by RC-411).
V1_WINDOW_LISTS: dict[str, dict[str, list[str]]] = {
    "tool_names": {},
    "observed_destinations": {"ignore": ["count", "error_count"]},
    "undeclared_destinations": {},
    "observed_listeners": {},
    "observed_ingress_peers": {},
    "observed_file_access": {"union": ["exec", "read", "write"]},
}
# RailMon's `WINDOW_IGNORE_WHEN_PRESENT` beside it (DR-337): item keys its
# composer adds to a window's `ignore` only when an item carries them. A
# written file's `served_fields` and `content_read` (RAIL_FILE_CONTENT on)
# say what a read of the file found, not which file it is, so they are
# never window drift; the guardrail's `saved_files` rule reads them. A v1
# comparison ignores them always, which for an item without them is the
# same comparison as before.
V1_WINDOW_IGNORE_WHEN_PRESENT: dict[str, list[str]] = {
    "observed_file_access": ["content_read", "served_fields"],
}
_V1_IMPLIED_WINDOWS: dict[str, dict[str, list[str]]] = {
    name: {
        **window,
        **({"ignore": sorted({*window.get("ignore", ()), *V1_WINDOW_IGNORE_WHEN_PRESENT[name]})}
           if name in V1_WINDOW_IGNORE_WHEN_PRESENT else {}),
    }
    for name, window in V1_WINDOW_LISTS.items()
}


def _spelled_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    """Each attribute with its value in its one spelling and its lists in
    one order (DR-242): `root` and `0` are one user, and the same mounts
    listed in another order are the same mounts.

    Each attribute as `asp_normalize.normalized_attribute` makes it, the
    function Rail Center normalizes with (DR-225): only an ANSWERED or
    PARTIAL value is respelled, every value is sorted, and a window's keys
    are sorted. A copy: the bundle keeps the spelling it was sent in, which
    is the evidence drift-explained shows.
    """
    return {
        name: normalized_attribute(name, attribute)
        if isinstance(attribute, dict) and "value" in attribute
        else attribute
        for name, attribute in attributes.items()
    }


def _comparison_attributes(attributes: dict[str, Any]) -> dict[str, Any]:
    # A copy-specific value is never drift; its evidence qualifiers still are
    # (DR-118), so a probe that stops answering is reported.
    projected = _spelled_attributes(attributes)
    for name in ("container_identity", *sorted(DYNAMIC_ATTRIBUTES)):
        attribute = projected.get(name)
        if isinstance(attribute, dict):
            projected[name] = {key: value for key, value in attribute.items() if key != "value"}
    return projected


def _window_attributes(
    baseline: dict[str, Any],
    current: dict[str, Any],
    *,
    implied: dict[str, dict[str, list[str]]] | None = None,
) -> tuple[dict[str, Any], dict[str, Any]]:
    """Project attributes that hold a collector's window (DR-169) for comparison.

    Such a list holds only what the collector's window saw, so its value is
    drift only when the current window saw something the baseline did not:
    a new item, or a `union` key newly true. A quieter window is not. One
    declaration covers both sides, the current reading's if it has one, so
    items are keyed the same way; the member itself is never drift. A v2
    reading without a `window` on either side is compared exactly; v1 cannot
    declare one, so its window lists come from `implied` (DR-217).
    """
    baseline, current = dict(baseline), dict(current)
    for name in baseline.keys() & current.keys():
        before, after = baseline[name], current[name]
        window = after.get("window", before.get("window", (implied or {}).get(name)))
        if window is None:
            continue
        before = {key: value for key, value in before.items() if key != "window"}
        after = {key: value for key, value in after.items() if key != "window"}
        before_value, after_value = before.get("value"), after.get("value")
        if name == FILE_ACCESS_ATTRIBUTE:
            before_value, after_value = _comparable_file_access(before, after_value)
        if not _window_value_drift(before_value, after_value, window):
            before.pop("value", None)
            after.pop("value", None)
        baseline[name], current[name] = before, after
    return baseline, current


# DR-229 (railmon#97): a file named with a fresh uuid each time, such as
# OpenClaw's `sessions.json.1.<uuid>.tmp` written on every turn, outside the
# temp directories RailMon folds. Within one windowed file-access comparison
# each uuid in a file's name reads as `*`, so the same file written again
# under a new uuid is not newly written. The rest of the name, and the
# directory but for a mkdtemp suffix (below), still count. The price, as for RailMon's temp names: a new file named
# like one already in the baseline but for its uuid is aligned. A run of
# uuids is one `*`: two `*` side by side would be a `**`, which as a
# guardrail glob crosses directories.
_UUIDS = re.compile(r"(?:[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{4}-[0-9a-fA-F]{12})+")
# Two more names minted afresh by a real agent's every run (OpenClaw's CLI,
# one process per turn), outside the temp names RailMon folds:
# - SQLite's temp files, `etilqs_` and a random number in hex (up to 16
#   digits, as leading zeros are dropped; older SQLite wrote 15 letters and
#   digits), which RailMon's temp patterns (6 to 12) don't all take, in
#   /var/tmp or anywhere;
# - a directory made by mkdtemp (Node's fs.mkdtemp, mkdtemp(3)): its prefix,
#   then 6 random letters and digits, as `openclaw-sqlite-readonly-v2-jRu2h7`
#   under ~/.cache. The prefix must end in `-`, `_` or `.` and hold at least
#   three letters or digits, and the random part a digit or a capital, as
#   RailMon's own mkstemp pattern asks, so `/srv/build-output` is not one.
#   Only below a temp or cache directory (_MKDTEMP_ROOTS, or one named
#   `.cache`), where most such names are made: elsewhere `client-Acme01` or
#   `logs-202610` is a name someone chose. A chosen name of that shape
#   below them (`~/.cache/pip-Wheel1`) folds too. So does mktemp(1)'s
#   default, `tmp.` and 10 random letters and digits (DR-340: OpenShell's
#   supervisor puts its cert.pem and key.pem in a new one under /tmp on
#   every sandbox start), with the same scope and the same digit-or-capital
#   rule.
# All fold to `*` like a uuid, at the same price.
# DR-299 (datrail-project run 43530782675): a calendar date in a file name,
# as in OpenClaw's daily log `/tmp/openclaw/openclaw-2026-11-14.log`. At
# midnight the agent writes a new name, so an unchanged agent read as
# newly writing a file. An ISO date (`YYYY-MM-DD`, not inside a longer run
# of digits) in the file name folds to `*` like a uuid, at the same price:
# a new file named like one in the baseline but for its date is aligned. A
# date in a directory name still counts.
_DATES = re.compile(r"(?<![0-9])(?:19|20)[0-9]{2}-(?:0[1-9]|1[0-2])-(?:0[1-9]|[12][0-9]|3[01])(?![0-9])")
# DR-304 (datrail-project run 43633933388, OpenClaw on Node 26): a file
# opened with O_TMPFILE has no name; the kernel shows it as its directory,
# `#` and the inode number, then ` (deleted)`, as `/var/tmp/#8083505
# (deleted)`. Each run gets new inodes, so an unchanged agent read as
# newly writing files. The number folds to `*` like a uuid, at the same
# price; the directory still counts. Only a whole file name of that shape:
# a named file deleted after opening (`notes.txt (deleted)`) keeps its name.
_TMPFILE = re.compile(r"(?<=^#)[0-9]+(?= \(deleted\)\Z)")
_SQLITE_TEMP = re.compile(r"(?<=^etilqs_)[A-Za-z0-9]{1,16}\Z")
_MKDTEMP = re.compile(r"(?P<prefix>[^/]*[._-])(?P<random>[A-Za-z0-9]{6})")
_MKTEMP_DEFAULT = re.compile(r"(?P<prefix>tmp\.)(?P<random>[A-Za-z0-9]{10})")
_MKDTEMP_RANDOM = re.compile(r"[A-Z0-9]")
_MKDTEMP_ROOTS = ("/tmp/", "/var/tmp/", "/dev/shm/")
# RailMon's note on a file list whose cap left reads out, whatever its
# reason (railmon `app/scan/evidence_bundle.py`, unchanged through rule pack 13).
# A reworded note only turns the rule off, which reports drift, not less.
_READS_LEFT_OUT = "more distinct files than the cap (reads are left out first)"
_FILES_MAY_BE_MISSING = ": files may be missing from this list"


def only_reads_left_out(attribute: Any) -> bool:
    """Whether `observed_file_access` is `PARTIAL` only because RailMon's cap
    left reads out (DR-230): reason `SIZE_CAP_EXCEEDED`, and the note's one
    gap is the read cap. RailMon keeps every write and exec ahead of reads,
    and names any other gap in that note (a write or exec past the cap, a
    path it could not name, a probe restart, stale or lost events), so such
    a list still lists every file written. Anything else is False."""
    if not isinstance(attribute, dict) or attribute.get("status") != "PARTIAL":
        return False
    note = attribute.get("note")
    return (
        attribute.get("reason") == "SIZE_CAP_EXCEEDED"
        and isinstance(note, str)
        and _FILES_MAY_BE_MISSING in note
        and note.partition(_FILES_MAY_BE_MISSING)[0] == _READS_LEFT_OUT
    )


def _mkdtemp_template(part: str, families: frozenset[str] = frozenset()) -> str:
    default = _MKTEMP_DEFAULT.fullmatch(part)
    if default is not None and _MKDTEMP_RANDOM.search(default["random"]):
        return default["prefix"] + "*"
    match = _MKDTEMP.fullmatch(part)
    if match is None or sum(character.isalnum() for character in match["prefix"]) < 3:
        return part
    if not _MKDTEMP_RANDOM.search(match["random"]) and match["prefix"] not in families:
        return part
    return match["prefix"] + "*"


def _mkdtemp_parts(path: str) -> list[str]:
    """The directories of `path` a mkdtemp name may be: those below a temp
    or cache directory. Not the file name."""
    directory, slash, _ = path.rpartition("/")
    if not slash:
        return []
    parts = directory.split("/")
    in_temp = path.startswith(_MKDTEMP_ROOTS)
    return [part for index, part in enumerate(parts) if in_temp or ".cache" in parts[:index]]


def mkdtemp_families(paths: Iterable[str]) -> frozenset[str]:
    """The mkdtemp prefixes these paths show as such: a directory where
    `_mkdtemp_template` folds one, its random part holding a digit or a
    capital (DR-267). Six random letters and digits are all lower case one
    time in about 180 (OpenClaw's CLI's `openclaw-sqlite-readonly-v2-gbxhrn`,
    several a turn), so one of a known family folds even then; a lone name
    of that shape (`pip-wheels`) still doesn't."""
    families: set[str] = set()
    for path in paths:
        if "*" in path:
            continue
        for part in _mkdtemp_parts(path):
            match = _MKDTEMP.fullmatch(part)
            if (match and _MKDTEMP_RANDOM.search(match["random"])
                    and sum(character.isalnum() for character in match["prefix"]) >= 3):
                families.add(match["prefix"])
    return frozenset(families)


def generated_name_template(path: str, families: frozenset[str] = frozenset()) -> str | None:
    """`path` with the parts a run mints afresh made `*`: each run of uuids,
    each ISO date, a SQLite temp file's random part and an O_TMPFILE's inode
    number in its file name, and a mkdtemp
    directory's random suffix in its directories below a temp or cache
    directory (all lower case too, for a prefix in `families`,
    `mkdtemp_families`). None when there is none,
    or the path already has a `*` (RailMon's own templates), which as a
    guardrail glob would match more than it says."""
    if "*" in path:
        return None
    directory, slash, name = path.rpartition("/")
    templated = _TMPFILE.sub("*", _SQLITE_TEMP.sub("*", _UUIDS.sub("*", name)))
    # A date next to a uuid is still one `*`, never a `**` (above).
    templated = re.sub(r"\*{2,}", "*", _DATES.sub("*", templated))
    if slash:
        parts = directory.split("/")
        in_temp = path.startswith(_MKDTEMP_ROOTS)
        directory = "/".join(
            _mkdtemp_template(part, families) if in_temp or ".cache" in parts[:index] else part
            for index, part in enumerate(parts))
    folded = directory + slash + templated
    return folded if folded != path else None


def _comparable_file_access(
    baseline: dict[str, Any], current_value: Any
) -> tuple[Any, Any]:
    """Both `observed_file_access` values as a windowed comparison reads them.

    Each name a run mints afresh is folded (`generated_name_template`). And when the
    baseline's list left reads out at RailMon's cap, a current read-only
    entry it doesn't list is dropped if it sorts after the baseline's last
    listed read-only entry: RailMon keeps every write and exec, then reads by
    (path, layer), so whether its window saw it is unknown, and an unknown
    is not drift. One that sorts before that entry would have been listed,
    so it is still newly seen. Entries are taken as RailMon sent
    them, before folding, since that is the order its cap used.
    """
    before = baseline.get("value")
    if not isinstance(before, list) or not isinstance(current_value, list):
        return before, current_value

    def read_only(entry: dict[str, Any]) -> bool:
        return entry.get("write") is not True and entry.get("exec") is not True

    def key(entry: dict[str, Any]) -> tuple[str, bool]:
        return (entry["path"], entry.get("layer") is True)

    entries = [entry for entry in before if isinstance(entry, dict) and isinstance(entry.get("path"), str)]
    if (
        baseline.get("status") == "PARTIAL"
        and _READS_LEFT_OUT in str(baseline.get("note") or "")
    ):
        listed = {key(entry) for entry in entries}
        last_read = max((key(entry) for entry in entries if read_only(entry)), default=None)
        current_value = [
            entry for entry in current_value
            if not (
                isinstance(entry, dict)
                and isinstance(entry.get("path"), str)
                and read_only(entry)
                and key(entry) not in listed
                and (last_read is None or key(entry) > last_read)
            )
        ]

    # The mkdtemp families either list shows (DR-267), so an all-lower-case
    # name of one folds on both sides alike.
    families = mkdtemp_families(
        entry["path"] for entry in (*before, *current_value)
        if isinstance(entry, dict) and isinstance(entry.get("path"), str))

    def folded(value: list[Any]) -> list[Any]:
        return [
            {**entry, "path": generated_name_template(entry["path"], families) or entry["path"]}
            if isinstance(entry, dict) and isinstance(entry.get("path"), str) else entry
            for entry in value
        ]

    return folded(before), folded(current_value)


def _window_value_drift(before: Any, after: Any, window: dict[str, Any]) -> bool:
    # A window that saw nothing is ABSENT with a null value: an empty list.
    before = [] if before is None else before
    after = [] if after is None else after
    if not isinstance(before, list) or not isinstance(after, list):
        return canonical(before) != canonical(after)
    ignore = set(window.get("ignore", ()))
    union = set(window.get("union", ()))

    def seen(items: list[Any]) -> dict[str, set[str]]:
        # Item identity without its counts and union flags -> flags seen true.
        found: dict[str, set[str]] = {}
        for item in items:
            flags: set[str] = set()
            if isinstance(item, dict):
                flags = {key for key in union if item.get(key) is True}
                item = {key: value for key, value in item.items() if key not in ignore | union}
            found.setdefault(json.dumps(item, sort_keys=True), set()).update(flags)
        return found

    previous = seen(before)
    return any(
        key not in previous or not flags <= previous[key]
        for key, flags in seen(after).items()
    )


def _without(entry: Any, fields: set[str] | frozenset[str]) -> Any:
    if not fields or not isinstance(entry, dict):
        return entry
    return {key: value for key, value in entry.items() if key not in fields}


# DR-359: whose a drift is. A change is `visibility` when it is only in what
# RailMon could see: how far a source reached, an attribute RailMon could not
# read on either side (BLIND or FAILED), or one whose value is the same and
# only how it was read (status, reason, tier, method, note) moved. A drift a
# scan-only baseline (datrail-project's scan-only.yml) or an unreachable
# source causes is then not read as the agent doing something new. Everything
# else is `agent`, including an attribute added or removed, an agent's
# discovery and an attestation: when in doubt the change stays the agent's,
# so a real one is never played down.
DRIFT_CAUSES = ("agent", "visibility")
UNSEEN_STATUSES = frozenset({"BLIND", "FAILED"})
# How RailMon read a value, not the value: `authored_by` and
# `attestation_ref` say who set it and what vouches for it, so a change there
# stays the agent's.
QUALIFIER_FIELDS = frozenset({"status", "reason", "tier", "method", "note"})


def drift_cause(change: dict[str, Any], before: Any, after: Any) -> str:
    """Return `visibility` or `agent` for one change, given both sides' records."""
    kind, _, verb = change["type"].partition("_")
    if kind == "SOURCE" and verb == "CHANGED":
        return "visibility"
    if kind != "ATTRIBUTE" or verb != "CHANGED":
        return "agent"
    if not isinstance(before, dict) or not isinstance(after, dict):
        return "agent"
    if before.get("status") in UNSEEN_STATUSES or after.get("status") in UNSEEN_STATUSES:
        return "visibility"
    fields = change.get("fields", [])
    if fields and set(fields) <= QUALIFIER_FIELDS:
        return "visibility"
    return "agent"


def _map_changes(
    baseline: dict[str, Any],
    current: dict[str, Any],
    prefix: str,
    field_order: tuple[str, ...],
    *,
    ignored_fields: set[str] | frozenset[str] | None = None,
) -> list[dict[str, Any]]:
    changes: list[dict[str, Any]] = []
    ignored_fields = ignored_fields or set()
    baseline_names = set(baseline)
    current_names = set(current)
    for name in sorted(baseline_names - current_names):
        changes.append({"type": f"{prefix}_REMOVED", "name": name, "fields": []})
    for name in sorted(current_names - baseline_names):
        changes.append({"type": f"{prefix}_ADDED", "name": name, "fields": []})
    for name in sorted(baseline_names & current_names):
        before = baseline[name]
        after = current[name]
        # By canonical JSON, not `==`, which reads `1` and `true` as one value,
        # and without the ignored fields, so a difference in them alone is no
        # change.
        if canonical(_without(before, ignored_fields)) == canonical(
            _without(after, ignored_fields)
        ):
            continue
        fields = [
            field
            for field in field_order
            if field not in ignored_fields
            and canonical(before.get(field)) != canonical(after.get(field))
        ]
        changes.append({"type": f"{prefix}_CHANGED", "name": name, "fields": fields})
    return changes


def identity_problems(identity: Any) -> list[str]:
    if not isinstance(identity, dict) or set(identity) != {"kind", "value"}:
        return ["agent_identity: must contain only kind and value"]
    kind = identity.get("kind")
    if kind not in IDENTITY_KINDS:
        return ["agent_identity.kind: unsupported"]
    value = identity.get("value")
    if kind == "local_agent_keys":
        if (
            not isinstance(value, list)
            or not value
            or any(not isinstance(key, str) or not _V2_AGENT_KEY.fullmatch(key) for key in value)
            or value != sorted(set(value))
        ):
            return ["agent_identity.value: invalid local agent_key list"]
        return []
    if kind == "local_agent_key":
        if (
            not isinstance(value, str)
            or not value
            or value != value.strip()
            or len(value) > MAX_AGENT_KEY_CHARS
        ):
            return ["agent_identity.value: invalid local agent_key"]
        return []
    required = (
        {"deployment", "namespace"}
        if kind == "deployment_environment"
        else {"host_id", "project", "service"}
    )
    if not isinstance(value, dict) or set(value) != required:
        return ["agent_identity.value: fields do not match identity kind"]
    if any(not isinstance(item, str) or not item for item in value.values()):
        return ["agent_identity.value: every identity field must be non-empty"]
    return []


def _non_empty_string(value: Any, where: str, problems: list[str]) -> None:
    if not isinstance(value, str) or not value:
        problems.append(f"{where}: must be a string of at least 1 characters")


def _date_time(value: Any, where: str, problems: list[str]) -> None:
    if not isinstance(value, str):
        problems.append(f"{where}: must be an RFC 3339 date-time")
        return
    try:
        parsed = datetime.fromisoformat(value.replace("Z", "+00:00"))
    except ValueError:
        problems.append(f"{where}: must be an RFC 3339 date-time")
        return
    if parsed.tzinfo is None or parsed.utcoffset() != timedelta(0):
        problems.append(f"{where}: date-time must be UTC")


def _positive_integer(value: Any) -> bool:
    return type(value) is int and value >= 1
