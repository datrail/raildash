"""What datRail couldn't see for one ASP.

Every attribute of an evidence bundle says how well RailMon answered it.
This lists, in one place, the attributes it answered only in part or not at
all, every agent it couldn't find, and beside them what RailMon doesn't
capture. It reads a parsed bundle and changes nothing.
"""

from __future__ import annotations

from typing import Any

from .asp import BUNDLE_VERSION_V2

# ANSWERED, ABSENT (looked, found none) and TEMPLATED (a template, not a
# value) are answers; these three are where RailMon couldn't see.
GAP_STATUSES = frozenset({"BLIND", "FAILED", "PARTIAL"})

# What RailMon doesn't capture today, for any agent. Remove an entry when a
# RailMon rule pack starts capturing it (DR-348 for deletes).
NOT_COLLECTED = (
    "DNS lookups the agent makes",
    "Files the agent deletes or renames",
    "The HTTP status of a call whose reply the agent never reads",
)

# A v2 manifest agent RailMon didn't find (`discovery_status`) gets no
# attributes at all (`"attributes": {}`), so it is a gap of its own.
DISCOVERY_TEXT = {
    "not_found": "RailMon couldn't find this agent, so none of its attributes were collected",
    "ambiguous": (
        "RailMon couldn't tell which process is this agent, so none of its attributes were collected"
    ),
}

# The evidence bundle's reason codes (the vendored schemas' `reason` enum),
# in words. A code not here is shown as it is.
REASON_TEXT = {
    "NO_SOURCE_ACCESS": "RailMon had no access to the source that holds it",
    "NOT_FIRST_PARTY": "the source isn't the agent's own",
    "SOURCE_OK_NOT_PRESENT": "RailMon read the source, and it doesn't say",
    "UNKNOWN_HARNESS": "RailMon doesn't know this agent's harness, so it couldn't read the field",
    "NOT_COLLECTED_BY_PACK": "this rule pack doesn't collect it",
    "PRIVATE_STORE": "it is kept in a private store RailMon can't read",
    "CODE_CONSTRUCTED": "the agent builds it in code at run time, so no file states it",
    "GATEWAY_MANAGED": (
        "the agent's own config doesn't state it; something outside the agent, "
        "such as a gateway, may manage it"
    ),
    "ORCHESTRATOR_MANAGED": "the orchestrator manages it, outside the agent",
    "PROVIDER_HOSTED": "the provider hosts it, outside the agent",
    "TEMPLATE_UNRESOLVED": "it is a template RailMon couldn't resolve",
    "PARSE_FAILED": "RailMon couldn't parse what it read",
    "SIZE_CAP_EXCEEDED": "RailMon's size cap was reached or events were lost",
    "MULTI_AGENT_SCOPE_UNRESOLVED": (
        "the sandbox runs several agents, and RailMon couldn't tell which one it belongs to"
    ),
}


def reason_text(reason: str | None) -> str | None:
    return None if reason is None else REASON_TEXT.get(reason, reason)


def _scope_gaps(
    attributes: dict[str, Any], scope: str | None, agent_key: str | None
) -> list[dict[str, Any]]:
    return [
        {
            "attribute": name,
            "scope": scope,
            "agent_key": agent_key,
            "discovery_status": None,
            "status": attribute["status"],
            "reason": attribute.get("reason"),
            "reason_text": reason_text(attribute.get("reason")),
            "tier": attribute["tier"],
            "note": attribute.get("note"),
        }
        for name, attribute in sorted(attributes.items())
        if attribute["status"] in GAP_STATUSES
    ]


def visibility_gaps(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Every BLIND, FAILED or PARTIAL attribute of a parsed bundle, and
    every v2 agent RailMon couldn't find.

    A v1 bundle has one scope, so its gaps carry `scope: null`. A v2 bundle's
    shared sandbox attributes come first (`scope: "sandbox"`), then each
    agent's in `agent_key` order (`scope: "agent"`), the order drift uses.
    An agent whose `discovery_status` isn't `available` is one entry with
    `attribute: null` and that status, ahead of any attributes it carries.
    """
    if bundle.get("bundle_version") != BUNDLE_VERSION_V2:
        return _scope_gaps(bundle["attributes"], None, None)
    gaps = _scope_gaps(bundle["sandbox"]["attributes"], "sandbox", None)
    for agent in bundle["agents"]:  # validation keeps them in agent_key order
        status = agent["discovery_status"]
        if status != "available":
            gaps.append({
                "attribute": None,
                "scope": "agent",
                "agent_key": agent["agent_key"],
                "discovery_status": status,
                "status": None,
                "reason": None,
                "reason_text": DISCOVERY_TEXT.get(status, status),
                "tier": None,
                "note": None,
            })
        gaps.extend(_scope_gaps(agent["attributes"], "agent", agent["agent_key"]))
    return gaps


def visibility(bundle: dict[str, Any]) -> dict[str, Any]:
    """The `GET /api/asps/{asp_id}/visibility` answer for a parsed bundle."""
    return {"gaps": visibility_gaps(bundle), "not_collected": list(NOT_COLLECTED)}
