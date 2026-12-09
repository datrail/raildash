"""What datRail couldn't see for one ASP.

Every attribute of an evidence bundle says how well RailMon answered it.
This lists, in one place, the attributes it answered only in part or not at
all, and beside them what RailMon's rule pack never collects. It reads a
parsed bundle and changes nothing.
"""

from __future__ import annotations

from typing import Any

from .asp import BUNDLE_VERSION_V2

# ANSWERED, ABSENT (looked, found none) and TEMPLATED (a template, not a
# value) are answers; these three are where RailMon couldn't see.
GAP_STATUSES = frozenset({"BLIND", "FAILED", "PARTIAL"})

# What RailMon's current rule pack never collects, for any agent. Remove an
# entry when a RailMon rule pack starts collecting it (DR-348 for deletes).
NOT_COLLECTED = (
    "DNS lookups the agent makes",
    "Files the agent deletes or renames",
    "The status of a call whose reply body the agent never reads",
)


def _scope_gaps(
    attributes: dict[str, Any], scope: str | None, agent_key: str | None
) -> list[dict[str, Any]]:
    return [
        {
            "attribute": name,
            "scope": scope,
            "agent_key": agent_key,
            "status": attribute["status"],
            "reason": attribute.get("reason"),
            "tier": attribute["tier"],
            "note": attribute.get("note"),
        }
        for name, attribute in sorted(attributes.items())
        if attribute["status"] in GAP_STATUSES
    ]


def visibility_gaps(bundle: dict[str, Any]) -> list[dict[str, Any]]:
    """Every BLIND, FAILED or PARTIAL attribute of a parsed bundle.

    A v1 bundle has one scope, so its gaps carry `scope: null`. A v2 bundle's
    shared sandbox attributes come first (`scope: "sandbox"`), then each
    agent's in `agent_key` order (`scope: "agent"`), the order drift uses.
    """
    if bundle.get("bundle_version") != BUNDLE_VERSION_V2:
        return _scope_gaps(bundle["attributes"], None, None)
    gaps = _scope_gaps(bundle["sandbox"]["attributes"], "sandbox", None)
    for agent in bundle["agents"]:  # validation keeps them in agent_key order
        gaps.extend(_scope_gaps(agent["attributes"], "agent", agent["agent_key"]))
    return gaps


def visibility(bundle: dict[str, Any]) -> dict[str, Any]:
    """The `GET /api/asps/{asp_id}/visibility` answer for a parsed bundle."""
    return {"gaps": visibility_gaps(bundle), "not_collected": list(NOT_COLLECTED)}
