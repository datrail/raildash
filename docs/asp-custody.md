# ASP custody and drift

RailDash retains validated RailMon evidence bundles as immutable ASPs and can
lock any stored ASP as an alignment version. Every workflow except locking
without activating works from either the CLI or the live dashboard, and
neither needs the server stopped: the CLI is an optional thin wrapper over
the same underlying calls and can run against the database while `raildash
serve` is using it. The dashboard's lock buttons lock and activate in one
step (`asp baseline`); locking without activating (`asp lock`) is a CLI and
HTTP operation:

```bash
raildash asp load evidence-bundle.json
raildash asp list
raildash asp baseline asp-... --version v1.0   # lock if needed, then activate
raildash asp lock asp-... --version v1.0
raildash asp switch aspver-...
```

The dashboard lists every received ASP newest first, marked as the current
baseline, locked, or a candidate. Any of them can be made the baseline from
that list, and each can be downloaded exactly as it was received. Making an
ASP the baseline, or accepting a drifted one, is idempotent: an ASP is locked
at most once, so repeating the action reuses its alignment version.
Each agent's card also says **What datRail couldn't see**: every attribute
RailMon answered only in part or not at all (PARTIAL, BLIND, FAILED), with its
scope, reason and note, and every agent RailMon couldn't find, then what
RailMon doesn't capture (`GET /api/asps/{asp_id}/visibility`, token-gated).

An ASP from a newer rule pack is compared with the baseline when RailMon
declares the baseline's pack comparable: the bundle's
`rule_pack_compatible_from` is at or below the baseline's pack and the bundle
versions match. RailMon raises that number only for a pack that changes
something an older pack wrote; from it on, a name keeps its meaning and every
bundle carries every attribute and source its pack knows. So RailDash compares
what both bundles carry. An attribute or source the baseline doesn't carry in
any scope is listed as the pack's (`pack_changed`), not as drift. An item field
that no baseline item of the same attribute carries is left out of the newer
side's items. Everything else is compared as within one pack. The card says
so ("Compared across rule packs 24 → 25; the pack added 1 attribute.") and
still offers locking the ASP as the next version. The Data Guardrail judges
the ASP against its own rules either way.

Any other rule pack or bundle version than the baseline's is not compared
(`CONTRACT_MISMATCH`): a bundle that declares no compatibility or a malformed
one, a pack whose oldest comparable pack is newer than the baseline's, and an
older pack than the baseline's. Its card says which changed (for example
"RailMon's rule pack upgraded from 22 to 23") and offers locking it as the
next version.

The same goes for an ASP that passed another sanitization policy than the
baseline's. RailMon states the policy in each bundle (`sanitization`), and
turning `RAIL_SANITIZE` off or on, or changing the classes in a policy file of
your own, writes the same login name or home path another way. Compared, each
would read as the agent's change.

## Dynamic attributes

The value of an attribute RailMon publishes as *dynamic*
(`raildash/schemas/attribute-groups.json`, vendored from RailMon) never takes
part in drift. Today that is `agent_instance`, where this copy runs: the
agent container's hostname, id and host pid, and the scan's own fqdn, pid and
working directory. A restart, move or recreate changes them. Everything but
its value still counts, as for `container_identity`, so a probe that stops
answering is drift. The ASP keeps the value; "Inspect evidence" shows it.

## Identity, export and retention

For a bundle without a complete deployment or host-scoped Compose identity,
pass `--agent-key NAME` to `asp load` (HTTP: `?agent_key=NAME` or an
`X-RailDash-Agent-Key` header, see [HTTP: evidence-bundle ingest](#http-evidence-bundle-ingest)). A deployment identity wins over
the key, except in a multi-agent sandbox (see [Multi-agent collections](#multi-agent-collections-evidence-bundle-v2)). Replaying identical bytes is
idempotent; reusing a bundle ID with different bytes is rejected. `asp export`
preserves the exact received bytes, and `asp drift-export` writes full
baseline/current evidence. Both refuse public output directories and create
owner-only files. Use `asp prune --keep-count 100 --max-age-days 30` to apply
retention bounds; the same bounds run automatically after each load. Set
`RAILDASH_ASP_RETENTION_COUNT`/`RAILDASH_ASP_RETENTION_DAYS`, or persist a
change with `raildash asp retention-set --keep-count N --max-age-days N` (or
the dashboard's retention settings panel) so it survives a restart without
re-exporting an env var. Locked versions and their ASPs are never pruned,
and neither is the first ASP of an agent still learning (`RAILDASH_LEARNING_HOURS`,
default 24; `0` turns learning off and releases those ASPs to these bounds).

## Files: asked and kernel-observed

A capture's profile lists the files its tool calls *asked* to read or write
(**Files · asked**, from the captured conversation). Beside it,
**Files · kernel-observed** lists what RailMon's file probe (`railmon files`) saw the sandbox
actually open: the `observed_file_access` attribute (path, read, write, exec,
layer) of the latest ASP received for each sandbox the capture names, or, for
a capture that names no sandbox (a single-agent RailMon), the latest ASP of
every sandbox, said as such. The two are never merged: one is what the model
requested, the other what the kernel observed. The list comes from
`GET /api/profile/kernel-file-access?session_id=...` (token-gated, since the
paths are evidence values).

`observed_file_access` takes part in drift like any attribute. When it
changes, the drift view lists the paths by what changed (newly written, run,
read or opened; no longer written, run, read or opened) instead of two raw
lists. A window list (see [Multi-agent collections](#multi-agent-collections-evidence-bundle-v2)) lists only what is
newly seen, since a quieter window is not something stopped.

Two things about the file list are not drift either. A name a run mints
afresh compares as `*`:
- a uuid in a file's name (an agent that writes `sessions.json.1.<uuid>.tmp`
  every turn writes the same file each time);
- the random part of a SQLite temp file's name (`etilqs_*`: up to 16
  letters or digits, a random number in hex or older SQLite's letters);
- the 6 random characters a mkdtemp directory ends in
  (`openclaw-sqlite-readonly-v2-*`), below `/tmp`, `/var/tmp`, `/dev/shm`
  or a `.cache` directory only, after at least three letters or digits and
  a `-`, `_` or `.`, with a digit or a capital among the six. A directory
  someone named that way there folds too;
- the 10 random characters of mktemp's default folder (`tmp.*`, as
  OpenShell's supervisor makes for its certificate on every sandbox start),
  in the same places and with the same digit-or-capital rule.

The rest of the path and the access still count, and a new file named like
a baseline one but for that part is aligned. And RailMon caps the list at 512 entries,
keeping every write and run, then reads by path. When the baseline's list
says reads were left out, a read that sorts after its last listed read
could not have been listed, so whether the baseline saw it is unknown and
it isn't drift. A new read past that point is not reported; a read that
sorts before it, and any new write or run, still is.

## HTTP: evidence-bundle ingest

`POST /v1/evidence-bundles` takes a bundle's raw bytes and answers 202 with
a `duplicate` flag, deduplicating by content digest rather than a
client-asserted id. These are the same bytes Rail Center takes on
`POST /v1/agents/register`. A scanner (RailMon's, or any script) can deliver
a bundle without the CLI:

```python
import requests

requests.post(
    "http://127.0.0.1:8000/v1/evidence-bundles",
    params={"agent_key": "optional-explicit-identity"},
    data=raw_bundle_bytes,          # exact bytes, not reserialized, not multipart
    headers={"X-RailDash-Token": token},  # see docs/local-write-safety.md
).raise_for_status()
```

Bounded to `RAILDASH_MAX_EVIDENCE_BUNDLE_BYTES` (default 1,048,576 bytes,
mirroring Rail Center's `MAX_EVIDENCE_BUNDLE_BYTES`). Responses: `202
{"accepted": true, "asp_id": "asp-...", "duplicate": bool}` on accept; `409`
if an id/identity already names different stored bytes; `422` for a
malformed or unresolvable bundle, or `422` with `"code":
"MULTI_AGENT_KEY_REQUIRED"` for an unkeyed v1 bundle sent to a multi-agent
sandbox (see [Multi-agent collections](#multi-agent-collections-evidence-bundle-v2)).

## HTTP: the rest of custody

`GET /api/asps`, `/api/asps/history`, `/api/alignments`, per-ASP
`state`/`drift`, and `GET /api/settings/asp-retention` are unauthenticated,
redacted metadata (counts, change names and field names, never evidence
values or digests). Everything that mutates
custody state, plus the six reads that carry exact evidence
(`GET /api/asps/{asp_id}/bundle`, `GET /api/asps/{asp_id}/raw`,
`GET /api/asps/{asp_id}/visibility`, `GET /api/asps/{asp_id}/drift/explained`,
which is the per-attribute old/new/tier detail the dashboard shows under a
drifted ASP's change list, and `GET /api/profile/kernel-file-access`, described under
[Files: asked and kernel-observed](#files-asked-and-kernel-observed), and a guardrail's detail, described
in [data-guardrail.md](data-guardrail.md)), requires the
[local write token](local-write-safety.md) as an `X-RailDash-Token` header:

| Route | CLI equivalent |
| --- | --- |
| `POST /v1/evidence-bundles` | `asp load` |
| `POST /api/asps/{asp_id}/lock` `{"version": "..."}` | `asp lock` |
| `POST /api/alignments/{id}/switch` | `asp switch` |
| `POST /api/asps/{asp_id}/baseline` `{"version": "..."}` | `asp baseline` (lock if needed, then switch) |
| `POST /api/asps/{asp_id}/accept-drift` `{"version": "..."}` | `asp baseline` |
| `POST /api/settings/asp-retention` | `asp retention-set` |
| `POST /api/asps/prune` | `asp prune` |
| `GET /api/asps/{asp_id}/bundle` | `asp export` |
| `GET /api/asps/{asp_id}/raw` (exact received bytes) | `asp export` |
| `GET /api/asps/{asp_id}/drift/explained` | `asp drift-export` |

## Multi-agent collections (evidence bundle v2)

RailMon run with `--target-manifest` delivers one evidence-bundle v2
collection per scan: a shared sandbox scope plus one scope per declared
agent. It locks, switches and drifts exactly like a v1 bundle. Its drift
results use `drift_contract_version: 4`, where every change carries an
`agent_key`: `null` for the sandbox scope and attestations, otherwise the
agent the change happened in. Three change types are new:

| Change | Meaning |
| --- | --- |
| `AGENT_CHANGED` `["discovery_status"]` | A declared agent's discovery moved, e.g. `available` → `not_found` when its process is gone. Its attribute and source changes follow, scoped to it. |
| `AGENT_ADDED` / `AGENT_REMOVED` | The collection gained or lost an agent scope. This happens only under a deployment identity (`RAIL_DEPLOYMENT`/`RAIL_NAMESPACE` or the compose labels). With no deployment identity, the sorted agent keys *are* the identity. A manifest that declares a different set of agents is then a new subject with no alignment of its own, offered for locking, and the old subject's card receives no new ASPs. Set a deployment identity to see a manifest change as drift. |

An attribute whose reading declares RailMon's optional `window` member
(the v2 schema's `$defs.attribute.properties.window`) holds only
what the collector's observation window saw, so its list is compared as a
window: an item the current window did not see is not a removal, the
`ignore` keys (traffic counts such as a destination's `count`) are not part
of an item, and a `union` key (such as a file's `write`) is drift only when
it turns true. A new item or a newly-true `union` key is the usual
`ATTRIBUTE_CHANGED` with `value` in its `fields`; a window that saw less is
no change at all, and the member itself is never drift. The current
reading's declaration is used, else the baseline's, so a baseline locked
before RailMon emitted it compares the same way. Status and the other
qualifiers are still compared exactly, and a v2 reading without a window on
either side is compared exactly as before. The emitted shape is unchanged,
so this needs no contract version of its own.

A v1 bundle cannot declare a `window`, but a single RailMon scan writes v1
with the same window lists. So a v1 comparison reads the six lists RailMon
windows in v2 (`tool_names`, `observed_destinations`,
`undeclared_destinations`, `observed_listeners`, `observed_ingress_peers`
and `observed_file_access`) by the declarations RailMon gives them there
(`V1_WINDOW_LISTS`, checked against RailMon's composer in CI). A re-scan of
an unchanged agent that saw fewer hosts, or the same hosts a different
number of times, is not drift.

Once a sandbox (`host_id` + `sandbox_name`) has a stored v2 collection,
RailDash refuses a v1 bundle for it that names no explicit agent key: `422
{"detail": "MULTI_AGENT_KEY_REQUIRED: ...", "code":
"MULTI_AGENT_KEY_REQUIRED"}`, and nothing is stored. That holds even when
the bundle carries a deployment identity that would key it in a
single-agent stack: a multi-agent container falling back to one identity
would otherwise be filed as another agent and look like success. A v1
bundle keyed with `?agent_key=NAME` (or the header, or `asp load
--agent-key`) is still accepted; that is how RailMon delivers each agent
when its shared scan fails. It is filed under that key, even when it also
carries a deployment identity: every agent in the container shares that
identity, so filing under it would mix their ASPs into one agent and show
false drift. The reserved `default` key does not count. A sandbox that has
never sent v2 is unaffected: there the deployment identity still wins over
a key, so no locked baseline moves. Resending a bundle already stored is
still answered as a replay under the identity it was stored under, even if
the sandbox gained v2 history since. Resending a bundle stored under a key
with a different key is a `409`; one stored under its deployment identity
is still that identity's replay, whatever key comes with it. A sandbox that goes back to a
single agent keeps refusing unkeyed v1, because its v2 history stays: give
RailMon a key (`RAIL_AGENT_KEY` or `--agent-key`), and lock a new baseline
from the keyed ASPs.

A v1 bundle compared with a v2 baseline (or the reverse) is
`CONTRACT_MISMATCH`.

## One spelling per value

Two bundles are compared value by value in each value's one spelling, the
same one Rail Center reads ASPs in: `root` and `0` are one user,
`HTTPS://API.example.com:443/v1` and `https://api.example.com/v1` are one
endpoint, `NET_ADMIN` and `CAP_NET_ADMIN` are one capability, and the same
items in another order are the same list. So a re-scan, or another runtime,
that writes an unchanged agent's values differently is not drift. Two values
that only look alike are still two: `ROOT` is its own account, and a URL
path keeps its case and trailing slash. Only `ANSWERED` and `PARTIAL` values
are respelled. Every value's lists are sorted, and values are compared as
canonical JSON, so `1` and `true` are two values.

The spellings are RailMon's `asp_spelling` module, and each attribute is
read through RailMon's `asp_normalize`, the normalization Rail Center reads
bundles with too (which also sorts a `window`'s keys). Both are vendored byte
for byte as `raildash/asp_spelling.py` and `raildash/asp_normalize.py`, and CI
checks them against RailMon's copies. The stored bundle keeps every value as
RailMon sent it, and drift-explained shows those values.

Drift-explained also says whose each change is. A change is `visibility`
when it is only in what RailMon could see: a source it reached or not, an
attribute it could not read on either side (`BLIND` or `FAILED`), or the
same value with only its status, reason, tier, method or note moved. Every
other change, including an attribute added or removed and a change of
`authored_by` or `attestation_ref`, is `agent`. The view tags each row, and
says so up front when no change is the agent's, as after a baseline locked
from a scan-only run; when the result was capped, it says the changes not
kept may be the agent's instead.

A v2 bundle whose sandbox scope and an agent scope give different readings
of one attribute is refused at intake, as Rail Center refuses it. RailMon
gives each attribute to one scope, so such a bundle comes from a broken
producer. Two scopes spelling one reading two ways are accepted.

A drift result names the spelling it was computed with: comparisons emit
`drift_contract_version: 3` for a v1 bundle and `4` for a v2 collection.
These are contracts v1 and v2 with `spelling_version` added. Results stored
before that keep contract v1 or v2 and stay readable. A comparison across
rule packs emits `5` for a v1 bundle and `6` for a v2 collection: contracts 3
and 4 with `rule_packs` (the baseline's pack, the ASP's, and what only the
ASP carries) and `pack_changed` on the changes that are the pack's, which
don't set `has_drift`. Drift-explained gives those changes the cause `pack`.
Schemas: `raildash/schemas/drift-result-v{1,2,3,4,5,6}.schema.json`.

The pure
validator/comparator and versioned JSON Schemas live under `raildash.asp`
and `raildash/schemas/`.

## Acceptance

Run `make asp-acceptance` for the deterministic replay, controlled-drift,
version-switch, and incompatible-rule-pack flow. The clean-build and live demo
handoff is documented in [`asp-v1-acceptance.md`](asp-v1-acceptance.md).
