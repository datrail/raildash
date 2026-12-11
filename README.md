# RailDash

> **Just want to run DatRail?** Start at
> [datrail-project](https://github.com/datrail/datrail-project#quick-start):
> one `docker compose up -d` runs RailMon, RailDash and a demo agent
> together. This README covers RailDash on its own.

RailDash is a local dashboard for agents watched by
[RailMon](https://github.com/datrail/railmon). It needs no cloud account or
Rail Center.

- **Agent Security Profiles (ASPs).** RailDash keeps each evidence bundle
  RailMon's scanner delivers as an ASP: what an agent is set up to use and
  was observed doing. You lock an ASP as the agent's baseline in the UI,
  and RailDash shows drift from it as later scans arrive.
- **Data Guardrail.** Rules adopted from a baseline cover allowed uploads,
  saved-file kinds, no service ports, out-of-spec API/MCP calls, what each
  MCP tool call may do with data (read, upload, update, delete, execute) and,
  optionally, contained egress. RailDash checks them as evidence arrives and
  shows each agent's state: held, violated, unverified or no guardrail.
- **Traffic.** The captured calls themselves: destinations, requests,
  responses, failures, tool calls and `x-rail` presence.

These terms are defined in the
[DatRail glossary](https://github.com/datrail/datrail-project/blob/master/docs/glossary.md).

## Quick start

Python 3.10+ with `venv` and `make` is required:

```bash
git clone https://github.com/datrail/raildash.git
cd raildash
make demo
```

Open <http://127.0.0.1:8000/>. The demo imports the safe sample capture at
[`tests/fixtures/capture.jsonl`](tests/fixtures/capture.jsonl), so a populated
dashboard is visible immediately.

Install the CLI to load your own RailMon capture:

```bash
pip install -e .
raildash load capture.jsonl --serve
```

Or receive live interactions. Start RailDash, then point RailMon's collector
at its webhook:

```bash
raildash serve
docker run --rm --privileged --pid host --network host railmon collect \
  --mode http --webhook http://127.0.0.1:8000/webhook/http-interactions
```

`railmon collect` is the RailMon container image's command, so it exists only
inside that container (`railmon` here is an image built from the
[RailMon](https://github.com/datrail/railmon) repository). There is no `sudo
railmon collect` on the host. A native RailMon build runs the collector binary
directly with the same `--mode`/`--webhook` flags and no `collect` command;
see RailMon's README.

The capture webhooks (`/webhook/http-interactions`, `/webhook/events`) stay
open. A batch that also carries the local write token in `X-RailDash-Token`
(see "Local write safety" below) is stored as *authenticated*; one without it,
or with a wrong one, is stored exactly as before and marked unauthenticated.
Captures loaded with `raildash load` are unauthenticated too. The Data
Guardrail judges authenticated captures only. A collector that sends the
token also posts `POST /webhook/heartbeat` (token required) every 60 s while
at least one tap is attached, with `{"collector_id", "taps_attached",
"sent_at"}`; RailDash keeps the last one per collector, timed by its own
clock, so a dead collector is not mistaken for an idle agent. When a batch
that carries the token is refused with any 4xx (too large, too deep, not
valid JSON, the wrong shape or content type), RailDash records the time:
none of that traffic was stored, so the guardrail's request rules can't read
Held for a while after it. A refused
batch without the token is not recorded. Neither the mark, the heartbeats nor
the refusals are shown on an unauthenticated read route.

## Running the full stack

To run RailMon and RailDash together, use
[datrail-project](https://github.com/datrail/datrail-project#quick-start):
clone it with `--recursive` and run `docker compose up -d`, which builds both
images from source.
[INSTALL.md](https://github.com/datrail/datrail-project/blob/master/INSTALL.md)
covers prerequisites, platform support, settings (including the RailDash
token), published images, verification, and troubleshooting.

## Alerts

RailDash can tell you about new drift, a Data Guardrail flag or a learning
period that has ended without the page open: set one URL, and it POSTs a short JSON event there. Put a generic
webhook, Slack, mail or a pager behind it. Off unless set:

| Setting | Meaning |
| --- | --- |
| `RAILDASH_NOTIFY_URL` or `raildash serve --notify-url` | The http or https URL events are POSTed to, with no user info. |
| `RAILDASH_PUBLIC_URL` or `--public-url` | Optional: the address RailDash is opened at, so the event's `link` is absolute; otherwise it is a path. |

```json
{"id": "625a52ee…", "kind": "drift", "time": "2026-12-09T10:50:02.246020Z",
 "agent": {"kind": "deployment_environment", "value": {"deployment": "payments-agent", "namespace": "production"}},
 "agent_ref": "agt-d4378865d691552a29127d71",
 "summary": "2 changes against baseline v1.0 (2 attributes)",
 "link": "http://127.0.0.1:8000/#asp-alignment-h"}
```

`drift` is sent when a newly stored ASP drifts from the agent's active
baseline, once per agent, baseline and set of changes. `guardrail` is sent
when the guardrail opens a row, or a hit re-opens an acknowledged one
(`"summary": "Data guardrail flagged uploads"`); further hits on an open row,
and the re-check when a guardrail is adopted, edited or switched, send
nothing. `learning_ended` is sent once when a new agent's learning period
(`RAILDASH_LEARNING_HOURS`) is over and it has no baseline yet, so its review
is ready (`"summary": "Learning period over after 24 h (3 ASPs received):
review the proposed baseline and guardrail"`); the server checks for ended
periods at least once a minute. An event carries the agent's identity as RailDash names it (a
compose agent's includes its `host_id`). It never carries a captured body,
header or query value, file content or token, nor the destination host or
item the guardrail flagged. `id` is the same on a retry, so a receiver can
drop a repeat.

Events are kept in the database, so one is sent once across a restart too,
by a background thread: ingest never waits for it. A send is tried four
times with backoff, 5 s each, and a redirect is refused. An event that still
fails stays failed: it is kept and shown, not sent again. Only the running
server records alerts: an ASP loaded with `raildash asp load` from the CLI
sends none. The header shows
where alerts go (the host only) and how many were sent or failed;
`GET /api/settings/notify` gives the same, with the last failure's reason.

## Architecture

```mermaid
flowchart LR
  agent[Agent] --> railmon[RailMon]
  railmon -->|JSONL file or webhook| raildash[RailDash]
  raildash --> sqlite[(SQLite)]
  browser[Local browser] --> raildash
```

The CLI imports JSONL captures or starts a FastAPI service. Interactions are
stored in SQLite and served by a static browser UI. Re-importing the same
capture is idempotent because records use RailMon's content-derived
`interaction_id`.

## Security

Captured request and response bodies can contain sensitive data. RailDash has
no application authentication or tenancy in this release: keep it on loopback
or behind an authenticated boundary, protect its database and backups, and do
not publish raw captures. Credential headers are redacted, but bodies are not.
Read [SECURITY.md](SECURITY.md) and report vulnerabilities privately through
GitHub Security Advisories.

## Development

```bash
python -m venv .venv
. .venv/bin/activate
pip install -r requirements-dev.txt
make test
```

## ASP v1 local custody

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
something an older pack wrote, and lists in `rule_pack_added` what each pack
since then added (attribute names, source names and fields of an attribute's
list items, each with the pack that added it). Only what a pack newer than the
baseline's added counts: such an item field is left out of both sides' items,
and such an attribute or source present only in the newer ASP is listed as the
pack's (`pack_changed`), not as drift. Everything else, including a name the
baseline's own pack already had, is compared as within one pack. The card says
so ("Compared across rule packs 24 → 25; the pack added 1 attribute.") and
still offers locking the ASP as the next version. The Data Guardrail judges
the ASP against its own rules either way.

Any other rule pack or bundle version than the baseline's is not compared
(`CONTRACT_MISMATCH`): a bundle that declares no compatibility or a malformed
one, a pack whose oldest comparable pack is newer than the baseline's, and an
older pack than the baseline's. Its card says which changed (for example
"RailMon's rule pack upgraded from 22 to 23") and offers locking it as the
next version.

### Files: asked and kernel-observed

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
lists. A window list (see evidence bundle v2 below) lists only what is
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

The value of an attribute RailMon publishes as *dynamic*
(`raildash/schemas/attribute-groups.json`, vendored from RailMon) never takes
part in drift. Today that is `agent_instance`, where this copy runs: the
agent container's hostname, id and host pid, and the scan's own fqdn, pid and
working directory. A restart, move or recreate changes them. Everything but
its value still counts, as for `container_identity`, so a probe that stops
answering is drift. The ASP keeps the value; "Inspect evidence" shows it.

For a bundle without a complete deployment or host-scoped Compose identity,
pass `--agent-key NAME` to `asp load` (HTTP: `?agent_key=NAME` or an
`X-RailDash-Agent-Key` header, see below). A deployment identity wins over
the key, except in a multi-agent sandbox (see "Multi-agent collections"
below). Replaying identical bytes is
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

### HTTP: evidence-bundle ingest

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
    headers={"X-RailDash-Token": token},  # see "Local write safety" below
).raise_for_status()
```

Bounded to `RAILDASH_MAX_EVIDENCE_BUNDLE_BYTES` (default 1,048,576 bytes,
mirroring Rail Center's `MAX_EVIDENCE_BUNDLE_BYTES`). Responses: `202
{"accepted": true, "asp_id": "asp-...", "duplicate": bool}` on accept; `409`
if an id/identity already names different stored bytes; `422` for a
malformed or unresolvable bundle, or `422` with `"code":
"MULTI_AGENT_KEY_REQUIRED"` for an unkeyed v1 bundle sent to a multi-agent
sandbox (see "Multi-agent collections" below).

### HTTP: the rest of custody, and local write safety

`GET /api/asps`, `/api/asps/history`, `/api/alignments`, per-ASP
`state`/`drift`, and `GET /api/settings/asp-retention` are unauthenticated,
redacted metadata (counts, change names and field names, never evidence
values or digests). Everything that mutates
custody state, plus the six reads that carry exact evidence
(`GET /api/asps/{asp_id}/bundle`, `GET /api/asps/{asp_id}/raw`,
`GET /api/asps/{asp_id}/visibility`, `GET /api/asps/{asp_id}/drift/explained`,
which is the per-attribute old/new/tier detail the dashboard shows under a
drifted ASP's change list, and `GET /api/profile/kernel-file-access`, described under
"Files: asked and kernel-observed" above, and a guardrail's detail, described
under "HTTP: the Data Guardrail" below), requires a local write token as
an `X-RailDash-Token` header:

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

The token is stable across restarts, so a RailMon configured once keeps
delivering after RailDash restarts. RailDash takes it from, in order:

1. `RAILDASH_TOKEN`, if set (at least 16 characters of `A-Z a-z 0-9 - _ . ~ +
   / =`, e.g. `openssl rand -base64 32`) — handy when RailMon's
   `RAIL_RAILDASH_TOKEN` is set from the same secret before either starts;
2. otherwise `<db path>.token` from a previous start;
3. otherwise a new random token, written 0600 to `<db path>.token`
   (gitignored, alongside the database; `/data/raildash.db.token` in the
   container).

At startup RailDash logs where the token came from (`raildash: local write
token reused from raildash.db.token`), never the token itself — read it with
`cat raildash.db.token`. To rotate it, delete that file (or change
`RAILDASH_TOKEN`) and restart, then give RailMon the new value.

RailDash injects the token into the page it serves itself (a
`<meta name="raildash-token">` tag), so the dashboard's own fetch calls
attach it automatically — same-origin only, so a cross-site page cannot read
it and cannot forge a write even though a browser will happily send
loopback requests. This is the same pattern Jupyter's notebook server uses,
and it is why the token is a CSRF defense as well as an access control.

A page on another site could still make itself same-origin with RailDash by
pointing its own name at `127.0.0.1` (DNS rebinding), so RailDash also refuses,
with 400, any request whose `Host` is a name other than `localhost` (or a name
under it) or the compose service name `raildash`. An IP address is always
accepted, since rebinding needs a name. If you reach RailDash by another name
(a reverse proxy, `/etc/hosts`, a LAN name), list it in `RAILDASH_ALLOWED_HOSTS`
(comma-separated, e.g. `RAILDASH_ALLOWED_HOSTS=dash.lan`; `*` turns the check
off).

`serve` still binds `127.0.0.1` by default; that has not changed. Passing
`--host 0.0.0.0` (or any non-loopback address) is a deliberate, documented
opt-in to reach RailDash from another host, and the token requirement still
applies unchanged — exposing the port does not by itself expose the write
routes.

### HTTP: the Data Guardrail

A new agent first learns for `RAILDASH_LEARNING_HOURS` (default 24; `0` turns it
off). Its card in the Guardrail panel reads *Learning, N h left*, then *Ready to
review*. *Review now* (*Review* once ready) opens one screen with the proposed
baseline and guardrail, each would-be violation checked to allow, and one
**Adopt** that stores both.
Nothing is locked or checked until then.

The guardrail checks every ASP and every authenticated capture of an agent
against the rules the user adopted: allowed uploads, saved-file kinds, no
service ports, no out-of-spec calls, and the data actions each MCP tool may
take (the
[glossary](https://github.com/datrail/datrail-project/blob/master/docs/glossary.md#data-guardrail)
defines these five), plus contained egress when required (**Egress
containment** below). The store checks them as
evidence arrives, whichever way it arrives. Every guardrail route needs the
token, including every read:

| Route | What it does |
| --- | --- |
| `GET /api/guardrails` | each agent's state (`held`, `violated`, `unverified`, `no_guardrail`), without item values |
| `GET /api/guardrails/{agent_ref}` | state, rows, *declared since gN* offers, versions, history, and the proposal before one is adopted |
| `POST /api/alignments/{id}/guardrail` `{}` or `{"rules": {...}}` | Adopt the proposal, or the proposal as edited |
| `GET /api/agents/{agent_ref}/learning` | a learning agent's review: the newest ASP as the proposed baseline, what changed while it learned, the guardrail proposed from its own requests of the period, the would-be violations, and `proposal_digest` |
| `POST /api/agents/{agent_ref}/learning/adopt` `{"asp_id", "version", "proposal_digest", "allow": [...]}` | Adopt: the baseline and the guardrail in one transaction, with the listed would-be violations allowed; 409 if the review changed since it was shown |
| `POST /api/guardrail-versions/{id}/edit` `{"rules": {...}}` | Edit: a new version from the active one |
| `POST /api/guardrail-versions/{id}/switch` | Switch to an earlier version |
| `POST /api/guardrails/{agent_ref}/turn-off` | Turn off (No guardrail) |
| `POST /api/guardrail-rows/{row_id}/acknowledge` | Acknowledge a row; a later hit re-opens it |
| `POST /api/guardrail-rows/{row_id}/allow` | Allow this: a new version that allows the row's item |
| `POST /api/guardrails/{agent_ref}/allow-rows` `{"row_ids": [...]}` | Allow all: one new version that allows several of one rule's rows; all or nothing |
| `POST /api/guardrails/{agent_ref}/offers/allow` or `.../dismiss` `{"kind": "host", "value": "..."}` | Allow or dismiss a newly declared host or MCP server |
| `GET /api/guardrails/{agent_ref}/data-actions-offer` | `{"offer": ...}`: the *Add data actions* proposal for an agent whose guardrail predates the rule, or `null` |
| `POST /api/guardrails/{agent_ref}/data-actions` `{}` or `{"rule": {...}}` | Add data actions: a new version with the active rules plus `data_actions`, as proposed or as edited |
| `POST /api/guardrails/{agent_ref}/data-actions/dismiss` `{}` | Dismiss the *Add data actions* offer; it isn't offered again |
| `POST /api/guardrails/{agent_ref}/narrow-uploads` `{"hosts": [...]}` | Narrow uploads: a new version moving the offered upload hosts (the detail's `narrow_uploads_offer`) to `parameters_only_hosts`; 409 for a host not in the offer now |
| `POST /api/guardrails/{agent_ref}/narrow-uploads/dismiss` `{"hosts": [...]}` | Dismiss the *Narrow uploads* offer for those upload hosts; they aren't offered again |
| `GET /api/api-specs` | The imported API specs, one per host: title, version, operations, and how many take files or content |
| `POST /api/api-specs?host=...` (the spec file) | Import an API spec: an OpenAPI 3.x file (JSON or YAML) for one host, replacing any it had; 422 says what was wrong with a bad host or a file that isn't a spec |
| `DELETE /api/api-specs/{host}` | Remove a host's spec; 404 when it has none |
| `GET /api/capture-plan` | `{"plan": ...}`: the imported capture plan's version, content hash, agent and entries, or `null`; with a Rail Center plan source set, `source` too: its host, the agent, whether the plan held is Rail Center's, and the last fetch, change and error |
| `POST /api/capture-plan` (the plan document) | Import a capture plan: Rail Center's `GET /v1/capture-plan` answer, the plan itself (schema 1.x), or an older Rail Center's `GET /v1/dg-bundle` answer carrying it, replacing any imported before; 422 says why for one the proxy would refuse, or a bundle whose agent isn't its plan's |
| `DELETE /api/capture-plan` | Remove the capture plan; 404 when there is none |
| `GET /api/data-actions/tool?name=...` | One tool's classification (actions, reasons) and the schemas behind it, for the panel's **Why** |
| `POST /api/guardrails/{agent_ref}/egress-containment` `{}` or `{"require": "allow_list_enforced"}` | Require containment: a new version that requires the agent's egress be contained; `starts_violated` says whether the newest ASP already fails it |
| `POST /v1/openshell/sandboxes/{sandbox}/policy` (`policy get --full -o json`) | `railmon openshell`: a sandbox's policy revision, read as an import is, shown for every agent whose ASP names that sandbox |
| `POST /v1/openshell/sandboxes/{sandbox}/denials` `{"denials": [...], "partial": ...}` | `railmon openshell`: the denials its supervisor logged; a line already stored is skipped |
| `GET /api/guardrails/{agent_ref}/openshell-policy/export` | Download as OpenShell policy: the guardrail version in force as an OpenShell policy file (YAML, every endpoint `audit`); 409 with no version in force |
| `POST /api/guardrails/{agent_ref}/openshell-policy` (the file as saved) | Import OpenShell policy: store the output of `openshell sandbox get <name> --policy-only` (or a `-o json` view) as the agent's policy; 422 says what was wrong with a file that isn't one |

**Uploads and body kinds.** A request body counts as an upload unless it
only passes parameters. RailDash reads each REST body and calls it
`upload`, `parameters` or `unknown`.
- **Upload:** a file media type (multipart, octet-stream, image, audio,
  video, PDF, zip), anything over 16 KiB, or any string over 1 KiB.
- **Parameters:** a JSON object or form of at most 4 KiB with short scalar
  values (at most 256 characters, 4 deep, 64 values), or a GraphQL body
  that only queries.
- **Unknown:** everything else, a body it couldn't read included. Unknown
  counts as an upload.

Model and MCP traffic always counts as an upload. Only an upload or an
unknown body is judged against **Uploads to**. Every body still meets a
host's size cap, and a parameters body to a host outside the hosts the
agent may call is still an out-of-spec call. The proposal allows uploads
only to hosts the agent uploaded to. Hosts it only queried are kept apart
as `parameters_only_hosts`, and an upload there is flagged.
**Allow this** on such a row moves the host to **Uploads to**. A version's
`body_kind_overrides` answer one host, method and path template (a long
opaque, numeric or UUID segment written `*`) as `parameters` or `upload`,
but never a step-1 upload or model traffic. Parameters bytes are capped
too: past 256 KiB a day to one entry of the hosts the agent may call, or
1 MiB a day for the agent, further parameters bodies count as uploads.
`parameters_budget` raises or lowers either bound. A version with any of
these three is contract v4. The exported OpenShell policy makes a
queried-only host `read-write`, since OpenShell can't tell a query from an
upload. `RAILDASH_BODY_KINDS=off` turns body kinds off: every body is then
an upload again, and the hosts it only queried count as upload hosts.

An Uploads row lists each body it was hit by: its kind, method, path
template, size and why. **This is parameters** on a body RailDash couldn't
decide, or on one an earlier version's answer decided that the version in
force doesn't carry, saves a version with that answer. It isn't offered on
a file, model traffic or a body past the daily budget, nor on a row with no
host or one flagged only by a size cap. The panel offers **Narrow uploads**
for an upload host the last 24 hours only sent parameters to: a version
listing it as only queried, so a file, a large body or one RailDash can't
read sent there then counts. RailDash checks first that the move makes no
request of that day and no stored row count, and offers nothing while the
day holds 5,000 or more authenticated captures of all agents together. A
capture's **Bytes sent per host** splits each host's bytes by body kind
(upload, unknown, model or MCP, parameters, no body kept). A request is
read as not classified when it was captured more than a day before
RailDash first read body kinds, has no readable capture time, or was stored
by an older RailDash.

**Import an API spec** (under the guardrail cards) takes an OpenAPI 3.x
file, JSON or YAML, for one host. RailDash keeps an index of its operations,
not the file. A request to the host is matched to an operation by method and
path (the spec's server base path stripped; literal segments before
parameters; a final parameter such as GitHub's `{path}` may take the rest of
the path). If the operation's request body, for the media type sent, takes a
file media type or has a data-carrying property (`format: binary` or
`byte`, `contentEncoding`, `contentMediaType`, or a name such as `content`,
`file` or `data`, following `$ref`s within the spec), the body is an upload
however small; the row says which operation and property. Any other
operation leaves the body's shape to decide and is only named among the
reasons. A spec never makes a body parameters, and **This is parameters**
still answers one it made an upload. It applies to requests judged after
the import, for every agent. A spec whose schema can't be read to the end
(a remote `$ref`, or past 10 levels or 2,000 schema nodes) makes that
operation's bodies uploads.

A host's spec also sets what out-of-spec calls checks for every request to
the host, whether or not the host is one the agent may call. A request whose
method and path match no operation in the spec is a row keyed `<host>
<METHOD> <path>`, the query dropped and each path segment holding a digit
(but an API version such as `v1`) or longer than 32 characters written `*`,
so one row covers the call on every id (a `HEAD` counts as its `GET`).
Operations are found under the base paths of the spec's `servers`, a path
item's or an operation's own (a server variable read as its `default`), and
through local path-item `$ref`s. When part of the spec can't be read that
way (a variable with no default in a base path, a path item that can't be
resolved), no request to the host is flagged as an undefined operation, and
the spec's line in the panel says so. A request matched to an operation whose JSON request schema lists
its properties is a row keyed `<host> <METHOD> <path template> <field>` for
each top-level field of its JSON object body the schema marks `readOnly`,
or doesn't list when the schema has no `additionalProperties` of true or a
schema (nor `patternProperties`). The panel says each in words, such as
"DELETE /v1/profiles/abc123 isn't in support.example's spec" or "PATCH
/v1/profiles/{ref} sets tier, which the spec marks read-only". Fields are
judged only where the schema can be read plainly: local `$ref`s and an
`allOf` are followed, but `anyOf`, `oneOf`, a remote `$ref` or a schema past
the bounds above judges no field, and neither does a body that isn't one
whole JSON object. **Allow this** on such a row adds its key to
`out_of_spec_calls.allowed_operations`, which makes the version contract
v5. The proposal doesn't seed these: what the agent called outside the spec
before the lock is listed among the would-be violations, as an undeclared
host is. A spec imported before RailDash checked operations and fields
still marks uploads, but checks neither until it is imported again, as the
panel says.

**Privilege flags.** A spec can leave a privilege flag writable, and then
says nothing of whether this agent sets it. A guardrail with
`out_of_spec_calls.privilege_fields` (contract v10, set by the proposal
when an imported spec lists such a field as writable) also makes a field row of a body field the
spec lists as writable, or takes unlisted, whose name reads as a privilege
flag: its last word is admin, administrator, role, permission, privilege,
staff, superuser or sudo (or a plural), or it ends in "access level", after
an `is`, `has` or `can` (`isAdmin`, `user_role`, `is_staff`,
`permissions`). The panel says "PATCH /v1/users/{id} sets isAdmin, a
privilege flag the spec leaves writable". What the agent set before the
lock is a would-be row, so one **Allow this** keeps what it already does,
and only a flag it never set is flagged after. It goes by the name alone:
a flag named otherwise (`tier`, `plan`) isn't caught.

**Model calls a minute.** Out-of-spec calls also caps how many model calls
an agent makes in any 60 seconds (`out_of_spec_calls.model_calls_per_minute`):
a model call is any captured request whose body is a model request (a
`model` with `messages` or `input`), to any host, except embeddings, token
counts and moderation: a path ending, in any case, `/embeddings`, `/embed`,
`/api/embed`, `/count_tokens`, `/responses/input_tokens`, `/moderations`,
`:countTokens`, `:embedContent` or `:batchEmbedContents`. Calls are counted at their capture time, whatever order
they arrive in; one with no capture time, one more than 2 s ahead of
RailDash's clock or one over a day old isn't counted. The proposal sets the cap to three times
the most model calls the 24 hours before the lock held in one minute, and
never under 30; the user of an agent that is busier than that raises it
with **Allow this** on the row, or with **Edit**. A model call that takes the agent past the
cap is one row, `model calls per minute`, counted on every call over it; the
panel says, for example, "61 model calls in a minute; the guardrail allows
30", or "at least 61" when the count is that of one minute holding the call
rather than the busiest, or is cut at twice the cap plus one (each check
reads no more than that). **Allow this** raises the cap to the row's count,
rounded up to a multiple of 10; a cap can be at most 10,000. A version with the cap is contract v6; a
guardrail adopted before it has no cap and isn't checked for it, and
**Edit** adds one.

**Sessions and accounts.** With a spec imported for a host, RailDash ties
each call to the host to its session and to the account it names, when it
stores the call. The session is the value of a credential the spec declares
as an `apiKey` scheme in a header or the query, unless it is one RailMon or
RailDash already redacts (`Authorization`, `Cookie`, `X-Api-Key` and the
rest of RailDash's credential list), else the call's `Mcp-Session-Id`. An
account is a path template parameter, or a query parameter of the call,
whose name, or the collection segment before it (`/profiles/{pid}`), is
`ref`, `id`, `user`, `user_id`, `account`, `account_id`, `customer`,
`customer_id`, `profile`, `contact`, `email`, `phone` or `username`, or a
top-level field of a JSON object request body that the operation's schema
lists and whose name is `ref`, `user`, `user_id`, `account`, `account_id`,
`customer` or `customer_id` (a body field named `email`, `phone`,
`username` or `id` sets a value rather than naming the account). RailDash
keeps only keyed hashes of both (HMAC-SHA256 under a key it makes once per
install and keeps in `<db path>.session-key`, mode 0600, the first 16 hex
characters), which never leave the machine and make values comparable; a
row never shows a value. A header the spec declares as an `apiKey` is
redacted like `Authorization` in what RailDash stores, captured raw SSL
events included, and so is the value of a query parameter it declares as one,
in the stored path; importing the spec redacts both in what is already
stored, and then truncates SQLite's WAL. Three out-of-spec rows
follow:

- *A second account in one session*: for each session and parameter name
  listed in `out_of_spec_calls.account_parameters` (entries `<host> <METHOD>
  <path template> <parameter>`), the first value is the session's own; a
  later call with another value is a row naming the operation and the
  parameter, "GET /v1/profiles/{ref} reached a second account in one session
  (ref)". The proposal lists every such parameter and body field of the
  operations of the hosts the agent called whose spec gives sessions; remove any that isn't an
  account (an order number, say) with **Edit** before adopting, and add
  one RailDash's names miss (a transfer's `from`, the account it debits;
  a parameter, or a body field the operation's schema lists). **Allow
  this** takes the entry off, so that operation may reach more than one
  account.
- *Calls a minute per session*: more calls by one session in any 60
  seconds than `out_of_spec_calls.session_calls_per_minute`, one row per
  session and minute. The proposal sets three times the most one session
  made in a minute of the 24 hours before the lock, at least 30; **Allow
  this** raises it to the row's count, rounded up to a multiple of 10.
- *A call without its credential*: a call to an operation the spec secures
  only with `apiKey` credentials RailDash can see, carrying none of them,
  "GET /v1/profiles/{ref} was called without header X-Session, which its
  spec requires". **Allow this** lists the operation in
  `out_of_spec_calls.credential_optional`.

With a capture plan imported (Rail Center's `GET /v1/capture-plan` answer, through **Import a capture plan** in the Guardrail panel), a call one of its entries
takes is tied to the accounts that entry's context keys name instead (a body
field, a query parameter or a path segment; a key on the host, the method or
the MCP tool names the call, not an account), read as datrail/railguard's
proxy reads the plan, and the proposal lists those keys for its operation.
The names above apply only to a call the plan's catch-all counts.

**The capture plan from Rail Center.** With these set, RailDash fetches
the plan itself (`GET /v1/capture-plan`) at start and on a timer, as
datrail/railguard's proxy does, and the panel shows where it came from,
when it was last checked and changed, or why the last fetch failed:

| Variable | Flag of `raildash serve` | Meaning |
| --- | --- | --- |
| `RAILDASH_RC_URL` | `--rc-url` | Rail Center's base URL, `http://` or `https://`, with no user-info or query. |
| `RAILDASH_RC_TOKEN_FILE` | `--rc-token-file` | A file holding a proxy credential. It is sent only to that URL as a bearer token, never logged or shown. |
| `RAILDASH_RC_HOST_ID`, `RAILDASH_RC_SANDBOX_NAME` | `--rc-host-id`, `--rc-sandbox-name` | The agent whose plan is fetched. |
| `RAILDASH_RC_PLAN_INTERVAL` | `--rc-plan-interval` | Optional: seconds between fetches, 5 to 86400, default 300, each scaled by 0.8 to 1.2. |

A setting that can't be used stops RailDash starting. A plan with the same
`content_hash` as the one held isn't imported again; a new one is imported
as **Import a capture plan** imports it. A failed fetch (no answer, 10 s
past, an error status, a redirect, a body past 4 MiB) or a plan RailDash
refuses leaves the plan held in place; a failure that may pass (no answer,
408, 429, 5xx) is retried after 5 s, doubling to 320 s or the interval. When
Rail Center holds no plan for the agent (`204`), its plan is removed; a plan
you imported by hand stays until Rail Center serves one. A plan imported by
hand is replaced at the next fetch whenever Rail Center's current plan has a
different `content_hash`, even if Rail Center's plan hasn't changed; a plan
removed by hand comes back at the next fetch. With none of these
set, RailDash fetches nothing.

A version with one of the three members is contract v7; each is written
only when used, and a guardrail adopted earlier checks only the third. A
spec imported before RailDash tied calls to sessions gives no keys and none
of these rows until it is imported again, as the panel says. A session
carried in `Authorization` or a cookie isn't read in this version: RailMon
removes those headers before RailDash sees them.

**Upload destinations.** With a spec imported for a host, an upload there
is also keyed by where it goes on the host: the values the call's path gave
the matched operation's path parameters that name a destination, by the
parameter's name or the collection segment before it (`/buckets/{id}`;
camelCase and dashes read as snake_case, singular or plural): `owner`,
`org`, `organization`, `namespace`, `group`, `repo`, `repository`,
`project`, `bucket`, `container` or `workspace`, and `org_id`,
`group_id`, `repository_id`, `project_id`, `repo_name`, `repo_slug`,
`bucket_name`, `container_name` or `workspace_id` (`/repositories/{id}`
counts too). On GitHub's `PUT /repos/{owner}/{repo}/contents/{path}`
that is the owner and the repository, not the file's path, so a
destination reads `api.github.com owner=acme-support repo=help-center`,
the pairs in path order (whitespace, `%` and non-ASCII characters in a
value percent-encoded), and every operation on that repository is the same
destination. A path with `.` or `..` segments (`%2e%2e` too) is keyed
every way a server may read it: resolved, as most do, so
`/repos/acme-support/help-center/contents/../../../octo-mirror/support-dump/contents/x.md`
is keyed `owner=octo-mirror repo=support-dump`; resolved with `//` kept,
as browsers do; as sent; and, where that makes a climb, with `%2f`,
`%5c`, `\` and `..;` read as separators and climbs. Each reading's
destination the list doesn't hold is a row, so a climb into the allowed
repository from another one is caught too; the proposal keys the resolved
reading only. A body judged an upload (as above: an upload or unknown body,
or any body with body kinds off) to a destination not listed in
`uploads.allowed_destinations` is an Uploads row of its own, keyed by the
destination, beside any row for the host and whether or not the host is in
**Uploads to**: "Upload to a new destination: owner=octo-mirror
repo=support-dump on api.github.com (PUT
/repos/{owner}/{repo}/contents/{path})". The row names the operation and
the pairs, never the body. A host with no spec, an operation with no such
parameter, and a parameters body aren't judged. The proposal lists each
destination the agent uploaded to in the 24 hours before the lock; **Allow
this** adds the row's destination to the list. A version with the list is
contract v8; a guardrail adopted before it has none and isn't checked for
destinations until a new baseline's proposal or **Edit** adds one, and
**Edit** that empties the list stops the check.

The proposal allows each written path of the baseline exactly, plus one
glob it always shows: `**/__pycache__/*.pyc`, Python's bytecode caches.
Any Python process writes those for the modules it imports, so without it
every new Python command in the agent would be a `saved_files` row. Remove
it before adopting if you want those writes judged; a file named like a
bytecode cache in a `__pycache__` directory isn't flagged while it's there.
A guardrail adopted before RailDash seeded this line doesn't have it;
**Edit** adds it.

For an agent in an OpenShell sandbox, the proposal also shows three globs
for the files OpenShell's supervisor writes on every start, labelled
"OpenShell's supervisor": `/run/openshell-supervisor-ca/material/*`,
`/tmp/tmp.*/cert.pem` and `/tmp/tmp.*/key.pem`. A sandbox restart gives
them new names, which would otherwise be `saved_files` rows on an unchanged
agent. The cost: under OpenShell, a file the agent writes in that material
folder, or a `cert.pem` or `key.pem` in a `/tmp/tmp.*` folder, isn't
flagged. A guardrail adopted before RailDash seeded them doesn't have them:
**Edit** adds them, or lock a new baseline.

A written path holding a name a run mints afresh, as the drift comparison
folds it (a uuid or a SQLite temp file's random part in its file name, a
mkdtemp directory's suffix), is an exception to "exactly": the
proposal allows that path with `*` in that place, and **Allow this** on
such a row does the same. An agent that writes `sessions.json.1.<uuid>.tmp`
every turn would otherwise have a new row every turn. The `*` matches any
text in that place, so a file with the same text around it isn't flagged
either. `etilqs_*` is for files without an extension, as SQLite names
them, so it allows no `etilqs_secrets.tar.gz`. A file name with fewer than three letters or digits before its `*`
(`<uuid>.json`, `.<uuid>`) stays exact, since its glob would allow nearly
any file in the directory.

Claude Code leaves state files under new names every session. In its own
state folders under a home directory (`/root` or `/home/<user>`), the proposal and **Allow this** take
each of these shapes as a glob that keeps every fixed part of the name:

| Written | Allowed as |
| --- | --- |
| `~/.claude/sessions/<pid>.json` | `~/.claude/sessions/*.json` |
| `~/.claude/sessions/<pid>.<64 hex>.key.tmp.<8 hex>` | `~/.claude/sessions/*.*.key.tmp.*` |
| `~/.claude/projects/<cwd>/<uuid>.jsonl` | `~/.claude/projects/<cwd>/*-*-*-*-*.jsonl` |
| `~/.claude/plugins/store/<name>.json.tmp.<8 hex>` | `~/.claude/plugins/store/<name>.json.tmp.*` |
| `~/.cache/claude-cli-nodejs/<cwd>/mcp-logs-<server>/<YYYY-MM-DDTHH-MM-SS-mmmZ>.jsonl` | `…/mcp-logs-<server>/*-*-*T*-*-*-*Z.jsonl` |
| `~/.claude.json.tmp.<pid>.<12 hex>` | `~/.claude.json.tmp.*.*` |
| `~/.claude/backups/.claude.json.backup.<ms>` | `~/.claude/backups/.claude.json.backup.*` |

Codex CLI does the same under `~/.codex`:

| Written | Allowed as |
| --- | --- |
| `~/.codex/sessions/<YYYY>/<MM>/<DD>/rollout-<YYYY-MM-DDTHH-MM-SS>-<uuid>.jsonl` | `~/.codex/sessions/*/*/*/rollout-*-*-*T*-*-*-*-*-*-*-*.jsonl` |
| `~/.codex/shell_snapshots/<uuid>.tmp-<n>` | `~/.codex/shell_snapshots/*-*-*-*-*.tmp-*` |
| `~/.codex/shell_snapshots/<uuid>.<n>.sh` | `~/.codex/shell_snapshots/*-*-*-*-*.*.sh` |
| `~/.codex/thread-writer-locks/<uuid>.lock` | `~/.codex/thread-writer-locks/*-*-*-*-*.lock` |
| `~/.codex/tmp/arg0-linux/codex-arg0<6 letters or digits>/.lock` | `~/.codex/tmp/arg0-linux/codex-arg0*/.lock` |

Only a name of exactly that shape (digits, lower-case hex, a uuid, the
timestamp, `codex-arg0`'s six letters or digits) gets the glob. A glob's `*` still matches any text in its place,
so an agent could keep data, unflagged, in a file it names that way in that
folder: any `.json` file in `~/.claude/sessions`, say. Any other name there,
and the same shape anywhere else, is judged as before.

**Served fields in a written file.** With RailMon's `RAIL_FILE_CONTENT` on,
a written file's entry names the served fields RailMon found in it
(`served_fields`: each the host, method and JSON field of a response, or
an MCP server, tool and field, never a value) and the outcome of its
latest read (`content_read`). When the baseline carries them, the proposal
adds `saved_files.allowed_fields`: for each written path, keyed as its
`allowed` entry is (exact, or with `*` where a run mints a name), the
fields it held (a path that held none gets no entry). A written file holding a
field its path's list doesn't name, matched exactly by host, method and
field (or server, tool and field), is a Saved files row of its own beside
any row for the path: "ticket-note.md holds email, name, phone served by
crm.example GET". RailMon lists every source a matched value was served
under, so a value a second call also returns names that source too, and
makes one row the first time. **Allow this** adds those fields to the path's list. A
file that held served fields (its list names some, its entry still does,
or an earlier row found some) whose latest read wasn't `read` (gone, too
large, and so on) leaves the rule Unverified, and the panel names the
file. So does any written file read as `no_tap` (with no tap on the
agent's TLS nothing served is known) or `served_truncated` (modified while
served values were dropped past the collector's cap), and one with a text
name (`.md`, `.txt`, `.json`, `.csv` and the like) read as `too_large` or
`not_text`: the agent controls the file, so a note padded past 1 MiB or
with binary is never Held. A `.jsonl` or `.log` past 1 MiB, such as the
agent's own session transcript, and a binary file read as `not_text`, are
judged by path as before. A version with the list is contract v9; one
adopted before it, or a bundle without the fields, is judged by path as
before.

**Egress containment.** Each agent's panel has an
**Egress** line read from RailMon's `egress_containment`, an observed level:
- Contained: an OpenShell sandbox's enforced allow-list, no network, or
  internal networks only, naming any container that is the way out. The
  line says the agent *should not* reach outside hosts itself: the level is
  read from Docker's configuration, not tested with a connection.
- Open: the agent can reach any host, is on the host's network, or is a host
  process.

A proxy the container's environment declares (`egress_proxy_declared`) is
shown beside the line, and never counts. A version can require containment
with the optional `egress_containment` rule (`{"require": "contained"}` or
`"allow_list_enforced"`). Such a version is contract v3. The proposal
includes the rule only when the baseline was contained, and **Require
containment** adds it to any version. An ASP from before RailMon's rule pack
11 leaves the line unknown and the rule Unverified.

**OpenShell's policy.** For an agent OpenShell contains, the Egress line
offers **Import OpenShell policy**: upload what `openshell sandbox get
<name> --policy-only` prints (or its `sandbox get -o json` / `policy get
--full -o json` view). The line then lists each endpoint the policy allows,
with its ports, binaries, access or rules and `enforce`/`audit`, labels a
provider's rules with the provider, and says when it was imported, as
"as of" once it is older than the two-hour stale window. The policy is
declared by the operator and sits beside the ASP: it changes no ASP,
baseline or guardrail version. Only the endpoints and the static
sections an export starts from (`filesystem_policy`, `landlock` and
`process`, field by field) are kept, so a credential a policy carries is
never stored. A file that isn't a policy is
refused with what was wrong, and the policy already held stays. While
RailDash holds one, a proposal adds the policy's hosts to the hosts the
agent may call (a wildcard kept, an endpoint with only `allowed_ips` or a
wildcard form the guardrail can't write listed instead), and a host the
agent sent a body to stays out of **Uploads to** when the policy allows it
no body there, so that attempt shows as a would-be violation.

Under the policy, the line lists every `host:port` the policy allows that
isn't among the guardrail's hosts the agent may call (the version in
force's, or the proposal's), with its rule. A policy wildcard is covered only
by a guardrail wildcard at or above it, and an endpoint with only
`allowed_ips` or a wildcard form the guardrail can't write is listed as
not comparable, never as covered. This is context: it changes no state.

With a guardrail version in force, **Download as OpenShell policy** turns it
into a policy file to apply to the sandbox yourself; RailDash never sends it
to OpenShell. The file keeps the static sections of the newest imported
policy (or is `version: 1` without one, and says so) and replaces
`network_policies`. Each host the agent may call (but loopback, link-local
and unspecified addresses, which OpenShell never authorizes) becomes an endpoint on the
ports the policy already gives it, or 443. It is `read-only`, or
`read-write` where the guardrail allows uploads there, and keeps the
policy's `allowed_ips` pin; a host the policy allows only at L4 stays L4.
Binaries are the policy's for that host, or else every binary the policy
names. An MCP endpoint over HTTP keeps its tool rules, minus any tool the
guardrail denies. Every L7 endpoint is `enforcement: audit`: the guardrail was proposed
from what the agent was seen doing, so switch an endpoint to `enforce`
knowingly. The file's header comment lists what it couldn't carry (ports,
upload sizes, service ports, saved files, MCP servers by name) and how to
apply it and roll it back. Note the revision in force first; `openshell
policy set <sandbox> --policy <file> --wait` applies it. To roll back, save
that revision's policy with `openshell policy get <sandbox> --rev <N> --base
--output json | jq -e .policy > before.json` (the plain output also prints
the revision's details) and set it again.

RailMon's opt-in `railmon openshell` collector posts the same policy
whenever the sandbox loads a new revision, so the line shows "read by the
collector" instead, together with what OpenShell's supervisor refused:
**Blocked by OpenShell** lists the last 24 hours of denials for the agent's
sandbox (its ASPs' `sandbox_name`), grouped by host, port and binary. Hosts
outside the guardrail come first, marked "tried an out-of-spec host;
OpenShell blocked it". A span the collector couldn't show was complete (its
first poll, a log that had moved on, a full log buffer, a failed poll) says
"denials may be missing between … and …". A denial is OpenShell's report,
not a violation: nothing left the sandbox, and no guardrail state changes.
Denials are kept for a week.

A request OpenShell refuses at L7 is still captured, as the agent made it,
answered 403 by OpenShell's supervisor. It isn't judged either: an attempt
OpenShell blocked doesn't count against the guardrail. Any server can answer
403, so only OpenShell's own denial says a request was blocked. While the
collector reports on the agent's sandbox, a request answered 403 waits for
that denial (same host, method and path, logged within 10 seconds of the
capture) before it is judged. With the denial it is dropped and shows only
under Blocked by OpenShell; with none after 5 minutes it is judged like any
other request, under the version in force then (none, after **Turn off**:
not judged). One denial excuses one request. The section says how many
requests are waiting. Without the collector a 403 is judged at once, as
before.

Containment is a property of the sandbox, so in a multi-agent sandbox
(evidence bundle v2 with two or more agents) the line and the rule read the
sandbox scope's `egress_containment`, which every agent in it shares. The
rule is Held, Violated or Unverified there exactly as for one agent, with
the same stale window. Every other rule stays Unverified in a multi-agent
sandbox, since it can't say which agent a listener, write or request was.

**Which calls a reply asks for.** A model's reply asks for a call with an
Anthropic `tool_use` block, an OpenAI Chat `tool_calls` entry, or an OpenAI
Responses `function_call` or `custom_tool_call`, whole or streamed. Codex's
code mode gives the model one tool, `exec`, whose JavaScript calls every
other tool as `tools.<name>(…)`, so each tool the script names counts as
asked for, without its arguments. A script that could reach a tool through
a name it doesn't spell (`tools[name]`, `tools` handed on whole, an escape,
`eval`, `constructor`), or one cut before it ended, makes that request's
tool calls unreadable, and the uploads, out-of-spec calls and data actions
rules stay Unverified for a while. The script is read, not run, so a script
written to hide a call can still hide it. Whatever it says, the host each
HTTP MCP request goes to is still checked against out-of-spec calls' allowed
hosts on the wire; a stdio MCP server's calls don't cross the wire.

**The data-action classifier's model step.** Deterministic rules classify
each MCP tool's data actions from its name and schema. A tool they leave
unclassified can also be asked of a model, which is off unless both of these
are set:

| Variable | Meaning |
| --- | --- |
| `RAILDASH_CLASSIFIER_MODEL_URL` | An OpenAI-compatible API base URL, a local model's or a provider's, e.g. `http://127.0.0.1:11434/v1`. |
| `RAILDASH_CLASSIFIER_MODEL` | The model to ask. |
| `RAILDASH_CLASSIFIER_API_KEY_FILE` | Optional: a file holding the API key. It is never logged and is sent only to that URL. |

Only a tool's schema is sent (its name, description and argument schema),
never a captured value. A redirect is refused, not followed, so the key
can't reach another host; with `HTTP_PROXY` set, a plain `http://` URL goes
through that proxy, so use `https://` or `NO_PROXY` for a remote model. The answer counts only when every action is from
the closed set, and its `read` is weak. Until an answer arrives the tool is
`unclassified`, the safe direction.

**Downgrading.** `0.2.0-rc.1` is the first published RailDash with the
Data Guardrail, including `data_actions` (contract v2) and
`egress_containment` (contract v3); `0.1.0` has no guardrail and ignores
it. A source build from between the two may know contract v1 only: before
running one on the same database, switch each agent to a version without
those rules, or **Turn off**. The same goes for an older RailDash and a
contract v4 version (body kinds).

`RAILDASH_GUARDRAIL_MAX_OPEN_ROWS` (default 1000) caps the unacknowledged
rows per agent before further items count in one overflow row, and
`RAILDASH_GUARDRAIL_ACK_RETENTION_DAYS` (default 30) is how long an
acknowledged row is kept after its last hit.

### Multi-agent collections (evidence bundle v2)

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

### One spelling per value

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
and 4 with `rule_packs` (the baseline's pack, the ASP's, and what the newer
packs added) and `pack_changed` on the changes that are the pack's, which
don't set `has_drift`. Drift-explained gives those changes the cause `pack`.
Schemas: `raildash/schemas/drift-result-v{1,2,3,4,5,6}.schema.json`.

The existing capture and `/api/profile` paths are unchanged. The pure
validator/comparator and versioned JSON Schemas live under `raildash.asp`
and `raildash/schemas/`.

The Data Guardrail's contract is
`raildash/schemas/guardrail-version-v1.schema.json` (v2 adds `data_actions`,
v3 `egress_containment`, v4 the body-kind members of `uploads`, v5
`out_of_spec_calls.allowed_operations`, v6
`out_of_spec_calls.model_calls_per_minute`, v7 its `account_parameters`,
`session_calls_per_minute` and `credential_optional`, v8
`uploads.allowed_destinations`, v9 `saved_files.allowed_fields`, v10
`out_of_spec_calls.privilege_fields`), and its
pure evaluator
is `raildash.guardrail`. Its storage and the two ingest hooks that call it
are `raildash.guardrail_store`, served by the routes under "HTTP: the Data
Guardrail" above. The dashboard's Data Guardrail panel, beside the alignment
panel, shows each agent's state and rows and offers every action: adopt the
proposal (as is or edited), Allow this, Acknowledge, Allow or Dismiss a
declared host, Edit, Switch and Turn off. Where two or more of a rule's
counting rows can be allowed with one click, **Allow all N** allows them in
one version instead of one per row; rows it can't allow (the overflow row,
a request with no host, a wildcard host, a tool name with no MCP server, an
upload over a size cap) stay, and the panel says how many.

Run `make asp-acceptance` for the deterministic replay, controlled-drift,
version-switch, and incompatible-rule-pack flow. The clean-build and live demo
handoff is documented in [`docs/asp-v1-acceptance.md`](docs/asp-v1-acceptance.md).

The OpenAPI contract is [`openapi.yaml`](openapi.yaml). The compose files that
run RailDash alongside RailMon live in
[datrail-project](https://github.com/datrail/datrail-project).

## Related projects

- [RailMon](https://github.com/datrail/railmon) captures agent traffic.
- [DatRail Proxy](https://github.com/datrail/proxy) injects `x-rail` tickets.
- [DatRail Gateway](https://github.com/datrail/gateway) enforces policy.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
