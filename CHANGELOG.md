# Changelog

Notable changes to RailDash, newest first. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/). Each date is the
tagged commit's date.

Each PR adds its line under `## Unreleased`.

## Unreleased

### Fixed

- Turning RailMon's sanitization off or on (`RAIL_SANITIZE`), or changing its policy, no longer shows as drift by the agent. The ASP isn't compared with a baseline that passed another policy (`CONTRACT_MISMATCH`); the card says why and offers locking it as the next version (DR-345).
- Nor does it fill the Data Guardrail's Saved files with the files it already allows: an entry for a path under `/home/<user>` or `/Users/<user>` matches it with the login name or with RailMon's pseudonym for it (DR-345).

- When the sanitization policy and RailMon's rule pack change together, and the newer pack is comparable with the older, the card and "Changed while learning" name the policy, not the pack. The ASP state carries what the mismatch comes from in `contract_change` (DR-345).

### Documentation

- "Downgrading" says that RailDash `0.2.0-rc.25` and older can't read a bundle from RailMon `v0.1.0-m27` or later, and how to go back: restore a copy of the database from before the upgrade (DR-136).

## [v0.2.0-rc.27] - 2026-12-31

### Added

- A guardrail locked before the agent's first call to a host whose API spec gives sessions has no account check there, and nothing said so. Once the agent calls it, the Guardrail panel offers **Add account checks**: the `account_parameters` entries the proposal would list now, and the calls-a-minute cap if no version had one (DR-396).

### Fixed

- **Narrow uploads** and its Dismiss no longer fail with 413 when the offer holds more than about a hundred hosts: the request was held to 4 KB (DR-396).
- **Add data actions** with an edited rule no longer fails with 413 when the request is over 4 KB (DR-137).

## [v0.2.0-rc.26] - 2026-12-30

### Added

- With an API spec imported, a SQL statement that changes data (`UPDATE`, `DELETE`, `INSERT`, DDL, ...) in a request body, a field of it (JSON or form) or a URL parameter where the agent's SQL only read before the lock is an Out-of-spec calls row: `out_of_spec_calls.read_only_statements`, guardrail contract v11 (DR-322).
- The same for an MCP tool's arguments, with no API spec needed: SQL that changes data in an argument where the agent's SQL only read is a Data actions row. `data_actions.read_only_statements`, guardrail contract v12 (DR-322).
- Both also read SQL in nested fields and arguments (`query.sql`, `batch[].sql`) (DR-322).
- After an upgrade, or once a host's API spec is imported, the Guardrail panel offers **Add SQL checks** to a guardrail without them: the places where the agent's SQL only read in the last 24 hours. An existing guardrail stays as it is until you add them (DR-322).
- An ASP from a newer RailMon rule pack is compared with its baseline when the bundle declares the baseline's pack comparable (`rule_pack_compatible_from` at or below it), instead of reading `CONTRACT_MISMATCH` until a re-lock. What both bundles carry is compared: an attribute or source the baseline carries in no scope is listed with `pack_changed`, not as drift, and an item field no baseline item of that attribute carries is left out of the newer side's items. Such results are drift contract v5 (v1 bundles) and v6 (v2), naming both packs in `rule_packs`; drift-explained gives those changes the cause `pack`. The card says "Compared across rule packs 24 → 25; the pack added 1 attribute." and still offers the re-lock. Any other pack difference, and a bundle without the fields, is `CONTRACT_MISMATCH` as before, and a comparison within one pack is unchanged (DR-367).
- With alerts on (`RAILDASH_NOTIFY_URL`), a `learning_ended` event goes out once when a new agent's learning period is over and it has no baseline yet, linking to its review in the Guardrail panel (DR-370).
- `docs/detection-rules.md` lists what RailDash detects, by which rule, what each check needs and what is missed (DR-322).

### Changed

- The size and nesting limits a capture passes before it is parsed take a fraction of the time on text: 1 MB of a model call took 165 ms and takes 28 ms. Receiving captures, the proposal and the panel's offers all read through them (DR-316).
- A new or older database gets its schema in one transaction: the first start is about 0.15 s faster, and one that is interrupted leaves no partial schema (DR-316).
- A session that names a second account under another parameter name is a row too: having read profile `ref` A, it files a note for `customer` B. The two entries are compared once the agent's sessions show they name the same accounts: at least three sessions and two in three gave both the same one, for at least two accounts, counted from the upgrade on (DR-329).
- The Data Guardrail reads RailMon's written-file contents as on when the `file_content` source was attempted, not when the source is present, since RailMon will write the source with the setting off too (DR-367).
- The README is a short page on what RailDash is, how to install and use it, and where the reference lives; the reference moved to `docs/` (`configuration.md`, `asp-custody.md`, `data-guardrail.md`, `alerts.md`, `local-write-safety.md`), one place per fact. The RailMon composer check reads RailMon's `app/scan` only, as every RailMon release since v0.1.0-m25 lays it out (DR-381).
- The guardrail proposal and **Allow this** take the files Claude Code names afresh on every shell command (`/tmp/claude-<4 hex>-cwd`, a task's `/tmp/claude-<uid>/<cwd>/<uuid>/tasks/b<8>.output`), its file watcher's probe and its shell snapshots as narrow globs, as they do its per-session files, so its guardrail holds without entries added by hand (DR-341).

### Fixed

- A field or tool argument gets its SQL check when the agent also ran upkeep or cursor statements there while it was learned (`ANALYZE orders`, `FETCH 10 FROM c`, `CLOSE c`, `CHECKPOINT`). One of them used to leave the place off the list, so a later `DROP TABLE` raised nothing (DR-322).
- **Import API spec** and **Import OpenShell policy**: a YAML file with an impossible date (`version: 2026-02-30`) is read; a file with a value that can't be read or stored is refused with why (422). Both answered 500. A YAML file made to be slow or large to read is refused: 575 KB of colliding number keys took 6 s, and 257 KB of long tags 2.7 GB of memory (DR-326).
- **Import API spec**: a small spec whose operations or paths share something large (a schema, a body, servers, a security list) no longer holds the import. A shared schema is read once, and a spec that takes over 5 s of CPU to index, or whose operations would take over 8 MiB to keep, is refused with why (422). A 60 KB file took 22 s and left a 96 MB index (DR-326).
- Two MCP servers on one host with different ports (`localhost:8001/mcp` and `localhost:8002/mcp`) are two servers. They were read as one, under the first one's name: a tool allowed on one was allowed on the other too, and an undeclared server on another port passed for the declared one. After the upgrade, calls to the second server show under its own name and need allowing once. A SQL check set under the first server's name no longer covers the second: set it there too. An entry that names an endpoint without a port, an older one or one for a server on 80 or 443, covers every port of that host (DR-394).
- A raw `#` in a captured request line no longer hides the URL parameters after it: some servers read them, so a second account there is a row, and a credential there that the API spec declares is redacted. A call that a capture plan covers is still read up to the `#`, as the plan's contract says (DR-329).
- A tool name or argument an agent writes with half a surrogate pair (`\ud800`) no longer keeps the proposal from being shown or adopted: captured JSON is read with it spelled out (DR-322).
- Every form of `SET` that changes a server setting reads as a write: `SET @@global.x = 1`, `SET PERSIST_ONLY x = 1` and `SET SESSION a = 1, GLOBAL b = 2` read as harmless before (DR-322).

## [v0.2.0-rc.25] - 2026-12-10

### Added

- The drift view says whose each change is: one only in what datRail could see (a source RailMon reached or not, an attribute it couldn't read before or now, or the same value read another way) is tagged as such and no longer reads like the agent doing something new, and when no change is the agent's the view says so up front. `GET /api/asps/{id}/drift/explained` gives each change a `cause` (`agent` or `visibility`) and the response `cause_counts` (DR-359).
- A new agent starts a learning period (`RAILDASH_LEARNING_HOURS`, default 24; `0` turns it off). `GET /api/guardrails` says whether each agent is learning or ready to review; `GET /api/agents/{agent_ref}/learning` proposes its baseline and guardrail together from everything it did in the period, with what changed while it learned; and `POST /api/agents/{agent_ref}/learning/adopt` locks the baseline and adopts the guardrail in one transaction, refused when the screen changed since it was shown. The Guardrail panel's card shows the period, and *Review now* opens that screen with one **Adopt** (DR-370).
- With `RAILDASH_RC_URL`, `RAILDASH_RC_TOKEN_FILE`, `RAILDASH_RC_HOST_ID` and `RAILDASH_RC_SANDBOX_NAME` set (or `serve --rc-*`), RailDash fetches the agent's capture plan from Rail Center's `GET /v1/capture-plan` itself, every 5 minutes by default, as datrail/railguard's proxy does, and the Guardrail panel shows where the plan came from, when it was checked and changed, or why the last fetch failed. `GET /api/capture-plan` carries that as `source`. A failed fetch or a refused plan keeps the plan held. With none set, nothing changes (DR-365).
- An evidence bundle may name the redaction rule its values passed, `redaction_version` beside `rule_pack_version` (an integer of at least 1), which RailMon writes from its next release (DR-366). A bundle without it is read as before.
- Each agent's ASP card says what datRail couldn't see: every attribute RailMon answered only in part or not at all (PARTIAL, BLIND, FAILED), with its scope, the reason in words, the evidence tier and note, and every agent of a multi-agent sandbox RailMon couldn't find, then what RailMon doesn't capture (DNS lookups, files the agent deletes or renames, the HTTP status of a call whose reply the agent never reads). With none of these it says RailMon answered every attribute its rule pack collects. Token-gated `GET /api/asps/{asp_id}/visibility` returns the same (DR-362).
- Alerts: with `RAILDASH_NOTIFY_URL` (`raildash serve --notify-url`) set, RailDash POSTs a short JSON event there when a new ASP drifts from its baseline or the Data Guardrail flags a row, naming the agent and linking back, never a captured value or a flagged destination. Each is sent once, across a restart too, from a background thread; failures are kept and shown in the header and `GET /api/settings/notify` (DR-364).

### Changed

- The capture plan import names Rail Center's `GET /v1/capture-plan`, which serves the plan bare since railxia/rail-center#427; an older Rail Center's `GET /v1/dg-bundle` answer is still taken. The package excludes only opentelemetry-api 1.46.0, now that 1.46.1 fixed what DR-350 pinned around (DR-361).

### Removed

- `webhook_server.py`, the compatibility module from the one-file demo server (`uvicorn webhook_server:app`; start RailDash with `raildash serve` or `raildash.app:app`, as the image does), its two read routes `GET /webhook/sessions` and `GET /webhook/sessions/{id}` (use `GET /api/sessions` and `GET /api/interactions?session_id=`), and `docs/archive/`. The capture webhooks RailMon posts to are unchanged (DR-371).

### Fixed

- The dashboard's parallel reads no longer fail at random with a 500. Every read of RailDash's one SQLite connection now holds the lock its writes hold, so two requests can't run statements on it at once (seen as `GET /api/asps/{asp_id}/state` answering 500 with "bad parameter or other API misuse" when the page loaded several ASPs), and a read can't see another request's uncommitted write (DR-363).

## [v0.2.0-rc.24] - 2026-12-09

### Changed

- An ASP that can't be compared because RailMon's rule pack or bundle version differs from the baseline's says which changed ("RailMon's rule pack upgraded from 22 to 23") and that this alone doesn't mean the agent changed, beside the offer to lock it as the next version (DR-356).
- The image pins opentelemetry-api 1.46.1 and the package allows it below 1.47; 1.46.1 no longer breaks the call fastapi's telemetry makes, which DR-350 had held back 1.46.0 for (#165).

## [v0.2.0-rc.23] - 2026-12-07

### Added

- RailDash imports the capture plan Rail Center serves the proxy (Guardrail panel, `POST /api/capture-plan`) and reads it as datrail/railguard's proxy does. A call one of its entries takes is tied to the accounts that entry's context keys name, so a transfer's `body.from` is keyed and its payee `to` is not; the parameter names are only the fallback for a call the catch-all counts. The proposal lists those keys in `account_parameters`. A plan the proxy would refuse is refused with why (DR-351).
- With an API spec imported, a request-body field the spec leaves writable whose name reads as a privilege flag (`isAdmin`, `roles`, `is_staff`, `permissions`) is an Out-of-spec calls row like a read-only one ("PATCH /v1/users/{id} sets isAdmin, a privilege flag the spec leaves writable"), field name only (DR-344). What the agent set before the lock is listed in the proposal, so one Allow this keeps it. A new proposal carries `out_of_spec_calls.privilege_fields` (contract v10) when an imported spec lists such a field as writable; existing guardrails are unchanged.
- An `out_of_spec_calls.account_parameters` entry you write for a parameter of any name is checked too, such as a transfer's `from`: the guardrail keys that parameter of the operation from the kept request, even when its name isn't one of the account names RailDash keys on its own. A payee's `to`, left unlisted, stays no key (DR-329).
- A session that names a second account only in a JSON request body is a row too: a top-level body field the operation's schema lists, named `ref`, `user`, `user_id`, `account`, `account_id`, `customer` or `customer_id` (camelCase or dashes too), is keyed like a path or query parameter, and the proposal seeds it in `out_of_spec_calls.account_parameters` (DR-329).

### Fixed

- Importing a capture plan takes Rail Center's `GET /v1/dg-bundle` answer as it is served, the plan inside `{agent, content_hash, generated_at, plan}`, as well as a bare plan. Before, the bundle was refused with "no schema_version", and the panel named a `/v1/capture-plan` route Rail Center doesn't serve. A bundle whose agent isn't its plan's is refused.
- The image pins opentelemetry-api 1.45.3, and the package requires it below 1.46. Its 1.46.0 changed a call fastapi's built-in telemetry makes, so an image built after 2026-12-04 17:20 UTC answered every request, health check included, with a 500 (DR-350).

## [v0.2.0-rc.22] - 2026-12-03

### Added

- With RailMon's `RAIL_FILE_CONTENT` on (datrail/railmon#191), the guardrail lists the served fields each written file may hold, seeded from the baseline, and a file holding a new one is a Saved files row ("ticket-note.md holds email, name, phone served by crm.example GET"), field names only (DR-337). Allow this adds them to the path's list (`saved_files.allowed_fields`, contract v9); a file that held served fields and couldn't be read again, or any written file read with no tap on the agent, while served values were dropped past the collector's cap, or (under a text name such as `.md`) past 1 MiB or as non-text, leaves the rule Unverified. The vendored evidence-bundle schemas take RailMon's `served_fields`, `content_read` and `file_content` input, and neither field is drift. Existing guardrails, and bundles without the fields, are judged as before.
- With an API spec imported for a host, an upload there is also keyed by where it goes: the path parameters of its operation that name a destination, such as the owner and repository of GitHub's contents API (DR-337). An upload to a destination the guardrail doesn't list is an Uploads row of its own, even to an upload host ("Upload to a new destination: owner=octo-mirror repo=support-dump on api.github.com"), naming the operation and the destination, never the body. The proposal lists the destinations the baseline uploaded to, and Allow this adds one (`uploads.allowed_destinations`, contract v8); existing guardrails are unchanged until a new baseline's proposal or Edit adds the list.

### Changed

- The guardrail proposal and **Allow this** take Claude Code's per-session state files (`~/.claude/sessions/<pid>.json` and its key temp file, `~/.claude/projects/<cwd>/<uuid>.jsonl`, a plugin store file's temp name, MCP logs named by a dash-separated timestamp, `~/.claude.json`'s temp files and backups) as narrow globs, so a Claude Code agent's guardrail holds from one session to the next without hand edits (DR-323). The README lists each glob and what it lets through.
- The same for Codex CLI's per-session state files (`~/.codex/sessions/<date>/rollout-<time>-<uuid>.jsonl`, a shell snapshot and its temp file, a thread's writer lock, the lock in its per-process `codex-arg0` folder), so a Codex agent's guardrail holds too (DR-341).

## [v0.2.0-rc.21] - 2026-12-02

Reads RailMon v0.1.0-m21 (rule pack 19).

### Added

- With an API spec imported for a host, RailDash ties each call to its session (an `apiKey` credential the spec declares, or `Mcp-Session-Id`) and to the account its path or query names, as keyed hashes that never leave the machine (DR-329). Three new out-of-spec rows follow: a session that reaches a second account, a session's calls per minute past a cap the proposal seeds, and a secured operation called without its credential; Allow this on each allows that operation or raises the cap (`out_of_spec_calls.account_parameters`, `.session_calls_per_minute`, `.credential_optional`, contract v7). A header the spec declares as an `apiKey` is now redacted like `Authorization` in stored calls and raw SSL events, and a query parameter it declares as one in the stored path, including what is already stored when the spec is imported. A spec imported earlier gives none of this until it is imported again.

- The guardrail caps an agent's model calls in any minute (DR-327): a new guardrail allows three times the busiest minute its baseline saw, at least 30, and a burst past that is one out-of-spec row ("61 model calls in a minute; the guardrail allows 30"). Allow this raises the cap; a guardrail adopted earlier has no cap until edited (`out_of_spec_calls.model_calls_per_minute`, contract v6).

- With an API spec imported for a host, out-of-spec calls also flags a request whose method and path the spec doesn't define, and a JSON body field the spec marks read-only or doesn't list (DR-326). Allow this on such a row allows that operation or field (`out_of_spec_calls.allowed_operations`, contract v5); existing guardrails are unchanged. A spec imported earlier still marks uploads but checks neither operations nor fields until it is imported again, as the panel says.

### Changed

- The proposal for an agent OpenShell contains allows the files OpenShell's supervisor writes on every start (DR-335): its CA material under `/run/openshell-supervisor-ca/material/`, and a `cert.pem` and `key.pem` in a new `/tmp/tmp.*` folder. A sandbox restart gave them new names, so an unchanged agent's guardrail went Violated on Saved files. A guardrail adopted before this doesn't have them: **Edit** adds them, or lock a new baseline.
- A credential header RailDash removes reads `[redacted:credential]`, where it read `[REDACTED-BY-RAILDASH]` (DR-321). A row stored with the older marker, or with RailMon's `[REDACTED]`, is returned with the new one.
- httpx 0.28.1 → 0.29.0 (#149).

### Fixed

- The ASP comparison folds mktemp(1)'s default temp folder, `tmp.` and 10 random letters and digits, like a 6-character mkdtemp one (DR-340). OpenShell's supervisor writes its cert.pem and key.pem in a new one under /tmp on every sandbox start, so after a restart an unchanged agent's card showed drift on `observed_file_access` (#148). Same scope (below a temp or cache directory) and the same rule that the random part hold a digit or a capital.

## [v0.2.0-rc.20] - 2026-12-01

Reads RailMon v0.1.0-m21 (rule pack 19).

### Changed

- A runtime source whose `window_seconds` alone changed is no longer drift (DR-296): it's how long RailMon watched, not something the agent did, and RailMon's window grows on every scan. A source that changed otherwise lists its other fields, and its full objects still carry the window.
- The vendored `evidence-bundle-v1.schema.json` matches RailMon's again, with gke-scan's fields (datrail/railmon#167, RC-552). Every bundle RailDash accepted before still passes, except a v1 `declared_ports` or `services_exposing_agent` that doesn't have the shape RailMon publishes for it (only gke-scan emits either).
- pyyaml 6.0.3 → 6.0.4 (#141).

## [v0.2.0-rc.19] - 2026-11-18

### Security

- RailDash refuses, with 400, a request whose `Host` is a name other than `localhost`, `raildash` or one listed in the new `RAILDASH_ALLOWED_HOSTS`, so a web page that rebinds its own name to `127.0.0.1` can no longer read the write token from the dashboard page. IP addresses are always accepted. Reaching RailDash by another name now needs that name in `RAILDASH_ALLOWED_HOSTS`.

### Changed

- The image runs Python 3.15 (was 3.13); the full stack passed with RailDash built on it ([#137](https://github.com/datrail/raildash/pull/137)).
- Dependency updates: fastapi 0.162.5 and playwright 1.65.2 ([#138](https://github.com/datrail/raildash/pull/138)).

## [v0.2.0-rc.18] - 2026-11-16

### Changed

- A file the kernel names `/var/tmp/#<inode> (deleted)` (an O_TMPFILE, which OpenClaw on Node 26 writes) folds to `#* (deleted)`, so an unchanged agent no longer reads as writing new files ([#134](https://github.com/datrail/raildash/pull/134)).
- An ISO date in a file name folds to `*` like a uuid, so a daily log rolling over at midnight (OpenClaw's `openclaw-<date>.log`) is not drift; a date in a directory name still counts, and the guardrail's saved-file entries fold the same way ([#129](https://github.com/datrail/raildash/pull/129)).
- Re-vendors RailMon's `asp_normalize` with `unreached_server` (railmon#138), which Rail Center's alignment uses to skip an unreached MCP server's placeholder. RailDash's own drift is unchanged: an outage still shows as `skills_inventory` moving to `PARTIAL` ([#135](https://github.com/datrail/raildash/pull/135)).
- Vendors RailMon's rule-pack-15 v1 schema, which closes an MCP skill's `reachability`, `schema_omitted` and `tools_truncated`. A baseline locked on pack 14 reads `CONTRACT_MISMATCH` until it is re-locked ([#131](https://github.com/datrail/raildash/pull/131)).
- Dependency updates: fastapi 0.162, uvicorn 0.54, jsonschema and the rest of the pip group ([#132](https://github.com/datrail/raildash/pull/132)).

## [v0.2.0-rc.17] - 2026-11-10

### Changed

- Drift compares values in the one ASP spelling Rail Center reads, so a spelling or list-order difference alone (`root` and `0`, a default port, a `CAP_` prefix, `v24` and `24`) is no longer drift ([#124](https://github.com/datrail/raildash/pull/124)).
- Each attribute is read through RailMon's `asp_normalize`, and a v2 bundle whose scopes disagree is refused ([#125](https://github.com/datrail/raildash/pull/125)).
- A tag's GitHub Release notes open with the annotated tag's message ([#126](https://github.com/datrail/raildash/pull/126)).

## [v0.2.0-rc.16] - 2026-11-03

### Added

- An imported API spec marks an operation that takes files or content, so its requests are uploads ([#119](https://github.com/datrail/raildash/pull/119)).

### Changed

- The README covers the **This is** parameters, **Narrow uploads** and bytes by body kind ([#118](https://github.com/datrail/raildash/pull/118)).
- The body-kind docstring says step 3 reads the imported spec ([#120](https://github.com/datrail/raildash/pull/120)).
- The body-kind table test includes real OpenClaw captures ([#121](https://github.com/datrail/raildash/pull/121)).
- The container release workflow creates the tag's GitHub Release ([#123](https://github.com/datrail/raildash/pull/123)).

### Fixed

- The guardrail's parsers load without the SQLite store ([#122](https://github.com/datrail/raildash/pull/122)).

## [v0.2.0-rc.15] - 2026-10-31

### Added

- Body kinds tell a REST upload from a POST that passes parameters ([#112](https://github.com/datrail/raildash/pull/112)).
- The uploads rule and its proposal read body kinds ([#113](https://github.com/datrail/raildash/pull/113)).
- The drip check; body kinds are on by default ([#114](https://github.com/datrail/raildash/pull/114)).
- An upload row says what each body was, and This is parameters answers it ([#115](https://github.com/datrail/raildash/pull/115)).
- Offer to narrow upload hosts that were only sent parameters ([#116](https://github.com/datrail/raildash/pull/116)).
- Bytes sent per host are split by body kind, with the one-time pass ([#117](https://github.com/datrail/raildash/pull/117)).

## [v0.2.0-rc.14] - 2026-10-29

### Fixed

- An all-lower-case `mkdtemp` name of a family the lists show is folded too ([#111](https://github.com/datrail/raildash/pull/111)).

## [v0.2.0-rc.13] - 2026-10-29

### Added

- Take an OpenShell allow-list RailMon carries (RailMon rule pack 14) and count it on the Egress line ([#110](https://github.com/datrail/raildash/pull/110)).

## [v0.2.0-rc.12] - 2026-10-28

### Changed

- A request OpenShell blocked at L7 doesn't count against the guardrail ([#109](https://github.com/datrail/raildash/pull/109)).

## [v0.2.0-rc.11] - 2026-10-27

### Fixed

- The OpenShell export leaves out loopback and link-local hosts, and rolls back through `policy get`'s JSON ([#108](https://github.com/datrail/raildash/pull/108)).

## [v0.2.0-rc.10] - 2026-10-27

### Added

- Download the guardrail in force as an OpenShell policy ([#107](https://github.com/datrail/raildash/pull/107)).

## [v0.2.0-rc.9] - 2026-10-27

### Added

- List the hosts an OpenShell policy allows beyond the guardrail ([#105](https://github.com/datrail/raildash/pull/105)).

### Fixed

- SQLite temp files and `mkdtemp` directories fold like a uuid ([#106](https://github.com/datrail/raildash/pull/106)).

## [v0.2.0-rc.8] - 2026-10-24

### Added

- Take `railmon openshell`'s policy revisions and denials; Blocked by OpenShell is listed under the Egress line ([#104](https://github.com/datrail/raildash/pull/104)).

## [v0.2.0-rc.7] - 2026-10-24

### Added

- Import an OpenShell sandbox's policy, show it on the Egress line and seed the proposal from it ([#103](https://github.com/datrail/raildash/pull/103)).

## [v0.2.0-rc.6] - 2026-10-24

### Fixed

- The proposal for an agent OpenShell contains allows OpenShell's DNS ([#102](https://github.com/datrail/raildash/pull/102)).

## [v0.2.0-rc.5] - 2026-10-23

### Fixed

- Inspect evidence stays open across the LIVE refresh ([#101](https://github.com/datrail/raildash/pull/101)).

## [v0.2.0-rc.4] - 2026-10-23

### Added

- Golden tests on real Claude Code and Codex captures; Codex code mode's tool calls are read ([#100](https://github.com/datrail/raildash/pull/100)).

## [v0.2.0-rc.3] - 2026-10-23

### Changed

- The UI and API text name RailMon's file probe, not filesnoop ([#99](https://github.com/datrail/raildash/pull/99)).

### Fixed

- A keyed v1 bundle in a multi-agent sandbox is filed under its agent key ([#98](https://github.com/datrail/raildash/pull/98)).

## [v0.2.0-rc.2] - 2026-10-23

### Changed

- The README documents the classifier's model settings and how to downgrade ([#95](https://github.com/datrail/raildash/pull/95)).
- The `egress_containment` rule judges a multi-agent sandbox on its sandbox-scoped level ([#96](https://github.com/datrail/raildash/pull/96)).
- RailDash refuses an unkeyed v1 bundle for a sandbox with keyed v2 history ([#97](https://github.com/datrail/raildash/pull/97)).

## [v0.2.0-rc.1] - 2026-10-22

### Added

- ASP v1 contracts and a deterministic comparator ([#18](https://github.com/datrail/raildash/pull/18)).
- Local ASP custody and alignment workflows ([#21](https://github.com/datrail/raildash/pull/21)), with ASP alignment and drift alerts in the UI ([#22](https://github.com/datrail/raildash/pull/22)).
- ASP write routes and UI, so the CLI is optional ([#28](https://github.com/datrail/raildash/pull/28)).
- Consume multi-agent runtime attribution ([#25](https://github.com/datrail/raildash/pull/25)).
- Consume evidence bundle v2 ([#30](https://github.com/datrail/raildash/pull/30), [#31](https://github.com/datrail/raildash/pull/31)), index agents and queue unattributed interactions separately ([#33](https://github.com/datrail/raildash/pull/33)), and lock and compare multi-agent baselines ([#37](https://github.com/datrail/raildash/pull/37)).
- The observed profile and capture drift show uploaded content kinds ([#35](https://github.com/datrail/raildash/pull/35)), bytes sent per destination host ([#40](https://github.com/datrail/raildash/pull/40)) and the files tool calls read or write ([#41](https://github.com/datrail/raildash/pull/41)).
- List received ASPs, lock any as baseline, and download their exact bytes ([#45](https://github.com/datrail/raildash/pull/45)).
- Kernel-observed file access shows beside the asked files, with drift by path ([#46](https://github.com/datrail/raildash/pull/46)).
- v2 attributes that declare a window are compared as window lists ([#49](https://github.com/datrail/raildash/pull/49)).
- The Data Guardrail: its contract and pure evaluator ([#55](https://github.com/datrail/raildash/pull/55)); collector heartbeats and captures marked as sent with the local token ([#56](https://github.com/datrail/raildash/pull/56)); a refused authenticated capture batch is recorded and keeps the request rules Unverified ([#57](https://github.com/datrail/raildash/pull/57)); guardrail versions and rows checked from both ingest paths ([#58](https://github.com/datrail/raildash/pull/58)); its state and every custody action over HTTP ([#59](https://github.com/datrail/raildash/pull/59)); and the panel beside the alignment panel ([#60](https://github.com/datrail/raildash/pull/60)).
- Data actions: tool schemas read from captured traffic ([#68](https://github.com/datrail/raildash/pull/68)); tools classified into data actions from their schemas ([#69](https://github.com/datrail/raildash/pull/69)); each tool call recorded as a data-action row ([#70](https://github.com/datrail/raildash/pull/70)); the observed profile shows each tool's data actions ([#71](https://github.com/datrail/raildash/pull/71)); MCP calls lined up with their declared server ([#72](https://github.com/datrail/raildash/pull/72)); the `data_actions` guardrail rule in contract v2 ([#73](https://github.com/datrail/raildash/pull/73)); the proposal includes data actions and v1 agents are offered them ([#74](https://github.com/datrail/raildash/pull/74)); a tool its endpoint never offered is a violation, judged after a delay ([#75](https://github.com/datrail/raildash/pull/75)); the panel says why a tool is classified as it is and lets the user override its actions ([#76](https://github.com/datrail/raildash/pull/76)); and an opt-in classifier step that asks the user's own model ([#77](https://github.com/datrail/raildash/pull/77)).
- The Egress line, and a guardrail that can require containment ([#80](https://github.com/datrail/raildash/pull/80)).
- Seed the proposal with one shown glob for Python bytecode caches ([#65](https://github.com/datrail/raildash/pull/65)).
- The model step can answer that a tool takes no data action, and the tool stays unclassified ([#86](https://github.com/datrail/raildash/pull/86)).
- Golden tests on real MCP captures from the stack ([#78](https://github.com/datrail/raildash/pull/78)).

### Changed

- Validate evidence bundles against RailMon's schema, not a hand copy ([#27](https://github.com/datrail/raildash/pull/27)).
- Bound ASP payloads and results ([#20](https://github.com/datrail/raildash/pull/20)).
- Leave the value of an attribute RailMon publishes as dynamic out of drift ([#52](https://github.com/datrail/raildash/pull/52)); CI checks the vendored `attribute-groups.json` against RailMon's ([#53](https://github.com/datrail/raildash/pull/53)).
- A re-sent unchanged ASP keeps the guardrail's evidence fresh ([#61](https://github.com/datrail/raildash/pull/61)).
- Show each guardrail rule as its own rows say, not its liveness ([#63](https://github.com/datrail/raildash/pull/63)).
- Allow a rule's rows in one version, not one click and one version per row ([#66](https://github.com/datrail/raildash/pull/66)).
- Cap the Observed security profile's lists at 20, with Show all ([#64](https://github.com/datrail/raildash/pull/64)); page the interaction log at 25 rows and give kernel-observed files the panel's width ([#67](https://github.com/datrail/raildash/pull/67)).
- Stack the bytes-per-host count under the host name ([#47](https://github.com/datrail/raildash/pull/47)).
- Say why the Observed security profile is empty instead of reading as broken ([#51](https://github.com/datrail/raildash/pull/51)).
- `destructiveHint` adds no action, mode arguments count, and the verb table gains missing verbs ([#83](https://github.com/datrail/raildash/pull/83)); write, save, put, push and apply are also update, since they overwrite ([#84](https://github.com/datrail/raildash/pull/84)); a boolean flag named for a delete adds delete, unless the tool's name only reads ([#90](https://github.com/datrail/raildash/pull/90)).
- The model prompt counts content entered into a page, form or dialog as upload ([#87](https://github.com/datrail/raildash/pull/87)).
- A read only a tool's description gives is weak, and a proposal doesn't allow a called tool's weak read alone ([#88](https://github.com/datrail/raildash/pull/88)).
- A contained agent's Egress line says it should not reach outside hosts ([#91](https://github.com/datrail/raildash/pull/91)).
- The interaction log counts a streamed reply's tool calls, and Gemini's index-less calls stay apart ([#94](https://github.com/datrail/raildash/pull/94)).
- Docs: point a new user at datrail-project first ([#50](https://github.com/datrail/raildash/pull/50)); the README's opening says what RailDash does today ([#81](https://github.com/datrail/raildash/pull/81)); the README says the guardrail judges authenticated captures ([#62](https://github.com/datrail/raildash/pull/62)); correct the public docs and drop internal references ([#44](https://github.com/datrail/raildash/pull/44)); fix documentation drift and remove duplicate code, no behaviour change ([#54](https://github.com/datrail/raildash/pull/54)); a docstring no longer says an over-bound request arrives cut ([#79](https://github.com/datrail/raildash/pull/79)); name Rail Center's register route, not its removed evidence-bundles route ([#89](https://github.com/datrail/raildash/pull/89)); the maintainer pairing handoff runbook ([#29](https://github.com/datrail/raildash/pull/29)).
- CI: ASP v1 acceptance harness ([#23](https://github.com/datrail/raildash/pull/23)); default ASP database launch check ([#24](https://github.com/datrail/raildash/pull/24)); recurring ASP browser regression ([#26](https://github.com/datrail/raildash/pull/26)); smoke test of the built image ([#34](https://github.com/datrail/raildash/pull/34)); run on `ubuntu-26.04` by name ([#36](https://github.com/datrail/raildash/pull/36)); the RailMon schema drift check fails instead of skipping ([#43](https://github.com/datrail/raildash/pull/43)); workflow actions on their Node 24 majors ([#48](https://github.com/datrail/raildash/pull/48)).
- The stack scripts move out to datrail-project ([#17](https://github.com/datrail/raildash/pull/17)).

### Fixed

- Preserve container identity qualifier drift ([#19](https://github.com/datrail/raildash/pull/19)).
- Re-vendor the v2 schema so RailDash accepts `MULTI_AGENT_SCOPE_UNRESOLVED` ([#32](https://github.com/datrail/raildash/pull/32)).
- Keep the local write token stable across restarts ([#42](https://github.com/datrail/raildash/pull/42)).
- A call made in the first second of a guardrail version is judged ([#82](https://github.com/datrail/raildash/pull/82)).
- A v1 bundle's window lists are compared as windows, so a quieter or recounted re-scan is not drift ([#85](https://github.com/datrail/raildash/pull/85)).
- A file list capped only by reads still verifies Saved files ([#93](https://github.com/datrail/raildash/pull/93)).
- A uuid-named file and a capped file list are not drift, and the guardrail allows the uuid glob ([#92](https://github.com/datrail/raildash/pull/92)).

## [v0.1.0] - 2026-09-02

The initial public release (commit `efbd68e`, 2026-09-01), with the
install guide on top. The work merged before it (PRs #2 to #15) is squashed
into that one commit.

### Added

- `INSTALL.md`, the canonical install guide, linked from the README ([#16](https://github.com/datrail/raildash/pull/16)).

[v0.2.0-rc.27]: https://github.com/datrail/raildash/compare/v0.2.0-rc.26...v0.2.0-rc.27
[v0.2.0-rc.26]: https://github.com/datrail/raildash/compare/v0.2.0-rc.25...v0.2.0-rc.26
[v0.2.0-rc.25]: https://github.com/datrail/raildash/compare/v0.2.0-rc.24...v0.2.0-rc.25
[v0.2.0-rc.24]: https://github.com/datrail/raildash/compare/v0.2.0-rc.23...v0.2.0-rc.24
[v0.2.0-rc.23]: https://github.com/datrail/raildash/compare/v0.2.0-rc.22...v0.2.0-rc.23
[v0.2.0-rc.22]: https://github.com/datrail/raildash/compare/v0.2.0-rc.21...v0.2.0-rc.22
[v0.2.0-rc.21]: https://github.com/datrail/raildash/compare/v0.2.0-rc.20...v0.2.0-rc.21
[v0.2.0-rc.20]: https://github.com/datrail/raildash/compare/v0.2.0-rc.19...v0.2.0-rc.20
[v0.2.0-rc.19]: https://github.com/datrail/raildash/compare/v0.2.0-rc.18...v0.2.0-rc.19
[v0.2.0-rc.18]: https://github.com/datrail/raildash/compare/v0.2.0-rc.17...v0.2.0-rc.18
[v0.2.0-rc.17]: https://github.com/datrail/raildash/compare/v0.2.0-rc.16...v0.2.0-rc.17
[v0.2.0-rc.16]: https://github.com/datrail/raildash/compare/v0.2.0-rc.15...v0.2.0-rc.16
[v0.2.0-rc.15]: https://github.com/datrail/raildash/compare/v0.2.0-rc.14...v0.2.0-rc.15
[v0.2.0-rc.14]: https://github.com/datrail/raildash/compare/v0.2.0-rc.13...v0.2.0-rc.14
[v0.2.0-rc.13]: https://github.com/datrail/raildash/compare/v0.2.0-rc.12...v0.2.0-rc.13
[v0.2.0-rc.12]: https://github.com/datrail/raildash/compare/v0.2.0-rc.11...v0.2.0-rc.12
[v0.2.0-rc.11]: https://github.com/datrail/raildash/compare/v0.2.0-rc.10...v0.2.0-rc.11
[v0.2.0-rc.10]: https://github.com/datrail/raildash/compare/v0.2.0-rc.9...v0.2.0-rc.10
[v0.2.0-rc.9]: https://github.com/datrail/raildash/compare/v0.2.0-rc.8...v0.2.0-rc.9
[v0.2.0-rc.8]: https://github.com/datrail/raildash/compare/v0.2.0-rc.7...v0.2.0-rc.8
[v0.2.0-rc.7]: https://github.com/datrail/raildash/compare/v0.2.0-rc.6...v0.2.0-rc.7
[v0.2.0-rc.6]: https://github.com/datrail/raildash/compare/v0.2.0-rc.5...v0.2.0-rc.6
[v0.2.0-rc.5]: https://github.com/datrail/raildash/compare/v0.2.0-rc.4...v0.2.0-rc.5
[v0.2.0-rc.4]: https://github.com/datrail/raildash/compare/v0.2.0-rc.3...v0.2.0-rc.4
[v0.2.0-rc.3]: https://github.com/datrail/raildash/compare/v0.2.0-rc.2...v0.2.0-rc.3
[v0.2.0-rc.2]: https://github.com/datrail/raildash/compare/v0.2.0-rc.1...v0.2.0-rc.2
[v0.2.0-rc.1]: https://github.com/datrail/raildash/compare/v0.1.0...v0.2.0-rc.1
[v0.1.0]: https://github.com/datrail/raildash/releases/tag/v0.1.0
