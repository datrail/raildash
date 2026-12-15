# Security Policy

RailDash receives captured agent traffic from RailMon over a webhook and shows
it in a local dashboard. The interactions it holds are request and response
bodies from somebody's agent, unredacted — so the data in a running RailDash is
as sensitive as the traffic that produced it.

## Reporting a vulnerability

**Please do not open a public issue for a security problem.**

Use the repository's **Security** tab to open a private vulnerability report.

Please include what an attacker can do (not only what is wrong), the version or
commit, the smallest reproduction you have, and whether you have told anyone
else.

## What to expect

| | |
| --- | --- |
| Acknowledgement | within 3 working days |
| First assessment | within 10 working days |
| Progress | at least every 10 working days until it closes |

We ask for **90 days** before public disclosure and will usually be much
faster. We will credit you unless you would rather not be named, and if we
disagree that a report is a vulnerability we will say so plainly rather than
let it go quiet.

## What this repository actually is, today

Read this before reporting — the component is smaller than its name suggests,
and a report against a capability it does not have costs us both time.

RailDash has two unauthenticated write routes:

```
POST /webhook/events              raw SSL events from RailMon
POST /webhook/http-interactions   parsed HTTP interactions
```

Both also take the local write token as an optional `X-RailDash-Token`; a
batch with it is stored as authenticated, and one without it is still stored,
marked unauthenticated. Only authenticated captures, and heartbeats posted to
the token-gated `POST /webhook/heartbeat`, are what the Data Guardrail reads, so a
fabricated capture is stored but never judged.

Its Agent Security Profile routes (evidence-bundle ingest, lock, baseline,
switch, accept drift, retention change, prune, and the reads that return
exact evidence), and every Data Guardrail route, require the local write
token in an `X-RailDash-Token` header.
[docs/local-write-safety.md](docs/local-write-safety.md) describes it.

The dashboard, its `/api/*` query routes and FastAPI's OpenAPI pages can read
the resulting SQLite database. The write routes accept UTF-8 JSON only. A request is capped
by route: 16 MiB for the capture webhooks, 1 MiB by default for an evidence
bundle, and 4 KiB for `POST /webhook/heartbeat` and the ASP control routes.
The capture webhooks also cap a batch at 1,000 items, and a JSON body is
refused past 2,200,000 tokens of structure, an 8 MiB scalar, or 128 levels
of nesting. RailMon splits a default batch using its actual
serialized size, including JSON escaping, before posting. The independent
limits prevent the wire allowance from becoming an unbounded Python object
tree. Parsing runs outside the async event loop. Credential headers — including
the `x-rail` ticket — are redacted before the raw interaction is persisted.

It does **not** register agents, issue tickets, evaluate policy, or record
gateway refusals. There is no ticket-minting or signing surface here to
attack, because there is no ticket-minting surface at all.

Known and deliberate, in the current scope:

- **No authentication and no authorisation on captures.** Any caller that can
  reach the port can post interactions and read every session. The local
  write token guards the Agent Security Profile routes listed above and
  `POST /webhook/heartbeat`; on the capture webhooks it is optional and only
  marks a batch as authenticated, which is all the Data Guardrail reads.
- **No tenancy.** `GET /api/sessions` and `GET /api/interactions` return every
  session to any caller.
- **No source authentication.** A process that can reach either webhook can
  submit fabricated capture data. Browsers cannot use a CORS-simple
  `text/plain` request to do so, but another local process can.
- **State is persisted in SQLite.** Deleting the database (or using an
  unmounted container filesystem) deletes the stored capture; restarting the
  process does not.
- **One process owns one database.** RailDash holds an exclusive SQLite lock so
  a second or older process cannot write around a credential migration. Run one
  process per database; additional processes need separate database paths.

When a database created by a version before 0.2.0 is first opened, RailDash
redacts credential headers in bounded batches, enables SQLite secure deletion,
and truncates the WAL before marking the migration complete. This removes the
old bytes from the active database files. It cannot erase copies outside those
files — backups, volume snapshots, exported captures, and filesystem snapshots
must be deleted separately, and any credential that may have reached one
should be rotated.

The README calls these out as gaps to close before this is a production
dashboard, and they are — they are not a permanent design contract. But they
*are* the current state, so reporting "RailDash has no authentication" tells us
what we already say.

## What is in scope

- Anything that reaches beyond the process: command injection, path traversal,
  reading files off the host, SSRF out of the webhook handlers.
- Anything that makes RailDash appear to have verified something it did not —
  a stand-in that quietly looks trustworthy is worse than one that is obviously
  not.
- Denial of service that a single request within the documented body and batch
  limits can cause, or a way to bypass either limit.
- Anything in the dashboard's HTML output that lets captured traffic execute in
  a viewer's browser. Captured data is attacker-influenced by definition — an
  agent talks to the open internet — so it must never be rendered as markup.

Out of scope: the deliberate gaps above, and vulnerabilities in FastAPI,
Uvicorn or other dependencies (report those upstream; we will help).

## Deployment expectation

RailDash is built to run locally alongside the components it displays. The CLI
binds `127.0.0.1` by default. The image binds `0.0.0.0` inside its container so
a published port can reach it, but the documented `docker run` maps that port
to host loopback only. With no authentication, anything that can reach the port
can read every captured interaction; keep it on loopback or behind something
that authenticates until the gaps above are closed.

A web page in a browser on the same machine is kept out of the write token by
two things: the token is only in the page RailDash serves, and RailDash refuses
a request whose `Host` names another site, so a page that rebinds its own name
to `127.0.0.1` gets a 400 rather than that page. Names you reach RailDash by
are added with `RAILDASH_ALLOWED_HOSTS`; setting it to `*` removes this
protection.
