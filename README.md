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

```mermaid
flowchart LR
  agent[Agent] --> railmon[RailMon]
  railmon -->|JSONL file or webhook| raildash[RailDash]
  raildash --> sqlite[(SQLite)]
  browser[Local browser] --> raildash
```

## Install

With the full stack, RailDash comes as the published image
`ghcr.io/datrail/raildash`; datrail-project's
[INSTALL.md](https://github.com/datrail/datrail-project/blob/master/INSTALL.md)
covers prerequisites, platform support, settings (including the RailDash
token), published images, verification and troubleshooting.

On its own, RailDash needs Python 3.10+:

```bash
git clone https://github.com/datrail/raildash.git
cd raildash
pip install -e .
```

## Use

See it with sample data first: `make demo` (needs `venv` and `make`) imports
[`tests/fixtures/capture.jsonl`](tests/fixtures/capture.jsonl) and serves
the dashboard at <http://127.0.0.1:8000/>.

Load a RailMon capture file:

```bash
raildash load capture.jsonl --serve
```

Loading the same capture again adds nothing: records are keyed by RailMon's
content-derived `interaction_id`.

Or receive live interactions: start RailDash, then point RailMon's
collector at its webhook.

```bash
raildash serve
docker run --rm --privileged --pid host --network host railmon collect \
  --mode http --webhook http://127.0.0.1:8000/webhook/http-interactions
```

`railmon collect` is the command of the RailMon container image (`railmon`
here is an image built from the [RailMon](https://github.com/datrail/railmon)
repository), so it exists only inside that container. A native RailMon build
runs the collector binary directly with the same `--mode`/`--webhook` flags
and no `collect` command; see RailMon's README.

RailMon's scanner delivers evidence bundles to `POST /v1/evidence-bundles`
with RailDash's local write token; `raildash asp load` takes a bundle file.
Everything else, from locking a baseline to adopting a guardrail, is done in
the dashboard.

`raildash serve` binds `127.0.0.1:8000`; `--host` and `--port` change it.
The database is `raildash.db` in the current directory unless `--db` or
`RAILDASH_DB` names another (`/data/raildash.db` in the image).

## Reference

| Topic | Where |
| --- | --- |
| Every setting and where it is described | [docs/configuration.md](docs/configuration.md) |
| ASPs: locking, drift, rule packs, evidence-bundle ingest, multi-agent collections | [docs/asp-custody.md](docs/asp-custody.md) |
| What is detected, by which rule, and what is missed | [docs/detection-rules.md](docs/detection-rules.md) |
| The Data Guardrail: rules, routes, API specs, capture plans, OpenShell | [docs/data-guardrail.md](docs/data-guardrail.md) |
| Alerts to a webhook | [docs/alerts.md](docs/alerts.md) |
| The local write token, the `Host` check and the capture webhooks | [docs/local-write-safety.md](docs/local-write-safety.md) |
| ASP size limits | [docs/asp-v1-limits.md](docs/asp-v1-limits.md) |
| ASP acceptance run | [docs/asp-v1-acceptance.md](docs/asp-v1-acceptance.md) |
| HTTP API | [openapi.yaml](openapi.yaml) |
| Changes by release | [CHANGELOG.md](CHANGELOG.md) |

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
make test           # unit tests
make browser-test   # the dashboard in Chromium (playwright install chromium first)
make lint           # the static front end
```

See [CONTRIBUTING.md](CONTRIBUTING.md).

## Related projects

- [RailMon](https://github.com/datrail/railmon) scans and captures agents.
- [datrail-project](https://github.com/datrail/datrail-project) runs RailMon
  and RailDash together.
- [RailGuard](https://github.com/datrail/railguard) carries the proxy that
  injects `x-rail` tickets and the gateway that checks them.

## License

Apache-2.0. See [LICENSE](LICENSE) and [NOTICE](NOTICE).
