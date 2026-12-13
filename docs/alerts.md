# Alerts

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
periods about once a minute. An event carries the agent's identity as
RailDash names it (a compose agent's includes its `host_id`). It never
carries a captured body, header or query value, file content or token, nor
the destination host or item the guardrail flagged. `id` is the same on a retry, so a receiver can
drop a repeat.

Events are kept in the database, so one is sent once across a restart too,
by a background thread: ingest never waits for it. A send is tried four
times with backoff, 5 s each, and a redirect is refused. An event that still
fails stays failed: it is kept and shown, not sent again. Only the running
server records alerts: an ASP loaded with `raildash asp load` from the CLI
sends none. The header shows
where alerts go (the host only) and how many were sent or failed;
`GET /api/settings/notify` gives the same, with the last failure's reason.
