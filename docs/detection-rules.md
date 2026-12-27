# What RailDash detects, and how

Every detection is a fixed rule that compares what [RailMon](https://github.com/datrail/railmon)
captured with what you adopted for that agent: its baseline and its
guardrail. By default no model is called.

You can turn on a model in one place: to name what an MCP tool does from its
schema, when the rules can't tell
([the classifier's model step](data-guardrail.md#the-data-action-classifiers-model-step)).
It is asked in the background about a tool's schema, not about each call. It
is sent the tool's name, description and argument schema, and no other
captured traffic. Without it, or before it answers, such a tool is flagged
unless you allow it.

## The rules

"Before" is what the agent did before you adopted the guardrail. "Spec" means
you imported that host's OpenAPI file; a check that needs one is skipped
without it. Import it before you adopt: the checks marked † are set up from it
then. For a spec imported later, add them with **Edit** or adopt a new
baseline's proposal.

| What is flagged | How it is decided | Needs |
| --- | --- | --- |
| Change in the agent's setup or observed behaviour | The new Agent Security Profile differs from the locked baseline | |
| Data sent to a new host | A file, a large body, model or MCP traffic, or a body RailDash can't read goes to a host not allowed uploads. Small parameters count too past a daily total | |
| Request over a host's size cap | The body is larger than the cap you set for that host | |
| Data sent to a new repository, bucket or project † | The destination in the path isn't one it uploaded to before | Spec, and an upload to such a destination before |
| Call to an undeclared host or MCP server | The host or server isn't on the allowed list | |
| MCP tool doing more than it may | The tool's actions (read, upload, update, delete, execute), read from its name and schema, aren't all allowed for it. Also a call with an undeclared argument, one RailDash can't read, or a tool the server didn't offer | |
| API call that isn't in the spec, or a field that is read-only or unlisted | Method, path and body fields are matched to the spec | Spec |
| Privilege flag not set before † | A writable field whose name reads as a privilege (`role`, `isAdmin`) | Spec |
| SQL that writes where the agent only read † | The statement's verbs, in an API call's body, a field of it (nested or a form's) or a URL parameter, or in an MCP tool's argument | A read-only query in that place before; for an API call, also the spec |
| Second account in one session † | The session names another account than its first, under the same parameter or one that sessions have shown to match | Spec, a call to that host before, and a readable session (below) |
| Call without its credential | The spec requires an `apiKey` that the call doesn't carry | Spec, with an `apiKey` RailDash can read (below) |
| Burst of calls in one session † | More calls in 60 seconds than the cap: three times the busiest minute any one session had before, at least 30 | Spec, a call to a host with one before, and a readable session (below) |
| Burst of model calls | The same cap, from the agent's busiest minute of model calls before | |
| File written to a new path | The path matches no allowed path | |
| Served data saved to a file | The file holds a response field that path didn't hold before | RailMon's `RAIL_FILE_CONTENT=on` before you adopt |
| Open port | The agent listens where no entry allows it | |
| Uncontained egress | The sandbox's network settings are open where the guardrail requires containment | |

A readable session is an `Mcp-Session-Id`, or an `apiKey` the spec declares in
the query or in a header RailDash doesn't redact. `Authorization`, cookies and
common key headers such as `X-Api-Key` and `X-Auth-Token` are redacted, so
they don't count.

[data-guardrail.md](data-guardrail.md) has each rule in full, with what
**Allow this** changes.

## What is missed

- A session whose first call already names someone else's account. RailDash
  takes the first account as the session's own.
- A second account or a burst of calls when the session is carried only in a
  redacted header, and a call missing a credential that would be in one.
- An account under a parameter name RailDash doesn't recognize, such as a
  transfer's `from`, until you add it with **Edit**.
- A write inside a SQL function called by name (`SELECT setval(...)`), and SQL
  in a multipart form or the URL's path.
- A privilege field with an ordinary name (`tier`, `plan`), unless the spec
  marks it read-only.
- DNS lookups, and files the agent deletes or renames: RailMon doesn't
  capture them.
- A sandbox running two or more agents: of the guardrail's rules only egress is
  checked, and the others read *Unverified*.
- What you allowed when you adopted the guardrail.

A rule reads *Unverified*, not *Held*, when its evidence is missing: no recent
signal from RailMon, traffic RailDash can't tie to one agent, tool calls it
can't read, or a stale or partial ASP. On a busy host that includes *Saved
files* when RailMon can't rule out that it missed one of the agent's file
events. The checks that need a spec or a session don't do this: without one
they are skipped, and the rule can still read *Held*.
