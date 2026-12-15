# Local write safety

RailDash has no user accounts. A local write token, a `Host` check and a loopback bind protect
its ASP and Data Guardrail routes. The capture webhooks and the traffic read routes need no token
([Capture webhooks](#capture-webhooks)); [SECURITY.md](../SECURITY.md) says what this does and
doesn't cover.

## The local write token

Every ASP custody route that changes state or returns exact evidence, listed in
[asp-custody.md](asp-custody.md#http-the-rest-of-custody), and every
[Data Guardrail](data-guardrail.md) route takes the local write token in an
`X-RailDash-Token` header.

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

## The Host check

A page on another site could still make itself same-origin with RailDash by
pointing its own name at `127.0.0.1` (DNS rebinding), so RailDash also refuses,
with 400, any request whose `Host` is a name other than `localhost` (or a name
under it) or the compose service name `raildash`. An IP address is always
accepted, since rebinding needs a name. If you reach RailDash by another name
(a reverse proxy, `/etc/hosts`, a LAN name), list it in `RAILDASH_ALLOWED_HOSTS`
(comma-separated, e.g. `RAILDASH_ALLOWED_HOSTS=dash.lan`; `*` turns the check
off).

## Binding

`raildash serve` binds `127.0.0.1` by default. Passing
`--host 0.0.0.0` (or any non-loopback address) is a deliberate, documented
opt-in to reach RailDash from another host, and the token requirement still
applies unchanged — exposing the port does not by itself expose the write
routes. The image binds `0.0.0.0` inside its container, where the
container's network is the boundary; what is published is the operator's
choice.

## Capture webhooks

The capture webhooks (`/webhook/http-interactions`, `/webhook/events`) stay
open. A batch that also carries the local write token in `X-RailDash-Token`
(above) is stored as *authenticated*; one without it,
or with a wrong one, is stored too, marked unauthenticated.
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
