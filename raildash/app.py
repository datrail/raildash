"""RailDash — a local view of what an agent actually did.

The case this serves: somebody has installed only
the open-source components, has no Rail Center, and wants to see the RailMon
report. So everything here works against a capture file or a webhook, and
nothing here talks to a control plane.

Two ways in, because RailMon has two ways out:

    railmon collect --output capture.jsonl     ->  raildash load capture.jsonl
    railmon collect --webhook http://...:8000/webhook/http-interactions

The webhook routes keep the paths and the response bodies the previous demo
server used, so an existing RailMon deployment does not need reconfiguring.
"""

from __future__ import annotations

import ipaddress
import json
import os
import re
import secrets
import sys
from collections.abc import AsyncIterator, Iterator
from contextlib import asynccontextmanager, contextmanager
from datetime import datetime
from html import escape as html_escape
from pathlib import Path
from typing import Any

from fastapi import Depends, FastAPI, Header, HTTPException, Path as PathParam, Query, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import FileResponse, HTMLResponse, JSONResponse, Response

from .ingest import normalise, redact_raw_event
from .json_safety import (
    MAX_SAFE_JSON_BYTES,
    JSONStructureGuard,
    JSONStructureTooComplex,
)
from .guardrail import GuardrailValidationError
from . import classifier_model
from . import openshell_policy as osp
from . import api_specs
from . import capture_plan
from . import rail_center_plan
from .visibility import visibility
from . import notify
from .store import Store
from .asp import (
    DEFAULT_DRIFT_PAGE_SIZE,
    MAX_ASP_BUNDLE_BYTES,
    MAX_DRIFT_PAGE_SIZE,
    BundleValidationError,
    IdentityRequiredError,
    MultiAgentKeyRequiredError,
)

STATIC = Path(__file__).parent / "static"
# A companion RailMon sender change splits batches by their serialized size,
# including JSON escaping, before they reach this bound.  One interaction can
# legitimately carry a 1 MiB request and response whose control bytes expand
# sixfold, so 16 MiB leaves room for that worst case and its envelope without
# making every local RailDash accept a 128 MiB unauthenticated request.
MAX_WEBHOOK_BODY_BYTES = MAX_SAFE_JSON_BYTES
MAX_WEBHOOK_ITEMS = 1_000
MAX_SESSION_ID_CHARS = 256
MAX_AGENT_CHARS = 256
MAX_CAPTURE_START_CHARS = 128
# Bounds a lock/switch/accept/retention control-message body -- a version
# string and a couple of integers, never evidence content. Kept far below the
# webhook bound so one of these routes cannot be used to smuggle a large body
# past a reviewer skimming "it's bounded like the others".
MAX_CONTROL_BODY_BYTES = 4_096
# Every place a guardrail version may list (DR-322): 1,024 fields and as many arguments.
MAX_STATEMENT_CHECKS_BYTES = 4 * 1024 * 1024
# A guardrail version's rules (adopt, edit): its saved-file and host lists
# are the user's own, so larger than a control body, still bounded.
MAX_GUARDRAIL_BODY_BYTES = 256 * 1024
# DR-249: one collector post holds at most 2,000 denials of a few hundred
# bytes each.
MAX_OPENSHELL_DENIALS_BODY_BYTES = 2 * 1024 * 1024
# DR-120: RailDash's own ingest bound for `POST /v1/evidence-bundles`, mirroring
# Rail Center's MAX_EVIDENCE_BUNDLE_BYTES default (config.py there). Separately
# configurable from the fixed MAX_ASP_BUNDLE_BYTES that `asp.parse_bundle`
# itself enforces -- this env var can only make the *route's* bound tighter or
# equal; parse_bundle's own limit is not raised by setting it higher.
MAX_EVIDENCE_BUNDLE_BYTES = int(
    os.environ.get("RAILDASH_MAX_EVIDENCE_BUNDLE_BYTES", str(MAX_ASP_BUNDLE_BYTES))
)

# DR-365: Rail Center's capture plan, fetched on a timer, when
# RAILDASH_RC_URL and the rest are set (rail_center_plan.py); read here so a
# setting that can't be used stops the start rather than a later fetch.
RAIL_CENTER_PLAN = rail_center_plan.SourceSettings.from_env()
capture_plan_source: rail_center_plan.CapturePlanSource | None = None


@asynccontextmanager
async def lifespan(_app: FastAPI) -> AsyncIterator[None]:
    """Fetch Rail Center's capture plan while the app serves, when
    configured; nothing is started when it isn't."""
    global capture_plan_source
    if RAIL_CENTER_PLAN is not None:
        capture_plan_source = rail_center_plan.CapturePlanSource(get_store(), RAIL_CENTER_PLAN)
        capture_plan_source.start()
    try:
        yield
    finally:
        if capture_plan_source is not None:
            # Off the event loop: the join waits for a fetch in flight.
            await run_in_threadpool(capture_plan_source.stop)
            capture_plan_source = None


app = FastAPI(
    title="RailDash",
    version="0.2.0",
    description="Local dashboard for RailMon captures. No control plane required.",
    lifespan=lifespan,
)

# One store for the process. RAILDASH_DB lets the container mount a volume and
# lets the tests point at a tmpdir; the default sits in the working directory
# because the expected way to run this is `raildash serve` in a shell.
store = Store(os.environ.get("RAILDASH_DB", "raildash.db"))
# DR-205: the data-actions classifier's opt-in model step; off unless
# RAILDASH_CLASSIFIER_MODEL_URL and _MODEL are set (classifier_model.py).
classifier_model.start_from_env(store)
# DR-364: outbound alerts; off unless RAILDASH_NOTIFY_URL is set (notify.py).
notify.start_from_env(store)


def get_store() -> Store:
    return store


# ------------------------------------------------------------ local write safety
#
# DR-120: the ASP standing decision says every ASP workflow must work from the
# UI, not just the CLI -- which means this process now exposes write routes
# (evidence-bundle ingest, lock, switch, accept-drift, retention settings,
# prune) that a CLI operation previously reached only through the SQLite file
# itself. `serve` still binds 127.0.0.1 by default (unchanged), but loopback
# alone does not stop another local account, or a malicious page a browser on
# this machine has open, from hitting a write route -- and that CSRF case is
# exactly what a browser-based UI adds that the CLI never had to worry about.
#
# A random token, injected server-side into the page RailDash itself serves
# (see `index()` below), is the same pattern Jupyter's classic notebook server
# uses for the same reason: a cross-site page cannot read the token without
# already having same-origin access to this page, so it cannot forge a
# same-origin write even though the browser will happily attach cookies. It is
# not multi-user auth -- anyone who can read this process's memory or the
# token file next to the database already has it, which is the same trust
# boundary the SQLite file's 0600 permissions assume today.
#
# The token is stable across restarts (DR-156). RailMon delivers bundles
# unattended with whatever token it was configured with, so a token that
# changed on every start turned each RailDash restart into a stream of 403s
# until somebody reconfigured RailMon by hand. Resolution order:
#
#   1. `RAILDASH_TOKEN`, when set -- the value to give RailMon as
#      `RAIL_RAILDASH_TOKEN` is then known before either process starts;
#   2. the existing `<db>.token` file next to the database;
#   3. a new random token, written to `<db>.token` (0600) for the next start.
#
# Rotating it is deleting `<db>.token` (or changing `RAILDASH_TOKEN`) and
# restarting.
TOKEN_ENV_VAR = "RAILDASH_TOKEN"
MIN_TOKEN_CHARS = 16
# Restricted to characters that need no escaping in an HTTP header or in the
# HTML attribute `index()` injects it into -- `secrets.token_urlsafe` output,
# plus the base64 alphabet for anyone generating one with `openssl rand`.
_TOKEN_ALPHABET = frozenset(
    "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789-_.~+/="
)


def _valid_token(value: str) -> bool:
    return len(value) >= MIN_TOKEN_CHARS and set(value) <= _TOKEN_ALPHABET


def _token_path(db_path: str) -> Path | None:
    return None if db_path == ":memory:" else Path(f"{db_path}.token")


def _read_local_token_file(token_path: Path) -> str | None:
    """The token a previous start left next to the database, if usable."""
    try:
        fd = os.open(token_path, os.O_RDONLY | getattr(os, "O_NOFOLLOW", 0))
    except OSError:
        return None
    try:
        # Tighten a copy someone restored with looser permissions; the file
        # is a credential, not a log.
        try:
            os.fchmod(fd, 0o600)
        except OSError:
            pass
        value = os.read(fd, 4096).decode("ascii", "replace").strip()
    except OSError:
        return None
    finally:
        os.close(fd)
    return value if _valid_token(value) else None


def _write_local_token_file(token_path: Path, token: str) -> bool:
    """Best-effort copy of the token for the next start and a co-located script.

    Every write route below checks the in-memory `LOCAL_TOKEN`, not this file
    -- so a failure here (read-only filesystem) is not fatal; the token just
    will not survive a restart unless `RAILDASH_TOKEN` provides it. 0600, and
    covered by the `*.db.token` gitignore pattern.
    """
    try:
        fd = os.open(
            token_path,
            os.O_WRONLY | os.O_CREAT | os.O_TRUNC | getattr(os, "O_NOFOLLOW", 0),
            0o600,
        )
        try:
            os.fchmod(fd, 0o600)
            os.write(fd, token.encode("ascii"))
        finally:
            os.close(fd)
    except OSError:
        return False
    return True


def resolve_local_token(
    db_path: str, environ: Any = os.environ
) -> tuple[str, str]:
    """Return `(token, where_it_came_from)` per the order described above."""
    token_path = _token_path(db_path)
    configured = (environ.get(TOKEN_ENV_VAR) or "").strip()
    if configured:
        if not _valid_token(configured):
            raise RuntimeError(
                f"{TOKEN_ENV_VAR} must be at least {MIN_TOKEN_CHARS} characters "
                "of A-Z a-z 0-9 - _ . ~ + / ="
            )
        # Keep the file in step, so a script reading `<db>.token` gets the
        # token this process actually checks.
        if token_path is not None:
            _write_local_token_file(token_path, configured)
        return configured, f"from {TOKEN_ENV_VAR}"
    if token_path is None:
        return secrets.token_urlsafe(32), "generated for this in-memory database"
    existing = _read_local_token_file(token_path)
    if existing is not None:
        return existing, f"reused from {token_path}"
    token = secrets.token_urlsafe(32)
    if _write_local_token_file(token_path, token):
        return token, f"generated and written to {token_path}"
    return token, (
        f"generated, but {token_path} could not be written -- it will change on "
        f"restart; set {TOKEN_ENV_VAR} to keep it stable"
    )


LOCAL_TOKEN, LOCAL_TOKEN_SOURCE = resolve_local_token(store.path)
# Where to find the token, never the token itself: stdout is often a container
# log that more people can read than the 0600 file.
print(f"raildash: local write token {LOCAL_TOKEN_SOURCE}", file=sys.stderr)


def has_local_token(value: str | None) -> bool:
    """Whether `value` is the local write token, compared in constant time.

    Compared as UTF-8 bytes: `compare_digest` raises on a `str` with non-ASCII
    characters, and a header is whatever the sender put in it. A capture
    route must never fail on a strange header (it stores the batch either
    way), and a gated route answers it with the same 403 as any wrong token.
    """
    if not value:
        return False
    return secrets.compare_digest(value.encode("utf-8"), LOCAL_TOKEN.encode("utf-8"))


def require_local_token(
    x_raildash_token: str | None = Header(default=None, alias="X-RailDash-Token")
) -> None:
    """Guard for every write route, plus any read that returns exact evidence.

    403, not 401: there is nothing to authenticate *as* here (no accounts),
    only a bearer capability a same-origin page already has by construction.
    """
    if not has_local_token(x_raildash_token):
        raise HTTPException(403, "missing or invalid X-RailDash-Token")


# DR-317: the token above is only as private as the page that carries it. A
# page on another site can point its own name at 127.0.0.1 (DNS rebinding);
# the browser then treats RailDash as that site's origin, so the page can load
# `/`, read the token and call every gated route. The browser still sends the
# page's name in `Host`, so a request is refused unless `Host` is an IP
# address (rebinding needs a name), `localhost` or a name under it, the
# compose service name `raildash`, or a name the operator lists in
# RAILDASH_ALLOWED_HOSTS (comma-separated; `*` accepts any). Jupyter checks
# `Host` for the same reason. A request without `Host` comes from no browser
# and is let through.
ALLOWED_HOSTS_ENV_VAR = "RAILDASH_ALLOWED_HOSTS"
DEFAULT_HOST_NAMES = frozenset({"localhost", "raildash"})


def _host_name(value: str) -> str:
    """The name in a `Host` value, without its port, lowercased."""
    value = value.strip().lower()
    if value.startswith("["):
        return value[1:].split("]", 1)[0]
    if value.count(":") == 1:
        value = value.split(":", 1)[0]
    return value.rstrip(".")


def host_allowed(value: str | None, environ: Any = os.environ) -> bool:
    if value is None:
        return True
    name = _host_name(value)
    if not name:
        return False
    try:
        ipaddress.ip_address(name.split("%", 1)[0])
        return True
    except ValueError:
        pass
    if name in DEFAULT_HOST_NAMES or name.endswith(".localhost"):
        return True
    extra = {
        _host_name(item)
        for item in (environ.get(ALLOWED_HOSTS_ENV_VAR) or "").split(",")
        if item.strip()
    }
    return "*" in extra or name in extra


class HostCheck:
    """Refuses, with 400, an HTTP request whose `Host` names another site."""

    def __init__(self, app: Any) -> None:
        self.app = app

    async def __call__(self, scope: dict, receive: Any, send: Any) -> None:
        if scope["type"] in ("http", "websocket"):
            hosts = [v for k, v in scope.get("headers") or () if k == b"host"]
            if len(hosts) > 1 or not host_allowed(
                hosts[0].decode("latin-1") if hosts else None
            ):
                if scope["type"] == "websocket":
                    await send({"type": "websocket.close", "code": 1008})
                    return
                response = Response(
                    f"Host not allowed; add it to {ALLOWED_HOSTS_ENV_VAR} if this "
                    "is how you reach RailDash\n",
                    status_code=400,
                    media_type="text/plain",
                )
                await response(scope, receive, send)
                return
        await self.app(scope, receive, send)


app.add_middleware(HostCheck)


@contextmanager
def _refusal_recorded(route: str, authenticated: bool) -> Iterator[None]:
    """Record a refused capture batch that carried the local write token
    (DR-184 M0): it was the collector's own traffic, none of it was stored,
    and so none of it was checked against a guardrail. Only 4xx refusals of
    the batch itself are recorded; a server error is not a refusal of the
    data, and an unauthenticated batch never affects a guardrail."""
    try:
        yield
    except HTTPException as exc:
        if authenticated and 400 <= exc.status_code < 500:
            try:
                get_store().record_capture_refusal(route, status=exc.status_code)
            except Exception as error:  # noqa: BLE001 -- the refusal's own status must reach the sender
                # A sender told 500 would retry a batch that will only be
                # refused again, and lose why. The missed record is said here.
                print(f"raildash: could not record a refused capture on {route}: {error!r}", file=sys.stderr)
        raise


def _capture_authenticated(request: Request) -> bool:
    """Whether a capture batch carries the local write token (DR-184 M0).

    The capture webhooks stay open: a batch without the token, or with a
    wrong one, is stored exactly as before, only marked unauthenticated, so
    a RailMon that predates the token keeps working (design §7). What the
    mark changes is the guardrail, which ignores unauthenticated captures
    (§4.1, §5): anyone who can reach the port can post one, the agent
    included, so it must neither add a violation nor hide one.
    """
    return has_local_token(request.headers.get("x-raildash-token"))


# --------------------------------------------------------------------- ingest


@app.post("/webhook/http-interactions")
async def receive_http_interactions(request: Request) -> dict[str, Any]:
    """Receive a batch of paired interactions from RailMon.

    RailMon sends the `InteractionBatchRequest` envelope — session_id, agent,
    capture_start, interactions — and that is what this reads. A bare array is
    also accepted, because a `curl` of a capture file is the obvious thing
    somebody will try first and failing it teaches nothing.

    `X-RailDash-Token` is optional here; with the right one the batch is
    stored as authenticated (`_capture_authenticated`).
    """
    authenticated = _capture_authenticated(request)
    with _refusal_recorded("/webhook/http-interactions", authenticated):
        return await _receive_http_interactions(request, authenticated)


async def _receive_http_interactions(request: Request, authenticated: bool) -> dict[str, Any]:
    body = await _json_body(request)

    if isinstance(body, list):
        session_id, agent, capture_start, items = "adhoc", "", "", body
    elif isinstance(body, dict):
        session_id = _bounded_text(body, "session_id", "unknown", MAX_SESSION_ID_CHARS)
        agent = _bounded_text(body, "agent", "", MAX_AGENT_CHARS)
        capture_start = _bounded_text(
            body, "capture_start", "", MAX_CAPTURE_START_CHARS
        )
        items = body.get("interactions") or []
    else:
        raise HTTPException(422, "expected an object or an array")

    if not isinstance(items, list):
        raise HTTPException(422, "interactions must be a list")
    if len(items) > MAX_WEBHOOK_ITEMS:
        raise HTTPException(413, f"batch exceeds {MAX_WEBHOOK_ITEMS} interactions")

    db = get_store()
    db.upsert_session(session_id, agent, capture_start, source="webhook")
    rows = [normalise(i) for i in items if isinstance(i, dict)]
    inserted = db.add_interactions(session_id, rows, authenticated=authenticated)

    # `received` counts what arrived and `stored` what was new. They differ on
    # a redelivery, and silently reporting only one of them is how a retrying
    # sender looks like data loss.
    return {"received": len(items), "stored": inserted, "session_id": session_id}


@app.post("/webhook/events")
async def receive_events(request: Request) -> dict[str, Any]:
    """Receive raw SSL events — the unpaired, pre-HTTP view.

    Takes an optional `X-RailDash-Token` like `/webhook/http-interactions`.
    """
    authenticated = _capture_authenticated(request)
    with _refusal_recorded("/webhook/events", authenticated):
        return await _receive_events(request, authenticated)


async def _receive_events(request: Request, authenticated: bool) -> dict[str, Any]:
    body = await _json_body(request)
    if not isinstance(body, dict):
        raise HTTPException(422, "expected an object")
    session_id = _bounded_text(body, "session_id", "unknown", MAX_SESSION_ID_CHARS)
    # RailMon uses one Sink for every mode and therefore keeps the envelope
    # key `interactions` even when the items are raw AgentSight events.  Keep
    # accepting `events` for compatibility with the original demo server.
    events = body.get("events")
    if events is None:
        events = body.get("interactions") or []
    if not isinstance(events, list):
        raise HTTPException(422, "events must be a list")
    if len(events) > MAX_WEBHOOK_ITEMS:
        raise HTTPException(413, f"batch exceeds {MAX_WEBHOOK_ITEMS} events")

    db = get_store()
    db.upsert_session(
        session_id,
        _bounded_text(body, "agent", "", MAX_AGENT_CHARS),
        _bounded_text(body, "capture_start", "", MAX_CAPTURE_START_CHARS),
        source="webhook",
    )
    stored = db.add_raw_events(
        session_id,
        [redact_raw_event(e) for e in events if isinstance(e, dict)],
        authenticated=authenticated,
    )
    return {"received": len(events), "stored": stored, "session_id": session_id}


# DR-184 M0 (design §4.1): `railmon collect` posts this every 60 s while at
# least one tap is attached. Without it, a quiet agent and a dead collector
# look the same, and the request rules would read Held on silence.
MAX_COLLECTOR_ID_CHARS = 128
HEARTBEAT_FIELDS = frozenset({"collector_id", "taps_attached", "sent_at"})
# RFC 3339 `date-time` (§5.6), which needs a time zone. Checked by hand, not
# with `datetime.fromisoformat`: that also takes a bare date, a naive time and
# ISO 8601's basic format, and on Python 3.10 refuses valid RFC 3339 (`Z`, or
# a fraction that isn't 3 or 6 digits).
_RFC3339 = re.compile(
    r"(\d{4})-(\d{2})-(\d{2})[Tt](\d{2}):(\d{2}):(\d{2})(?:\.\d+)?"
    r"(?:[Zz]|[+-](\d{2}):(\d{2}))",
    re.ASCII,
)
# SQLite's INTEGER is a signed 64-bit value; a larger tap count is not a real
# one, and storing it would fail with a 500 rather than a 422.
MAX_TAPS_ATTACHED = 2**63 - 1


def _rfc3339(value: str) -> bool:
    match = _RFC3339.fullmatch(value)
    if match is None:
        return False
    year, month, day, hour, minute, second = (int(g) for g in match.groups()[:6])
    offset_hour, offset_minute = (int(g or 0) for g in match.groups()[6:])
    if offset_hour > 23 or offset_minute > 59:
        return False
    try:
        # RFC 3339 allows a leap second (`:60`); `datetime` does not.
        datetime(year, month, day, hour, minute, min(second, 59))
    except ValueError:  # month 13, 25:00, February 30th
        return False
    return second <= 60


@app.post("/webhook/heartbeat", dependencies=[Depends(require_local_token)])
async def receive_heartbeat(request: Request) -> dict[str, str]:
    """Record that a collector is alive and capturing (DR-184 M0).

    Token-gated, unlike the capture routes: a heartbeat is the one thing that
    lets the request rules read Held, so a forged one would hide a dead
    collector (design §5). Body, closed:

        {"collector_id": "<1-128 printable ASCII>",
         "taps_attached": <int >= 1>,
         "sent_at": "<RFC 3339 date-time with a time zone>"}

    Stored per `collector_id`, upserted, with RailDash's own receive time as
    `last_heartbeat_at`; `sent_at` is kept as received but never decides
    liveness. Answers 200 `{"status": "ok"}`, the shape `/webhook/health`
    already uses -- there is no batch here to count, so the capture routes'
    `received`/`stored` would mean nothing. RailMon reads only the status.
    """
    body = await _json_body(request, max_bytes=MAX_CONTROL_BODY_BYTES)
    if not isinstance(body, dict):
        raise HTTPException(422, "expected an object")
    unknown = sorted(set(body) - HEARTBEAT_FIELDS)
    if unknown:
        raise HTTPException(422, f"unknown field(s): {', '.join(unknown)}")
    missing = sorted(HEARTBEAT_FIELDS - set(body))
    if missing:
        raise HTTPException(422, f"missing field(s): {', '.join(missing)}")

    collector_id = body["collector_id"]
    if (
        not isinstance(collector_id, str)
        or not 1 <= len(collector_id) <= MAX_COLLECTOR_ID_CHARS
        or not all(" " <= ch <= "~" for ch in collector_id)
    ):
        raise HTTPException(
            422,
            f"collector_id must be 1-{MAX_COLLECTOR_ID_CHARS} printable ASCII characters",
        )
    taps_attached = body["taps_attached"]
    # `bool` is an `int` in Python; `true` is not a tap count.
    if (
        not isinstance(taps_attached, int)
        or isinstance(taps_attached, bool)
        or not 1 <= taps_attached <= MAX_TAPS_ATTACHED
    ):
        raise HTTPException(422, "taps_attached must be an integer >= 1")
    sent_at = body["sent_at"]
    if not isinstance(sent_at, str) or not _rfc3339(sent_at):
        raise HTTPException(
            422, "sent_at must be an RFC 3339 date-time with a time zone"
        )

    get_store().record_heartbeat(
        collector_id, taps_attached=taps_attached, sent_at=sent_at
    )
    return {"status": "ok"}


def _bounded_text(
    body: dict[str, Any], key: str, default: str, max_chars: int
) -> str:
    value = body.get(key)
    if value is None or value == "":
        return default
    if not isinstance(value, str):
        raise HTTPException(422, f"{key} must be a string")
    if len(value) > max_chars:
        raise HTTPException(422, f"{key} exceeds {max_chars} characters")
    return value


async def _json_body(request: Request, *, max_bytes: int | None = None) -> Any:
    # `max_bytes` defaults through a lookup inside the body, not a bound
    # default parameter, so tests that monkeypatch the module-level
    # MAX_WEBHOOK_BODY_BYTES (evaluated once at import if it were a default
    # value) keep working unchanged.
    if max_bytes is None:
        max_bytes = MAX_WEBHOOK_BODY_BYTES
    # Besides documenting the contract, requiring a JSON media type prevents a
    # hostile web page from using a CORS-simple text/plain POST to poison a
    # RailDash listening on localhost. application/json triggers a browser
    # preflight, and this app deliberately grants no cross-origin access.
    media_type = request.headers.get("content-type", "").partition(";")[0].strip().lower()
    if media_type != "application/json" and not media_type.endswith("+json"):
        raise HTTPException(415, "content-type must be application/json")

    body = await _read_bounded(request, max_bytes)
    try:
        # UTF-8 is the interoperable JSON encoding for the webhook.  Requiring
        # it also keeps UTF-16/32 NUL bytes from confusing a byte-level quote
        # scanner.  The scan and decode are CPU work, so keep them off the
        # async event loop that serves dashboard reads and health checks.
        return await run_in_threadpool(_decode_json, body)
    except JSONStructureTooComplex as exc:
        raise HTTPException(413, str(exc)) from exc
    except (ValueError, UnicodeDecodeError, RecursionError) as exc:
        raise HTTPException(400, f"invalid JSON body: {exc}") from exc


async def _bounded_raw_body(request: Request, max_bytes: int) -> bytes:
    """Read a request body as raw bytes, bounded, no JSON decoding.

    Used for `POST /v1/evidence-bundles`: the bytes received are exactly the
    bytes `asp.bundle_digest`/`parse_bundle` must see, so nothing here may
    reparse or reserialize them (see `asp.py`'s module docstring on exact
    bytes as the dedup key).
    """
    body = await _read_bounded(request, max_bytes)
    if not body:
        raise HTTPException(422, "empty body")
    return bytes(body)


async def _read_bounded(request: Request, max_bytes: int) -> bytearray:
    """The request body, refused with 413 once it exceeds `max_bytes`."""
    declared = request.headers.get("content-length")
    if declared is not None:
        try:
            declared_size = int(declared)
        except ValueError as exc:
            raise HTTPException(400, "invalid content-length") from exc
        if declared_size < 0:
            raise HTTPException(400, "invalid content-length")
        if declared_size > max_bytes:
            raise HTTPException(413, f"body exceeds {max_bytes} bytes")

    body = bytearray()
    # Count the actual stream as well as Content-Length: a chunked request,
    # or a client lying about its length, must not bypass the bound.
    async for chunk in request.stream():
        body.extend(chunk)
        if len(body) > max_bytes:
            raise HTTPException(413, f"body exceeds {max_bytes} bytes")
    return body


def _decode_json(body: bytearray) -> Any:
    text = body.decode("utf-8", "strict")
    JSONStructureGuard().feed(text)
    return json.loads(text)


# ------------------------------------------------------------------ read API


@app.get("/webhook/health")
def health() -> dict[str, Any]:
    return {"status": "ok", "sessions": len(get_store().sessions())}


@app.get("/api/sessions")
def api_sessions() -> list[dict[str, Any]]:
    return get_store().sessions()


@app.get("/api/overview")
def api_overview(session_id: str | None = None) -> dict[str, Any]:
    return get_store().overview(session_id)


@app.get("/api/profile")
def api_observed_profile(session_id: str, agent_key: str | None = None) -> JSONResponse:
    profile = get_store().observed_profile(session_id, agent_key=agent_key)
    if profile is None:
        raise HTTPException(404, "no such session")
    return JSONResponse(
        profile,
        headers={
            "Content-Disposition": (
                'attachment; filename="raildash-observed-profile.json"'
            )
        },
    )


@app.get("/api/filters")
def api_filters(session_id: str | None = None) -> dict[str, Any]:
    db = get_store()
    return {
        "hosts": db.distinct("host", session_id),
        "methods": db.distinct("method", session_id),
        "agent_keys": db.distinct("agent_key", session_id),
    }


@app.get("/api/interactions")
def api_interactions(
    session_id: str | None = None,
    host: str | None = None,
    method: str | None = None,
    status_class: str | None = Query(None, pattern=r"^[1-5]$"),
    q: str | None = None,
    errors_only: bool = False,
    agent_key: str | None = None,
    attribution_state: str | None = Query(
        None, pattern=r"^(attributed|ambiguous|unknown|conflict)$"
    ),
    unattributed: bool = False,
    limit: int = Query(100, ge=1, le=500),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    return get_store().interactions(
        session_id=session_id,
        host=host,
        method=method,
        status_class=status_class,
        q=q,
        errors_only=errors_only,
        agent_key=agent_key,
        attribution_state=attribution_state,
        unattributed=unattributed,
        limit=limit,
        offset=offset,
    )


@app.get("/api/interactions/{row_id}")
def api_interaction(row_id: int) -> dict[str, Any]:
    found = get_store().investigation(row_id)
    if found is None:
        raise HTTPException(404, "no such interaction")
    return found


@app.get("/api/asps")
def api_asps(
    limit: int = Query(DEFAULT_DRIFT_PAGE_SIZE, ge=1, le=MAX_DRIFT_PAGE_SIZE),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Return redacted ASP metadata.

    Exact evidence needs the local write token (`GET .../bundle`,
    `GET .../drift/explained` below) or direct CLI/file access -- never this
    unauthenticated summary route.
    """
    db = get_store()
    return {
        "total": db.asp_count(),
        "items": db.asp_summaries(
            include_digest=False, limit=limit, offset=offset
        ),
        "limit": limit,
        "offset": offset,
    }


@app.get("/api/asps/history")
def api_asp_history(
    limit: int = Query(DEFAULT_DRIFT_PAGE_SIZE, ge=1, le=MAX_DRIFT_PAGE_SIZE),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Every received ASP, newest first, with its baseline/locked/candidate
    status and its comparison with the active baseline. Redacted like
    `/api/asps`: version labels and states, never evidence values."""
    return get_store().asp_history(limit=limit, offset=offset)


@app.get("/api/alignments")
def api_alignments(
    limit: int = Query(DEFAULT_DRIFT_PAGE_SIZE, ge=1, le=MAX_DRIFT_PAGE_SIZE),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Return immutable alignment metadata and active-binding state."""
    db = get_store()
    return {
        "total": db.alignment_count(),
        "items": db.alignment_summaries(
            include_digest=False, limit=limit, offset=offset
        ),
        "limit": limit,
        "offset": offset,
    }


@app.get("/api/asps/{asp_id}/state")
def api_asp_state(asp_id: str) -> dict[str, Any]:
    state = get_store().asp_state(asp_id)
    if state is None:
        raise HTTPException(404, "no such ASP")
    return state


@app.get("/api/asps/{asp_id}/drift")
def api_asp_drift(
    asp_id: str,
    limit: int = Query(DEFAULT_DRIFT_PAGE_SIZE, ge=1, le=MAX_DRIFT_PAGE_SIZE),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    result = get_store().drift_page(asp_id, limit=limit, offset=offset)
    if result is None:
        raise HTTPException(404, "no drift result for ASP")
    return result


# ---------------------------------------------------------- ASP write routes
#
# DR-120: everything below wraps the same `Store`/`asp.py` functions the
# `raildash asp ...` CLI already calls -- the CLI stays a thin wrapper over
# these, not a separate implementation (standing decision: ASP must not
# depend on the CLI). Every route here is gated by `require_local_token`
# because each one either mutates immutable custody state or returns exact
# evidence values that the summary routes above deliberately redact.


async def _control_object(request: Request, max_bytes: int = MAX_CONTROL_BODY_BYTES) -> dict[str, Any]:
    """A lock/switch/accept/retention control body: one small JSON object."""
    body = await _json_body(request, max_bytes=max_bytes)
    if not isinstance(body, dict):
        raise HTTPException(422, "expected an object")
    return body


async def _control_version(request: Request, *, required: bool) -> str | None:
    """The control body's `version` label, which may be omitted unless required."""
    version = (await _control_object(request)).get("version")
    if (required or version is not None) and not isinstance(version, str):
        raise HTTPException(422, "version must be a string")
    return version


@app.get("/api/asps/{asp_id}/bundle", dependencies=[Depends(require_local_token)])
def api_asp_bundle(asp_id: str) -> dict[str, Any]:
    """The full parsed evidence bundle for one ASP -- the UI's inspect view.

    Same exact evidence `raildash asp export` writes to a private file,
    returned inline instead. Token-gated for the reason `asp export` needs
    filesystem access: this can contain sensitive attribute values.
    """
    bundle = get_store().asp_bundle(asp_id)
    if bundle is None:
        raise HTTPException(404, "no such ASP")
    return bundle


@app.get("/api/asps/{asp_id}/raw", dependencies=[Depends(require_local_token)])
def api_asp_raw(asp_id: str) -> Response:
    """The ASP's evidence bundle exactly as it was received, byte for byte.

    The same bytes `raildash asp export` writes, and the bytes the stored
    digest was computed over, so a download can be re-imported or checked
    elsewhere without a reserialization changing its hash. Token-gated like
    the parsed view above. The filename comes from RailDash's own id, never
    from the untrusted bundle content.
    """
    raw = get_store().asp_exact_bytes(asp_id)
    if raw is None:
        raise HTTPException(404, "no such ASP")
    return Response(
        content=raw,
        media_type="application/json",
        headers={
            "Content-Disposition": f'attachment; filename="{asp_id}.json"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.get("/api/asps/{asp_id}/visibility", dependencies=[Depends(require_local_token)])
def api_asp_visibility(asp_id: str) -> dict[str, Any]:
    """What datRail couldn't see for one ASP: every BLIND, FAILED or PARTIAL
    attribute with its scope, reason, tier and note, and what RailMon's rule
    pack never collects. Read-only. Token-gated like the bundle view: a note
    can carry evidence detail the summary routes do not.
    """
    bundle = get_store().asp_bundle(asp_id)
    if bundle is None:
        raise HTTPException(404, "no such ASP")
    return visibility(bundle)


@app.get(
    "/api/profile/kernel-file-access", dependencies=[Depends(require_local_token)]
)
def api_kernel_file_access(session_id: str, agent_key: str | None = None) -> dict[str, Any]:
    """The files the kernel saw this capture's sandbox open (DR-154).

    RailMon's `observed_file_access` from the latest ASP of each sandbox the
    capture names (or of every sandbox, when it names none), shown beside the
    files the capture's tool calls asked for and never merged with them.
    Token-gated like the bundle view: the paths are evidence values the
    summary routes do not carry.
    """
    result = get_store().kernel_file_access(session_id, agent_key=agent_key)
    if result is None:
        raise HTTPException(404, "no such session")
    return result


@app.get(
    "/api/asps/{asp_id}/drift/explained", dependencies=[Depends(require_local_token)]
)
def api_asp_drift_explained(
    asp_id: str,
    limit: int = Query(DEFAULT_DRIFT_PAGE_SIZE, ge=1, le=MAX_DRIFT_PAGE_SIZE),
    offset: int = Query(0, ge=0),
) -> dict[str, Any]:
    """Per-attribute drift with old/new values and evidence tier, paginated.

    Same full evidence `raildash asp drift-export` writes to a private file.
    `/api/asps/{asp_id}/drift` above stays redacted-by-design (change names
    and field names only) for callers that do not hold the local token; this
    is the equivalent detail view for the UI's "drift explained" panel.
    """
    try:
        result = get_store().drift_explained(asp_id, limit=limit, offset=offset)
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc
    if result is None:
        raise HTTPException(404, "no drift result for ASP")
    return result


@app.post(
    "/api/asps/{asp_id}/lock",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_lock_asp(asp_id: str, request: Request) -> dict[str, Any]:
    """Lock one stored ASP as a new immutable alignment version.

    Body: `{"version": "v1.0"}`. Equivalent to
    `raildash asp lock <asp_id> --version <version>`.
    """
    version = await _control_version(request, required=True)
    try:
        return get_store().lock_alignment(asp_id, version)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


@app.post(
    "/api/alignments/{alignment_version_id}/switch",
    dependencies=[Depends(require_local_token)],
)
def api_switch_alignment(alignment_version_id: str) -> dict[str, Any]:
    """Make one existing alignment version the active baseline for its agent.

    Equivalent to `raildash asp switch <alignment_version_id>`.
    """
    try:
        return get_store().switch_alignment(alignment_version_id)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc


def _make_baseline(asp_id: str, version: str | None) -> JSONResponse:
    try:
        result = get_store().make_baseline(asp_id, version)
    except KeyError as exc:
        raise HTTPException(404, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc
    return JSONResponse(result, status_code=201 if result["locked"] else 200)


@app.post(
    "/api/asps/{asp_id}/baseline",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_make_baseline(asp_id: str, request: Request) -> JSONResponse:
    """Make one stored ASP -- the newest or any older one -- the active baseline.

    Body: `{"version": "v3.0"}`; the label is used only when the ASP is not
    locked yet and may be omitted for one that is. Idempotent: an ASP is
    locked at most once, and an already-active baseline is left as it is.
    201 when this call locked the ASP, 200 when it reused its existing
    alignment version. Equivalent to `raildash asp baseline <asp_id>`.
    """
    return _make_baseline(asp_id, await _control_version(request, required=False))


@app.post(
    "/api/asps/{asp_id}/accept-drift",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_accept_drift(asp_id: str, request: Request) -> JSONResponse:
    """Accept a drifted ASP's current state as the new baseline, in one call.

    Body: `{"version": "v2.0"}`. The same idempotent action as
    `POST /api/asps/{asp_id}/baseline`: accepting the same ASP again reuses
    the alignment version the first accept created instead of locking the
    same evidence a second time.
    """
    return _make_baseline(asp_id, await _control_version(request, required=False))


@app.get("/api/settings/asp-retention")
def api_get_asp_retention() -> dict[str, int]:
    """Current ASP retention bounds. Read-only and unauthenticated like the
    other settings-adjacent metadata above -- it carries counts, not evidence."""
    return get_store().get_asp_retention()


@app.get("/api/settings/notify")
def api_get_notify() -> dict[str, Any]:
    """Whether outbound alerts are on, the host they go to (never the URL,
    which may hold a secret) and how delivery went (DR-364). Counts and an
    error reason, not evidence, like the retention bounds above."""
    return get_store().notify_status()


@app.post(
    "/api/settings/asp-retention", dependencies=[Depends(require_local_token)]
)
async def api_set_asp_retention(request: Request) -> dict[str, int]:
    """Change and persist the ASP retention bounds.

    Body: `{"keep_count": 100, "max_age_days": 30}`. Unlike the env vars
    `RAILDASH_ASP_RETENTION_COUNT`/`_DAYS`, a change here is stored in the
    database (a `settings` row) so it survives a restart without re-exporting
    anything -- the CLI equivalent is `raildash asp retention-set`.
    """
    body = await _control_object(request)
    keep_count = body.get("keep_count")
    max_age_days = body.get("max_age_days")
    if not isinstance(keep_count, int) or isinstance(keep_count, bool):
        raise HTTPException(422, "keep_count must be an integer")
    if not isinstance(max_age_days, int) or isinstance(max_age_days, bool):
        raise HTTPException(422, "max_age_days must be an integer")
    try:
        return get_store().set_asp_retention(
            keep_count=keep_count, max_age_days=max_age_days
        )
    except ValueError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post("/api/asps/prune", dependencies=[Depends(require_local_token)])
def api_prune_asps(
    keep_count: int | None = Query(None, ge=1),
    max_age_days: int | None = Query(None, ge=1),
) -> dict[str, Any]:
    """Prune unlocked ASP history now, using the current (or given) bounds.

    Equivalent to `raildash asp prune [--keep-count N] [--max-age-days N]`;
    an omitted parameter uses the currently configured setting rather than a
    fresh hardcoded default, so a one-off tighter prune does not silently
    change the standing bound.
    """
    db = get_store()
    current = db.get_asp_retention()
    removed = db.prune_asp_history(
        keep_count=keep_count if keep_count is not None else current["keep_count"],
        max_age_days=(
            max_age_days if max_age_days is not None else current["max_age_days"]
        ),
    )
    return {"removed": removed}


@app.post(
    "/v1/evidence-bundles",
    status_code=202,
    dependencies=[Depends(require_local_token)],
)
async def ingest_evidence_bundle(
    request: Request, agent_key: str | None = Query(default=None)
) -> JSONResponse:
    """Ingest one Agent Security Profile evidence bundle over HTTP (DR-120/DR-121).

    It takes the same bytes Rail Center takes on `POST /v1/agents/register`,
    and deduplicates by content digest, not a client-asserted id.

    Contract for a delivering client (e.g. RailMon's scanner):

        POST /v1/evidence-bundles?agent_key=<optional>
        Headers:
            X-RailDash-Token: <the local write token: `RAILDASH_TOKEN` if
                set, otherwise the contents of `<db-path>.token` (0600);
                stable across restarts>
            X-RailDash-Agent-Key: <optional alternative to the query param>
        Body: the exact evidence-bundle bytes, unmodified and not
            reserialized or multipart-wrapped -- up to
            RAILDASH_MAX_EVIDENCE_BUNDLE_BYTES bytes (default 1_048_576,
            mirrors Rail Center's MAX_EVIDENCE_BUNDLE_BYTES).

    A minimal client:

        import requests
        requests.post(
            "http://127.0.0.1:8000/v1/evidence-bundles",
            data=raw_bytes,
            headers={"X-RailDash-Token": token},
        )

    Responses:
        202 {"accepted": true, "asp_id": "asp-...", "duplicate": bool}
            -- accepted, whether this is the first time these exact bytes
            were seen (`duplicate: false`) or a resend of them
            (`duplicate: true`). `asp_id` is RailDash's own generated
            identifier, not the bundle's own `bundle_id`.
        409 -- `bundle_id` (or, for an unkeyed bundle, the identity) already
            names a *different* stored bundle; the body was well-formed.
        422 -- the body is not a valid evidence bundle, or an unkeyed bundle
            arrived with no resolvable `agent_key`.
        422 {"detail": "MULTI_AGENT_KEY_REQUIRED: ...",
             "code": "MULTI_AGENT_KEY_REQUIRED"}
            -- a v1 bundle with no explicit non-default `agent_key` for a
            sandbox (host_id + sandbox_name) that already has a stored v2
            collection, even one a deployment identity would key (DR-234,
            multi-agent design §5). Nothing is stored.
    """
    header_agent_key = request.headers.get("x-raildash-agent-key")
    resolved_agent_key = agent_key or header_agent_key or None
    raw = await _bounded_raw_body(request, MAX_EVIDENCE_BUNDLE_BYTES)
    db = get_store()
    try:
        result = db.load_asp(raw, agent_key=resolved_agent_key)
    except MultiAgentKeyRequiredError as exc:
        # `detail` stays a string like every other 422 here; `code` is the
        # machine-readable error the design names.
        return JSONResponse({"detail": str(exc), "code": exc.code}, status_code=422)
    except (BundleValidationError, IdentityRequiredError) as exc:
        raise HTTPException(422, str(exc)) from exc
    except ValueError as exc:
        # bundle_id collision with different bytes, or an exact-digest replay
        # asserting a different agent identity than the first load -- both
        # are "this content is already stored under a different identity",
        # the well-formed-but-conflicting case Rail Center's own route
        # answers with 409.
        raise HTTPException(409, str(exc)) from exc
    return JSONResponse(
        {
            "accepted": True,
            "asp_id": result["asp_id"],
            "duplicate": result["replayed"],
        },
        status_code=202,
    )


# ------------------------------------------------------------- guardrails
#
# DR-184 M2: the Data Guardrail (railxia/docs design/2026-10-07-data-guardrail,
# §4.5). Thin wrappers over the `Store` methods in `raildash.guardrail_store`,
# which the store's own ingest hooks feed. Every route needs the local write
# token: the writes (adopt, edit, switch, turn off, acknowledge, allow,
# allow all, dismiss) like lock and switch, and the two reads because the
# design adds no unauthenticated route (§5) -- the list carries states and
# identities only, and hosts, paths and ports come from the detail.


async def _guardrail_rules(request: Request, *, required: bool) -> dict[str, Any] | None:
    """A guardrail write body's `rules` object (a whole version's rules)."""
    body = await _json_body(request, max_bytes=MAX_GUARDRAIL_BODY_BYTES)
    if not isinstance(body, dict):
        raise HTTPException(422, "expected an object")
    rules = body.get("rules")
    if rules is None and not required:
        return None
    if not isinstance(rules, dict):
        raise HTTPException(422, "rules must be an object")
    return rules


def _guardrail_call(action: Any, *args: Any, **kwargs: Any) -> Any:
    """404 for an unknown id, 422 for rules the contract rejects, 409 for an
    action the agent's current state refuses."""
    try:
        return action(*args, **kwargs)
    except KeyError as exc:
        raise HTTPException(404, str(exc.args[0] if exc.args else exc)) from exc
    except GuardrailValidationError as exc:
        raise HTTPException(422, str(exc)) from exc
    except ValueError as exc:
        raise HTTPException(409, str(exc)) from exc


# A SQLite rowid; anything outside its range is no row (422), not a 500.
GUARDRAIL_ROW_ID = PathParam(ge=1, le=2**63 - 1)


@app.get("/api/guardrails", dependencies=[Depends(require_local_token)])
def api_guardrails() -> list[dict[str, Any]]:
    """Every agent with a baseline, a guardrail or a learning period (DR-370,
    `learning`): its state (`held`,
    `violated`, `unverified`, `no_guardrail`), each rule's state and reason,
    the active version's label and how many rows count. No item values."""
    return get_store().guardrail_agents()


@app.get("/api/guardrails/{agent_ref}", dependencies=[Depends(require_local_token)])
def api_guardrail_detail(agent_ref: str) -> dict[str, Any]:
    """One agent's guardrail: the state, the rows with their items and
    whether each counts, the *declared since gN* offers, every version, the
    action history, and the proposal while it has a baseline and no
    guardrail. Token-gated: the rows name hosts, paths and ports."""
    return _guardrail_call(get_store().guardrail_detail, agent_ref)


@app.post(
    "/api/alignments/{alignment_version_id}/guardrail",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_adopt_guardrail(alignment_version_id: str, request: Request) -> dict[str, Any]:
    """**Adopt**: make this baseline's proposal -- or `{"rules": {...}}`, the
    proposal as edited -- the agent's first active guardrail version.
    Body `{}` adopts the proposal unedited."""
    rules = await _guardrail_rules(request, required=False)
    return _guardrail_call(get_store().adopt_guardrail, alignment_version_id, rules)


@app.post(
    "/api/guardrail-versions/{guardrail_version_id}/edit",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_edit_guardrail(guardrail_version_id: str, request: Request) -> dict[str, Any]:
    """**Edit**: a new version from the active one. Body `{"rules": {...}}`."""
    rules = await _guardrail_rules(request, required=True)
    return _guardrail_call(get_store().edit_guardrail, guardrail_version_id, rules)


@app.post(
    "/api/guardrail-versions/{guardrail_version_id}/switch",
    dependencies=[Depends(require_local_token)],
)
def api_switch_guardrail(guardrail_version_id: str) -> dict[str, Any]:
    """**Switch**: make an existing version the active one."""
    return _guardrail_call(get_store().switch_guardrail, guardrail_version_id)


@app.post("/api/guardrails/{agent_ref}/turn-off", dependencies=[Depends(require_local_token)])
def api_turn_off_guardrail(agent_ref: str) -> dict[str, Any]:
    """**Turn off**: the agent has *No guardrail*; versions and rows stay."""
    return _guardrail_call(get_store().turn_off_guardrail, agent_ref)


@app.post(
    "/api/guardrail-rows/{row_id}/acknowledge", dependencies=[Depends(require_local_token)]
)
def api_acknowledge_guardrail_row(row_id: int = GUARDRAIL_ROW_ID) -> dict[str, Any]:
    """**Acknowledge** one row: seen up to now; a later hit re-opens it."""
    return _guardrail_call(get_store().acknowledge_guardrail_row, row_id)


@app.post(
    "/api/guardrail-rows/{row_id}/allow",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
def api_allow_guardrail_row(row_id: int = GUARDRAIL_ROW_ID) -> dict[str, Any]:
    """**Allow this** on one row: a new version with its item allowed."""
    return _guardrail_call(get_store().allow_guardrail_row, row_id)


@app.post(
    "/api/guardrails/{agent_ref}/allow-rows",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_allow_guardrail_rows(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Allow all** (DR-202): one new version that allows every listed row
    of one rule, as Allow this would one by one. Body `{"row_ids": [...]}`,
    the rows the page showed. All or nothing: 409 and no version if any
    can't be allowed. The list is bounded by the guardrail body size."""
    body = await _json_body(request, max_bytes=MAX_GUARDRAIL_BODY_BYTES)
    row_ids = body.get("row_ids") if isinstance(body, dict) else None
    if (
        not isinstance(row_ids, list)
        or not row_ids
        or not all(type(row_id) is int and 1 <= row_id <= 2**63 - 1 for row_id in row_ids)
    ):
        raise HTTPException(422, "row_ids must be a non-empty list of row ids")
    return _guardrail_call(get_store().allow_guardrail_rows, agent_ref, row_ids)


async def _offer(request: Request) -> tuple[str, str]:
    body = await _control_object(request)
    kind, value = body.get("kind"), body.get("value")
    if not isinstance(kind, str) or not isinstance(value, str):
        raise HTTPException(422, "kind and value must be strings")
    return kind, value


@app.post(
    "/api/guardrails/{agent_ref}/offers/allow",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_allow_offer(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Allow this** on a *declared since gN* offer. Body `{"kind": "host"
    | "mcp_server", "value": ...}`; it must be a current offer."""
    kind, value = await _offer(request)
    return _guardrail_call(get_store().choose_declared, agent_ref, kind, value, allow=True)


@app.post(
    "/api/guardrails/{agent_ref}/offers/dismiss",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_dismiss_offer(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Dismiss** a *declared since gN* offer: recorded as shown, not
    allowed, and not offered again."""
    kind, value = await _offer(request)
    return _guardrail_call(get_store().choose_declared, agent_ref, kind, value, allow=False)


@app.get("/api/data-actions/tool", dependencies=[Depends(require_local_token)])
def api_data_action_tool(name: str = Query(..., min_length=1, max_length=1024)) -> dict[str, Any]:
    """DR-205: one tool's classification (actions, reasons, notes) and the
    schemas behind it, for the Guardrail panel's "Why". Token-gated: the
    schemas name the agent's tools and services."""
    found = get_store().data_action_tool(name)
    if found is None:
        raise HTTPException(404, "no call of that tool was recorded")
    return found


@app.get("/api/agents/{agent_ref}/learning", dependencies=[Depends(require_local_token)])
def api_learning_review(agent_ref: str) -> dict[str, Any]:
    """DR-370: a learning agent's review screen -- its newest ASP as the
    proposed baseline, what changed while it learned, the guardrail
    proposed from its own requests of the period with the would-be
    violations, and `proposal_digest` over all of it. 404 when the agent
    isn't learning. Token-gated: it names the agent's hosts, paths and ports."""
    return _guardrail_call(get_store().learning_review, agent_ref)


@app.post(
    "/api/agents/{agent_ref}/learning/adopt",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_adopt_learning(agent_ref: str, request: Request) -> dict[str, Any]:
    """DR-370 **Adopt**: body `{"asp_id", "version", "proposal_digest",
    "allow": [<would-be violation ids>]}`. In one transaction: 409 if the
    screen for `asp_id` no longer has that digest, else the ASP becomes the
    active baseline (locked under `version` if it isn't yet) and the
    proposal, with the listed items allowed, the first guardrail version
    (`created_by: "learn"`). Both or neither."""
    body = await _json_body(request, max_bytes=MAX_GUARDRAIL_BODY_BYTES)
    if not isinstance(body, dict):
        raise HTTPException(422, "expected an object")
    asp_id, version, digest, allow = (
        body.get("asp_id"), body.get("version"), body.get("proposal_digest"), body.get("allow", []),
    )
    if not isinstance(asp_id, str) or not isinstance(digest, str):
        raise HTTPException(422, "asp_id and proposal_digest must be strings")
    if version is not None and not isinstance(version, str):
        raise HTTPException(422, "version must be a string")
    if not isinstance(allow, list) or not all(isinstance(item, str) for item in allow):
        raise HTTPException(422, "allow must be a list of would-be violation ids")
    return _guardrail_call(get_store().adopt_learning, agent_ref, asp_id, version, digest, allow)


@app.get("/api/guardrails/{agent_ref}/data-actions-offer", dependencies=[Depends(require_local_token)])
def api_data_actions_offer(agent_ref: str) -> dict[str, Any]:
    """The *Add data actions* proposal for an agent whose active version is
    a v1 (DR-205): `{"offer": {"rule", "blocked_until_allowed"} | null}`."""
    return {"offer": _guardrail_call(get_store().data_actions_offer, agent_ref)}


@app.post(
    "/api/guardrails/{agent_ref}/data-actions",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_add_data_actions(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Add data actions** (DR-205): a new version with the active v1
    version's rules plus the `data_actions` rule. Body `{}` accepts the
    offer's proposal; `{"rule": {...}}` adds the rule as edited."""
    body = await _control_object(request, MAX_GUARDRAIL_BODY_BYTES)
    rule = body.get("rule")
    if rule is not None and not isinstance(rule, dict):
        raise HTTPException(422, "rule must be an object")
    return _guardrail_call(get_store().add_data_actions, agent_ref, rule)


@app.post(
    "/api/guardrails/{agent_ref}/data-actions/dismiss",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_dismiss_data_actions(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Dismiss** the *Add data actions* offer; it isn't offered again."""
    await _control_object(request)
    return _guardrail_call(get_store().dismiss_data_actions, agent_ref)


async def _narrow_hosts(request: Request) -> list[str]:
    # An offer can hold 1,000 hosts, which the control body's 4 KB can't.
    hosts = (await _control_object(request, MAX_GUARDRAIL_BODY_BYTES)).get("hosts")
    if (not isinstance(hosts, list) or not hosts or len(hosts) > 1000
            or not all(isinstance(h, str) for h in hosts) or len(set(hosts)) != len(hosts)):
        raise HTTPException(422, "hosts must be a non-empty list of distinct hosts")
    return hosts


@app.post(
    "/api/guardrails/{agent_ref}/narrow-uploads",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_narrow_uploads(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Narrow uploads** (REST uploads §4): a new version moving the
    offered upload hosts to `parameters_only_hosts`. Body `{"hosts": [...]}`,
    each in the current offer (the detail route's `narrow_uploads_offer`)."""
    return _guardrail_call(get_store().narrow_uploads, agent_ref, await _narrow_hosts(request))


@app.post(
    "/api/guardrails/{agent_ref}/narrow-uploads/dismiss",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_dismiss_narrow_uploads(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Dismiss** the *narrow uploads* offer for `{"hosts": [...]}`; they
    aren't offered again."""
    return _guardrail_call(get_store().dismiss_narrow_uploads, agent_ref, await _narrow_hosts(request))


async def _statement_checks(request: Request) -> dict[str, list[Any]]:
    checks = await _json_body(request, max_bytes=MAX_STATEMENT_CHECKS_BYTES)
    if (not isinstance(checks, dict) or not set(checks) <= {"fields", "arguments"} or not any(checks.values())
            or not all(isinstance(listed, list) for listed in checks.values())):
        raise HTTPException(422, "send the offered fields and arguments as lists, at least one entry")
    return checks


@app.post(
    "/api/guardrails/{agent_ref}/statement-checks",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_add_statement_checks(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Add SQL checks** (DR-322): a new version that flags SQL that changes
    data at the offered places. Body `{"fields": [...], "arguments": [...]}`,
    each in the current offer (the detail route's `statement_checks_offer`)."""
    return _guardrail_call(get_store().add_statement_checks, agent_ref, await _statement_checks(request))


@app.post(
    "/api/guardrails/{agent_ref}/statement-checks/dismiss",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_dismiss_statement_checks(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Dismiss** those places of the *SQL checks* offer; they aren't offered again."""
    return _guardrail_call(get_store().dismiss_statement_checks, agent_ref, await _statement_checks(request))


@app.post(
    "/api/guardrails/{agent_ref}/session-checks",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_add_session_checks(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Add account checks** (DR-396): a new version that flags a session
    naming a second account on the offered hosts. Body `{"hosts": [...]}`,
    each in the current offer (the detail route's `session_checks_offer`)."""
    return _guardrail_call(get_store().add_session_checks, agent_ref, await _narrow_hosts(request))


@app.post(
    "/api/guardrails/{agent_ref}/session-checks/dismiss",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_dismiss_session_checks(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Dismiss** the *account checks* offer for those hosts; they aren't offered again."""
    return _guardrail_call(get_store().dismiss_session_checks, agent_ref, await _narrow_hosts(request))


@app.post(
    "/api/guardrails/{agent_ref}/egress-containment",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_require_containment(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Require containment** (DR-207): a new version with the active
    version's rules plus `egress_containment`. Body `{}` requires any
    contained level; `{"require": "allow_list_enforced"}` only an enforced
    allow-list. The answer's `starts_violated` says whether the newest ASP
    already fails it."""
    body = await _control_object(request)
    require = body.get("require", "contained")
    if not isinstance(require, str):
        raise HTTPException(422, "require must be a string")
    # An unknown value is a 422 from the store's own check (`_guardrail_call`).
    return _guardrail_call(get_store().require_containment, agent_ref, require)


@app.post(
    "/api/guardrails/{agent_ref}/openshell-policy",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def api_import_openshell_policy(agent_ref: str, request: Request) -> dict[str, Any]:
    """**Import OpenShell policy** (DR-194 M2, DR-248). The body is the file
    as the user saved it: `openshell sandbox get <name> --policy-only`
    (YAML), or `sandbox get -o json` / `policy get --full -o json`. Stored
    as the agent's newest policy, endpoints only, beside its ASP; 422 with
    what was wrong for a file that isn't a readable policy, which stores
    nothing. The answer is the record the Egress line shows."""
    raw = await _bounded_raw_body(request, osp.MAX_POLICY_BYTES)
    try:
        return await run_in_threadpool(
            _guardrail_call, get_store().import_openshell_policy, agent_ref, raw
        )
    except osp.PolicyImportError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.get("/api/api-specs", dependencies=[Depends(require_local_token)])
def api_list_api_specs() -> dict[str, Any]:
    """REST uploads M3: the imported API specs, one per host, with how many
    operations each has and how many carry files or content."""
    return {"specs": get_store().api_spec_list()}


@app.post("/api/api-specs", status_code=201, dependencies=[Depends(require_local_token)])
async def api_import_api_spec(request: Request, host: str = Query(..., min_length=1, max_length=253)) -> dict[str, Any]:
    """**Import an API spec** (REST uploads §4 "Specs"): the body is an
    OpenAPI 3.x file (JSON or YAML) for `host`, replacing any spec that host
    had. 422 with what was wrong for a bad host or a file that isn't a
    spec, which stores nothing."""
    raw = await _bounded_raw_body(request, api_specs.MAX_SPEC_BYTES)
    try:
        return await run_in_threadpool(get_store().import_api_spec, host, raw)
    except api_specs.SpecImportError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.delete("/api/api-specs/{host}", dependencies=[Depends(require_local_token)])
def api_remove_api_spec(host: str) -> dict[str, Any]:
    """Remove a host's imported spec; its requests are judged on their
    shape alone again. 404 when it has none."""
    return _guardrail_call(get_store().remove_api_spec, host)


@app.get("/api/capture-plan", dependencies=[Depends(require_local_token)])
def api_capture_plan() -> dict[str, Any]:
    """DR-351: `{"plan": ...}`, the imported capture plan's summary, or
    `null`. With a Rail Center plan source configured (DR-365), `source`
    too: its host, the pair, whether the plan held is its, and the last
    fetch, change and error."""
    view = get_store().capture_plan_view()
    if capture_plan_source is not None:
        view["source"] = capture_plan_source.view()
    return view


@app.post("/api/capture-plan", status_code=201, dependencies=[Depends(require_local_token)])
async def api_import_capture_plan(request: Request) -> dict[str, Any]:
    """**Import a capture plan** (DR-351): the body is Rail Center's
    `GET /v1/capture-plan` answer, the plan itself (schema 1.x), or an
    older `GET /v1/dg-bundle` answer carrying it,
    replacing any plan imported before. With a Rail Center
    source configured (DR-365), its next fetch whose `content_hash`
    differs replaces this one. A call one of its entries takes is
    keyed by that entry's context keys. 422 with what was wrong for a
    document the proxy would refuse, which stores nothing."""
    raw = await _bounded_raw_body(request, capture_plan.MAX_PLAN_BYTES)
    try:
        return await run_in_threadpool(get_store().import_capture_plan, raw)
    except capture_plan.CapturePlanError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.delete("/api/capture-plan", dependencies=[Depends(require_local_token)])
def api_remove_capture_plan() -> dict[str, Any]:
    """Remove the imported capture plan; calls are keyed by their
    parameters' names again. 404 when there is none."""
    return _guardrail_call(get_store().remove_capture_plan)


@app.get("/api/guardrails/{agent_ref}/openshell-policy/export", dependencies=[Depends(require_local_token)])
def api_export_openshell_policy(agent_ref: str) -> Response:
    """**Download as OpenShell policy** (DR-194 M4, DR-258): the guardrail
    version in force as an OpenShell policy file (YAML), every endpoint in
    `audit`, with what it couldn't carry and the apply and rollback steps in
    its header comment. 409 with no version in force. Token-gated: it names
    the agent's hosts and binaries. The filename comes from the version's
    own label, never from the policy."""
    exported = _guardrail_call(get_store().export_openshell_policy, agent_ref)
    label = re.sub(r"[^A-Za-z0-9._-]", "_", exported["version"])[:64] or "guardrail"
    return Response(
        content=exported["text"].encode(),
        media_type="application/yaml",
        headers={
            "Content-Disposition": f'attachment; filename="openshell-policy-{label}.yaml"',
            "Cache-Control": "no-store",
            "X-Content-Type-Options": "nosniff",
        },
    )


@app.post(
    "/v1/openshell/sandboxes/{sandbox}/policy",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def ingest_openshell_policy(sandbox: str, request: Request) -> dict[str, Any]:
    """A policy revision `railmon openshell` read from OpenShell's gateway
    for one sandbox (DR-249): the JSON `openshell policy get <sandbox>
    --full -o json` prints. Read as an import is, so only endpoint fields
    are kept; 422 for a body that isn't a policy. It shows on the Egress
    line of every agent whose ASP names the sandbox (`sandbox_name`)."""
    raw = await _bounded_raw_body(request, osp.MAX_POLICY_BYTES)
    try:
        return await run_in_threadpool(get_store().record_openshell_policy, sandbox, raw)
    except osp.PolicyImportError as exc:
        raise HTTPException(422, str(exc)) from exc


@app.post(
    "/v1/openshell/sandboxes/{sandbox}/denials",
    status_code=201,
    dependencies=[Depends(require_local_token)],
)
async def ingest_openshell_denials(sandbox: str, request: Request) -> dict[str, Any]:
    """Denials `railmon openshell` parsed from one sandbox's log (DR-249):
    `{"denials": [{"at", "hash", "kind", "host", "port", "method", "path",
    "binary", "policy", "reason"}], "partial": null | {"from", "to",
    "reasons"}}`. A line already stored (same hash) is skipped. A denial is
    OpenShell's report and changes no guardrail state."""
    body = await _json_body(request, max_bytes=MAX_OPENSHELL_DENIALS_BODY_BYTES)
    try:
        return await run_in_threadpool(get_store().record_openshell_denials, sandbox, body)
    except osp.PolicyImportError as exc:
        raise HTTPException(422, str(exc)) from exc


# ------------------------------------------------------------------------ UI


@app.get("/")
def index() -> HTMLResponse:
    # The token is injected server-side into the page this process serves,
    # same-origin, so the UI's own fetch calls can read it and attach it to
    # every write request -- see the `require_local_token` docstring above.
    html = (STATIC / "index.html").read_text(encoding="utf-8")
    # The database path lets the page show copy-pasteable commands for this
    # exact database (`raildash --db ...`, `<db>.token`) instead of guesses.
    db_meta = ""
    if get_store().path != ":memory:":
        db_path = html_escape(str(Path(get_store().path).resolve()), quote=True)
        db_meta = f'<meta name="raildash-db" content="{db_path}">\n'
    injected = html.replace(
        "</head>",
        f'<meta name="raildash-token" content="{LOCAL_TOKEN}">\n{db_meta}</head>',
        1,
    )
    return HTMLResponse(injected)


@app.get("/app.js")
def appjs() -> FileResponse:
    return FileResponse(STATIC / "app.js", media_type="application/javascript")


@app.get("/app.css")
def appcss() -> FileResponse:
    return FileResponse(STATIC / "app.css", media_type="text/css")
