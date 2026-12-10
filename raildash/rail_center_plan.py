"""DR-365: RailDash fetches the capture plan from Rail Center by itself.

Off unless `RAILDASH_RC_URL` is set; then all of these are read at start,
and a value that can't be used stops RailDash starting:

- `RAILDASH_RC_URL`: Rail Center's base URL, `http://` or `https://`, with
  no user-info, query or fragment;
- `RAILDASH_RC_TOKEN_FILE`: a file holding a proxy-kind credential. It is
  read once, sent only as `Authorization: Bearer` to that URL, and never
  logged or shown;
- `RAILDASH_RC_HOST_ID`, `RAILDASH_RC_SANDBOX_NAME`: the agent whose plan
  is fetched;
- `RAILDASH_RC_PLAN_INTERVAL`: optional, whole seconds between fetches,
  from 5 to 86400 (default 300).

It follows the proxy's poller, datrail/railguard's
`crates/rail-runtime/src/capture_plan.rs` with `capture_plan_holder.rs`,
`holder.rs`, `retry.rs` and `client.rs` beside it:

- `GET /v1/capture-plan?host_id=…&sandbox_name=…` with `Accept:
  application/json` and `Cache-Control: no-cache`, no proxy from the
  environment and no redirect followed (a 3xx is an answer like a 4xx); 10 s
  for the whole fetch (connecting, headers and body; the socket is shut at
  the deadline), 5 s of silence, at most `MAX_PLAN_BYTES` read.
- A fetch at start, then every interval from the start of the last fetch,
  scaled by a jitter from 0.8 to 1.2. A failure that may pass (no answer, a
  408, 429 or 5xx) backs off 5 s, doubling to 320 s or the interval if
  shorter; any other failure, or a plan refused, backs off only while
  RailDash holds no plan, and waits the interval otherwise. Never under 5 s.
- A 200's `content_hash` must be `sha256:` and 64 lower-case hex digits,
  and an `agent` it names must be the pair asked for; else the fetch failed.
  The same `content_hash` as the plan held is that plan, and nothing is
  imported. A different one is imported through `Store.import_capture_plan`,
  the route's own path; a plan it refuses leaves the held plan in place.
- A `204` is Rail Center holding no plan for the pair.
- Every failure and refusal is kept as the last error, with the plan held
  untouched; the next successful answer clears it.

Where RailDash differs, since it isn't the proxy:

- A `204` removes the plan only when it came from Rail Center. A plan the
  user imported by hand stays until Rail Center serves one: the proxy holds
  no other kind, and dropping a user's import every interval would undo it.
  A plan imported by hand is replaced at the next fetch whenever Rail
  Center's current plan has a different `content_hash` from it, whether or
  not that plan is new; removing the plan by hand brings Rail Center's back
  at the next fetch.
- The body is asked for as `identity` only; the proxy also takes gzip.
"""

from __future__ import annotations

import http.client
import json
import os
import random
import re
import socket
import ssl
import sys
import threading
import time
from dataclasses import dataclass, field
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Callable, Mapping
from urllib.parse import urlencode, urlsplit

from . import capture_plan

ROUTE = "/v1/capture-plan"
DEFAULT_INTERVAL = 300
FLOOR = 5
MAX_INTERVAL = 86_400
MAX_DOUBLINGS = 6
DEADLINE = 10.0
SILENCE = 5.0
MIN_JITTER, MAX_JITTER = 0.8, 1.2
# The store's tag for a plan this module imported (`Store.capture_plan_origin`).
ORIGIN = "rail_center"
_HASH = re.compile(r"sha256:[0-9a-f]{64}")
# As the proxy's settings reader: a token is URL-safe base64, which also
# keeps it a valid header value.
_TOKEN = re.compile(r"[A-Za-z0-9_\-+/=.~]{1,4096}")

URL_ENV = "RAILDASH_RC_URL"
TOKEN_FILE_ENV = "RAILDASH_RC_TOKEN_FILE"
HOST_ID_ENV = "RAILDASH_RC_HOST_ID"
SANDBOX_NAME_ENV = "RAILDASH_RC_SANDBOX_NAME"
INTERVAL_ENV = "RAILDASH_RC_PLAN_INTERVAL"
ENV_VARS = (URL_ENV, TOKEN_FILE_ENV, HOST_ID_ENV, SANDBOX_NAME_ENV, INTERVAL_ENV)


class SourceConfigError(ValueError):
    """A Rail Center plan source setting that can't be used."""


@dataclass(frozen=True)
class SourceSettings:
    url: str
    host: str
    host_id: str
    sandbox_name: str
    interval: int = DEFAULT_INTERVAL
    token: str = field(default="", repr=False)

    @classmethod
    def from_env(cls, environ: Mapping[str, str] = os.environ) -> "SourceSettings | None":
        """The settings, None when `RAILDASH_RC_URL` and the rest are all
        unset; `SourceConfigError` for any that can't be used."""
        values = {name: (environ.get(name) or "").strip() for name in ENV_VARS}
        if not values[URL_ENV]:
            others = [name for name in ENV_VARS if values[name]]
            if others:
                raise SourceConfigError(f"{', '.join(others)} set without {URL_ENV}")
            return None
        url, host = _base_url(values[URL_ENV])
        for name in (TOKEN_FILE_ENV, HOST_ID_ENV, SANDBOX_NAME_ENV):
            if not values[name]:
                raise SourceConfigError(f"{URL_ENV} is set, and {name} isn't")
        if len(values[HOST_ID_ENV]) > 64 or len(values[SANDBOX_NAME_ENV]) > 255:
            raise SourceConfigError(f"{HOST_ID_ENV} is at most 64 characters, {SANDBOX_NAME_ENV} 255")
        return cls(url=url, host=host, host_id=values[HOST_ID_ENV], sandbox_name=values[SANDBOX_NAME_ENV],
                   interval=_interval(values[INTERVAL_ENV]), token=_token(values[TOKEN_FILE_ENV]))

    def endpoint(self) -> str:
        return self.url + ROUTE + "?" + urlencode({"host_id": self.host_id, "sandbox_name": self.sandbox_name})


def _base_url(text: str) -> tuple[str, str]:
    try:
        parts = urlsplit(text)
        port = parts.port
    except ValueError as exc:
        raise SourceConfigError(f"{URL_ENV} isn't a URL: {exc}") from None
    if parts.scheme not in ("http", "https"):
        raise SourceConfigError(f"{URL_ENV} must be an http:// or https:// URL")
    if parts.username is not None or parts.password is not None or "@" in parts.netloc:
        raise SourceConfigError(f"{URL_ENV} must not carry user-info; the credential goes in {TOKEN_FILE_ENV}")
    if parts.query or parts.fragment or "?" in text or "#" in text:
        raise SourceConfigError(f"{URL_ENV} must not carry a query or a fragment")
    if not parts.hostname:
        raise SourceConfigError(f"{URL_ENV} names no host")
    host = parts.hostname if port is None else f"{parts.hostname}:{port}"
    return text.rstrip("/"), host


def _interval(text: str) -> int:
    if not text:
        return DEFAULT_INTERVAL
    if not text.isdigit() or not FLOOR <= int(text) <= MAX_INTERVAL:
        raise SourceConfigError(f"{INTERVAL_ENV} must be whole seconds from {FLOOR} to {MAX_INTERVAL}")
    return int(text)


def _token(path: str) -> str:
    try:
        token = Path(path).read_text(encoding="ascii").strip()
    except (OSError, UnicodeDecodeError) as exc:
        raise SourceConfigError(f"{TOKEN_FILE_ENV} can't be read: {type(exc).__name__}") from None
    if not _TOKEN.fullmatch(token):
        raise SourceConfigError(f"{TOKEN_FILE_ENV} doesn't hold one token (URL-safe base64, no spaces)")
    return token


# ------------------------------------------------------------------ fetching


@dataclass(frozen=True)
class Answer:
    """A response: its status, and its body for a 200 only."""
    status: int
    body: bytes = b""


class FetchFailed(Exception):
    """No usable response; `transient` when asking again soon may help."""

    def __init__(self, reason: str, *, transient: bool) -> None:
        super().__init__(reason)
        self.transient = transient


def _cut(connection: http.client.HTTPConnection) -> None:
    """The deadline: shut the socket, so a read blocked on it returns."""
    sock = connection.sock
    if sock is not None:
        try:
            # The plain socket's: an SSL socket's own would unwrap TLS under
            # the reader.
            socket.socket.shutdown(sock, socket.SHUT_RDWR)
        except OSError:
            pass


def _connection(url: str, silence: float) -> tuple[http.client.HTTPConnection, str]:
    """A connection to the URL's host, and the request target. `http.client`
    follows no redirect and reads no proxy from the environment, as the
    proxy's client."""
    parts = urlsplit(url)
    target = parts.path + ("?" + parts.query if parts.query else "")
    if parts.scheme == "https":
        return http.client.HTTPSConnection(parts.hostname, parts.port, timeout=silence,
                                           context=ssl.create_default_context()), target
    return http.client.HTTPConnection(parts.hostname, parts.port, timeout=silence), target


def fetch(settings: SourceSettings, *, deadline: float | None = None, silence: float | None = None) -> Answer:
    """One `GET` of the plan, as the proxy's client makes it: `deadline`
    (default `DEADLINE`) bounds the whole fetch, connecting, the headers and
    the body, and `silence` (default `SILENCE`) each wait for a byte."""
    deadline = DEADLINE if deadline is None else deadline
    silence = SILENCE if silence is None else silence
    ends = time.monotonic() + deadline
    late = FetchFailed(f"the fetch ran past its {deadline:g} s deadline", transient=True)
    connection, target = _connection(settings.endpoint(), min(silence, deadline))
    timer: threading.Timer | None = None
    try:
        connection.connect()
        left = ends - time.monotonic()
        if left <= 0:
            raise late
        # Past the deadline the socket is shut, so headers or a body that
        # trickle in can't hold the fetch longer.
        timer = threading.Timer(left, _cut, (connection,))
        timer.daemon = True
        timer.start()
        connection.request("GET", target, headers={
            "Accept": "application/json",
            "Accept-Encoding": "identity",
            "Cache-Control": "no-cache",
            "Authorization": f"Bearer {settings.token}",
        })
        response = connection.getresponse()
        if response.status != 200:
            return Answer(response.status)
        encoding = (response.getheader("Content-Encoding") or "identity").strip().lower()
        if encoding != "identity":
            raise FetchFailed(f"the response's Content-Encoding is {encoding[:64]}, and only identity is read",
                              transient=False)
        length = response.getheader("Content-Length")
        if length and length.isdigit() and int(length) > capture_plan.MAX_PLAN_BYTES:
            raise FetchFailed(f"the response is past the {capture_plan.MAX_PLAN_BYTES} bytes read", transient=False)
        body = bytearray()
        while True:
            left = ends - time.monotonic()
            if left <= 0:
                raise late
            if connection.sock is not None:
                connection.sock.settimeout(min(silence, left))
            chunk = response.read1(64 * 1024)
            if not chunk:
                break
            body += chunk
            if len(body) > capture_plan.MAX_PLAN_BYTES:
                raise FetchFailed(f"the response is past the {capture_plan.MAX_PLAN_BYTES} bytes read",
                                  transient=False)
        if time.monotonic() >= ends:
            raise late  # the body may have ended only because the socket was shut
        return Answer(200, bytes(body))
    except FetchFailed:
        raise
    except (OSError, http.client.HTTPException) as exc:
        if time.monotonic() >= ends:
            raise late from None
        reason = exc if str(exc) else type(exc).__name__
        raise FetchFailed(f"Rail Center couldn't be reached or broke off: {reason}", transient=True) from None
    finally:
        if timer is not None:
            timer.cancel()
        connection.close()


def _answered(status: int) -> FetchFailed:
    """An answer other than 200 or 204, as the proxy's client says it."""
    transient = status in (408, 429) or 500 <= status <= 599
    if status in (401, 403):
        return FetchFailed(f"Rail Center refused the credential ({status}); every fetch fails this way until "
                           f"{TOKEN_FILE_ENV} or the pair asked for is fixed", transient=False)
    return FetchFailed(f"Rail Center answered {status}", transient=transient)


def _now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds").replace("+00:00", "Z")


class CapturePlanSource:
    """Keeps the store's capture plan Rail Center's, on a background thread."""

    def __init__(self, store: Any, settings: SourceSettings, *,
                 fetch: Callable[[SourceSettings], Answer] = fetch,
                 jitter: Callable[[], float] | None = None) -> None:
        self.store = store
        self.settings = settings
        self._fetch = fetch
        self._jitter = jitter or (lambda: random.uniform(MIN_JITTER, MAX_JITTER))  # noqa: S311 - not a secret
        self._failures = 0
        self._lock = threading.Lock()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None
        self.checked_at: str | None = None
        self.changed_at: str | None = None
        self.no_plan = False
        self.last_error: str | None = None
        self.error_at: str | None = None

    # --- the loop ---------------------------------------------------------

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="raildash-capture-plan", daemon=True)
        self._thread.start()

    def stop(self) -> None:
        """Ends the loop; a fetch in flight is waited for up to its deadline."""
        self._stop.set()
        if self._thread is not None:
            self._thread.join(timeout=DEADLINE + 1)
            self._thread = None

    def _run(self) -> None:
        while not self._stop.is_set():
            wait = self.run_once()
            self._stop.wait(wait)

    def run_once(self) -> float:
        """One fetch and what it does to the plan held; returns the seconds
        to wait before the next. Never raises."""
        started = time.monotonic()
        try:
            backs_off = self._attempt()
        except Exception as exc:  # noqa: BLE001 - the loop must outlive one bad answer
            # The type only: the message may quote what Rail Center sent.
            self._failed(f"a fetch went wrong: {type(exc).__name__}")
            backs_off = True
        if backs_off:
            self._failures += 1
            step = FLOOR * 2 ** min(self._failures - 1, MAX_DOUBLINGS)
            wait = min(step, self.settings.interval) * self._jitter()
        else:
            self._failures = 0
            wait = self.settings.interval * self._jitter() - (time.monotonic() - started)
        return max(wait, FLOOR)

    def _attempt(self) -> bool:
        """Whether the wait before the next fetch backs off."""
        try:
            answer = self._fetch(self.settings)
        except FetchFailed as exc:
            self._failed(str(exc))
            return exc.transient or self._held() is None
        # The plan held is read after the fetch, so one removed by hand
        # meanwhile is imported again rather than taken as unchanged.
        held = self._held()
        try:
            if answer.status == 204:
                self._no_plan()
                return False
            if answer.status != 200:
                raise _answered(answer.status)
            return self._plan(answer.body, held)
        except FetchFailed as exc:
            self._failed(str(exc))
            return exc.transient or held is None

    def _held(self) -> dict[str, Any] | None:
        return self.store.capture_plan_view()["plan"]

    def _plan(self, body: bytes, held: dict[str, Any] | None) -> bool:
        try:
            document = json.loads(body)
        except (ValueError, RecursionError):
            raise FetchFailed("the capture plan isn't JSON", transient=False) from None
        if not isinstance(document, dict):
            raise FetchFailed("the capture plan isn't a JSON object", transient=False)
        content_hash = document.get("content_hash")
        if not isinstance(content_hash, str) or not _HASH.fullmatch(content_hash):
            raise FetchFailed("the capture plan's content_hash isn't sha256: and 64 lower-case hex digits",
                              transient=False)
        if held is not None and held.get("content_hash") == content_hash:
            self._succeeded()
            return False
        agent = document.get("agent")
        if isinstance(agent, dict) and (agent.get("host_id"), agent.get("sandbox_name")) != (
                self.settings.host_id, self.settings.sandbox_name):
            raise FetchFailed(f"the capture plan names another agent than host_id {self.settings.host_id} and "
                              f"sandbox_name {self.settings.sandbox_name}", transient=False)
        try:
            imported = self.store.import_capture_plan(body, origin=ORIGIN)
        except capture_plan.CapturePlanError as exc:
            self._failed(f"Rail Center's capture plan was refused, and the plan held is kept: {exc}")
            return held is None
        with self._lock:
            self.changed_at = imported["imported_at"]
        self._succeeded()
        return False

    def _no_plan(self) -> None:
        if self.store.remove_capture_plan_from(ORIGIN):
            with self._lock:
                self.changed_at = _now()
        self._succeeded(no_plan=True)

    def _succeeded(self, *, no_plan: bool = False) -> None:
        with self._lock:
            self.checked_at = _now()
            self.no_plan = no_plan
            self.last_error = self.error_at = None

    def _failed(self, reason: str) -> None:
        with self._lock:
            self.checked_at = self.error_at = _now()
            self.last_error = reason
        print(f"raildash: capture plan from Rail Center ({self.settings.host}): {reason}", file=sys.stderr)

    # --- what the panel shows --------------------------------------------

    def view(self) -> dict[str, Any]:
        """Where the plan comes from: Rail Center's host (never the token or
        the query), the pair, and the last fetch, change and error."""
        from_source = self.store.capture_plan_origin() == ORIGIN
        imported_at = (self.store.capture_plan_view()["plan"] or {}).get("imported_at") if from_source else None
        with self._lock:
            return {
                "kind": ORIGIN,
                "host": self.settings.host,
                "host_id": self.settings.host_id,
                "sandbox_name": self.settings.sandbox_name,
                "interval_seconds": self.settings.interval,
                "plan_from_source": from_source,
                "no_plan": self.no_plan,
                "checked_at": self.checked_at,
                "changed_at": self.changed_at or imported_at,
                "last_error": self.last_error,
                "error_at": self.error_at,
            }


def start_from_env(store: Any, environ: Mapping[str, str] = os.environ) -> CapturePlanSource | None:
    """Start fetching when a source is configured; None, and nothing
    started, when it isn't."""
    settings = SourceSettings.from_env(environ)
    if settings is None:
        return None
    source = CapturePlanSource(store, settings)
    source.start()
    return source
