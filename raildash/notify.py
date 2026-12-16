"""Outbound alerts (DR-364): one short JSON event to one URL the user sets.

Without it nothing reaches a RailDash user unless they open RailDash. Off
unless the user configures it:

- `RAILDASH_NOTIFY_URL` (`raildash serve --notify-url`): an http(s) URL that
  takes a POSTed JSON event, a generic webhook; Slack, mail or a pager can sit
  behind it;
- `RAILDASH_PUBLIC_URL` (`--public-url`): optional, the address RailDash is
  opened at, so an event's `link` is absolute. Without it the link is a path.

Three things send an event:

- `drift`: a newly stored ASP drifts from its agent's active baseline. The
  same drift (agent, baseline and changes) is sent once, so a later ASP that
  drifts the same way, or a replay, sends nothing new.
- `guardrail`: the data guardrail opens a row, a new item or one
  re-opened by a hit after it was acknowledged. Further hits on an open row,
  and a re-check on adopt, edit, switch or Allow this, send nothing.
- `learning_ended` (DR-370): a new agent's learning period is over and it
  has no baseline yet, so its review is ready. Sent once per period. The
  period ends with time, not with an ingest, so the sender looks for ended
  periods at the start of each pass (every `POLL_SECONDS` when idle), before
  it sends.

An event names the agent by its identity as RailDash names it (a compose
agent's includes its `host_id`), the rule or the number of changes, and
links back. Since it leaves the machine, it never carries a captured body,
header or query value, file content or token, nor the destination host or
item the guardrail flagged. Its `id` is the dedupe key, so a receiver can
drop a repeat a retry caused.

Each event is recorded (`notify_events`) in the ingest transaction that
caused it (`learning_ended` in the sender's own pass), keyed by its dedupe
key, so it is sent once even across a restart, and is sent by a background thread after the commit: ingest never
waits on the network. A send is tried `ATTEMPTS` times with backoff, each
bounded by `REQUEST_TIMEOUT`; one that still fails is kept as `failed`, with
its error, and counted in `GET /api/settings/notify` and the page header;
it is not sent again. A redirect is refused, not followed. Only a process
that started the sender records events: `raildash serve`, not
`raildash asp load`.

A failure while recording an event is rolled back to its own savepoint and
logged, so it never undoes the ASP or capture being stored.
"""

from __future__ import annotations

import hashlib
import json
import os
import sys
import threading
import urllib.request
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Mapping
from urllib.parse import urlsplit

from .guardrail_store import agent_ref

URL_ENV_VAR = "RAILDASH_NOTIFY_URL"
PUBLIC_URL_ENV_VAR = "RAILDASH_PUBLIC_URL"
REQUEST_TIMEOUT = 5
ATTEMPTS = 4
BACKOFF_SECONDS = 2.0
POLL_SECONDS = 60.0
MAX_ERROR_CHARS = 200
# The page's own section headings, so a link lands where the event is.
DRIFT_ANCHOR = "#asp-alignment-h"
GUARDRAIL_ANCHOR = "#guardrail-h"
# The learning card and its review sit in the Guardrail panel.
LEARNING_ANCHOR = GUARDRAIL_ANCHOR

NOTIFY_SCHEMA = """
-- DR-364: each outbound alert, keyed by what it is about, so the same
-- drift or flag is sent once, across a restart too. `payload` is the exact
-- JSON sent; `state` is pending, sent or failed.
CREATE TABLE IF NOT EXISTS notify_events (
    dedupe_key      TEXT PRIMARY KEY,
    kind            TEXT NOT NULL,
    created_at      TEXT NOT NULL,
    payload         TEXT NOT NULL,
    state           TEXT NOT NULL,
    attempts        INTEGER NOT NULL DEFAULT 0,
    last_error      TEXT,
    last_attempt_at TEXT
);
CREATE INDEX IF NOT EXISTS notify_events_state ON notify_events(state, created_at);
"""


def checked_url(value: str, name: str) -> str:
    """`value` if it is an http(s) URL with a host, a valid port if any,
    and no user info. The error doesn't echo it: a webhook URL often carries
    its own secret."""
    parts = urlsplit(value)
    try:
        parts.port  # raises on a port that isn't a number in range
    except ValueError:
        parts = None
    if (
        parts is None
        or parts.scheme not in ("http", "https")
        or not parts.hostname
        or "@" in parts.netloc
    ):
        raise RuntimeError(f"{name} must be an http or https URL with no user info")
    return value


def dedupe_key(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "surrogatepass")).hexdigest()


class NotifyStore:
    """Mixed into `Store`; uses its `_db`, `_lock`, `_write_transaction`,
    `_receive_time`, `_identity_object` and the learning views
    (`_learning_identities_locked`, `_learning_view_locked`). The sender
    thread's reads and writes take the lock like every other caller's."""

    # Set by `start_from_env` when a URL is configured.
    notifier: Any = None

    @contextmanager
    def _notify_guard(self) -> Iterator[None]:
        """Record an event in a savepoint of the caller's transaction, so a
        failure loses the event, logged, and never the evidence."""
        self._db.execute("SAVEPOINT notify_hook")
        try:
            yield
        except Exception as exc:  # noqa: BLE001 - evidence must still be stored
            self._db.execute("ROLLBACK TO notify_hook")
            self._db.execute("RELEASE notify_hook")
            print(f"raildash: an outbound alert couldn't be recorded: {exc!r}", file=sys.stderr)
            return
        self._db.execute("RELEASE notify_hook")

    def _notify_locked(
        self, kind: str, key: str, identity_kind: str, identity_value: str, summary: str,
    ) -> None:
        """Record one event in the caller's transaction, once per key."""
        notifier = self.notifier
        if notifier is None:
            return
        at = self._receive_time()
        payload = {
            "id": key,
            "kind": kind,
            "time": at,
            "agent": self._identity_object(identity_kind, identity_value),
            "agent_ref": agent_ref(identity_kind, identity_value),
            "summary": summary,
            "link": notifier.link(
                DRIFT_ANCHOR if kind == "drift"
                else LEARNING_ANCHOR if kind == "learning_ended" else GUARDRAIL_ANCHOR
            ),
        }
        inserted = self._db.execute(
            """INSERT OR IGNORE INTO notify_events (dedupe_key, kind, created_at, payload, state)
               VALUES (?, ?, ?, ?, 'pending')""",
            (key, kind, at, json.dumps(payload, ensure_ascii=False, sort_keys=True)),
        ).rowcount
        if inserted:
            # The sender waits on the store lock, so it reads after the commit.
            notifier.wake()

    def _notify_drift_locked(
        self, identity_kind: str, identity_value: str, alignment: Mapping[str, Any],
        result: Mapping[str, Any],
    ) -> None:
        if self.notifier is None:
            return
        with self._notify_guard():
            self._notify_drift_guarded(identity_kind, identity_value, alignment, result)

    def _notify_drift_guarded(
        self, identity_kind: str, identity_value: str, alignment: Mapping[str, Any],
        result: Mapping[str, Any],
    ) -> None:
        key = dedupe_key(
            "drift", identity_kind, identity_value, alignment["alignment_version_id"],
            json.dumps([result["change_count"], result["changes"]], sort_keys=True),
        )
        total = result["change_count"]
        summary = f"{total} change{'' if total == 1 else 's'} against baseline {alignment['version']}"
        if not result["truncated"]:
            kinds: dict[str, int] = {}
            for change in result["changes"]:
                noun = change["type"].split("_", 1)[0].lower()
                kinds[noun] = kinds.get(noun, 0) + 1
            summary += " (" + ", ".join(
                f"{n} {k}{'' if n == 1 else 's'}" for k, n in sorted(kinds.items())
            ) + ")"
        packs = result.get("rule_packs")
        if packs:
            # DR-367: compared across rule packs; what only the newer pack
            # carries is listed among the changes but is not drift.
            summary += f", compared across rule packs {packs['baseline']} to {packs['current']}"
        self._notify_locked("drift", key, identity_kind, identity_value, summary)

    def _notify_flag_locked(
        self, identity_kind: str, identity_value: str, rule: str, item: str, at: str, *,
        reopened: bool,
    ) -> None:
        if self.notifier is None:
            return
        key = dedupe_key("guardrail", identity_kind, identity_value, rule, item, at)
        what = "more items than it lists one by one" if rule.startswith("(") else rule
        summary = f"Data guardrail flagged {what}" + (" again after it was acknowledged" if reopened else "")
        with self._notify_guard():
            self._notify_locked("guardrail", key, identity_kind, identity_value, summary)

    def notify_learning_due(self, now: datetime | None = None) -> int:
        """Record one `learning_ended` event for each agent whose learning
        period is over and that has no baseline yet; returns how many were
        new. Keyed by the period's start, so each period is sent once, also
        across a restart; an agent that got its baseline first sends none."""
        if self.notifier is None:
            return 0
        now = now or datetime.now(timezone.utc)
        with self._lock:
            due = []
            for kind, value in self._learning_identities_locked():
                view = self._learning_view_locked(kind, value, now)
                if view is None or view["state"] != "ready":
                    continue
                key = dedupe_key("learning_ended", kind, value, view["started_at"])
                # Already recorded: no write transaction on every pass while
                # a ready agent waits for its review.
                if self._db.execute(
                    "SELECT 1 FROM notify_events WHERE dedupe_key = ?", (key,)
                ).fetchone() is None:
                    due.append((key, kind, value, view["asps_received"]))
            if not due:
                return 0
            recorded = 0
            with self._write_transaction():
                for key, kind, value, received in due:
                    # Another process may have made its baseline since the read.
                    if self._learning_row_locked(kind, value) is None:
                        continue
                    summary = (
                        f"Learning period over after {self._learning_hours} h "
                        f"({received} ASP{'' if received == 1 else 's'} received): "
                        "review the proposed baseline and guardrail"
                    )
                    with self._notify_guard():
                        self._notify_locked("learning_ended", key, kind, value, summary)
                        recorded += 1
            return recorded

    def notify_pending(self, limit: int = 100) -> list[tuple[str, str]]:
        with self._lock:
            return [
                (row[0], row[1])
                for row in self._db.execute(
                    "SELECT dedupe_key, payload FROM notify_events WHERE state = 'pending' "
                    "ORDER BY created_at LIMIT ?",
                    (limit,),
                )
            ]

    def record_notify_attempt(self, key: str, attempts: int, error: str | None) -> None:
        with self._write_transaction():
            self._db.execute(
                """UPDATE notify_events SET state = ?, attempts = attempts + ?,
                       last_error = ?, last_attempt_at = ?
                   WHERE dedupe_key = ?""",
                ("failed" if error else "sent", attempts, error, self._receive_time(), key),
            )

    def notify_status(self) -> dict[str, Any]:
        """What `GET /api/settings/notify` shows: whether alerts are on, to
        which host (never the URL, which may hold a secret), and how
        delivery went."""
        with self._lock:
            counts = {
                row[0]: row[1]
                for row in self._db.execute("SELECT state, count(*) FROM notify_events GROUP BY state")
            }
            failure = self._db.execute(
                "SELECT kind, last_attempt_at, last_error FROM notify_events "
                "WHERE state = 'failed' ORDER BY last_attempt_at DESC LIMIT 1"
            ).fetchone()
        notifier = self.notifier
        return {
            "configured": notifier is not None,
            "host": notifier.host if notifier is not None else None,
            "pending": counts.get("pending", 0),
            "sent": counts.get("sent", 0),
            "failed": counts.get("failed", 0),
            "last_failure": None if failure is None else {
                "kind": failure[0], "at": failure[1], "error": failure[2],
            },
        }


class _NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, *args: Any, **kwargs: Any) -> None:  # noqa: D401
        return None


_OPENER = urllib.request.build_opener(_NoRedirect)


def _post(url: str, body: bytes) -> None:
    request = urllib.request.Request(
        url, data=body, method="POST",
        headers={"Content-Type": "application/json", "User-Agent": "raildash"},
    )
    with _OPENER.open(request, timeout=REQUEST_TIMEOUT) as response:  # noqa: S310 - the user's URL
        response.read(65_536)


def _error_text(exc: Exception) -> str:
    """A short reason that names neither the URL nor the payload."""
    code = getattr(exc, "code", None)
    if isinstance(code, int):
        return f"HTTP {code}"
    reason = getattr(exc, "reason", None) or exc
    return f"{type(exc).__name__}: {reason}"[:MAX_ERROR_CHARS]


class Notifier:
    """Sends recorded events from one background thread."""

    def __init__(self, store: Any, url: str, public_url: str | None = None) -> None:
        self.store = store
        self.url = url
        self.host = urlsplit(url).hostname
        self._public = public_url.rstrip("/") if public_url else ""
        self._wake = threading.Event()
        self._stop = threading.Event()
        self._thread: threading.Thread | None = None

    def link(self, anchor: str) -> str:
        return f"{self._public}/{anchor}"

    def wake(self) -> None:
        self._wake.set()

    def start(self) -> None:
        self._thread = threading.Thread(target=self._run, name="raildash-notify", daemon=True)
        self._thread.start()
        self.wake()  # whatever a previous run left pending

    def stop(self) -> None:
        self._stop.set()
        self._wake.set()
        if self._thread is not None:
            self._thread.join(REQUEST_TIMEOUT * ATTEMPTS + BACKOFF_SECONDS * ATTEMPTS)

    def _run(self) -> None:
        while not self._stop.is_set():
            self._wake.wait(POLL_SECONDS)
            self._wake.clear()
            try:
                self.deliver_pending()
            except Exception as exc:  # noqa: BLE001 - the sender must outlive one bad pass
                print(f"raildash: outbound alerts skipped a pass: {type(exc).__name__}", file=sys.stderr)

    def deliver_pending(self) -> int:
        """Record any learning period that has ended, then send every
        pending event; returns how many were tried."""
        try:
            self.store.notify_learning_due()
        except Exception as exc:  # noqa: BLE001 - pending events still go out
            print(f"raildash: ended learning periods weren't checked: {type(exc).__name__}", file=sys.stderr)
        pending = self.store.notify_pending()
        for key, payload in pending:
            if self._stop.is_set():
                break
            error = None
            attempts = 0
            for attempt in range(ATTEMPTS):
                if attempt and self._stop.wait(BACKOFF_SECONDS * 2 ** (attempt - 1)):
                    return len(pending)  # stopping: left pending for the next start
                attempts += 1
                try:
                    _post(self.url, payload.encode("utf-8"))
                    error = None
                    break
                except Exception as exc:  # noqa: BLE001 - any failure is recorded
                    error = _error_text(exc)
            if error:
                print(f"raildash: an outbound alert failed: {error}", file=sys.stderr)
            self.store.record_notify_attempt(key, attempts, error)
        return len(pending)


def start_from_env(store: Any, environ: Mapping[str, str] = os.environ) -> Notifier | None:
    """Start the sender when a URL is configured, and hand it to the store.
    Returns None (and changes nothing) when it isn't. A bad URL stops
    startup rather than failing every send."""
    url = (environ.get(URL_ENV_VAR) or "").strip()
    if not url:
        return None
    checked_url(url, URL_ENV_VAR)
    public = (environ.get(PUBLIC_URL_ENV_VAR) or "").strip() or None
    if public is not None:
        checked_url(public, PUBLIC_URL_ENV_VAR)
    notifier = Notifier(store, url, public)
    store.notifier = notifier
    notifier.start()
    return notifier
