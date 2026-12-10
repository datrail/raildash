"""`raildash` — serve the dashboard, or load a capture into it.

    raildash serve                      # http://127.0.0.1:8000
    raildash load capture.jsonl         # import a RailMon --output file
    raildash load capture.jsonl --serve # import, then open the dashboard on it

`load` exists because RailMon's normal output is a file. Requiring a live
webhook to see a capture would mean the report can only be read while the
thing being reported on is still running, which is the opposite of useful.
"""

from __future__ import annotations

import argparse
import json
import os
import sys
from pathlib import Path
from typing import Callable

from . import rail_center_plan
from .ingest import normalise, read_jsonl
from .notify import checked_url
from .store import Store

DEFAULT_DB = "raildash.db"
# DR-365: each flag sets its environment variable for `serve`.
RAIL_CENTER_FLAGS = (
    ("rc_url", rail_center_plan.URL_ENV),
    ("rc_token_file", rail_center_plan.TOKEN_FILE_ENV),
    ("rc_host_id", rail_center_plan.HOST_ID_ENV),
    ("rc_sandbox_name", rail_center_plan.SANDBOX_NAME_ENV),
    ("rc_plan_interval", rail_center_plan.INTERVAL_ENV),
)


def _add_rail_center_flags(parser: argparse.ArgumentParser) -> None:
    """Fetch the capture plan from Rail Center (DR-365); each flag stands for
    its RAILDASH_RC_* variable."""
    group = parser.add_argument_group("Rail Center capture plan (optional)")
    group.add_argument("--rc-url", help=f"Rail Center's base URL ({rail_center_plan.URL_ENV})")
    group.add_argument("--rc-token-file",
                       help=f"file holding a proxy credential ({rail_center_plan.TOKEN_FILE_ENV})")
    group.add_argument("--rc-host-id", help=f"the agent's host_id ({rail_center_plan.HOST_ID_ENV})")
    group.add_argument("--rc-sandbox-name",
                       help=f"the agent's sandbox_name ({rail_center_plan.SANDBOX_NAME_ENV})")
    group.add_argument("--rc-plan-interval", type=int,
                       help=f"seconds between fetches, default {rail_center_plan.DEFAULT_INTERVAL} "
                            f"({rail_center_plan.INTERVAL_ENV})")


def _session_id_for(path: Path) -> str:
    """Name the imported session after the file.

    Re-importing the same file therefore lands in the same session and the
    dedup index makes it a no-op, rather than accumulating a new near-identical
    session on every run.
    """
    return f"file:{path.name}"


def cmd_load(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        print(f"raildash: no such file: {path}", file=sys.stderr)
        return 2

    interactions, skipped = read_jsonl(str(path))
    if not interactions:
        print(
            f"raildash: {path} held no interactions"
            + (f" ({skipped} unparseable line(s))" if skipped else ""),
            file=sys.stderr,
        )
        return 1

    session_id = args.session_id or _session_id_for(path)
    store = Store(args.db)
    store.upsert_session(session_id, agent=args.agent or "", source=str(path))
    rows = [normalise(i) for i in interactions]
    inserted = store.add_interactions(session_id, rows)
    store.close()

    duplicate = len(rows) - inserted
    print(f"loaded {inserted} interaction(s) into session {session_id!r} ({args.db})")
    if duplicate:
        print(f"  {duplicate} already present, skipped")
    if skipped:
        # Loudly, not as a footnote: a truncated capture means the tail of what
        # the agent did is missing, which changes what the dashboard is showing.
        print(f"  {skipped} line(s) could not be parsed and were skipped")

    if args.serve:
        return cmd_serve(args)
    return 0


def cmd_serve(args: argparse.Namespace) -> int:
    try:
        import uvicorn
    except ImportError:
        print(
            "raildash: uvicorn is not installed — pip install -r requirements.txt",
            file=sys.stderr,
        )
        return 2

    # The app reads these at import, so they have to be set before the import below.
    os.environ["RAILDASH_DB"] = args.db
    for flag, name in RAIL_CENTER_FLAGS:
        value = getattr(args, flag, None)
        if value is not None:
            os.environ[name] = str(value)
    try:
        rail_center_plan.SourceSettings.from_env()
    except rail_center_plan.SourceConfigError as exc:
        print(f"raildash: Rail Center plan source: {exc}", file=sys.stderr)
        return 2
    # Checked here too, so a bad URL is one line, not an import traceback.
    for name, value in (
        ("RAILDASH_NOTIFY_URL", getattr(args, "notify_url", None)),
        ("RAILDASH_PUBLIC_URL", getattr(args, "public_url", None)),
    ):
        if value:
            os.environ[name] = value
        if os.environ.get(name, "").strip():
            try:
                checked_url(os.environ[name].strip(), name)
            except RuntimeError as exc:
                print(f"raildash: {exc}", file=sys.stderr)
                return 2
    from . import app as app_module

    print(f"raildash: database {args.db}")
    print(f"raildash: dashboard http://{args.host}:{args.port}/")
    uvicorn.run(app_module.app, host=args.host, port=args.port, log_level="info")
    return 0


def _open_store(args: argparse.Namespace) -> Store:
    try:
        return Store(args.db)
    except Exception as exc:
        print(f"raildash: cannot open database: {exc}", file=sys.stderr)
        raise SystemExit(2) from exc


def _print_json(value: object) -> None:
    print(json.dumps(value, indent=2, ensure_ascii=False))


def _run_store_call(
    args: argparse.Namespace,
    what: str,
    errors: type[Exception] | tuple[type[Exception], ...],
    call: Callable[[Store], object],
) -> int:
    """Run one `asp` store call and print its JSON result, or say what failed."""
    try:
        store = _open_store(args)
        result = call(store)
        store.close()
    except errors as exc:
        print(f"raildash: {what} failed: {exc}", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def cmd_asp_load(args: argparse.Namespace) -> int:
    path = Path(args.file)
    if not path.is_file():
        print(f"raildash: no such file: {path}", file=sys.stderr)
        return 2
    try:
        raw = path.read_bytes()
        store = _open_store(args)
        result = store.load_asp(raw, agent_key=args.agent_key)
        store.close()
    except (OSError, ValueError) as exc:
        print(f"raildash: ASP load failed: {exc}", file=sys.stderr)
        return 1
    _print_json(result)
    return 0


def cmd_asp_list(args: argparse.Namespace) -> int:
    store = _open_store(args)
    result = {
        "asps": store.asp_summaries(),
        "alignment_versions": store.alignment_summaries(),
        "retention": store.get_asp_retention(),
    }
    store.close()
    _print_json(result)
    return 0


def cmd_asp_lock(args: argparse.Namespace) -> int:
    return _run_store_call(
        args,
        "ASP lock",
        (KeyError, ValueError),
        lambda store: store.lock_alignment(args.asp_id, args.version),
    )


def cmd_asp_switch(args: argparse.Namespace) -> int:
    return _run_store_call(
        args,
        "ASP switch",
        KeyError,
        lambda store: store.switch_alignment(args.alignment_version_id),
    )


def cmd_asp_baseline(args: argparse.Namespace) -> int:
    """Lock (if needed) and activate one ASP -- the UI's "use as baseline"."""
    return _run_store_call(
        args,
        "ASP baseline",
        (KeyError, ValueError),
        lambda store: store.make_baseline(args.asp_id, args.version),
    )


def _export_private_file(
    args: argparse.Namespace,
    what: str,
    missing: str,
    read: Callable[[Store], bytes | None],
) -> int:
    """Write what `read` returns to a new owner-only file, refusing to
    overwrite one or to write into a group/other-writable directory."""
    output = Path(args.output)
    try:
        if output.exists():
            print(f"raildash: refusing to overwrite: {output}", file=sys.stderr)
            return 1
        if output.resolve().parent.stat().st_mode & 0o022:
            print("raildash: export parent must not be group/other writable", file=sys.stderr)
            return 1
        store = _open_store(args)
        payload = read(store)
        store.close()
        if payload is None:
            print(f"raildash: {missing}", file=sys.stderr)
            return 1
        fd = os.open(output, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as handle:
            handle.write(payload)
    except OSError as exc:
        print(f"raildash: {what} failed: {exc}", file=sys.stderr)
        return 1
    return 0


def cmd_asp_export(args: argparse.Namespace) -> int:
    status = _export_private_file(
        args,
        "ASP export",
        "no such ASP",
        lambda store: store.asp_exact_bytes(args.asp_id),
    )
    if status == 0:
        print(f"exported {args.asp_id} to {Path(args.output)}")
    return status


def cmd_asp_drift_export(args: argparse.Namespace) -> int:
    def read(store: Store) -> bytes | None:
        detail = store.drift_detail(args.asp_id)
        if detail is None:
            return None
        return json.dumps(detail, indent=2, ensure_ascii=False).encode()

    status = _export_private_file(args, "drift export", "no drift result for ASP", read)
    if status == 0:
        print(f"exported full drift evidence for {args.asp_id} to {Path(args.output)}")
    return status


def cmd_asp_retention_set(args: argparse.Namespace) -> int:
    """Persist a retention change (DR-120's UI settings panel wraps the same call).

    Unlike the `RAILDASH_ASP_RETENTION_COUNT`/`_DAYS` env vars, this is stored in
    the database so it survives a restart without re-exporting anything.
    """
    return _run_store_call(
        args,
        "ASP retention-set",
        ValueError,
        lambda store: store.set_asp_retention(
            keep_count=args.keep_count, max_age_days=args.max_age_days
        ),
    )


def cmd_asp_prune(args: argparse.Namespace) -> int:
    try:
        store = _open_store(args)
        removed = store.prune_asp_history(
            keep_count=args.keep_count, max_age_days=args.max_age_days
        )
        store.close()
    except ValueError as exc:
        print(f"raildash: ASP prune failed: {exc}", file=sys.stderr)
        return 1
    print(f"pruned {removed} unlocked ASP(s); locked history was preserved")
    return 0


def _add_notify_arguments(parser: argparse.ArgumentParser) -> None:
    # DR-364: off unless set; see raildash/notify.py.
    parser.add_argument(
        "--notify-url",
        help="POST a short JSON event here on new drift or a data guardrail flag "
        "(or RAILDASH_NOTIFY_URL); with `load`, only with --serve",
    )
    parser.add_argument(
        "--public-url",
        help="the address RailDash is opened at, for the event's link (or RAILDASH_PUBLIC_URL)",
    )


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="raildash",
        description="Local dashboard for RailMon captures. No control plane required.",
    )
    parser.add_argument(
        "--db",
        default=os.environ.get("RAILDASH_DB", DEFAULT_DB),
        help=f"SQLite database path (default: {DEFAULT_DB})",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    serve = sub.add_parser("serve", help="run the dashboard")
    # 127.0.0.1, not 0.0.0.0. The database holds captured agent traffic —
    # prompts, tool arguments, response bodies. Binding every interface by
    # default would publish that to the local network on first run. The
    # container overrides it explicitly, where the network namespace is the
    # boundary instead.
    serve.add_argument("--host", default="127.0.0.1")
    serve.add_argument("--port", type=int, default=8000)
    _add_rail_center_flags(serve)
    _add_notify_arguments(serve)
    serve.set_defaults(func=cmd_serve)

    load = sub.add_parser("load", help="import a RailMon JSONL capture")
    load.add_argument("file", help="path to RailMon's --output file")
    load.add_argument("--session-id", help="override the session name")
    load.add_argument("--agent", help="label the capture with an agent name")
    load.add_argument(
        "--serve", action="store_true", help="serve the dashboard after loading"
    )
    load.add_argument("--host", default="127.0.0.1")
    load.add_argument("--port", type=int, default=8000)
    _add_rail_center_flags(load)
    _add_notify_arguments(load)
    load.set_defaults(func=cmd_load)

    asp = sub.add_parser("asp", help="manage immutable Agent Security Profiles")
    asp_sub = asp.add_subparsers(dest="asp_command", required=True)

    asp_load = asp_sub.add_parser("load", help="validate and retain an evidence bundle")
    asp_load.add_argument("file")
    asp_load.add_argument("--agent-key", help="explicit identity for an otherwise unkeyed bundle")
    asp_load.set_defaults(func=cmd_asp_load)

    asp_list = asp_sub.add_parser("list", help="review stored ASP and alignment metadata")
    asp_list.set_defaults(func=cmd_asp_list)

    asp_lock = asp_sub.add_parser("lock", help="lock one stored ASP as an immutable alignment version")
    asp_lock.add_argument("asp_id")
    asp_lock.add_argument("--version", required=True)
    asp_lock.set_defaults(func=cmd_asp_lock)

    asp_switch = asp_sub.add_parser("switch", help="make an alignment version active")
    asp_switch.add_argument("alignment_version_id")
    asp_switch.set_defaults(func=cmd_asp_switch)

    asp_baseline = asp_sub.add_parser(
        "baseline",
        help="make one stored ASP the active baseline, locking it first if needed",
    )
    asp_baseline.add_argument("asp_id")
    asp_baseline.add_argument(
        "--version", help="label for the new alignment version (needed only if not locked yet)"
    )
    asp_baseline.set_defaults(func=cmd_asp_baseline)

    asp_export = asp_sub.add_parser("export", help="export exact ASP evidence to a private file")
    asp_export.add_argument("asp_id")
    asp_export.add_argument("output")
    asp_export.set_defaults(func=cmd_asp_export)

    drift_export = asp_sub.add_parser(
        "drift-export", help="export full baseline/current evidence to a private file"
    )
    drift_export.add_argument("asp_id")
    drift_export.add_argument("output")
    drift_export.set_defaults(func=cmd_asp_drift_export)

    prune = asp_sub.add_parser(
        "prune", help="prune unlocked ASPs using independent count and age bounds"
    )
    prune.add_argument("--keep-count", type=int, default=100)
    prune.add_argument("--max-age-days", type=int, default=30)
    prune.set_defaults(func=cmd_asp_prune)

    retention_set = asp_sub.add_parser(
        "retention-set",
        help="persist a retention change (equivalent to the UI's retention settings panel)",
    )
    retention_set.add_argument("--keep-count", type=int, required=True)
    retention_set.add_argument("--max-age-days", type=int, required=True)
    retention_set.set_defaults(func=cmd_asp_retention_set)

    return parser


def main(argv: list[str] | None = None) -> int:
    args = build_parser().parse_args(argv)
    return args.func(args)


if __name__ == "__main__":
    raise SystemExit(main())
