"""The marker RailDash writes where it takes a credential out, and what a
reader gets from a row that holds an older spelling."""

import json
from pathlib import Path

import pytest

from raildash.capture_rows import safe_raw
from raildash.ingest import (
    normalise,
    read_jsonl,
    redact_credential_headers,
    redact_raw_event,
)
from raildash.store import Store

FIXTURE = Path(__file__).parent / "fixtures" / "capture.jsonl"

# The form RailMon's sanitizer gives a removed value: `[redacted:<class>]`.
MARKER = "[redacted:credential]"

# Spellings a stored row can hold: an earlier RailDash's, and the one
# RailMon's capture chain puts in a credential header.
OLDER = ("[REDACTED-BY-RAILDASH]", "[REDACTED]")


def test_a_credential_header_is_replaced_by_the_marker():
    scrubbed = redact_credential_headers(
        {
            "request": {
                "headers": {
                    "Authorization": "Bearer live-secret",
                    "x-rail": "live-ticket",
                    "host": "api.example.com",
                }
            }
        }
    )

    assert scrubbed["request"]["headers"] == {
        "Authorization": MARKER,
        "x-rail": MARKER,
        "host": "api.example.com",
    }


def test_a_credential_line_in_wire_text_is_replaced_by_the_marker():
    wire = (
        "POST / HTTP/1.1\r\n"
        "Authorization: Bearer live-secret\r\n"
        "Host: api.example.com\r\n"
        "\r\n"
        "{}"
    )

    scrubbed = redact_raw_event({"source": "ssl", "data": {"data": wire}})

    assert scrubbed["data"]["data"] == (
        "POST / HTTP/1.1\r\n"
        f"Authorization: {MARKER}\r\n"
        "Host: api.example.com\r\n"
        "\r\n"
        "{}"
    )


# The database keeps the bytes an earlier RailDash stored. A row is scrubbed
# again each time it is read, so what an API returns has one spelling.
@pytest.mark.parametrize("older", OLDER)
def test_a_stored_interaction_with_an_older_spelling_reads_back_with_the_marker(older):
    stored = json.dumps(
        {"request": {"headers": {"authorization": older, "host": "api.example.com"}}}
    )

    assert safe_raw(stored) == {
        "request": {"headers": {"authorization": MARKER, "host": "api.example.com"}}
    }


@pytest.mark.parametrize("older", OLDER)
def test_a_stored_raw_event_with_an_older_spelling_reads_back_with_the_marker(older):
    stored = json.dumps({"data": f"POST / HTTP/1.1\r\nAuthorization: {older}\r\n\r\n"})

    assert safe_raw(stored, raw_event=True) == {
        "data": f"POST / HTTP/1.1\r\nAuthorization: {MARKER}\r\n\r\n"
    }


def test_no_row_stored_from_the_fixture_holds_an_older_spelling(tmp_path):
    store = Store(tmp_path / "test.db")
    try:
        items, skipped = read_jsonl(str(FIXTURE))
        assert skipped == 0
        store.upsert_session("file:capture.jsonl", agent="openclaw-1", source="fixture")
        store.add_interactions("file:capture.jsonl", [normalise(item) for item in items])
        rows = [
            row[0]
            for row in store._db.execute("SELECT raw FROM interactions")  # noqa: SLF001
        ]
    finally:
        store.close()

    # A check over no rows, or over rows nothing was taken out of, passes
    # whatever the writer does.
    assert rows
    assert any(MARKER in raw for raw in rows)
    for raw in rows:
        for older in OLDER:
            assert older not in raw
