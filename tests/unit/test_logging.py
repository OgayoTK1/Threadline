"""core.logging (P0-04; Operations section 3)."""

from __future__ import annotations

import io
import json
import logging
import secrets
from collections.abc import Iterator
from typing import Any

import pytest

from threadline.core import ids
from threadline.core.logging import (
    REDACTED_FIELDS,
    bind_context,
    configure_logging,
    get_logger,
    new_log_ref,
)


@pytest.fixture
def out() -> Iterator[io.StringIO]:
    stream = io.StringIO()
    configure_logging(service="api", level="DEBUG", stream=stream)
    yield stream
    logging.getLogger().handlers.clear()


SENTINEL = secrets.token_hex(8)  # random per run; stands in for any secret value


def _lines(stream: io.StringIO) -> list[dict[str, Any]]:
    return [json.loads(line) for line in stream.getvalue().splitlines()]


def test_password_field_is_dropped(out: io.StringIO) -> None:
    get_logger("t").info("login_failed", email_domain="example.com", password=SENTINEL)
    (line,) = _lines(out)
    assert "password" not in line
    assert SENTINEL not in out.getvalue()
    assert line["email_domain"] == "example.com"


@pytest.mark.parametrize("name", sorted(REDACTED_FIELDS))
def test_every_redacted_name_is_dropped(out: io.StringIO, name: str) -> None:
    get_logger("t").info("evt", **{name: SENTINEL, name.upper(): SENTINEL})
    assert SENTINEL not in out.getvalue()


def test_names_ending_in_a_redacted_word_are_dropped(out: io.StringIO) -> None:
    get_logger("t").info("evt", db_password=SENTINEL, access_token=SENTINEL, ok=1)
    assert SENTINEL not in out.getvalue()
    assert _lines(out)[0]["ok"] == 1


def test_nested_secrets_are_dropped(out: io.StringIO) -> None:
    get_logger("t").info(
        "evt", connection={"host": "db", "secret": SENTINEL, "items": [{"token": SENTINEL}]}
    )
    line = _lines(out)[0]
    assert SENTINEL not in out.getvalue()
    assert line["connection"] == {"host": "db", "items": [{}]}


def test_line_has_the_required_fields(out: io.StringIO) -> None:
    get_logger("threadline.engine").warning("batch_slow", batch_no=3)
    line = _lines(out)[0]
    assert {"ts", "level", "service", "event", "workspace_id"} <= line.keys()
    assert line["service"] == "api"
    assert line["level"] == "WARNING"
    assert line["event"] == "batch_slow"
    assert line["workspace_id"] is None
    assert line["ts"].endswith("Z")


def test_bound_context_is_added_and_then_removed(out: io.StringIO) -> None:
    log = get_logger("t")
    ws, run = ids.new_id(), ids.new_id()
    with bind_context(workspace_id=ws, run_id=run, attempt=2):
        log.info("inside")
    log.info("outside")
    inside, outside = _lines(out)
    assert inside["workspace_id"] == ws
    assert inside["run_id"] == run
    assert inside["attempt"] == 2
    assert outside["workspace_id"] is None
    assert "run_id" not in outside


def test_context_rejects_unknown_fields() -> None:
    with pytest.raises(ValueError, match="not a log context field"), bind_context(user_email="x"):
        pass


def test_exception_carries_a_log_ref_and_traceback(out: io.StringIO) -> None:
    ref = new_log_ref()
    try:
        raise RuntimeError("boom")
    except RuntimeError:
        get_logger("t").exception("unexpected_error", log_ref=ref)
    line = _lines(out)[0]
    assert line["log_ref"] == ref
    assert "RuntimeError: boom" in line["exc"]
    assert ids.is_uuid7(ref)


def test_foreign_library_records_are_json_too(out: io.StringIO) -> None:
    logging.getLogger("uvicorn.error").info("Started server process [%d]", 42)
    line = _lines(out)[0]
    assert line["event"] == "Started server process [42]"
    assert line["logger"] == "uvicorn.error"


def test_level_filters(out: io.StringIO) -> None:
    configure_logging(service="api", level="WARNING", stream=out)
    get_logger("t").info("hidden")
    get_logger("t").error("shown")
    assert [line["event"] for line in _lines(out)] == ["shown"]


def test_formatter_fields_cannot_be_overwritten() -> None:
    with pytest.raises(ValueError, match="reserved log field names: level"):
        get_logger("t").info("evt", level="fake")
