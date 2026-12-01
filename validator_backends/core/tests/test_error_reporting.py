"""Tests for fatal-error forwarding to Sentry.

``report_fatal`` deliberately swallows every Sentry failure so that a broken
observability stack can never mask the validator's own error. The cost of that
design is that an SDK upgrade which removes a scope API turns reporting off
without any visible failure. These tests drive the real installed ``sentry_sdk``
through a client whose ``before_send`` hook records events instead of sending
them, so a removed or renamed API shows up as a missing event.
"""

from __future__ import annotations

from typing import Any

import pytest
import sentry_sdk

from validator_backends.core.error_reporting import report_fatal


@pytest.fixture
def captured_events():
    """Install a recording Sentry client for one test, then restore the old one."""
    events: list[dict[str, Any]] = []

    def record(event: dict[str, Any], _hint: dict[str, Any]) -> None:
        """Keep the event locally and drop it so nothing leaves the process."""
        events.append(event)

    client = sentry_sdk.Client(
        dsn="https://public@example.invalid/1",
        before_send=record,
        default_integrations=False,
    )
    scope = sentry_sdk.get_global_scope()
    previous_client = scope.client
    scope.set_client(client)
    try:
        yield events
    finally:
        scope.set_client(previous_client)
        client.close()


def _raise_and_report(context: dict[str, str] | None) -> None:
    """Report a real raised exception so the event carries a traceback."""
    try:
        raise RuntimeError("validator crashed")
    except RuntimeError as exc:
        report_fatal(exc, context=context)


def test_fatal_error_reaches_sentry_with_context_tags(captured_events):
    """Fatal container errors must reach Sentry with their identifying tags.

    The context tags are how an operator tells which validator and attempt
    failed. If the installed SDK no longer offers the scope API this module
    uses, the swallowed exception would leave this list empty.
    """
    _raise_and_report({"validator": "shacl", "run_id": "run-123"})

    assert len(captured_events) == 1
    event = captured_events[0]
    assert event["exception"]["values"][-1]["type"] == "RuntimeError"
    assert event["tags"] == {"validator": "shacl", "run_id": "run-123"}


def test_context_tags_do_not_leak_into_later_events(captured_events):
    """Tags for one failure must not be attached to unrelated later events.

    ``report_fatal`` forks a scope per call. Writing tags to the shared scope
    instead would mislabel every subsequent event in a long-lived service
    process with the first failure's validator and run identifiers.
    """
    _raise_and_report({"run_id": "run-123"})
    sentry_sdk.capture_message("unrelated event")

    assert len(captured_events) == 2
    assert "run_id" not in captured_events[1].get("tags", {})
