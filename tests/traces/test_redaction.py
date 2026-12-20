"""Tests for trace and nested-value redaction."""

from __future__ import annotations

import pytest

from ultron.core.types import StepType, Trace, TraceStep
from ultron.traces.redaction import sanitize_trace, sanitize_value


SECRET = "sk-abc123def456ghi789jkl012"
EMAIL = "private-user@example.com"


def test_sanitize_value_redacts_strings_recursively() -> None:
    value = {
        "message": f"key {SECRET}",
        "nested": [
            f"contact {EMAIL}",
            ("clean text", {"token": SECRET}),
        ],
        "number": 42,
    }

    sanitized = sanitize_value(value)

    assert SECRET not in repr(sanitized)
    assert EMAIL not in repr(sanitized)
    assert "[REDACTED:openai_key]" in sanitized["message"]
    assert "[REDACTED:email]" in sanitized["nested"][0]
    assert sanitized["nested"][1][0] == "clean text"
    assert "[REDACTED:openai_key]" in sanitized["nested"][1][1]["token"]
    assert sanitized["number"] == 42


def test_sanitize_value_preserves_original_structure() -> None:
    original = {
        "items": [f"secret {SECRET}"],
        "details": {"email": EMAIL},
    }

    sanitized = sanitize_value(original)

    assert SECRET in original["items"][0]
    assert original["details"]["email"] == EMAIL
    assert sanitized is not original
    assert sanitized["items"] is not original["items"]
    assert sanitized["details"] is not original["details"]


def test_sanitize_trace_redacts_trace_fields_and_nested_data() -> None:
    step = TraceStep(
        step_type=StepType.TOOL_CALL,
        timestamp=1.0,
        input={"arguments": f"token {SECRET}"},
        output={"contact": EMAIL},
        metadata={"details": [f"key {SECRET}"]},
    )
    trace = Trace(
        query=f"query containing {EMAIL}",
        agent="orchestrator",
        model="test-model",
        engine="test-engine",
        steps=[step],
        result=f"result containing {SECRET}",
        outcome="success",
        metadata={"user": EMAIL},
        messages=[{"content": f"message containing {SECRET}"}],
    )

    sanitized = sanitize_trace(trace)

    assert EMAIL not in sanitized.query
    assert SECRET not in sanitized.result
    assert EMAIL not in repr(sanitized.metadata)
    assert SECRET not in repr(sanitized.messages)
    assert SECRET not in repr(sanitized.steps[0].input)
    assert EMAIL not in repr(sanitized.steps[0].output)
    assert SECRET not in repr(sanitized.steps[0].metadata)

    assert "[REDACTED:email]" in sanitized.query
    assert "[REDACTED:openai_key]" in sanitized.result
    assert sanitized.agent == trace.agent
    assert sanitized.model == trace.model
    assert sanitized.engine == trace.engine
    assert sanitized.outcome == trace.outcome


def test_sanitize_trace_does_not_mutate_original() -> None:
    trace = Trace(
        query=f"query {EMAIL}",
        result=f"result {SECRET}",
        metadata={"nested": {"value": EMAIL}},
        steps=[
            TraceStep(
                step_type=StepType.GENERATE,
                timestamp=1.0,
                output={"text": SECRET},
            )
        ],
    )

    sanitized = sanitize_trace(trace)

    assert EMAIL in trace.query
    assert SECRET in trace.result
    assert EMAIL in trace.metadata["nested"]["value"]
    assert SECRET in trace.steps[0].output["text"]

    assert sanitized is not trace
    assert sanitized.steps is not trace.steps
    assert sanitized.steps[0] is not trace.steps[0]


def test_sanitize_trace_rejects_non_trace_input() -> None:
    with pytest.raises(TypeError, match="Trace instance"):
        sanitize_trace({"query": "not a trace"})  # type: ignore[arg-type]
