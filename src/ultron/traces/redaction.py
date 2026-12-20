from __future__ import annotations

from dataclasses import replace
from typing import Any

from ultron.core.types import Trace, TraceStep
from ultron.security.scanner import PIIScanner, SecretScanner

_secret_scanner = SecretScanner()
_pii_scanner = PIIScanner()


def _redact_string(value: str) -> str:
    """Redact recognized secrets and PII from a string."""
    value = _secret_scanner.redact(value)
    value = _pii_scanner.redact(value)
    return value


def sanitize_value(value: Any) -> Any:
    """Recursively sanitize strings in JSON-compatible structures."""
    if isinstance(value, str):
        return _redact_string(value)

    if isinstance(value, dict):
        return {
            key: sanitize_value(item)
            for key, item in value.items()
        }

    if isinstance(value, list):
        return [sanitize_value(item) for item in value]

    if isinstance(value, tuple):
        return tuple(sanitize_value(item) for item in value)

    return value


def sanitize_trace(trace: Trace) -> Trace:
    """Return a sanitized copy without mutating the original trace."""
    if not isinstance(trace, Trace):
        raise TypeError("sanitize_trace expects a Trace instance")

    steps = [
        replace(
            step,
            input=sanitize_value(step.input),
            output=sanitize_value(step.output),
            metadata=sanitize_value(step.metadata),
        )
        for step in trace.steps
    ]

    return replace(
        trace,
        query=_redact_string(trace.query),
        agent=_redact_string(trace.agent),
        model=_redact_string(trace.model),
        engine=_redact_string(trace.engine),
        result=_redact_string(trace.result),
        outcome=(
            _redact_string(trace.outcome)
            if isinstance(trace.outcome, str)
            else trace.outcome
        ),
        metadata=sanitize_value(trace.metadata),
        messages=sanitize_value(trace.messages),
        steps=steps,
    )
