"""Parser and nextUrl validation tests for EventClient internals."""

from __future__ import annotations

import json

import pytest
from hypothesis import given, settings
from hypothesis import strategies as st
from yarl import URL

from cb_events import EventsError
from cb_events._client import TESTBED_URL
from cb_events._parser import (
    ParserContext,
    _extract_next_url_from_timeout,
    _parse_json_response,
    _resolve_absolute_url,
    _validate_next_url,
    process_response,
)

_ALLOWED_HOST = "events.testbed.cb.dev"


def _parser_context(username: str = "user") -> ParserContext:
    return ParserContext(
        username=username,
        token="test_token",
        parsed_base_url=URL(TESTBED_URL),
    )


def test_non_success_exception_message_uses_redacted_body() -> None:
    """Status snippets must not expose a token echoed by the response body."""
    token = "test_token"
    body = f"https://events.testbed.cb.dev/events/{token}/missing"

    with pytest.raises(EventsError) as exc_info:
        process_response(
            status=404,
            text=body,
            strict_validation=False,
            context=_parser_context(),
        )

    assert token not in str(exc_info.value)
    assert "***" in str(exc_info.value)


@st.composite
def _next_url_cases(draw: st.DrawFn) -> tuple[object, str | None]:  # ruff: ignore[too-many-return-statements]
    kind = draw(
        st.sampled_from(
            [
                "valid_absolute",
                "valid_relative",
                "protocol_relative_allowed",
                "protocol_relative_blocked",
                "bad_scheme",
                "missing_host",
                "custom_port",
                "invalid_port",
                "off_host",
                "empty",
            ],
        ),
    )

    path = draw(
        st.sampled_from(
            [
                "/events/next_batch_token",
                "/events/test_user/test_token/?timeout=10&next=relative",
                "/events/test_user/test_token/",
            ],
        ),
    )

    if kind == "valid_absolute":
        return f"https://{_ALLOWED_HOST}{path}", None
    if kind == "valid_relative":
        relative = draw(st.sampled_from([path.lstrip("/"), path]))
        return relative, r"must be an absolute URL"
    if kind == "protocol_relative_allowed":
        return f"//{_ALLOWED_HOST}{path}", r"must be an absolute URL"
    if kind == "protocol_relative_blocked":
        return f"//evil.example.com{path}", r"must be an absolute URL"
    if kind == "bad_scheme":
        scheme = draw(st.sampled_from(["http", "javascript", "ftp"]))
        return f"{scheme}://{_ALLOWED_HOST}{path}", r"Invalid nextUrl scheme"
    if kind == "missing_host":
        return f"https:///{path.lstrip('/')}", r"must include a hostname"
    if kind == "custom_port":
        port = draw(st.integers(min_value=1, max_value=65535))
        return f"https://{_ALLOWED_HOST}:{port}{path}", r"must not contain a custom port"
    if kind == "invalid_port":
        suffix = draw(st.sampled_from(["abc", "12x", "9a9"]))
        return f"https://{_ALLOWED_HOST}:{suffix}{path}", r"must be a valid URL"
    if kind == "off_host":
        host = draw(st.sampled_from(["evil.example.com", "localhost", "127.0.0.1"]))
        return f"https://{host}{path}", r"host is not allowed"

    return draw(st.sampled_from(["", " ", "   "])), r"must be a non-empty string"


def test_extract_next_url_timeout_payload_not_mapping() -> None:
    """Non-object timeout payloads should return None."""
    assert (
        _extract_next_url_from_timeout(
            "[]",
            context=_parser_context(),
            error_response_text="[]",
        )
        is None
    )


def test_extract_next_url_timeout_status_not_string() -> None:
    """A valid continuation nextUrl should still be accepted when status is non-string."""
    payload = json.dumps({
        "status": 123,
        "nextUrl": "https://events.testbed.cb.dev/events/next",
    })
    assert (
        _extract_next_url_from_timeout(
            payload,
            context=_parser_context(),
            error_response_text=payload,
        )
        == "https://events.testbed.cb.dev/events/next"
    )


def test_extract_next_url_timeout_status_without_timeout_text() -> None:
    """The status text should not override a valid continuation nextUrl."""
    payload = json.dumps({
        "status": "ok",
        "nextUrl": "https://events.testbed.cb.dev/events/next",
    })
    assert (
        _extract_next_url_from_timeout(
            payload,
            context=_parser_context(),
            error_response_text=payload,
        )
        == "https://events.testbed.cb.dev/events/next"
    )


def test_extract_next_url_timeout_status_text_is_advisory() -> None:
    """A valid nextUrl should continue polling even if the API wording shifts."""
    payload = json.dumps({
        "status": "request exceeded the polling window",
        "nextUrl": "https://events.testbed.cb.dev/events/next",
    })
    assert (
        _extract_next_url_from_timeout(
            payload,
            context=_parser_context(),
            error_response_text=payload,
        )
        == "https://events.testbed.cb.dev/events/next"
    )


def test_extract_next_url_timeout_missing_next_url() -> None:
    """Timeout parser should return None when nextUrl is absent."""
    payload = json.dumps({"status": "waited too long for events"})
    assert (
        _extract_next_url_from_timeout(
            payload,
            context=_parser_context(),
            error_response_text=payload,
        )
        is None
    )


def test_extract_next_url_timeout_when_validator_returns_none() -> None:
    """Invalid timeout nextUrl should raise with direct validation path."""
    payload = json.dumps({
        "status": "waited too long for events",
        "nextUrl": "",
    })

    with pytest.raises(EventsError, match="nextUrl"):
        _extract_next_url_from_timeout(
            payload,
            context=_parser_context(),
            error_response_text=payload,
        )


def test_parse_json_response_rejects_non_object() -> None:
    """Top-level JSON arrays should be rejected."""
    with pytest.raises(EventsError, match=r"(?i)expected JSON object"):
        _parse_json_response(
            "[]",
            strict_validation=False,
            context=_parser_context(),
            error_response_text="[]",
        )


def test_parse_json_response_allows_missing_events_key() -> None:
    """Missing events key should be treated as an empty event list."""
    _parse_json_response(
        '{"nextUrl": null}',
        strict_validation=False,
        context=_parser_context(),
        error_response_text='{"nextUrl": null}',
    )


def test_parse_json_response_debug_logs_event_count(
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Debug logging should include the number of parsed events."""
    payload = json.dumps({
        "events": [{"method": "tip", "id": "evt-1", "object": {}}],
        "nextUrl": None,
    })

    caplog.set_level("DEBUG", logger="cb_events.parser")
    _parse_json_response(
        payload,
        strict_validation=False,
        context=_parser_context(),
        error_response_text=payload,
    )

    assert "Received 1 events for user user" in caplog.text


def test_invalid_next_url_port_is_classified_without_yarl_message_matching() -> None:
    """Invalid continuation ports should use a stable validation message."""
    with pytest.raises(EventsError, match="valid URL"):
        _validate_next_url(
            "https://events.testbed.cb.dev:not-a-port/events/next",
            error_response_text="{}",
            context=_parser_context(),
        )


def test_malformed_ipv6_next_url_does_not_report_invalid_port() -> None:
    """Malformed IPv6 should not be misclassified as an invalid port."""
    with pytest.raises(EventsError, match="must be a valid URL") as exc_info:
        _validate_next_url(
            "https://[::1/events/next",
            error_response_text="{}",
            context=_parser_context(),
        )

    assert "invalid port" not in str(exc_info.value)


@pytest.mark.parametrize(
    "next_url",
    [
        "https://username@events.testbed.cb.dev/events/next",
        "https://username:password@events.testbed.cb.dev/events/next",
    ],
)
def test_validate_next_url_rejects_user_info(next_url: str) -> None:
    """Continuation URLs must not contain URL usernames or passwords."""
    with pytest.raises(EventsError, match="must not contain user information"):
        _validate_next_url(
            next_url,
            error_response_text="{}",
            context=_parser_context(),
        )


@given(case=_next_url_cases())
@settings(max_examples=50, deadline=None)
def test_validate_next_url_property_cases(case: tuple[object, str | None]) -> None:
    """Property-based coverage for nextUrl validation edge cases."""
    next_url, expected_pattern = case
    context = _parser_context()

    if expected_pattern is None:
        validated = _validate_next_url(next_url, error_response_text="{}", context=context)
        assert validated is not None

        resolved, parsed = _resolve_absolute_url(str(next_url).strip())
        assert validated == resolved
        assert parsed.scheme == "https"
        assert parsed.host == _ALLOWED_HOST
        assert parsed.explicit_port is None
        assert URL(validated).host == _ALLOWED_HOST
        return

    with pytest.raises(EventsError, match=expected_pattern):
        _validate_next_url(next_url, error_response_text="{}", context=context)
