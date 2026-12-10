"""Tests for exception hierarchy and messaging."""

import pytest

from cb_events import (
    AuthError,
    ClientRequestError,
    EventsError,
    EventsUrlError,
    HttpStatusError,
    RateLimitError,
    ServerError,
)
from cb_events._exceptions import build_http_error
from cb_events._utils import redact_token, truncate_text


@pytest.mark.parametrize(
    ("message", "status_code", "response_text", "expected_str"),
    [
        ("Test error message", None, None, "Test error message"),
        ("Request failed", 500, None, "Request failed (HTTP 500)"),
        ("Test error", 404, "Not found response", "Test error (HTTP 404)"),
        ("Body-only message", None, "Some response body", "Body-only message"),
    ],
)
def test_events_error_properties_and_str(
    message: str,
    status_code: int | None,
    response_text: str | None,
    expected_str: str,
) -> None:
    """EventsError should expose message and HTTP metadata fields."""
    error = EventsError(message, status_code=status_code, response_text=response_text)

    assert str(error) == expected_str
    assert error.status_code == status_code
    assert error.response_text == response_text
    assert isinstance(error, Exception)


def test_auth_error_inherits_events_error() -> None:
    """AuthError should subclass EventsError."""
    error = AuthError("Authentication failed")

    assert isinstance(error, EventsError)
    assert str(error) == "Authentication failed"


def test_events_url_error_inherits_events_error() -> None:
    """Malformed Events URLs have a distinct client-side exception."""
    error = EventsUrlError("Invalid Events URL")

    assert isinstance(error, EventsError)
    assert not isinstance(error, AuthError)
    assert str(error) == "Invalid Events URL"


@pytest.mark.parametrize(
    ("status_code", "expected_type"),
    [
        (401, AuthError),
        (403, AuthError),
        (429, RateLimitError),
        (400, ClientRequestError),
        (404, ClientRequestError),
        (500, ServerError),
        (521, ServerError),
    ],
)
def test_build_http_error_returns_specific_subclasses(
    status_code: int,
    expected_type: type[EventsError],
) -> None:
    """HTTP statuses should map to targeted error subclasses."""
    error = build_http_error(
        "Request failed",
        status_code=status_code,
        response_text="response",
    )

    assert isinstance(error, expected_type)
    assert isinstance(error, EventsError)
    assert error.status_code == status_code


def test_build_http_error_returns_base_http_status_error_for_other_codes() -> None:
    """Unexpected statuses should fall back to HttpStatusError."""
    error = build_http_error("Request failed", status_code=302)

    assert type(error) is HttpStatusError
    assert error.status_code == 302


def test_events_error_truncates_long_response_text() -> None:
    """EventsError should truncate response_text values longer than 200 chars."""
    long_text = "x" * 300
    error = EventsError("Test", response_text=long_text)

    assert error.response_text is not None
    assert len(error.response_text) == 200
    assert error.response_text.endswith("...")


def test_truncate_text_raises_on_negative_limit() -> None:
    """truncate_text() should raise ValueError when limit is negative."""
    with pytest.raises(ValueError, match="truncate_text"):
        truncate_text("hello", limit=-1)


@pytest.mark.parametrize(
    ("text", "limit", "expected"),
    [
        ("abcdef", 3, "..."),
        ("abcdef", 1, "."),
        ("abc", 3, "abc"),
        ("abcd", 3, "..."),
    ],
)
def test_truncate_text_respects_total_limit(text: str, limit: int, expected: str) -> None:
    """Truncation should include the ellipsis in the configured limit."""
    assert truncate_text(text, limit=limit) == expected


@pytest.mark.parametrize(
    ("value", "token"),
    [
        ("raw secret_token_123", "secret_token_123"),
        ("encoded secret%20token%2F123", "secret token/123"),
        ("encoded secret%20token%2f123", "secret token/123"),
    ],
)
def test_redact_token_masks_raw_and_encoded_values(value: str, token: str) -> None:
    """Raw and URL-encoded token forms should be removed from text."""
    redacted = redact_token(value, token=token)

    assert token not in redacted
    assert "***" in redacted


@pytest.mark.parametrize("status_code", [401, 403])
def test_auth_error_with_status_codes(status_code: int) -> None:
    """AuthError should include the HTTP status code in its string output."""
    error = AuthError("Unauthorized", status_code=status_code)

    assert str(error) == f"Unauthorized (HTTP {status_code})"
    assert error.status_code == status_code
    assert isinstance(error, EventsError)
