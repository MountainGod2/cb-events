"""Shared utilities for cb-events."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final, Literal, TypeAlias
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Collection

    from yarl import URL

TRUNCATE_LENGTH: Final[int] = 200
"""Maximum response_text length kept on exceptions."""

_ELLIPSIS_LENGTH: Final[int] = 3

UrlValidationReason: TypeAlias = Literal[
    "user_info",
    "scheme",
    "custom_port",
    "missing_host",
    "host_not_allowed",
]


def events_url_validation_message(reason: UrlValidationReason) -> str:
    """Return user-facing constructor URL guidance for a validation reason."""
    if reason == "user_info":
        return "Events URL must not include user information."
    if reason == "scheme":
        return "Events URL must use https."
    if reason == "custom_port":
        return "Events URL must not include a custom port."
    return (
        "Events URL host is not supported. Use eventsapi.chaturbate.com or events.testbed.cb.dev."
    )


def next_url_validation_message(reason: UrlValidationReason) -> str:
    """Return API nextUrl guidance for a validation reason."""
    if reason == "user_info":
        return "Invalid API response: 'nextUrl' must not contain user information."
    if reason == "scheme":
        return "Invalid nextUrl scheme; only https is allowed."
    if reason == "custom_port":
        return "Invalid API response: 'nextUrl' must not contain a custom port."
    if reason == "missing_host":
        return "Invalid API response: 'nextUrl' must include a hostname."
    return "Invalid API response: 'nextUrl' host is not allowed."


def validate_https_url(
    url: URL,
    *,
    allowed_hosts: Collection[str],
) -> tuple[str, None] | tuple[None, UrlValidationReason]:
    """Validate HTTPS URL credentials, port, host, and allow-list.

    Returns:
        Tuple of (normalized_host, reason) where:
        - If valid: (normalized_host_string, None)
        - If invalid: (None, error_reason)
    """
    if url.user is not None or url.password is not None:
        return None, "user_info"
    if url.scheme != "https":
        return None, "scheme"
    if url.explicit_port is not None:
        return None, "custom_port"
    if not url.host:
        return None, "missing_host"
    normalized_host = url.host.lower()
    if normalized_host not in {host.lower() for host in allowed_hosts}:
        return None, "host_not_allowed"
    return normalized_host, None


def truncate_text(text: str, *, limit: int = TRUNCATE_LENGTH) -> str:
    """Truncate text with ellipsis if it exceeds the limit.

    Args:
        text: Text to truncate.
        limit: Maximum number of characters to retain.

    Returns:
        Text truncated to limit characters with ellipsis when needed.

    Raises:
        ValueError: If limit is negative.
    """
    if limit < 0:
        msg = f"truncate_text() limit must be non-negative, got {limit}"
        raise ValueError(msg)
    if len(text) <= limit:
        return text
    if limit <= _ELLIPSIS_LENGTH:
        return "." * limit
    return f"{text[: limit - _ELLIPSIS_LENGTH]}..."


def redact_token(value: str, *, token: str) -> str:
    """Redact raw and URL-encoded token appearances in text."""
    if not token:
        return value

    redacted = value.replace(token, "***")
    encoded_token = quote(token, safe="")
    if encoded_token != token:
        redacted = redacted.replace(encoded_token, "***")
        redacted = redacted.replace(encoded_token.lower(), "***")
    return redacted
