"""Shared utilities for cb-events."""

from __future__ import annotations

from typing import TYPE_CHECKING, Final
from urllib.parse import quote

if TYPE_CHECKING:
    from collections.abc import Collection

    from yarl import URL

TRUNCATE_LENGTH: Final[int] = 200
"""Maximum response_text length kept on exceptions."""

_ELLIPSIS_LENGTH: Final[int] = 3


def validate_events_url(
    url: URL,
    *,
    allowed_hosts: Collection[str],
) -> str:
    """Validate constructor URL and return normalized host.

    Returns:
        Lowercase host when the URL is valid.

    """
    return _validate_url(
        url,
        allowed_hosts=allowed_hosts,
        context="events",
    )


def validate_next_url(
    url: URL,
    *,
    allowed_hosts: Collection[str],
) -> str:
    """Validate API nextUrl and return normalized host.

    Returns:
        Lowercase host when the URL is valid.

    """
    return _validate_url(
        url,
        allowed_hosts=allowed_hosts,
        context="next",
    )


def _validate_url(
    url: URL,
    *,
    allowed_hosts: Collection[str],
    context: str,
) -> str:
    """Validate an events or continuation URL with shared rules."""
    is_next = context == "next"
    prefix = "Invalid API response: 'nextUrl'" if is_next else "Events URL"

    if url.user is not None or url.password is not None:
        msg = (
            f"{prefix} must not contain user information."
            if is_next
            else "Events URL must not include user information."
        )
        raise ValueError(msg)
    if url.scheme != "https":
        msg = (
            "Invalid nextUrl scheme; only https is allowed."
            if is_next
            else "Events URL must use https."
        )
        raise ValueError(msg)
    if url.explicit_port is not None:
        msg = (
            f"{prefix} must not contain a custom port."
            if is_next
            else "Events URL must not include a custom port."
        )
        raise ValueError(msg)
    if not url.host:
        msg = (
            f"{prefix} must include a hostname."
            if is_next
            else (
                "Events URL host is not supported. "
                "Use eventsapi.chaturbate.com or events.testbed.cb.dev."
            )
        )
        raise ValueError(msg)

    normalized_host = url.host.lower()
    if normalized_host not in {host.lower() for host in allowed_hosts}:
        msg = (
            "Invalid API response: 'nextUrl' host is not allowed."
            if is_next
            else (
                "Events URL host is not supported. "
                "Use eventsapi.chaturbate.com or events.testbed.cb.dev."
            )
        )
        raise ValueError(msg)
    return normalized_host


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
