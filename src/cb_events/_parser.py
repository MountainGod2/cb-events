"""Response parsing and nextUrl validation helpers for EventClient."""

from __future__ import annotations

import json
import logging
from dataclasses import dataclass
from http import HTTPStatus
from typing import TYPE_CHECKING

from pydantic import ValidationError
from typing_extensions import TypeIs
from yarl import URL

from ._exceptions import (
    AUTH_ERROR_STATUS_CODES,
    AuthError,
    EventsError,
    StrictValidationError,
    build_http_error,
)
from ._models import Event
from ._utils import (
    TRUNCATE_LENGTH,
    redact_token,
    truncate_text,
    validate_next_url,
)

if TYPE_CHECKING:
    from collections.abc import Callable, Sequence

_logger = logging.getLogger("cb_events.parser")


_TIMEOUT_STATUS_MESSAGE = "waited too long"
_MAX_PORT = 65535


@dataclass(frozen=True)
class ParserContext:
    """Shared context used by response parsing helpers.

    Attributes:
        username: Account username used for diagnostics.
        token: Account token used for response-text redaction.
        parsed_base_url: Parsed representation of the canonical base URL.
    """

    username: str
    token: str
    parsed_base_url: URL


def _is_json_object(value: object) -> TypeIs[dict[str, object]]:
    """Return True when value is a JSON object dict."""
    return isinstance(value, dict)


def _is_object_list(value: object) -> TypeIs[list[object]]:
    """Return True when value is a JSON array list."""
    return isinstance(value, list)


def _parse_json_object(
    text: str,
    *,
    error_response_text: str,
) -> dict[str, object]:
    """Parse text as a JSON object.

    Args:
        text: Raw response body.
        error_response_text: Redacted response body attached to raised errors.

    Returns:
        Parsed JSON object.

    Raises:
        EventsError: If JSON is malformed or top-level is not an object.
    """
    try:
        data: object = json.loads(text)
    except (json.JSONDecodeError, RecursionError) as exc:
        message = (
            exc.msg if isinstance(exc, json.JSONDecodeError) else "input exceeds nesting limits"
        )
        msg = f"Invalid JSON: {message}."
        raise EventsError(msg, response_text=error_response_text) from exc
    if not _is_json_object(data):
        msg = f"Expected JSON object, got {type(data).__name__}."
        raise EventsError(msg, response_text=error_response_text)
    return data


def _log_validation_error(
    item: object,
    exc: ValidationError,
) -> None:
    """Log a warning for an event that failed Pydantic validation."""
    event_id = item.get("id", "<unknown>") if _is_json_object(item) else "<unknown>"
    fields = _validation_error_fields(exc)
    _logger.warning(
        "Skipping invalid event %s (invalid fields: %s)",
        event_id,
        ", ".join(fields),
    )


def _validation_error_fields(exc: ValidationError) -> list[str]:
    """Return unique, sorted field paths from a ValidationError."""
    fields: set[str] = set()
    for detail in exc.errors():
        location = detail.get("loc")
        if not location:
            continue
        fields.add(".".join(str(part) for part in location))
    return sorted(fields)


def _parse_event(
    item: object,
    *,
    strict: bool,
) -> Event | None:
    """Parse one raw event object into an Event model.

    Args:
        item: Raw event payload object.
        strict: Whether validation errors should be raised.

    Returns:
        Parsed Event, or None in non-strict mode when validation fails.

    Raises:
        StrictValidationError: If strict mode is enabled and validation fails.
    """
    try:
        return Event.model_validate(
            item,
            context={"strict_validation": strict},
        )
    except ValidationError as exc:
        if strict:
            fields = _validation_error_fields(exc)
            msg = "Strict validation failed."
            if fields:
                msg = f"{msg} Invalid fields: {', '.join(fields)}."
            raise StrictValidationError(msg) from exc
        _log_validation_error(item, exc)
        return None


def _parse_events(
    raw: Sequence[object],
    *,
    strict: bool,
) -> list[Event]:
    """Parse raw event dictionaries into Event models.

    Args:
        raw: Raw JSON-compatible event payload items.
        strict: Whether validation errors should be raised.

    Returns:
        Parsed events.
    """
    return [event for item in raw if (event := _parse_event(item, strict=strict)) is not None]


def _resolve_absolute_url(
    stripped: str,
) -> tuple[str, URL]:
    """Parse nextUrl and require an absolute URL.

    Args:
        stripped: nextUrl value with surrounding whitespace removed.

    Returns:
        Tuple of (absolute URL, parsed URL object).

    Raises:
        ValueError: If the URL has no scheme.
    """
    parsed = URL(stripped)
    if not parsed.scheme:
        msg = "relative URL"
        raise ValueError(msg)
    return str(parsed), parsed


def _has_invalid_port(value: str) -> bool:
    """Return whether a URL authority contains an invalid port."""
    if "://" not in value:
        return False

    authority = value.split("://", maxsplit=1)[1]
    authority = authority.split("/", maxsplit=1)[0].split("?", maxsplit=1)[0]
    authority = authority.split("#", maxsplit=1)[0]
    if not authority or "@" in authority:
        return False

    port: str | None = None
    if authority.startswith("["):
        closing_bracket = authority.find("]")
        if closing_bracket != -1:
            suffix = authority[closing_bracket + 1 :]
            if suffix.startswith(":"):
                port = suffix[1:]
    elif ":" in authority:
        host, candidate = authority.rsplit(":", maxsplit=1)
        if host:
            port = candidate

    if port is None:
        return False
    if not port:
        return True
    if not port.isascii() or not port.isdigit():
        return True
    return int(port) > _MAX_PORT


def _validate_present_next_url(
    next_url: object,
    *,
    error_response_text: str,
    context: ParserContext,
) -> str:
    """Validate and normalize a present API nextUrl value.

    Args:
        next_url: Raw nextUrl value.
        error_response_text: Redacted response body attached to raised errors.
        context: Parsing context.

    Returns:
        Normalized absolute nextUrl.

    Raises:
        EventsError: If nextUrl is malformed or points to an invalid host/scheme.
    """
    msg = "Invalid API response: 'nextUrl' must be a non-empty string."
    if not isinstance(next_url, str):
        raise EventsError(msg, response_text=error_response_text)

    stripped = next_url.strip()
    if not stripped:
        raise EventsError(msg, response_text=error_response_text)

    try:
        absolute, parsed = _resolve_absolute_url(stripped)
    except ValueError as exc:
        if str(exc) == "relative URL":
            msg = "Invalid API response: 'nextUrl' must be an absolute URL."
            raise EventsError(msg, response_text=error_response_text) from None
        if _has_invalid_port(stripped):
            msg = "Invalid API response: 'nextUrl' contains an invalid port."
            raise EventsError(msg, response_text=error_response_text) from None

        msg = "Invalid API response: 'nextUrl' must be a valid URL."
        raise EventsError(msg, response_text=error_response_text) from None

    allowed_host = (context.parsed_base_url.host or "").lower()
    try:
        _ = validate_next_url(parsed, allowed_hosts={allowed_host})
    except ValueError as exc:
        raise EventsError(str(exc), response_text=error_response_text) from None

    return absolute


def _validate_next_url(
    next_url: object,
    *,
    error_response_text: str,
    context: ParserContext,
) -> str | None:
    """Validate and normalize an optional API nextUrl value."""
    if next_url is None:
        return None
    return _validate_present_next_url(
        next_url,
        error_response_text=error_response_text,
        context=context,
    )


def _extract_next_url_from_timeout(
    text: str,
    *,
    context: ParserContext,
    error_response_text: str,
    log_next_url: Callable[[str], None] | None,
) -> str | None:
    """Extract nextUrl from long-poll timeout responses.

    A 400 response with a valid ``nextUrl`` is treated as an expected polling
    continuation, even if the API's free-form status text changes over time.
    The status message remains advisory and is not used as the sole gate.

    Args:
        text: Raw response body.
        context: Parsing context used for nextUrl validation.
        error_response_text: Redacted response body attached to raised errors.
        log_next_url: Optional callback used to log a masked nextUrl.

    Returns:
        Normalized nextUrl when present on a continuation response; otherwise None.
    """
    try:
        data = _parse_json_object(text, error_response_text=error_response_text)
    except EventsError:
        return None

    next_url = data.get("nextUrl")
    if next_url is None:
        return None

    validated = _validate_present_next_url(
        next_url,
        error_response_text=error_response_text,
        context=context,
    )

    status_msg = data.get("status")
    if isinstance(status_msg, str) and _TIMEOUT_STATUS_MESSAGE not in status_msg.lower():
        _logger.debug(
            "Received 400 response with valid nextUrl but unexpected status text %r for user %s",
            status_msg,
            context.username,
        )

    if log_next_url is not None:
        log_next_url(validated)
    return validated


def _parse_json_response(
    text: str,
    *,
    strict_validation: bool,
    context: ParserContext,
    error_response_text: str,
) -> tuple[list[Event], str | None]:
    """Parse response JSON into events and nextUrl.

    Args:
        text: Raw response body.
        strict_validation: Whether invalid events should raise validation errors.
        context: Parsing context.
        error_response_text: Redacted response body attached to raised errors.

    Returns:
        Tuple of (events, nextUrl).

    Raises:
        EventsError: If payload format is invalid.
    """
    data = _parse_json_object(text, error_response_text=error_response_text)

    next_url = _validate_next_url(
        data.get("nextUrl"),
        error_response_text=error_response_text,
        context=context,
    )
    if "events" in data:
        raw_events_obj: object = data["events"]
        if not _is_object_list(raw_events_obj):
            msg = (
                "Invalid API response format: 'events' must be a list. Each item must be an object."
            )
            raise EventsError(msg, response_text=error_response_text)
        raw_events_list = raw_events_obj
    else:
        raw_events_list: list[object] = []

    events = _parse_events(
        raw_events_list,
        strict=strict_validation,
    )

    if events:
        _logger.debug(
            "Received %d events for user %s",
            len(events),
            context.username,
        )

    return events, next_url


def process_response(
    status: int,
    text: str,
    *,
    context: ParserContext,
    strict_validation: bool,
    log_next_url: Callable[[str], None] | None,
) -> tuple[list[Event], str | None]:
    """Process an HTTP response and return parsed events and nextUrl.

    Args:
        status: HTTP status code.
        text: Raw response body.
        context: Parsing context.
        strict_validation: Whether invalid events should raise validation errors.
        log_next_url: Optional callback used to log a masked nextUrl.

    Returns:
        Tuple of (events, nextUrl).

    Raises:
        AuthError: If authentication fails.
        HttpStatusError: If response status is non-200 and not a timeout redirect.
    """  # ruff: ignore[docstring-missing-exception, docstring-extraneous-exception]  # ruff wants the raised function listed, not the propagated error(s).
    error_response_text = redact_token(text, token=context.token)

    if status in AUTH_ERROR_STATUS_CODES:
        msg = (
            f"Authentication failed for '{context.username}'. "
            "Verify your username and token are correct. "
            "Generate a new token at "
            "https://chaturbate.com/statsapi/authtoken/."
        )
        raise AuthError(msg, status_code=status, response_text=error_response_text)

    if status == HTTPStatus.BAD_REQUEST and (
        next_url := _extract_next_url_from_timeout(
            text,
            context=context,
            error_response_text=error_response_text,
            log_next_url=log_next_url,
        )
    ):
        return [], next_url

    if status != HTTPStatus.OK:
        snippet = truncate_text(text, limit=TRUNCATE_LENGTH)
        msg = f"Request failed: {snippet}"
        raise build_http_error(
            msg,
            status_code=status,
            response_text=error_response_text,
        )

    return _parse_json_response(
        text,
        strict_validation=strict_validation,
        context=context,
        error_response_text=error_response_text,
    )
