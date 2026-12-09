"""Request execution and retry helpers for EventClient."""

from __future__ import annotations

import asyncio
import logging
from dataclasses import dataclass
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from http import HTTPStatus
from math import isnan
from secrets import randbelow
from typing import TYPE_CHECKING, Final, NoReturn

from aiohttp.client_exceptions import ClientError

from ._exceptions import EventsError, build_http_error
from ._utils import redact_token

_logger = logging.getLogger("cb_events.request")

if TYPE_CHECKING:
    from collections.abc import Awaitable, Callable

    from ._config import ClientConfig

_RETRY_STATUS_CODES: Final[frozenset[int]] = frozenset({
    HTTPStatus.INTERNAL_SERVER_ERROR.value,
    HTTPStatus.BAD_GATEWAY.value,
    HTTPStatus.SERVICE_UNAVAILABLE.value,
    HTTPStatus.GATEWAY_TIMEOUT.value,
    HTTPStatus.TOO_MANY_REQUESTS.value,
    521,
    522,
    523,
    524,
})


@dataclass(frozen=True)
class RequestAttemptResult:
    """HTTP response metadata captured for one request attempt."""

    status_code: int
    response_text: str
    retry_after: str | None = None


def _raise_request_failure(
    *,
    attempts_made: int,
    status_code: int,
    response_text: str,
    token: str | None,
) -> NoReturn:
    """Raise a final error after retries are exhausted.

    Args:
        attempts_made: Number of request attempts that were made.
        status_code: Last HTTP status that exhausted retry budget.
        response_text: Last HTTP response body.
        token: Optional API token used to redact error response text.

    Raises:
        ServerError: If the final attempt failed with a 5xx or Cloudflare error code.
        RateLimitError: If the final attempt failed with HTTP 429.
        ClientRequestError: If the final attempt failed with another 4xx.
    """  # ruff: ignore[docstring-missing-exception, docstring-extraneous-exception]  # ruff wants the raised function listed, not the propagated error(s).
    attempt_label = "attempt" if attempts_made == 1 else "attempts"
    msg = f"Failed to fetch events after {attempts_made} {attempt_label}."

    raise build_http_error(
        msg,
        status_code=status_code,
        response_text=redact_token(
            response_text,
            token=token or "",
        ),
    ) from None


def _raise_network_failure(
    *,
    attempts_made: int,
    original_exception: Exception,
) -> NoReturn:
    """Raise a final network error after retries are exhausted."""
    attempt_label = "attempt" if attempts_made == 1 else "attempts"
    msg = f"Failed to fetch events after {attempts_made} {attempt_label}."
    raise EventsError(msg) from original_exception


def _handle_network_retry(
    *,
    exc: Exception,
    retry_attempts: int,
    attempts_made: int,
    config: ClientConfig,
    username: str | None,
) -> tuple[int, float]:
    """Apply retry policy for network-level exceptions."""
    next_retry_attempts = retry_attempts + 1
    if next_retry_attempts >= config.retry_attempts:
        _raise_network_failure(
            attempts_made=attempts_made,
            original_exception=exc,
        )
    delay = _backoff_delay(config, next_retry_attempts)
    _logger.warning(
        "Retrying events request for user %s after attempt %d/%d (%s).",
        username or "<unknown>",
        next_retry_attempts,
        config.retry_attempts,
        type(exc).__name__,
        extra={"username": username},
    )
    return next_retry_attempts, delay


def _handle_retryable_status(
    *,
    attempt: RequestAttemptResult,
    retry_attempts: int,
    attempts_made: int,
    config: ClientConfig,
    token: str | None,
) -> tuple[int, float]:
    """Apply retry policy for retryable HTTP statuses."""
    next_retry_attempts = retry_attempts + 1
    if next_retry_attempts >= config.retry_attempts:
        _raise_request_failure(
            attempts_made=attempts_made,
            status_code=attempt.status_code,
            response_text=attempt.response_text,
            token=token,
        )

    delay = _backoff_delay(config, next_retry_attempts)
    retry_after = _retry_after_delay(attempt.retry_after)
    if retry_after is not None:
        delay = min(max(delay, retry_after), config.retry_max_delay)
    return next_retry_attempts, delay


def _retry_after_delay(value: str | None, *, now: datetime | None = None) -> float | None:
    """Parse a Retry-After value as delta seconds or an HTTP date."""
    if value is None:
        return None

    try:
        delay = float(value.strip())
    except ValueError:
        try:
            retry_at = parsedate_to_datetime(value)
        except (TypeError, ValueError, OverflowError):
            return None
        if retry_at.tzinfo is None:
            retry_at = retry_at.replace(tzinfo=UTC)
        delay = (retry_at - (now or datetime.now(UTC))).total_seconds()

    if isnan(delay):
        return None
    return max(0.0, delay)


def _backoff_delay(config: ClientConfig, attempt: int) -> float:
    """Calculate capped exponential delay after a failed attempt."""
    if config.retry_backoff <= 0 or config.retry_max_delay <= 0:
        return 0.0

    try:
        exponent = max(attempt - 1, 0)
        delay = config.retry_backoff * (config.retry_factor**exponent)
    except OverflowError:
        return config.retry_max_delay

    if isnan(delay):
        return config.retry_max_delay
    return min(config.retry_max_delay, max(0.0, delay))


def _apply_jitter(delay: float, jitter: float) -> float:
    """Apply optional downward jitter to a non-negative delay."""
    if delay <= 0 or jitter <= 0:
        return delay
    random_fraction = randbelow(1_000_000) / 1_000_000
    return max(0.0, delay * (1.0 - (jitter * random_fraction)))


async def request_with_retry(
    *,
    config: ClientConfig,
    perform_attempt: Callable[[], Awaitable[RequestAttemptResult]],
    username: str | None = None,
    token: str | None = None,
    sleep: Callable[[float], Awaitable[None]] = asyncio.sleep,
) -> tuple[int, str]:
    """Run one request under retry/backoff policy.

    Args:
        config: Client retry/backoff configuration.
        perform_attempt: Callback performing a single request attempt.
        username: Account username attached to retry log records.
        token: Optional API token used to redact response text on raised errors.
        sleep: Awaitable delay function used between retry attempts.

    Returns:
        Tuple of (HTTP status code, response text).

    """
    attempts_made = 0
    auth_attempts = 0
    retry_attempts = 0

    while True:
        try:
            attempts_made += 1
            attempt = await perform_attempt()
        except (ClientError, OSError) as exc:
            retry_attempts, delay = _handle_network_retry(
                exc=exc,
                retry_attempts=retry_attempts,
                attempts_made=attempts_made,
                config=config,
                username=username,
            )
            if delay > 0:
                await sleep(_apply_jitter(delay, config.retry_jitter))
            continue

        status_code = attempt.status_code
        response_text = attempt.response_text
        if status_code in config.auth_retry_status_codes:
            auth_attempts += 1
            if auth_attempts >= config.auth_retry_attempts:
                return status_code, response_text
            _logger.warning(
                "Auth check attempt %d/%d failed for user %s (HTTP %d). Retrying...",
                auth_attempts,
                config.auth_retry_attempts,
                username or "<unknown>",
                status_code,
                extra={"username": username},
            )
            if config.auth_retry_delay > 0:
                await sleep(config.auth_retry_delay)
            continue

        if status_code in _RETRY_STATUS_CODES:
            retry_attempts, delay = _handle_retryable_status(
                attempt=attempt,
                retry_attempts=retry_attempts,
                attempts_made=attempts_made,
                config=config,
                token=token,
            )
            _logger.warning(
                "Retrying events request for user %s after attempt %d/%d (HTTP %d).",
                username or "<unknown>",
                retry_attempts,
                config.retry_attempts,
                status_code,
                extra={"username": username},
            )
            if delay > 0:
                await sleep(_apply_jitter(delay, config.retry_jitter))
            continue

        return status_code, response_text
