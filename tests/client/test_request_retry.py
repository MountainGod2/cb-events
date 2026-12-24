"""Tests for retry behavior in the EventClient._request path."""

import asyncio
import re
from datetime import UTC, datetime

import pytest
from aioresponses import aioresponses

from cb_events import ClientConfig, EventsError, EventType
from cb_events import _client as client_module
from cb_events import _models as models_module
from cb_events import _parser as parser_module
from cb_events import _request as request_module
from tests.helpers import EventClientFactory, make_event, make_response


async def test_exception_retries_until_success(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
) -> None:
    """Network exceptions should retry and eventually succeed."""
    success_response = make_response([make_event(EventType.TIP, event_id="1")])
    aioresponses_mock.get(testbed_url_pattern, exception=TimeoutError("first"))
    aioresponses_mock.get(testbed_url_pattern, exception=TimeoutError("second"))
    aioresponses_mock.get(testbed_url_pattern, payload=success_response)

    config = ClientConfig(
        retry_attempts=3,
        retry_backoff=0.01,
        retry_factor=2.0,
        retry_max_delay=1.0,
    )

    async with event_client_factory(config=config) as client:
        events = await client.poll()

    assert len(events) == 1


@pytest.mark.parametrize("is_exception", [True, False])
async def test_config_caps_attempts(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
    is_exception: bool,
) -> None:
    """Configuration should cap retries when failures keep occurring."""
    if is_exception:
        aioresponses_mock.get(
            testbed_url_pattern,
            exception=TimeoutError("always failing"),
            repeat=True,
        )
    else:
        aioresponses_mock.get(testbed_url_pattern, status=502, repeat=True)

    config = ClientConfig(
        retry_attempts=2,
        retry_backoff=0.01,
        retry_factor=3.0,
        retry_max_delay=0.02,
    )

    async with event_client_factory(config=config) as client:
        with pytest.raises(
            EventsError,
            match=r"Failed to fetch events after 2 attempts",
        ):
            await client.poll()


async def test_retries_on_retry_status_codes_then_succeeds(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Client should retry retryable statuses and log retry details via cb_events logger."""
    success_response = make_response([make_event(EventType.TIP, event_id="1")])
    aioresponses_mock.get(testbed_url_pattern, status=502)
    aioresponses_mock.get(testbed_url_pattern, payload=success_response)

    config = ClientConfig(retry_attempts=2, retry_backoff=0.0)
    caplog.set_level("WARNING", logger="cb_events.request")
    async with event_client_factory(config=config) as client:
        events = await client.poll()

    assert len(events) == 1
    assert events[0].type == EventType.TIP
    retry_records = [
        record
        for record in caplog.records
        if record.name == "cb_events.request"
        and record.getMessage().startswith("Retrying events request for user")
    ]
    assert len(retry_records) == 1
    retry_message = retry_records[0].getMessage()
    assert "test_user" in retry_message
    assert "attempt 1/2" in retry_message
    assert "HTTP 502" in retry_message


async def test_auth_retry_warning_includes_username(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Auth retry warnings should include the username in message text."""
    success_response = make_response([make_event(EventType.TIP, event_id="1")])
    aioresponses_mock.get(testbed_url_pattern, status=401)
    aioresponses_mock.get(testbed_url_pattern, payload=success_response)

    config = ClientConfig(auth_retry_attempts=2, auth_retry_status_codes=frozenset({401}))
    caplog.set_level("WARNING", logger="cb_events.request")

    async with event_client_factory(config=config) as client:
        events = await client.poll()

    assert len(events) == 1
    auth_retry_records = [
        record
        for record in caplog.records
        if record.name == "cb_events.request"
        and record.getMessage().startswith("Auth check attempt")
    ]
    assert len(auth_retry_records) == 1
    assert "test_user" in auth_retry_records[0].getMessage()


def test_config_rejects_invalid_auth_retry_status_codes() -> None:
    """Auth retry configuration should only allow the supported 401/403 subset."""
    with pytest.raises(ValueError, match=r"401|403"):
        ClientConfig(auth_retry_status_codes=frozenset({401, 429}), auth_retry_attempts=2)


def test_config_accepts_supported_auth_retry_status_codes() -> None:
    """The supported auth retry set should be accepted without complaint."""
    config = ClientConfig(
        auth_retry_status_codes=frozenset({401, 403}),
        auth_retry_attempts=2,
    )
    assert config.auth_retry_status_codes == frozenset({401, 403})


async def test_rate_limit_retry_after_controls_delay(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
) -> None:
    """HTTP 429 responses should use a valid Retry-After delay."""
    aioresponses_mock.get(testbed_url_pattern, status=429, headers={"Retry-After": "0.25"})
    aioresponses_mock.get(
        testbed_url_pattern,
        payload=make_response([make_event(EventType.TIP, event_id="1")]),
    )
    sleeps: list[float] = []

    async def _record_sleep(delay: float) -> None:
        sleeps.append(delay)
        await asyncio.sleep(0)

    async with event_client_factory(
        config=ClientConfig(retry_attempts=2, retry_backoff=5.0)
    ) as client:
        client._sleep = _record_sleep
        assert len(await client.poll()) == 1

    assert sleeps == [5.0]


async def test_auth_and_network_retries_use_independent_budgets(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
) -> None:
    """Auth retries should not consume the network/server retry budget."""
    aioresponses_mock.get(testbed_url_pattern, status=401)
    aioresponses_mock.get(testbed_url_pattern, status=502)
    aioresponses_mock.get(
        testbed_url_pattern,
        payload=make_response([make_event(EventType.TIP, event_id="1")]),
    )

    config = ClientConfig(
        auth_retry_attempts=2,
        auth_retry_status_codes=frozenset({401}),
        retry_attempts=2,
        retry_backoff=0.0,
    )
    async with event_client_factory(config=config) as client:
        assert len(await client.poll()) == 1


async def test_retry_exhaustion_redacts_token_in_response_text(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
) -> None:
    """Retry exhaustion errors should mask token values from response bodies."""
    token = "secret_token_123"
    body = f'{{"error":"bad gateway","nextUrl":"https://events.testbed.cb.dev/events/test_user/{token}/"}}'
    aioresponses_mock.get(testbed_url_pattern, status=502, body=body)

    async with event_client_factory(
        token_override=token,
        config=ClientConfig(retry_attempts=1),
    ) as client:
        with pytest.raises(EventsError) as exc_info:
            await client.poll()

    response_text = exc_info.value.response_text
    assert response_text is not None
    assert token not in response_text
    assert "***" in response_text


def test_backoff_delay_is_capped_without_overflow() -> None:
    """Very large retry attempts should use the configured cap."""
    config = ClientConfig(
        retry_attempts=1025,
        retry_backoff=1.0,
        retry_factor=2.0,
        retry_max_delay=300.0,
    )

    assert request_module._backoff_delay(config, 1024) == pytest.approx(300.0)
    assert request_module._backoff_delay(config, 1025) == pytest.approx(300.0)


def test_retry_after_delay_parses_http_date_relative_to_now() -> None:
    """HTTP-date Retry-After headers should be converted to seconds."""
    now = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    header = "Thu, 01 Jan 2026 00:00:02 GMT"

    assert request_module._retry_after_delay(header, now=now) == pytest.approx(2.0)


def test_retry_after_delay_returns_zero_for_past_http_date() -> None:
    """Past HTTP-date Retry-After headers should clamp to zero."""
    now = datetime(2026, 1, 1, 0, 0, 0, tzinfo=UTC)
    header = "Wed, 31 Dec 2025 23:59:59 GMT"

    assert request_module._retry_after_delay(header, now=now) == pytest.approx(0.0)


@pytest.mark.parametrize(
    ("status", "header"),
    [
        (503, "0"),
        (503, "Wed, 21 Oct 2015 07:28:00 GMT"),
    ],
)
async def test_retry_after_is_supported_for_other_retryable_statuses(
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
    status: int,
    header: str,
) -> None:
    """503 Retry-After hints should participate in delay selection."""
    aioresponses_mock.get(
        testbed_url_pattern,
        status=status,
        headers={"Retry-After": header},
    )
    aioresponses_mock.get(
        testbed_url_pattern,
        payload=make_response([make_event(EventType.TIP, event_id="1")]),
    )
    sleeps: list[float] = []

    async def _record_sleep(delay: float) -> None:
        await asyncio.sleep(0)
        sleeps.append(delay)

    async with event_client_factory(
        config=ClientConfig(retry_attempts=2, retry_backoff=1.0)
    ) as client:
        client._sleep = _record_sleep
        assert len(await client.poll()) == 1

    assert sleeps


async def test_retry_jitter_randomizes_backoff_delay(
    monkeypatch: pytest.MonkeyPatch,
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
) -> None:
    """Configured jitter should reduce network retry delays within bounds."""
    aioresponses_mock.get(testbed_url_pattern, status=502)
    aioresponses_mock.get(
        testbed_url_pattern,
        payload=make_response([make_event(EventType.TIP, event_id="1")]),
    )
    sleeps: list[float] = []

    async def _record_sleep(delay: float) -> None:
        sleeps.append(delay)
        await asyncio.sleep(0)

    monkeypatch.setattr(request_module.random, "random", lambda: 0.5)
    async with event_client_factory(
        config=ClientConfig(retry_attempts=2, retry_backoff=4.0, retry_jitter=0.25)
    ) as client:
        client._sleep = _record_sleep
        assert len(await client.poll()) == 1

    assert sleeps == [pytest.approx(3.5)]


async def test_retry_jitter_does_not_reduce_retry_after_minimum(
    monkeypatch: pytest.MonkeyPatch,
    event_client_factory: EventClientFactory,
    aioresponses_mock: aioresponses,
    testbed_url_pattern: re.Pattern[str],
) -> None:
    """Jitter may reduce local backoff but not a valid Retry-After delay."""
    aioresponses_mock.get(
        testbed_url_pattern,
        status=503,
        headers={"Retry-After": "4"},
    )
    aioresponses_mock.get(
        testbed_url_pattern,
        payload=make_response([make_event(EventType.TIP, event_id="1")]),
    )
    sleeps: list[float] = []

    async def _record_sleep(delay: float) -> None:
        sleeps.append(delay)
        await asyncio.sleep(0)

    monkeypatch.setattr(request_module.random, "random", lambda: 0.5)
    async with event_client_factory(
        config=ClientConfig(
            retry_attempts=2,
            retry_backoff=1.0,
            retry_jitter=0.25,
        )
    ) as client:
        client._sleep = _record_sleep
        assert len(await client.poll()) == 1

    assert sleeps == [pytest.approx(4.0)]


def test_internal_logger_names_are_stable() -> None:
    """Public logger names should remain stable across internal refactors."""
    assert client_module._logger.name == "cb_events.client"
    assert models_module._logger.name == "cb_events.models"
    assert parser_module._logger.name == "cb_events.parser"
    assert request_module._logger.name == "cb_events.request"
