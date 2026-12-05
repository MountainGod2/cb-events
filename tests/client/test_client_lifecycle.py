"""Client lifecycle and async-iteration behavior tests."""

import asyncio
from unittest.mock import AsyncMock

import pytest
from aiohttp import ClientSession
from aiohttp.client_exceptions import ClientError

from cb_events import AuthError, ClientConfig, EventClient, EventsError
from cb_events._exceptions import PollingStoppedError
from tests.helpers import make_events_url


async def test_close_called_twice_does_not_raise() -> None:
    """Calling close() twice should be a no-op on the second call."""
    client = EventClient(make_events_url("user", "test_token"))
    await client.close()
    await client.close()


async def test_properties_accessible_after_close() -> None:
    """Username and session state should remain accessible after close()."""
    client = EventClient(make_events_url("user", "test_token"))
    await client.close()
    assert client.username == "user"
    assert client.session is None


async def test_poll_after_close_raises_terminal_state() -> None:
    """Polling after close should fail with a terminal lifecycle error."""
    client = EventClient(make_events_url("user", "test_token"))
    await client.close()

    with pytest.raises(EventsError, match="closing or closed"):
        await client.poll()


async def test_enter_after_close_raises_terminal_state() -> None:
    """A closed client should not support re-entry."""
    client = EventClient(make_events_url("user", "test_token"))

    async with client:
        pass

    with pytest.raises(EventsError, match="cannot be reopened"):
        async with client:
            pass


async def test_reentering_open_client_raises() -> None:
    """Re-entering an already open client should be rejected."""
    client = EventClient(make_events_url("user", "test_token"))

    async with client:
        with pytest.raises(EventsError, match="already open"):
            async with client:
                pass


def test_config_property_returns_original_config() -> None:
    """Config property should expose the same immutable config instance."""
    config = ClientConfig(timeout=7, retry_attempts=3)
    client = EventClient(make_events_url("user", "test_token"), config=config)
    assert client.config is config


@pytest.mark.parametrize(
    "exc_instance",
    [
        ClientError("connection reset"),
        OSError("broken pipe"),
        RuntimeError("event loop closed"),
    ],
    ids=["ClientError", "OSError", "RuntimeError"],
)
async def test_close_logs_warning_when_session_close_raises(
    exc_instance: Exception,
    caplog: pytest.LogCaptureFixture,
) -> None:
    """Errors raised by session.close() should log warnings, not propagate."""
    client = EventClient(make_events_url("user", "test_token"))

    mock_session = AsyncMock()
    mock_session.close = AsyncMock(side_effect=exc_instance)
    client._session = mock_session  # type: ignore[assignment]

    with caplog.at_level("WARNING"):
        await client.close()

    assert client.session is None
    assert "Error closing session" in caplog.text


async def test_close_uses_one_shutdown_task_even_if_cancelled() -> None:
    """A cancellation during shutdown should not restart session cleanup."""
    client = EventClient(make_events_url("user", "test_token"))
    close_calls = 0
    started = asyncio.Event()
    completed = asyncio.Event()

    class _Session:
        def __init__(self) -> None:
            self.closed = False

        async def close(self) -> None:
            nonlocal close_calls
            close_calls += 1
            started.set()
            await asyncio.sleep(0.05)
            self.closed = True
            completed.set()

    session = _Session()
    client._session = session  # pyright: ignore[reportAttributeAccessIssue]

    close_task = asyncio.create_task(client.close())
    await started.wait()
    close_task.cancel()

    with pytest.raises(asyncio.CancelledError):
        await close_task

    assert close_calls == 1
    assert completed.is_set()
    assert session.closed


async def test_injected_session_remains_caller_owned() -> None:
    """EventClient should use but not close an injected aiohttp session."""
    session = ClientSession()
    client = EventClient(
        make_events_url("user", "test_token"),
        session=session,
    )

    try:
        async with client:
            assert client.session is session
        assert client.session is None
        assert not session.closed
    finally:
        await session.close()


async def test_aiter_stops_on_polling_stopped_error() -> None:
    """__aiter__ should exit when poll() raises PollingStoppedError."""
    client = EventClient(make_events_url("user", "test_token"))
    client.poll = AsyncMock(side_effect=PollingStoppedError("stop"))

    async with client:
        events = [event async for event in client]

    assert events == []


async def test_aiter_stops_on_client_closing_message() -> None:
    """__aiter__ should exit gracefully when client closing error is raised during close."""
    client = EventClient(make_events_url("user", "test_token"))

    poll_count = 0

    def poll_until_closing():
        nonlocal poll_count
        poll_count += 1
        if poll_count == 1:
            return []
        msg = "Client is closing or closed."
        raise EventsError(msg)

    client.poll = AsyncMock(side_effect=poll_until_closing)

    async with client:
        iteration_count = 0
        try:
            async for _event in client:
                iteration_count += 1
                if iteration_count >= 1:
                    await client.close()
        except EventsError:
            pass

    assert iteration_count == 0


async def test_aiter_propagates_non_closing_errors() -> None:
    """__aiter__ should propagate EventsError that are not closing-related."""
    client = EventClient(make_events_url("user", "test_token"))
    client.poll = AsyncMock(side_effect=AuthError("Invalid token"))

    async with client:
        with pytest.raises(AuthError, match="Invalid token"):
            async for _ in client:
                pass


async def test_aiter_propagates_errors_during_close_race() -> None:
    """__aiter__ should propagate EventsError that occur during close race if not closing-related."""
    client = EventClient(make_events_url("user", "test_token"))

    poll_count = 0
    close_called = False

    def poll_with_other_error():
        nonlocal poll_count
        poll_count += 1
        if poll_count == 1:
            return []
        msg = "Server error"
        raise EventsError(msg)

    async def patched_poll():
        nonlocal close_called
        result = poll_with_other_error()
        if not close_called and poll_count >= 1:
            close_called = True
            await client.close()
        return result

    client.poll = patched_poll

    async with client:
        with pytest.raises(EventsError, match="Server error"):
            async for _ in client:
                pass
