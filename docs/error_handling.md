# Error Handling

## Exception Hierarchy

```text
EventsError (base)
├── AuthError (401/403)
├── EventsUrlError (invalid constructor URL)
├── PollingStoppedError (poll called after or during shutdown)
├── StrictValidationError (strict event validation failure)
└── HttpStatusError
    ├── ClientRequestError (4xx)
    ├── RateLimitError (429)
    └── ServerError (5xx/52x)
```

`AuthError` and `EventsUrlError` are subclasses of `EventsError`, so
`except EventsError` catches both. Catch them first if you need separate handling.

## Recommended Pattern

```python
import asyncio
from cb_events import AuthError, EventClient, EventsError, EventsUrlError, Router

router = Router()
events_url = "https://eventsapi.chaturbate.com/events/username/token/"


async def main() -> None:
    try:
        async with EventClient(events_url) as client:
            async for event in client:
                await router.dispatch(event)
    except AuthError as err:
        # Bad credentials / revoked token (401/403)
        print(f"Authentication failed: {err} (status {err.status_code})")
    except EventsUrlError as err:
        # Invalid constructor URL
        print(f"Invalid Events URL: {err}")
    except EventsError as err:
        # Other API/network errors
        print(f"Event API error: {err}")


asyncio.run(main())
```

## Retry Behavior

Built-in retries are enabled by default.

- Retried: `429`, `500`, `502`, `503`, `504`, `521-524`
- Not retried by default: `401`, `403`, and other `4xx` statuses

`401`/`403` retries can be enabled with `ClientConfig(auth_retry_attempts=...)`
for short fixed-delay retry sequences.

If needed, tune retry settings with
`ClientConfig(retry_attempts=..., retry_backoff=..., retry_jitter=...)`.

The local retry loop emits its descriptive retry warning on `cb_events.request`.

## Long-poll Timeout Responses

A long-poll timeout is a normal `400` response from the upstream API when the
server has no new events yet. In that case, the payload typically contains a
`nextUrl` pointing at the next polling endpoint; the client treats that as a
successful continuation and keeps polling instead of raising `ClientRequestError`.

The `status` field is free-form text and may change over time, so the client does
not rely on it as the only signal. A validated `nextUrl` is the primary indicator
that this `400` is part of the normal event-stream timeout flow.

## Validation Mode

`strict_validation=False` (default): skip invalid events and log a warning.

`strict_validation=True`: raise `StrictValidationError` on invalid events.
Unknown but otherwise valid upstream event methods are accepted in both modes as
`EventType.UNKNOWN`; inspect `event.raw_method` to handle them explicitly.

Use strict mode when you prefer fail-fast behavior and already handle that
exception type.

When `StrictValidationError` is raised, the client's cursor (`nextUrl`) is not
advanced for that poll cycle. If you catch the exception and call `poll()` again
without closing or replacing the client, the same upstream batch may be requested.

## Handler Exceptions

Handler exceptions are logged and dispatch continues to the next handler.
`asyncio.CancelledError` is re-raised immediately.

```python
from cb_events import Event, EventType, Router

router = Router()


@router.on(EventType.TIP)
async def buggy_handler(event: Event) -> None:
    raise ValueError("Oops!")


@router.on(EventType.TIP)
async def working_handler(event: Event) -> None:
    print("This still runs")
```

## Graceful Shutdown

```python
import asyncio
import signal
import threading
from cb_events import EventClient, Router

router = Router()
events_url = "https://eventsapi.chaturbate.com/events/username/token/"


async def main() -> None:
    event_loop = asyncio.get_running_loop()
    main_task = asyncio.current_task()

    def _request_shutdown(*_: object) -> None:
        if main_task is not None:
            event_loop.call_soon_threadsafe(main_task.cancel)

    if threading.current_thread() is threading.main_thread():
        try:
            event_loop.add_signal_handler(signal.SIGTERM, _request_shutdown)
            event_loop.add_signal_handler(signal.SIGINT, _request_shutdown)
        except (NotImplementedError, RuntimeError):
            # Windows fallback
            signal.signal(signal.SIGTERM, _request_shutdown)
            signal.signal(signal.SIGINT, _request_shutdown)

    try:
        async with EventClient(events_url) as client:
            async for event in client:
                await router.dispatch(event)
    except asyncio.CancelledError:
        print("Shutting down")


asyncio.run(main())
```

!!! note

    If the client runs in a worker thread, do not register OS signals there.
    Trigger shutdown by cancelling the task that owns the client.

You can also trigger a graceful stop from a different task by calling
`await client.close()`. In-flight polling ends with `PollingStoppedError`,
and `async for` exits cleanly.
