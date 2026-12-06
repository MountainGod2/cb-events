"""Immutable payload container helpers for event data."""

from __future__ import annotations

from collections.abc import Iterator, Mapping
from copy import deepcopy
from types import MappingProxyType
from typing import cast

from typing_extensions import override

_MAX_EVENT_DATA_DEPTH = 100


def _enter_container(
    container: object,
    active_containers: set[int],
) -> int:
    """Track a container id and reject cycles."""
    container_id = id(container)
    if container_id in active_containers:
        msg = "Event payload contains a reference cycle."
        raise ValueError(msg)
    active_containers.add(container_id)
    return container_id


class ImmutableMapping(Mapping[str, object]):
    """Read-only mapping with copy and pickle support.

    Nested mappings and sequences are recursively frozen: mappings become
    immutable mappings and sequences become tuples. Cycles and nesting beyond
    100 levels are rejected, and thawing recreates ordinary JSON-compatible
    containers for serialization.
    """

    __slots__: tuple[str, ...] = ("_data",)

    _data: Mapping[str, object]

    def __init__(self, values: Mapping[str, object] | None = None) -> None:
        self._data = MappingProxyType(dict(values or {}))

    @override
    def __getitem__(self, key: str) -> object:
        return self._data[key]

    @override
    def __iter__(self) -> Iterator[str]:
        return iter(self._data)

    @override
    def __len__(self) -> int:
        return len(self._data)

    def __deepcopy__(self, memo: dict[int, object]) -> ImmutableMapping:
        return ImmutableMapping({key: deepcopy(value, memo) for key, value in self.items()})

    def __copy__(self) -> ImmutableMapping:
        return ImmutableMapping(self)

    @override
    def __reduce__(
        self,
    ) -> tuple[type[ImmutableMapping], tuple[dict[str, object]]]:
        return (self.__class__, (dict(self),))


def _transform_event_data(
    value: object,
    *,
    freeze: bool,
    active_containers: set[int] | None = None,
    depth: int = 0,
) -> object:
    """Copy event data while freezing or thawing all nested containers."""
    if depth > _MAX_EVENT_DATA_DEPTH:
        msg = f"Event payload nesting exceeds {_MAX_EVENT_DATA_DEPTH} levels."
        raise ValueError(msg)

    seen: set[int] = active_containers if active_containers is not None else set()

    if isinstance(value, Mapping):
        mapping = cast("Mapping[str, object]", value)
        container_id = _enter_container(mapping, seen)
        try:
            transformed_mapping = {
                key: _transform_event_data(
                    item,
                    freeze=freeze,
                    active_containers=seen,
                    depth=depth + 1,
                )
                for key, item in mapping.items()
            }
        finally:
            seen.discard(container_id)
        if freeze:
            return ImmutableMapping(transformed_mapping)
        return transformed_mapping

    if isinstance(value, (list, tuple)):
        sequence = cast("list[object] | tuple[object, ...]", value)
        container_id = _enter_container(sequence, seen)
        try:
            transformed_sequence = [
                _transform_event_data(
                    item,
                    freeze=freeze,
                    active_containers=seen,
                    depth=depth + 1,
                )
                for item in sequence
            ]
        finally:
            seen.discard(container_id)
        if freeze:
            return tuple(transformed_sequence)
        return transformed_sequence

    return value


def freeze_event_data(value: object) -> object:
    """Return a depth-bounded immutable copy of event data."""
    return _transform_event_data(value, freeze=True)


def thaw_event_data(value: object) -> object:
    """Return mutable JSON-compatible containers for serialization."""
    return _transform_event_data(value, freeze=False)
