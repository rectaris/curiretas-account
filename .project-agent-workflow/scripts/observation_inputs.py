"""Shared acquisition and strict-JSON hooks for selected observation inputs.

Callers retain their own schema, file-type and resource-bound checks.
"""
from __future__ import annotations

import math
import os
from contextlib import contextmanager
from pathlib import Path
from typing import Any


class ObservationError(Exception):
    """An explicit source cannot be safely or consistently read."""


def unique_object(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    result: dict[str, Any] = {}
    for key, value in pairs:
        if key in result:
            raise ValueError("duplicate JSON key")
        result[key] = value
    return result


def reject_constant(_value: str) -> None:
    raise ValueError("non-JSON numeric constant")


def bounded_number(token: str) -> int | float:
    value = float(token) if any(char in token for char in ".eE") else int(token)
    if not math.isfinite(value) or (
            value == 0 and any(char in "123456789" for char in token.lower().split("e", 1)[0])):
        raise ValueError("unrepresentable JSON number")
    return value


@contextmanager
def acquire_source(source: Path, input_number: int):
    """Anchor every component; a substituted parent never redirects acquisition."""
    descriptors: list[int] = []
    try:
        directory_flags = os.O_RDONLY | os.O_DIRECTORY | os.O_NOFOLLOW | os.O_CLOEXEC
        descriptors.append(os.open(source.anchor, directory_flags))
        for component in source.parts[1:-1]:
            descriptors.append(os.open(component, directory_flags, dir_fd=descriptors[-1]))
        descriptors.append(os.open(
            source.name, os.O_RDONLY | os.O_NOFOLLOW | os.O_NONBLOCK | os.O_CLOEXEC,
            dir_fd=descriptors[-1]))
        identities = [os.fstat(descriptor) for descriptor in descriptors]
        yield descriptors[-1]
        for index, component in enumerate(source.parts[1:]):
            named = os.stat(component, dir_fd=descriptors[index], follow_symlinks=False)
            if not os.path.samestat(identities[index + 1], named):
                raise ObservationError(f"OMP input {input_number} changed path components during acquisition")
            if index == len(identities) - 2 and source_identity(named) != source_identity(identities[-1]):
                raise ObservationError(f"OMP input {input_number} changed during acquisition")
    except OSError as exc:
        raise ObservationError(f"OMP input {input_number} is not consistently readable without symlinks") from exc
    finally:
        for descriptor in reversed(descriptors):
            os.close(descriptor)


def source_identity(status: os.stat_result) -> tuple[int, ...]:
    return (status.st_dev, status.st_ino, status.st_size, status.st_mtime_ns, status.st_ctime_ns)
