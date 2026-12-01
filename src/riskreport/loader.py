"""Strict JSON loading for agent inputs.

Size is capped before reading, duplicate keys and NaN/Infinity are rejected,
and the document is validated against the pydantic model with no coercion.
"""

from __future__ import annotations

import json
from pathlib import Path
from typing import Any, TypeVar

from pydantic import BaseModel, ValidationError

M = TypeVar("M", bound=BaseModel)

DEFAULT_MAX_BYTES = 5_000_000


class InputError(ValueError):
    """The input file could not be loaded or did not match its contract."""


def _no_duplicates(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    seen: dict[str, Any] = {}
    for key, value in pairs:
        if key in seen:
            raise InputError(f"duplicate key {key!r}")
        seen[key] = value
    return seen


def _no_constants(value: str) -> Any:
    raise InputError(f"non-standard JSON constant {value}")


def read_json(path: Path, *, max_bytes: int = DEFAULT_MAX_BYTES) -> dict[str, Any]:
    """Read a JSON object from `path` with the safety checks above."""
    if not path.is_file():
        raise InputError(f"not a file: {path}")
    size = path.stat().st_size
    if size > max_bytes:
        raise InputError(f"{path.name} is {size} bytes, over the {max_bytes}-byte limit")
    try:
        text = path.read_bytes().decode("utf-8")
    except UnicodeDecodeError as exc:
        raise InputError(f"{path.name} is not UTF-8: {exc}") from exc
    try:
        data = json.loads(text, object_pairs_hook=_no_duplicates, parse_constant=_no_constants)
    except json.JSONDecodeError as exc:
        raise InputError(f"{path.name} is not valid JSON: {exc}") from exc
    if not isinstance(data, dict):
        raise InputError(f"{path.name}: top-level value must be an object")
    return data


def load_model(path: Path, model: type[M], *, max_bytes: int = DEFAULT_MAX_BYTES) -> M:
    """Load `path` and validate it as `model`. Raises InputError with every problem listed."""
    data = read_json(path, max_bytes=max_bytes)
    try:
        return model.model_validate(data)
    except ValidationError as exc:
        problems = "; ".join(
            f"{'.'.join(str(part) for part in err['loc']) or '<root>'}: {err['msg']}"
            for err in exc.errors()
        )
        raise InputError(f"{path.name} does not match the contract: {problems}") from exc
