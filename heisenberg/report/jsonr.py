"""Canonical serialisation (report/jsonr.py) - THE single JSON path.

Both the CLI (``--format json``) and the MCP tools serialise ScanResult
through this module, which is exactly what makes the Equivalence Law
testable: same dataclass, same dict, same byte output.

Pure renderer: no file writes, no printing. The hydrator (``from_dict``)
exists so the facade can load cached results from disk without any
third-party serialisation library.
"""

from __future__ import annotations

import dataclasses
import enum
import json
import pathlib
import types
import typing

from heisenberg import __version__
from heisenberg.models.options import ScanOptions
from heisenberg.models.result import ScanResult

# --------------------------------------------------------------------------
# to_dict
# --------------------------------------------------------------------------

def to_dict(obj: object) -> object:
    """Canonical dataclass -> dict conversion (field order is stable)."""
    if obj is None or isinstance(obj, (bool, int, float, str)):
        return obj
    if isinstance(obj, enum.Enum):
        return obj.value
    if isinstance(obj, pathlib.Path):
        return str(obj)
    if isinstance(obj, (frozenset, set)):
        values = [to_dict(v) for v in obj]
        if all(isinstance(v, str) for v in values):
            return sorted(values)
        return values
    if isinstance(obj, (tuple, list)):
        return [to_dict(v) for v in obj]
    if dataclasses.is_dataclass(obj) and not isinstance(obj, type):
        return {field.name: to_dict(getattr(obj, field.name)) for field in dataclasses.fields(obj)}
    raise TypeError(f"cannot serialise {type(obj).__name__!r}")


def render(result: ScanResult) -> str:
    """Canonical JSON text (indent=2). Deterministic for equal results."""
    return json.dumps(to_dict(result), indent=2, ensure_ascii=False)


def render_dataclass(obj: object) -> str:
    """Canonical JSON text for any models dataclass (DiffResult, etc.)."""
    return json.dumps(to_dict(obj), indent=2, ensure_ascii=False)


# --------------------------------------------------------------------------
# from_dict (hydrator - used to reload cached results)
# --------------------------------------------------------------------------

_PRIMITIVES = (str, int, float, bool)


def from_dict(cls: object, data: object) -> object:
    """Rehydrate a dataclass tree produced by ``to_dict``."""
    if data is None:
        return None
    # Enum conversion must run BEFORE the primitive passthrough (int enums).
    if isinstance(cls, type) and issubclass(cls, enum.Enum) and isinstance(data, (str, int)):
        return cls(data)
    if isinstance(data, (bool, int, float, str)):
        return data
    origin = typing.get_origin(cls) or (tuple if cls is tuple else None)
    if origin is tuple and isinstance(data, list):
        args = typing.get_args(cls)
        if len(args) == 2 and args[1] is Ellipsis:
            return tuple(from_dict(args[0], item) for item in data)
        if not args:
            return tuple(data)
        return tuple(from_dict(a, item) for a, item in zip(args, data))
    if origin in (list, list) and isinstance(data, list):
        args = typing.get_args(cls)
        item_cls = args[0] if args else object
        return [from_dict(item_cls, item) for item in data]
    if origin in (frozenset, set, frozenset) and isinstance(data, list):
        return frozenset(data)
    if origin in (types.UnionType, typing.Union):
        args = [a for a in typing.get_args(cls) if a is not type(None)]
        for arg in args:
            if dataclasses.is_dataclass(arg) and isinstance(arg, type) and isinstance(data, dict):
                return from_dict(arg, data)
        return data
    if dataclasses.is_dataclass(cls) and isinstance(cls, type) and isinstance(data, dict):
        hints = typing.get_type_hints(cls)
        kwargs: dict[str, object] = {}
        known = {f.name for f in dataclasses.fields(cls)}
        for key, value in data.items():
            if key in known:
                kwargs[key] = from_dict(hints.get(key, object), value)
        missing = known - set(kwargs)
        if missing:
            # Frozen dataclasses with defaults: let the class fill them in.
            for f in dataclasses.fields(cls):
                if f.name in missing and not (
                    f.default is not dataclasses.MISSING
                    or f.default_factory is not dataclasses.MISSING
                ):
                    raise ValueError(f"{cls.__name__}: missing field {f.name!r}")
        return cls(**kwargs)  # type: ignore[call-arg]
    return data


def options_hash(options: ScanOptions) -> str:
    """Stable digest of scan options (cache key component)."""
    import hashlib

    payload = json.dumps(to_dict(options), sort_keys=True, ensure_ascii=False)
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def scan_result_from_json(text: str) -> ScanResult:
    return from_dict(ScanResult, json.loads(text))  # type: ignore[return-value]


__all__ = [
    "__version__",
    "from_dict",
    "options_hash",
    "render",
    "scan_result_from_json",
    "to_dict",
]
