"""Every contract survives model -> JSON -> model unchanged (P1-01 done-when)."""

from __future__ import annotations

import importlib
import inspect
import json
import pkgutil
from collections.abc import Callable
from datetime import datetime

import pytest
from pydantic import TypeAdapter

import threadline.contracts as package
from tests.contracts import factories as f
from threadline import contracts as c
from threadline.core.ids import new_id


def _all_contract_classes() -> set[type[c.Contract]]:
    found: set[type[c.Contract]] = set()
    for module_info in pkgutil.iter_modules(package.__path__):
        module = importlib.import_module(f"{package.__name__}.{module_info.name}")
        for _, obj in inspect.getmembers(module, inspect.isclass):
            if issubclass(obj, c.Contract) and obj is not c.Contract:
                found.add(obj)
    return found


def test_every_contract_has_a_factory() -> None:
    missing = sorted(cls.__name__ for cls in _all_contract_classes() - f.FACTORIES.keys())
    assert missing == [], f"add a factory (and so a round-trip test) for: {missing}"


@pytest.mark.parametrize(
    "factory", list(f.FACTORIES.values()), ids=[cls.__name__ for cls in f.FACTORIES]
)
def test_round_trip_through_json(factory: Callable[..., c.Contract]) -> None:
    original = factory()
    restored = type(original).model_validate_json(original.model_dump_json())
    assert restored == original


@pytest.mark.parametrize(
    "factory", list(f.FACTORIES.values()), ids=[cls.__name__ for cls in f.FACTORIES]
)
def test_json_uses_snake_case_names_and_z_timestamps(factory: Callable[..., c.Contract]) -> None:
    document = json.loads(factory().model_dump_json())

    def walk(value: object) -> None:
        if isinstance(value, dict):
            for key, item in value.items():
                assert key == key.lower(), f"not snake_case: {key}"
                walk(item)
        elif isinstance(value, list):
            for item in value:
                walk(item)
        elif isinstance(value, str) and value[:4].isdigit() and "T" in value[:11]:
            try:
                datetime.fromisoformat(value)
            except ValueError:
                return  # not a timestamp
            assert value.endswith("Z"), f"timestamp without Z suffix: {value}"

    walk(document)


@pytest.mark.parametrize(
    "window",
    [f.file_snapshot_window(), f.watermark_window(), f.full_scan_window(), f.api_cursor_window()],
    ids=lambda w: w.kind,
)
def test_extraction_window_union_round_trips_by_kind(window: c.Contract) -> None:
    adapter: TypeAdapter[c.ExtractionWindow] = TypeAdapter(c.ExtractionWindow)
    assert adapter.validate_json(adapter.dump_json(window)) == window  # type: ignore[arg-type]  # union member


@pytest.mark.parametrize(
    "position",
    [f.file_position(), f.keyset_position(), f.cursor_position()],
    ids=lambda p: p.kind,
)
def test_position_union_round_trips_by_kind(position: c.Contract) -> None:
    adapter: TypeAdapter[c.Position] = TypeAdapter(c.Position)
    assert adapter.validate_json(adapter.dump_json(position)) == position  # type: ignore[arg-type]  # union member


def test_contracts_are_frozen() -> None:
    config = f.integration_config()
    with pytest.raises(ValueError, match="frozen"):
        config.version = 5  # type: ignore[misc]  # assigning to prove it is rejected


def test_extra_fields_are_forbidden() -> None:
    with pytest.raises(ValueError, match="Extra inputs are not permitted"):
        c.DestinationRef.model_validate({"connection_ref": new_id(), "password": "x"})


def test_collections_become_tuples() -> None:
    stream = c.SourceStream.model_validate_json(f.source_stream().model_dump_json())
    assert isinstance(stream.fields, tuple)
    assert isinstance(stream.primary_key, tuple)
