"""Transformation function contracts (Core Data Contracts section 6)."""

from __future__ import annotations

from dataclasses import dataclass
from typing import TYPE_CHECKING, Protocol, Self

from pydantic import JsonValue, model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import FieldType

if TYPE_CHECKING:
    import pyarrow as pa


@dataclass(frozen=True)
class TransformResult:
    """In memory only; carries Arrow data. A function never raises on bad data: it marks
    the row in ``failed`` and the row is quarantined with ``reason_code``."""

    outputs: tuple[pa.Array, ...]  # one per target column
    failed: pa.BooleanArray  # True where the row could not be transformed
    reason_code: str  # quarantine reason used for failed rows


class TransformFn(Protocol):
    def __call__(self, inputs: tuple[pa.Array, ...], params: Contract) -> TransformResult: ...


class TransformSpec(Contract):
    """Registry entry, also served to the AI layer."""

    name: str
    description: str
    arity_in: tuple[int, int]  # (min, max) input columns
    arity_out: tuple[int, int]  # (min, max) output columns
    input_types: tuple[FieldType, ...]
    output_type: FieldType
    params_schema: dict[str, JsonValue]  # JSON Schema of the params model
    version: int

    @model_validator(mode="after")
    def _arity(self) -> Self:
        for label, (low, high) in (("arity_in", self.arity_in), ("arity_out", self.arity_out)):
            if not 1 <= low <= high:
                raise ValueError(f"{label} needs 1 <= min <= max")
        if self.version < 1:
            raise ValueError("version starts at 1")
        return self
