"""AI layer inputs and outputs (Core Data Contracts section 7).

The AI layer takes FieldMetadata and the transform registry in and returns these
contracts out. Every output is validated before anything else sees it.
"""

from __future__ import annotations

from enum import StrEnum
from typing import Literal, Self

from pydantic import Field, model_validator

from threadline.contracts.base import Contract
from threadline.contracts.common import Cardinality, ErrorCode, Id, Origin, Probability, Utc
from threadline.contracts.configuration import TransformStep, check_cardinality_shape
from threadline.contracts.profiling import DriftReport

HIGH_BAND = 0.85
MEDIUM_BAND = 0.6

Band = Literal["high", "medium", "low"]


def band_for(score: float) -> Band:
    """High is 0.85 or more, medium 0.6 to 0.85, low below 0.6 (Contracts section 7)."""
    if score >= HIGH_BAND:
        return "high"
    if score >= MEDIUM_BAND:
        return "medium"
    return "low"


class MatchContext(Contract):
    domain: Literal["retail"] = "retail"
    # column -> description, from the canonical model
    target_descriptions: dict[str, str] = Field(default_factory=dict)
    max_candidates: int = Field(5, ge=1)


class Evidence(Contract):
    name_similarity: Probability  # 0.0-1.0, from the baseline matcher
    type_compatible: bool
    pattern_match: bool | None  # format patterns agree
    reason: str = Field(max_length=240)  # one sentence


class MappingCandidate(Contract):
    recommendation_id: Id
    source_paths: tuple[str, ...]
    target_columns: tuple[str, ...]
    cardinality: Cardinality
    raw_score: float  # matcher's own score
    confidence: Probability | None  # calibrated; None when uncalibrated
    confidence_band: Band
    calibrated: bool
    evidence: Evidence
    suggested_transform: tuple[TransformStep, ...] = ()

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        check_cardinality_shape(self.cardinality, self.source_paths, self.target_columns)
        if self.calibrated != (self.confidence is not None):
            raise ValueError("calibrated must be True exactly when confidence is set")
        score = self.confidence if self.confidence is not None else self.raw_score
        if self.confidence_band != band_for(score):
            raise ValueError(f"confidence_band must be {band_for(score)!r} for score {score}")
        return self


class MappingProposal(Contract):
    proposal_id: Id
    matcher: Literal["baseline", "llm", "hybrid"]
    origin: Origin  # baseline if the LLM fell back
    candidates: tuple[MappingCandidate, ...]
    unmapped_sources: tuple[str, ...]
    unmapped_targets: tuple[str, ...]
    trace_id: Id | None  # None for the baseline matcher

    @model_validator(mode="after")
    def _matcher_and_origin(self) -> Self:
        if self.origin is Origin.USER:
            raise ValueError("a proposal comes from a matcher, never from the user")
        if self.matcher == "baseline" and (self.trace_id is not None or self.origin is Origin.AI):
            raise ValueError("the baseline matcher has origin baseline and no trace")
        if self.matcher != "baseline" and self.trace_id is None:
            raise ValueError("an LLM or hybrid proposal links to its AI trace")
        return self


class TransformRecommendation(Contract):
    recommendation_id: Id
    target_column: str
    steps: tuple[TransformStep, ...]  # each validated against the registry
    reason: str
    preview_ok: bool | None = None  # filled after the dry run


class FixKind(StrEnum):
    CORRECT_SOURCE_DATA = "correct_source_data"
    CHANGE_MAPPING = "change_mapping"
    CHANGE_TRANSFORM = "change_transform"
    RETRY = "retry"
    CHECK_UPSTREAM = "check_upstream"


class FailureInput(Contract):
    """What the AI receives to explain a run. Format patterns only, never values."""

    run_id: Id
    state: str  # a RunState value, as text (Contracts section 7)
    error_code: ErrorCode
    stage: str
    counts: dict[str, int]
    failing_patterns: tuple[str, ...]  # format patterns of failing values, never values
    drift: DriftReport | None


class FailureExplanation(Contract):
    """Advisory only: no code path turns a FixKind into an action."""

    run_id: Id
    summary: str = Field(max_length=600)
    likely_cause: str
    fixes: tuple[tuple[FixKind, str], ...] = Field(max_length=3)  # (kind, one-line description)
    trace_id: Id


class AITrace(Contract):
    """Stored for every LLM call. Prompt and output are stored only as hashes."""

    trace_id: Id
    workspace_id: Id
    task: Literal["mapping", "transform", "explain"]
    provider: Literal["hosted", "local"]
    model: str
    prompt_version: str  # e.g. "mapping_v3"
    input_hash: str  # SHA-256 of the serialised prompt input
    output_valid: bool
    retries: int = Field(ge=0, le=1)  # one retry, then fallback (Component section 8)
    fell_back: bool
    latency_ms: int = Field(ge=0)
    input_tokens: int | None
    output_tokens: int | None
    created_at: Utc
