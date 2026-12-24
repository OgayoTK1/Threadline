"""Every contract validator, with a passing and a failing case (P1-01 done-when)."""

from __future__ import annotations

import uuid
from datetime import UTC, datetime, timedelta, timezone
from typing import Any

import pytest
from pydantic import TypeAdapter, ValidationError

from tests.contracts import factories as f
from threadline import contracts as c
from threadline.core.ids import new_id

# ---------------------------------------------------------------- shared types


class TestIdAndTime:
    def test_uuid7_is_canonicalised(self) -> None:
        value = new_id()
        assert c.require_uuid7(f"  {value.upper()} ") == value

    @pytest.mark.parametrize("bad", ["nope", str(uuid.uuid4()), ""])
    def test_non_uuid7_is_rejected(self, bad: str) -> None:
        with pytest.raises(ValueError):  # noqa: PT011  # both messages are valid outcomes
            c.require_uuid7(bad)

    def test_id_fields_reject_uuid4(self) -> None:
        with pytest.raises(ValidationError, match="UUIDv7"):
            f.destination_ref(connection_ref=str(uuid.uuid4()))

    def test_aware_times_are_normalised_to_utc(self) -> None:
        nairobi = datetime(2027, 2, 10, 12, 14, tzinfo=timezone(timedelta(hours=3)))
        window = f.api_cursor_window(window_end=nairobi)
        assert window.window_end == f.T0
        assert window.window_end.tzinfo is UTC

    def test_naive_times_are_rejected(self) -> None:
        with pytest.raises(ValidationError, match="timezone-aware"):
            f.api_cursor_window(window_end=datetime(2027, 2, 10, 9, 14))

    @pytest.mark.parametrize("good", ["ab", "shop_a", "orders__line_items"])
    def test_slugs(self, good: str) -> None:
        assert f.source_ref(source_instance_id=good).source_instance_id == good

    @pytest.mark.parametrize("bad", ["a", "Shop", "1shop", "shop-a", "x" * 64])
    def test_bad_slugs(self, bad: str) -> None:
        with pytest.raises(ValidationError):
            f.source_ref(source_instance_id=bad)

    @pytest.mark.parametrize("bad", [-0.01, 1.01])
    def test_probability_bounds(self, bad: float) -> None:
        with pytest.raises(ValidationError):
            f.field_mapping(confidence=bad)

    def test_error_codes_come_from_the_catalogue(self) -> None:
        assert f.task_error(code="worker_lost").code is c.ErrorCode.WORKER_LOST
        with pytest.raises(ValidationError):
            f.task_error(code="made_up_code")


# ---------------------------------------------------------------- source


class TestSourceSchema:
    def test_valid_schema_with_child_stream(self) -> None:
        assert len(f.source_schema().streams) == 2

    def test_field_paths_are_unique_within_a_stream(self) -> None:
        with pytest.raises(ValidationError, match="field paths repeat"):
            f.source_stream(fields=(f.source_field(), f.source_field()))

    def test_primary_key_columns_must_be_fields(self) -> None:
        with pytest.raises(ValidationError, match="primary_key columns are not fields"):
            f.source_stream(primary_key=("missing",))

    def test_stream_ids_are_unique(self) -> None:
        with pytest.raises(ValidationError, match="stream_id values repeat"):
            f.source_schema(streams=(f.source_stream(), f.source_stream()))

    def test_parent_stream_must_exist(self) -> None:
        with pytest.raises(ValidationError, match="parent_stream_id names no stream"):
            f.source_schema(streams=(f.line_items_stream(),))

    def test_latency_is_not_negative(self) -> None:
        with pytest.raises(ValidationError):
            f.connection_check(latency_ms=-1)


# ---------------------------------------------------------------- extraction


class TestCheckpoints:
    def test_keyset_needs_one_value_per_column(self) -> None:
        assert f.keyset_position().last_values
        with pytest.raises(ValidationError, match="one value per order_by column"):
            f.keyset_position(last_values=("only-one",))

    @pytest.mark.parametrize("field", ["attempt", "batch_no"])
    def test_counters_start_at_one(self, field: str) -> None:
        with pytest.raises(ValidationError):
            f.checkpoint(**{field: 0})

    def test_file_offset_is_not_negative(self) -> None:
        with pytest.raises(ValidationError):
            f.file_position(row_offset=-1)

    def test_unknown_window_kind_is_rejected(self) -> None:
        adapter: TypeAdapter[c.ExtractionWindow] = TypeAdapter(c.ExtractionWindow)
        with pytest.raises(ValidationError, match="does not match any of the expected tags"):
            adapter.validate_python({"kind": "snapshot", "window_id": f.WINDOW_ID})

    def test_full_scan_is_not_resumable(self) -> None:
        with pytest.raises(ValidationError):
            f.full_scan_window(resumable=True)

    @pytest.mark.parametrize(
        ("window", "position"),
        [
            (f.file_snapshot_window, f.file_position),
            (f.watermark_window, f.keyset_position),
            (f.api_cursor_window, f.cursor_position),
        ],
    )
    def test_position_matches_window(self, window: Any, position: Any) -> None:
        c.check_position_for_window(f.checkpoint(position=position()), window())

    def test_full_scan_takes_a_keyset_on_its_own_order(self) -> None:
        position = f.keyset_position(order_by=("id",), last_values=("42",))
        c.check_position_for_window(f.checkpoint(position=position), f.full_scan_window())

    def test_position_kind_must_match_window_kind(self) -> None:
        with pytest.raises(ValueError, match="needs a file position, not cursor"):
            c.check_position_for_window(f.checkpoint(), f.file_snapshot_window())

    def test_keyset_order_must_equal_window_order(self) -> None:
        position = f.keyset_position(order_by=("id", "updated_at"))
        with pytest.raises(ValueError, match="order_by must equal"):
            c.check_position_for_window(f.checkpoint(position=position), f.watermark_window())

    def test_checkpoint_must_belong_to_the_window(self) -> None:
        with pytest.raises(ValueError, match="different window"):
            c.check_position_for_window(f.checkpoint(), f.api_cursor_window(window_id=new_id()))


# ---------------------------------------------------------------- profiling


class TestFieldMetadata:
    def test_sensitive_field_with_only_name_and_type(self) -> None:
        assert f.sensitive_field_metadata().sensitive

    @pytest.mark.parametrize(
        "leak",
        [
            {"null_rate": 0.1},
            {"distinct_ratio": 0.5},
            {"length_range": (13, 13)},
            {"format_pattern": "+#{12}"},
        ],
    )
    def test_sensitive_field_carries_no_statistics(self, leak: dict[str, Any]) -> None:
        with pytest.raises(ValidationError, match="carries only its name and type"):
            f.sensitive_field_metadata(**leak)

    def test_sensitive_field_carries_no_samples(self) -> None:
        with pytest.raises(ValidationError, match="carries only its name and type"):
            f.sensitive_field_metadata(format_pattern=None, synthetic_samples=("+254700000000",))

    def test_at_most_five_samples(self) -> None:
        assert len(f.field_metadata(synthetic_samples=("a",) * 5).synthetic_samples) == 5
        with pytest.raises(ValidationError):
            f.field_metadata(synthetic_samples=("a",) * 6)

    def test_samples_are_at_most_64_characters(self) -> None:
        f.field_metadata(synthetic_samples=("x" * 64,))
        with pytest.raises(ValidationError, match="at most 64 characters"):
            f.field_metadata(synthetic_samples=("x" * 65,))

    def test_samples_need_a_format_pattern(self) -> None:
        with pytest.raises(ValidationError, match="generated from format_pattern"):
            f.field_metadata(format_pattern=None)

    @pytest.mark.parametrize("bad", [(-1, 3), (5, 3)])
    def test_length_range_is_ordered(self, bad: tuple[int, int]) -> None:
        with pytest.raises(ValidationError, match="0 <= min <= max"):
            f.field_metadata(length_range=bad)

    @pytest.mark.parametrize("field", ["null_rate", "distinct_ratio"])
    def test_rates_are_probabilities(self, field: str) -> None:
        with pytest.raises(ValidationError):
            f.field_metadata(**{field: 1.5})

    def test_description_is_at_most_500_characters(self) -> None:
        f.field_metadata(description="d" * 500)
        with pytest.raises(ValidationError):
            f.field_metadata(description="d" * 501)

    def test_no_real_value_fields_exist(self) -> None:
        with pytest.raises(ValidationError, match="Extra inputs"):
            f.field_metadata(min_value="+254700000001")


class TestDriftReport:
    def test_non_breaking_drift_does_not_block(self) -> None:
        item = f.drift_item(change=c.DriftChange.ADDED, before=None, after="string", breaking=False)
        assert not f.drift_report(items=(item,), blocks_run=False).blocks_run

    @pytest.mark.parametrize("breaking", [True, False])
    def test_blocks_run_follows_breaking_items(self, breaking: bool) -> None:
        with pytest.raises(ValidationError, match="blocks_run must be True exactly"):
            f.drift_report(items=(f.drift_item(breaking=breaking),), blocks_run=not breaking)


# ---------------------------------------------------------------- configuration


class TestMappingShape:
    @pytest.mark.parametrize(
        ("cardinality", "sources", "targets"),
        [
            ("1:1", ("a",), ("x",)),
            ("n:1", ("a", "b"), ("x",)),
            ("1:n", ("a",), ("x", "y", "z")),
        ],
    )
    def test_shapes_that_match(self, cardinality: str, sources: Any, targets: Any) -> None:
        f.field_mapping(cardinality=cardinality, source_paths=sources, target_columns=targets)

    @pytest.mark.parametrize(
        ("cardinality", "sources", "targets"),
        [
            ("1:1", ("a", "b"), ("x",)),
            ("1:1", ("a",), ("x", "y")),
            ("n:1", ("a",), ("x",)),
            ("n:1", ("a", "b"), ("x", "y")),
            ("1:n", ("a",), ("x",)),
            ("1:n", ("a", "b"), ("x", "y")),
        ],
    )
    def test_shapes_that_do_not(self, cardinality: str, sources: Any, targets: Any) -> None:
        with pytest.raises(ValidationError, match="does not match"):
            f.field_mapping(cardinality=cardinality, source_paths=sources, target_columns=targets)

    def test_transform_versions_start_at_one(self) -> None:
        with pytest.raises(ValidationError):
            f.transform_step(version=0)


class TestColumnsAndKeys:
    def test_decimal_with_precision_and_scale(self) -> None:
        f.target_column(field_type=c.FieldType.DECIMAL, precision=18, scale=4)

    def test_max_length_is_for_strings(self) -> None:
        f.target_column(max_length=3)
        with pytest.raises(ValidationError, match="max_length applies to string"):
            f.target_column(field_type=c.FieldType.INTEGER, max_length=3)

    def test_precision_is_for_decimals(self) -> None:
        with pytest.raises(ValidationError, match="decimal columns only"):
            f.target_column(precision=18)

    def test_scale_cannot_exceed_precision(self) -> None:
        with pytest.raises(ValidationError, match="scale cannot exceed precision"):
            f.target_column(field_type=c.FieldType.DECIMAL, precision=4, scale=5)

    def test_foreign_key_widths_match(self) -> None:
        with pytest.raises(ValidationError, match="as many columns"):
            f.foreign_key(references_columns=("order_id",))


class TestSchedule:
    @pytest.mark.parametrize(
        "cron",
        [
            "0 2 * * *",
            "*/15 * * * *",
            "0 9-17 * * mon-fri",
            "30 6 1,15 * *",
            "0 0 1 jan *",
            "0 0 * * 7",
        ],
    )
    def test_valid_cron(self, cron: str) -> None:
        assert f.schedule(cron=cron).cron == cron

    @pytest.mark.parametrize(
        "cron",
        [
            "",
            "0 2 * *",
            "0 2 * * * *",
            "60 * * * *",
            "0 24 * * *",
            "0 0 0 * *",
            "0 0 * 13 *",
            "0 0 * * 8",
            "*/0 * * * *",
            "5-1 * * * *",
            "0 0 * * funday",
            "@daily",
        ],
    )
    def test_invalid_cron(self, cron: str) -> None:
        with pytest.raises(ValidationError, match="cron"):
            f.schedule(cron=cron)

    def test_timezone_must_be_iana(self) -> None:
        assert f.schedule(timezone="UTC").timezone == "UTC"
        with pytest.raises(ValidationError, match="IANA name"):
            f.schedule(timezone="Mars/Olympus")

    @pytest.mark.parametrize("days", [0, 366])
    def test_retention_bounds(self, days: int) -> None:
        with pytest.raises(ValidationError):
            f.quarantine_policy(retention_days=days)

    @pytest.mark.parametrize("size", [99, 50_001])
    def test_batch_size_bounds(self, size: int) -> None:
        with pytest.raises(ValidationError):
            f.integration_config(batch_size=size)


class TestIntegrationConfigRules:
    def test_the_example_config_is_valid(self) -> None:
        config = f.integration_config()
        assert [s.stream_id for s in config.streams] == ["orders", "order_items"]

    def test_stream_ids_are_unique(self) -> None:
        dup = f.order_items_stream(stream_id="orders")
        with pytest.raises(ValidationError, match="stream_id values repeat"):
            f.integration_config(streams=(f.orders_stream(), dup))

    def test_each_table_has_one_writer(self) -> None:
        dup = f.order_items_stream(destination_table="orders", foreign_keys=())
        with pytest.raises(ValidationError, match="written by more than one stream"):
            f.integration_config(streams=(f.orders_stream(), dup))

    def test_upsert_key_starts_with_source_instance_id(self) -> None:
        stream = f.orders_stream(upsert_key=("order_id",))
        with pytest.raises(ValidationError, match="must start with source_instance_id"):
            f.integration_config(streams=(stream,))

    def test_upsert_key_columns_must_exist(self) -> None:
        stream = f.orders_stream(upsert_key=("source_instance_id", "order_number"))
        with pytest.raises(ValidationError, match="not columns or inherited"):
            f.integration_config(streams=(stream,))

    @pytest.mark.parametrize("name", sorted(c.RESERVED_COLUMNS))
    def test_reserved_names_are_not_columns(self, name: str) -> None:
        stream = f.orders_stream(columns=(*f.orders_stream().columns, f.target_column(name=name)))
        with pytest.raises(ValidationError, match="system columns cannot be"):
            f.integration_config(streams=(stream,))

    def test_reserved_names_are_not_mapping_targets(self) -> None:
        mapping = f.field_mapping(source_paths=("x",), target_columns=("source_system",))
        stream = f.orders_stream(mappings=(*f.orders_stream().mappings, mapping))
        with pytest.raises(ValidationError, match="system columns cannot be"):
            f.integration_config(streams=(stream,))

    def test_one_mapping_per_target_column(self) -> None:
        extra = f.field_mapping(source_paths=("name",), target_columns=("order_id",))
        stream = f.orders_stream(mappings=(*f.orders_stream().mappings, extra))
        with pytest.raises(ValidationError, match="written by two mappings"):
            f.integration_config(streams=(stream,))

    def test_mapping_targets_are_columns(self) -> None:
        extra = f.field_mapping(source_paths=("name",), target_columns=("order_number",))
        stream = f.orders_stream(mappings=(*f.orders_stream().mappings, extra))
        with pytest.raises(ValidationError, match="mapping targets are not columns"):
            f.integration_config(streams=(stream,))

    def test_column_names_are_unique(self) -> None:
        stream = f.orders_stream(columns=(*f.orders_stream().columns, f.target_column()))
        with pytest.raises(ValidationError, match="columns repeat"):
            f.integration_config(streams=(stream,))

    def test_required_columns_are_mapped(self) -> None:
        stream = f.orders_stream(required=("order_id", "status"))
        with pytest.raises(ValidationError, match="required columns are not mapped"):
            f.integration_config(streams=(stream,))

    def test_system_columns_may_be_required(self) -> None:
        stream = f.orders_stream(required=("order_id", "source_instance_id"))
        f.integration_config(streams=(stream,))

    def test_children_come_after_their_parent(self) -> None:
        with pytest.raises(ValidationError, match="is not an earlier stream"):
            f.integration_config(streams=(f.order_items_stream(), f.orders_stream()))

    def test_inherited_columns_are_part_of_the_key(self) -> None:
        stream = f.order_items_stream(upsert_key=("source_instance_id", "line_item_id"))
        with pytest.raises(ValidationError, match="inherited columns must be in upsert_key"):
            f.integration_config(streams=(f.orders_stream(), stream))

    def test_foreign_keys_reference_an_earlier_table(self) -> None:
        stream = f.order_items_stream(foreign_keys=(f.foreign_key(references_table="customers"),))
        with pytest.raises(ValidationError, match="which no earlier stream produces"):
            f.integration_config(streams=(f.orders_stream(), stream))


class TestAgainstSourceSchema:
    def test_paths_found_in_the_schema(self) -> None:
        c.check_against_source_schema(f.integration_config(), f.source_schema())

    def test_missing_source_path(self) -> None:
        extra = f.field_mapping(source_paths=("total_price",), target_columns=("order_id",))
        stream = f.orders_stream(mappings=(extra, *f.orders_stream().mappings[1:]))
        config = f.integration_config(streams=(stream,))
        with pytest.raises(ValueError, match=r"source paths not in schema: \['total_price'\]"):
            c.check_against_source_schema(config, f.source_schema())

    def test_stream_missing_from_the_schema(self) -> None:
        with pytest.raises(ValueError, match="is not in the schema"):
            c.check_against_source_schema(
                f.integration_config(), f.source_schema(streams=(f.source_stream(),))
            )

    def test_schema_of_another_source(self) -> None:
        with pytest.raises(ValueError, match="different source_instance_id"):
            c.check_against_source_schema(
                f.integration_config(), f.source_schema(source_instance_id="shop_b")
            )


# ---------------------------------------------------------------- transformation


class TestTransformSpec:
    @pytest.mark.parametrize(("field", "bad"), [("arity_in", (0, 1)), ("arity_out", (3, 2))])
    def test_arity_is_ordered_and_positive(self, field: str, bad: tuple[int, int]) -> None:
        with pytest.raises(ValidationError, match="1 <= min <= max"):
            f.transform_spec(**{field: bad})

    def test_version_starts_at_one(self) -> None:
        with pytest.raises(ValidationError, match="version starts at 1"):
            f.transform_spec(version=0)


# ---------------------------------------------------------------- AI


class TestBandsAndCandidates:
    @pytest.mark.parametrize(
        ("score", "band"), [(0.85, "high"), (0.8499, "medium"), (0.6, "medium"), (0.5999, "low")]
    )
    def test_band_cut_offs(self, score: float, band: str) -> None:
        assert c.band_for(score) == band

    def test_uncalibrated_band_uses_the_raw_score(self) -> None:
        candidate = f.mapping_candidate(
            confidence=None, calibrated=False, raw_score=0.7, confidence_band="medium"
        )
        assert candidate.confidence_band == "medium"

    def test_band_must_match_the_score(self) -> None:
        with pytest.raises(ValidationError, match="confidence_band must be 'high'"):
            f.mapping_candidate(confidence_band="low")

    @pytest.mark.parametrize(
        "change", [{"calibrated": False}, {"confidence": None, "confidence_band": "high"}]
    )
    def test_calibrated_flag_follows_confidence(self, change: dict[str, Any]) -> None:
        with pytest.raises(ValidationError, match="calibrated must be True exactly"):
            f.mapping_candidate(**change)

    def test_candidate_shape(self) -> None:
        with pytest.raises(ValidationError, match="does not match"):
            f.mapping_candidate(cardinality="1:1")

    def test_reason_is_at_most_240_characters(self) -> None:
        f.evidence(reason="r" * 240)
        with pytest.raises(ValidationError):
            f.evidence(reason="r" * 241)


class TestProposals:
    def test_baseline_proposal_has_no_trace(self) -> None:
        f.mapping_proposal(matcher="baseline", origin="baseline", trace_id=None)
        with pytest.raises(ValidationError, match="no trace"):
            f.mapping_proposal(matcher="baseline", origin="baseline")

    def test_baseline_proposal_is_not_ai(self) -> None:
        with pytest.raises(ValidationError, match="origin baseline"):
            f.mapping_proposal(matcher="baseline", origin="ai", trace_id=None)

    def test_llm_fallback_keeps_its_trace(self) -> None:
        f.mapping_proposal(matcher="llm", origin="baseline")
        with pytest.raises(ValidationError, match="links to its AI trace"):
            f.mapping_proposal(matcher="llm", trace_id=None)

    def test_proposals_never_come_from_the_user(self) -> None:
        with pytest.raises(ValidationError, match="never from the user"):
            f.mapping_proposal(origin="user")

    def test_explanation_limits(self) -> None:
        f.failure_explanation(summary="s" * 600)
        with pytest.raises(ValidationError):
            f.failure_explanation(summary="s" * 601)
        fix = (c.FixKind.RETRY, "Retry the run.")
        f.failure_explanation(fixes=(fix,) * 3)
        with pytest.raises(ValidationError):
            f.failure_explanation(fixes=(fix,) * 4)

    def test_trace_retries_at_most_once(self) -> None:
        f.ai_trace(retries=1)
        with pytest.raises(ValidationError):
            f.ai_trace(retries=2)


# ---------------------------------------------------------------- execution and tasks


class TestRunRecord:
    @pytest.mark.parametrize("state", ["blocked", "failed", "skipped"])
    def test_stopped_runs_need_a_reason(self, state: str) -> None:
        with pytest.raises(ValidationError, match="needs a state_reason"):
            f.run_record(state=state, state_reason=None)

    def test_running_run_needs_no_reason(self) -> None:
        f.run_record(state="running", state_reason=None)

    def test_scheduled_for_only_on_scheduled_runs(self) -> None:
        f.run_record(trigger="manual", scheduled_for=None)
        with pytest.raises(ValidationError, match="only on schedule-triggered runs"):
            f.run_record(trigger="manual")

    def test_attempts_start_at_one(self) -> None:
        with pytest.raises(ValidationError):
            f.run_record(attempt=0)


class TestQuarantineRecord:
    def test_key_only_stores_no_payload(self) -> None:
        f.quarantine_record(payload_mode="key_only", payload=None, redacted_fields=())
        with pytest.raises(ValidationError, match="payload is None exactly when"):
            f.quarantine_record(payload_mode="key_only", redacted_fields=())

    def test_other_modes_store_a_payload(self) -> None:
        with pytest.raises(ValidationError, match="payload is None exactly when"):
            f.quarantine_record(payload=None)

    def test_redacted_fields_only_in_redacted_mode(self) -> None:
        f.quarantine_record(payload_mode="full", redacted_fields=())
        with pytest.raises(ValidationError, match="only in redacted mode"):
            f.quarantine_record(payload_mode="full")

    def test_expiry_follows_creation(self) -> None:
        with pytest.raises(ValidationError, match="expires_at must be after"):
            f.quarantine_record(expires_at=f.T0)

    def test_reason_codes_come_from_the_catalogue(self) -> None:
        with pytest.raises(ValidationError):
            f.quarantine_record(reason_code="looked_wrong")


class TestSummaries:
    def test_empty_parents_are_a_subset_of_complete_ones(self) -> None:
        f.child_collection_summary(parents_complete=3, parents_complete_empty=3)
        with pytest.raises(ValidationError, match="subset of parents_complete"):
            f.child_collection_summary(parents_complete=2, parents_complete_empty=3)

    def test_stage_metric_counts_are_not_negative(self) -> None:
        with pytest.raises(ValidationError):
            f.stage_metric(wall_ms=-1)


class TestAsyncTask:
    def test_failed_task_carries_its_error(self) -> None:
        f.async_task(status="failed", error=f.task_error(), progress=0.4, result_ref=None)
        with pytest.raises(ValidationError, match="error is set exactly when"):
            f.async_task(status="failed", progress=0.4, result_ref=None)

    def test_successful_task_has_no_error(self) -> None:
        with pytest.raises(ValidationError, match="error is set exactly when"):
            f.async_task(error=f.task_error())

    def test_result_ref_only_on_success(self) -> None:
        with pytest.raises(ValidationError, match="only on success"):
            f.async_task(status="running", progress=0.5)

    def test_result_ref_is_relative_to_the_api(self) -> None:
        with pytest.raises(ValidationError, match="starting with '/'"):
            f.async_task(result_ref="profiles/1")

    def test_progress_reaches_one_only_on_success(self) -> None:
        f.async_task(status="running", progress=0.99, result_ref=None)
        with pytest.raises(ValidationError, match=r"reaches 1\.0 only"):
            f.async_task(status="running", progress=1.0, result_ref=None)
