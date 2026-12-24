"""One valid example of every contract, modelled on the examples in the design documents.

Each factory takes keyword overrides, so validator tests can change one field at a time.
"""

from __future__ import annotations

from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

from threadline import contracts as c
from threadline.core.ids import new_id

T0 = datetime(2027, 2, 10, 9, 14, tzinfo=UTC)
RUN_ID = new_id()
WORKSPACE_ID = new_id()
WINDOW_ID = new_id()


def _with(defaults: dict[str, Any], overrides: dict[str, Any]) -> dict[str, Any]:
    return {**defaults, **overrides}


# ---------------------------------------------------------------- source


def source_field(**o: Any) -> c.SourceField:
    return c.SourceField(
        **_with(
            {
                "path": "id",
                "native_type": "ID",
                "field_type": c.FieldType.STRING,
                "nullable": False,
            },
            o,
        )
    )


def source_stream(**o: Any) -> c.SourceStream:
    return c.SourceStream(
        **_with(
            {
                "stream_id": "orders",
                "source_path": "$.orders[*]",
                "fields": (
                    source_field(),
                    source_field(path="customer.first_name", native_type="String", nullable=True),
                    source_field(path="customer.last_name", native_type="String", nullable=True),
                    source_field(
                        path="created_at", native_type="DateTime", field_type=c.FieldType.TIMESTAMP
                    ),
                ),
                "primary_key": ("id",),
                "supports_watermark": True,
            },
            o,
        )
    )


def line_items_stream(**o: Any) -> c.SourceStream:
    return c.SourceStream(
        **_with(
            {
                "stream_id": "orders__line_items",
                "source_path": "$.orders[*].line_items[*]",
                "fields": (
                    source_field(),
                    source_field(path="sku", native_type="String", nullable=True),
                    source_field(
                        path="quantity", native_type="Int", field_type=c.FieldType.INTEGER
                    ),
                ),
                "primary_key": ("id",),
                "parent_stream_id": "orders",
                "supports_watermark": False,
            },
            o,
        )
    )


def source_schema(**o: Any) -> c.SourceSchema:
    return c.SourceSchema(
        **_with(
            {
                "source_instance_id": "shop_a",
                "source_kind": c.SourceKind.SHOPIFY,
                "streams": (source_stream(), line_items_stream()),
                "schema_hash": "ab" * 32,
                "discovered_at": T0,
            },
            o,
        )
    )


def connection_check(**o: Any) -> c.ConnectionCheck:
    return c.ConnectionCheck(
        **_with({"ok": False, "latency_ms": 120, "error_code": c.ErrorCode.SOURCE_AUTH_FAILED}, o)
    )


# ---------------------------------------------------------------- extraction


def file_snapshot_window(**o: Any) -> c.FileSnapshotWindow:
    return c.FileSnapshotWindow(
        **_with(
            {
                "window_id": WINDOW_ID,
                "window_end": T0,
                "file_uri": f"/data/runs/{WORKSPACE_ID}/{RUN_ID}/source.csv",
                "file_sha256": "cd" * 32,
            },
            o,
        )
    )


def watermark_window(**o: Any) -> c.WatermarkWindow:
    return c.WatermarkWindow(
        **_with(
            {
                "window_id": WINDOW_ID,
                "window_end": T0,
                "watermark_column": "updated_at",
                "order_by": ("updated_at", "id"),
            },
            o,
        )
    )


def full_scan_window(**o: Any) -> c.FullScanWindow:
    return c.FullScanWindow(
        **_with({"window_id": WINDOW_ID, "window_end": T0, "order_by": ("id",)}, o)
    )


def api_cursor_window(**o: Any) -> c.ApiCursorWindow:
    return c.ApiCursorWindow(
        **_with(
            {
                "window_id": WINDOW_ID,
                "window_end": T0,
                "api_version": "2026-10",
                "query_name": "orders",
            },
            o,
        )
    )


def file_position(**o: Any) -> c.FilePosition:
    return c.FilePosition(**_with({"row_offset": 5000}, o))


def keyset_position(**o: Any) -> c.KeysetPosition:
    return c.KeysetPosition(
        **_with(
            {"order_by": ("updated_at", "id"), "last_values": ("2027-02-10T09:00:00Z", "42")}, o
        )
    )


def cursor_position(**o: Any) -> c.CursorPosition:
    return c.CursorPosition(
        **_with({"cursor": "eyJsYXN0X2lkIjo0Mn0=", "last_updated_at": T0, "obtained_at": T0}, o)
    )


def checkpoint(**o: Any) -> c.Checkpoint:
    return c.Checkpoint(
        **_with(
            {
                "run_id": RUN_ID,
                "attempt": 1,
                "stream_id": "orders",
                "batch_no": 1,
                "window_id": WINDOW_ID,
                "position": cursor_position(),
            },
            o,
        )
    )


# ---------------------------------------------------------------- profiling


def column_profile(**o: Any) -> c.ColumnProfile:
    return c.ColumnProfile(
        **_with(
            {
                "stream_id": "orders",
                "path": "customer.phone",
                "field_type": c.FieldType.STRING,
                "row_count": 2000,
                "null_count": 40,
                "distinct_count": 1900,
                "min_length": 13,
                "max_length": 13,
                "min_value": "+254700000001",
                "max_value": "+254799999999",
                "format_pattern": "+#{12}",
                "pii_kind": c.PiiKind.PHONE,
                "candidate_key": False,
            },
            o,
        )
    )


def source_profile(**o: Any) -> c.SourceProfile:
    return c.SourceProfile(
        **_with(
            {
                "profile_id": new_id(),
                "source_instance_id": "shop_a",
                "schema_hash": "ab" * 32,
                "columns": (column_profile(),),
                "sampled_rows": 2000,
                "profiled_at": T0,
            },
            o,
        )
    )


def field_metadata(**o: Any) -> c.FieldMetadata:
    return c.FieldMetadata(
        **_with(
            {
                "stream_id": "orders",
                "path": "created_at",
                "field_type": c.FieldType.TIMESTAMP,
                "description": "When the order was placed",
                "sensitive": False,
                "null_rate": 0.0,
                "distinct_ratio": 0.98,
                "length_range": (20, 20),
                "format_pattern": "YYYY-MM-DDTHH:MM:SSZ",
                "synthetic_samples": ("2021-03-04T10:11:12Z", "2023-07-01T00:00:00Z"),
            },
            o,
        )
    )


def sensitive_field_metadata(**o: Any) -> c.FieldMetadata:
    return c.FieldMetadata(
        **_with(
            {
                "stream_id": "orders",
                "path": "customer.phone",
                "field_type": c.FieldType.STRING,
                "description": None,
                "sensitive": True,
                "null_rate": None,
                "distinct_ratio": None,
                "length_range": None,
                "format_pattern": None,
            },
            o,
        )
    )


def drift_item(**o: Any) -> c.DriftItem:
    return c.DriftItem(
        **_with(
            {
                "stream_id": "orders",
                "path": "total_price",
                "change": c.DriftChange.REMOVED,
                "before": "decimal",
                "after": None,
                "breaking": True,
            },
            o,
        )
    )


def drift_report(**o: Any) -> c.DriftReport:
    return c.DriftReport(
        **_with(
            {
                "source_instance_id": "shop_a",
                "expected_hash": "ab" * 32,
                "actual_hash": "ef" * 32,
                "items": (drift_item(),),
                "blocks_run": True,
            },
            o,
        )
    )


# ---------------------------------------------------------------- configuration


def transform_step(**o: Any) -> c.TransformStep:
    return c.TransformStep(**_with({"fn": "cast", "version": 1, "params": {"to": "string"}}, o))


def field_mapping(**o: Any) -> c.FieldMapping:
    return c.FieldMapping(
        **_with(
            {
                "source_paths": ("id",),
                "target_columns": ("order_id",),
                "cardinality": c.Cardinality.ONE_TO_ONE,
                "transform": (transform_step(),),
                "origin": c.Origin.AI,
                "confidence": 0.97,
                "recommendation_id": new_id(),
            },
            o,
        )
    )


def target_column(**o: Any) -> c.TargetColumn:
    return c.TargetColumn(
        **_with({"name": "order_id", "field_type": c.FieldType.STRING, "nullable": False}, o)
    )


def parent_link(**o: Any) -> c.ParentLink:
    return c.ParentLink(**_with({"stream_id": "orders", "inherit": (("order_id", "order_id"),)}, o))


def foreign_key(**o: Any) -> c.ForeignKey:
    return c.ForeignKey(
        **_with(
            {
                "columns": ("source_instance_id", "order_id"),
                "references_table": "orders",
                "references_columns": ("source_instance_id", "order_id"),
            },
            o,
        )
    )


def orders_stream(**o: Any) -> c.StreamConfig:
    return c.StreamConfig(
        **_with(
            {
                "stream_id": "orders",
                "source_path": "$.orders[*]",
                "destination_table": "orders",
                "columns": (
                    target_column(),
                    target_column(name="customer_full_name", nullable=True),
                    target_column(name="order_date", field_type=c.FieldType.TIMESTAMP),
                ),
                "upsert_key": ("source_instance_id", "order_id"),
                "required": ("order_id", "order_date"),
                "mappings": (
                    field_mapping(),
                    field_mapping(
                        source_paths=("customer.first_name", "customer.last_name"),
                        target_columns=("customer_full_name",),
                        cardinality=c.Cardinality.MANY_TO_ONE,
                        transform=(transform_step(fn="concat", params={"sep": " "}),),
                        confidence=0.88,
                    ),
                    field_mapping(
                        source_paths=("created_at",),
                        target_columns=("order_date",),
                        transform=(transform_step(fn="parse_date", params={"format": "iso8601"}),),
                        origin=c.Origin.USER,
                        confidence=None,
                        recommendation_id=None,
                    ),
                ),
            },
            o,
        )
    )


def order_items_stream(**o: Any) -> c.StreamConfig:
    return c.StreamConfig(
        **_with(
            {
                "stream_id": "order_items",
                "source_path": "$.orders[*].line_items[*]",
                "destination_table": "order_items",
                "columns": (
                    target_column(name="line_item_id"),
                    target_column(name="sku", nullable=True),
                    target_column(name="quantity", field_type=c.FieldType.INTEGER),
                ),
                "upsert_key": ("source_instance_id", "order_id", "line_item_id"),
                "parent": parent_link(),
                "foreign_keys": (foreign_key(),),
                "required": ("line_item_id", "quantity"),
                "mappings": (
                    field_mapping(target_columns=("line_item_id",)),
                    field_mapping(source_paths=("sku",), target_columns=("sku",), transform=()),
                    field_mapping(
                        source_paths=("quantity",),
                        target_columns=("quantity",),
                        transform=(transform_step(params={"to": "integer"}),),
                    ),
                ),
            },
            o,
        )
    )


def quarantine_policy(**o: Any) -> c.QuarantinePolicy:
    return c.QuarantinePolicy(**o)


def validation_policy(**o: Any) -> c.ValidationPolicy:
    return c.ValidationPolicy(**o)


def schedule(**o: Any) -> c.Schedule:
    return c.Schedule(**_with({"cron": "0 2 * * *", "timezone": "Africa/Nairobi"}, o))


def source_ref(**o: Any) -> c.SourceRef:
    return c.SourceRef(
        **_with(
            {
                "connection_ref": new_id(),
                "source_instance_id": "shop_a",
                "source_system": "shopify",
            },
            o,
        )
    )


def destination_ref(**o: Any) -> c.DestinationRef:
    return c.DestinationRef(**_with({"connection_ref": new_id()}, o))


def integration_config(**o: Any) -> c.IntegrationConfig:
    return c.IntegrationConfig(
        **_with(
            {
                "schema_version": 2,
                "config_id": new_id(),
                "pipeline_id": new_id(),
                "version": 4,
                "source": source_ref(),
                "destination": destination_ref(),
                "streams": (orders_stream(), order_items_stream()),
                "schedule": schedule(),
            },
            o,
        )
    )


# ---------------------------------------------------------------- transformation and AI


def transform_spec(**o: Any) -> c.TransformSpec:
    return c.TransformSpec(
        **_with(
            {
                "name": "concat",
                "description": "Join several text columns with a separator.",
                "arity_in": (2, 16),
                "arity_out": (1, 1),
                "input_types": (c.FieldType.STRING,),
                "output_type": c.FieldType.STRING,
                "params_schema": {"type": "object", "properties": {"sep": {"type": "string"}}},
                "version": 1,
            },
            o,
        )
    )


def match_context(**o: Any) -> c.MatchContext:
    return c.MatchContext(**_with({"target_descriptions": {"order_id": "The order's ID"}}, o))


def evidence(**o: Any) -> c.Evidence:
    return c.Evidence(
        **_with(
            {
                "name_similarity": 0.91,
                "type_compatible": True,
                "pattern_match": None,
                "reason": "First and last name combine into the full name on the order.",
            },
            o,
        )
    )


def mapping_candidate(**o: Any) -> c.MappingCandidate:
    return c.MappingCandidate(
        **_with(
            {
                "recommendation_id": new_id(),
                "source_paths": ("customer.first_name", "customer.last_name"),
                "target_columns": ("customer_full_name",),
                "cardinality": c.Cardinality.MANY_TO_ONE,
                "raw_score": 0.86,
                "confidence": 0.88,
                "confidence_band": "high",
                "calibrated": True,
                "evidence": evidence(),
                "suggested_transform": (transform_step(fn="concat", params={"sep": " "}),),
            },
            o,
        )
    )


def mapping_proposal(**o: Any) -> c.MappingProposal:
    return c.MappingProposal(
        **_with(
            {
                "proposal_id": new_id(),
                "matcher": "hybrid",
                "origin": c.Origin.AI,
                "candidates": (mapping_candidate(),),
                "unmapped_sources": ("note_attributes",),
                "unmapped_targets": ("status",),
                "trace_id": new_id(),
            },
            o,
        )
    )


def transform_recommendation(**o: Any) -> c.TransformRecommendation:
    return c.TransformRecommendation(
        **_with(
            {
                "recommendation_id": new_id(),
                "target_column": "order_date",
                "steps": (transform_step(fn="parse_date", params={"format": "iso8601"}),),
                "reason": "Values are ISO 8601 timestamps.",
            },
            o,
        )
    )


def failure_input(**o: Any) -> c.FailureInput:
    return c.FailureInput(
        **_with(
            {
                "run_id": RUN_ID,
                "state": "blocked",
                "error_code": c.ErrorCode.SCHEMA_DRIFT,
                "stage": "pre_run",
                "counts": {"rows_read": 0},
                "failing_patterns": ("DD/MM/YYYY",),
                "drift": drift_report(),
            },
            o,
        )
    )


def failure_explanation(**o: Any) -> c.FailureExplanation:
    return c.FailureExplanation(
        **_with(
            {
                "run_id": RUN_ID,
                "summary": "The source no longer has the total_price column.",
                "likely_cause": "An upstream API change renamed the field.",
                "fixes": ((c.FixKind.CHANGE_MAPPING, "Map the renamed field in a new draft."),),
                "trace_id": new_id(),
            },
            o,
        )
    )


def ai_trace(**o: Any) -> c.AITrace:
    return c.AITrace(
        **_with(
            {
                "trace_id": new_id(),
                "workspace_id": WORKSPACE_ID,
                "task": "mapping",
                "provider": "hosted",
                "model": "model-name",
                "prompt_version": "mapping_v1",
                "input_hash": "12" * 32,
                "output_valid": True,
                "retries": 0,
                "fell_back": False,
                "latency_ms": 2100,
                "input_tokens": 3500,
                "output_tokens": 400,
                "created_at": T0,
            },
            o,
        )
    )


# ---------------------------------------------------------------- execution and tasks


def run_record(**o: Any) -> c.RunRecord:
    return c.RunRecord(
        **_with(
            {
                "run_id": RUN_ID,
                "workspace_id": WORKSPACE_ID,
                "pipeline_id": new_id(),
                "config_version_id": new_id(),
                "trigger": c.Trigger.SCHEDULE,
                "state": c.RunState.FAILED,
                "attempt": 1,
                "window": api_cursor_window(),
                "state_reason": c.ErrorCode.WORKER_LOST,
                "scheduled_for": T0,
                "heartbeat_at": T0,
                "created_at": T0,
                "started_at": T0,
                "finished_at": T0 + timedelta(minutes=5),
            },
            o,
        )
    )


def batch_checkpoint(**o: Any) -> c.BatchCheckpoint:
    return c.BatchCheckpoint(
        **_with(
            {
                "checkpoint": checkpoint(),
                "rows_read": 5000,
                "rows_written": 4990,
                "rows_quarantined": 10,
                "committed_at": T0,
            },
            o,
        )
    )


def stage_metric(**o: Any) -> c.StageMetric:
    return c.StageMetric(
        **_with(
            {
                "run_id": RUN_ID,
                "attempt": 1,
                "stream_id": "orders",
                "batch_no": 1,
                "stage": c.Stage.LOAD,
                "wall_ms": 840,
                "rows_in": 4990,
                "rows_out": 4990,
            },
            o,
        )
    )


def quarantine_record(**o: Any) -> c.QuarantineRecord:
    return c.QuarantineRecord(
        **_with(
            {
                "quarantine_id": new_id(),
                "run_id": RUN_ID,
                "attempt": 1,
                "stream_id": "orders",
                "batch_no": 1,
                "record_key": ("shop_a", "1001"),
                "reason_code": c.QuarantineReason.DATE_PARSE_FAILED,
                "additional_reasons": (c.QuarantineReason.REQUIRED_MISSING,),
                "rule": "fn:parse_date@1",
                "column": "order_date",
                "payload_mode": c.PayloadMode.REDACTED,
                "payload": {"order_id": "1001", "customer_phone": "[redacted]", "lines": [1, 2]},
                "redacted_fields": ("customer_phone",),
                "expires_at": T0 + timedelta(days=180),
                "created_at": T0,
            },
            o,
        )
    )


def child_collection_summary(**o: Any) -> c.ChildCollectionSummary:
    return c.ChildCollectionSummary(
        **_with(
            {
                "child_stream_id": "order_items",
                "parents_complete": 200,
                "parents_complete_empty": 3,
                "parents_incomplete": 1,
                "parents_unverifiable": 0,
                "stale_children": 2,
            },
            o,
        )
    )


def stream_summary(**o: Any) -> c.StreamSummary:
    return c.StreamSummary(
        **_with(
            {
                "stream_id": "orders",
                "batches": 1,
                "rows_read": 201,
                "rows_inserted": 190,
                "rows_updated": 1,
                "rows_quarantined": 10,
                "children": (child_collection_summary(),),
            },
            o,
        )
    )


def run_report(**o: Any) -> c.RunReport:
    return c.RunReport(
        **_with(
            {
                "run": run_record(),
                "streams": (stream_summary(),),
                "stage_totals_ms": {c.Stage.EXTRACT: 1200, c.Stage.LOAD: 840},
                "quarantine_by_reason": {c.QuarantineReason.DATE_PARSE_FAILED: 10},
                "drift": None,
                "explanation": failure_explanation(),
            },
            o,
        )
    )


def task_error(**o: Any) -> c.TaskError:
    return c.TaskError(
        **_with(
            {"code": c.ErrorCode.WORKER_LOST, "detail": "Worker stopped.", "retryable": True}, o
        )
    )


def async_task(**o: Any) -> c.AsyncTask:
    return c.AsyncTask(
        **_with(
            {
                "task_id": new_id(),
                "workspace_id": WORKSPACE_ID,
                "type": c.TaskType.PROFILE,
                "status": c.TaskStatus.SUCCEEDED,
                "resource_type": "connection",
                "resource_id": new_id(),
                "celery_task_id": "0f1e2d3c",
                "progress": 1.0,
                "result_ref": f"/profiles/{new_id()}",
                "created_at": T0,
                "started_at": T0,
                "finished_at": T0 + timedelta(seconds=40),
            },
            o,
        )
    )


# Every Pydantic contract and the factory that builds a valid example of it.
FACTORIES: dict[type[c.Contract], Callable[..., c.Contract]] = {
    c.SourceField: source_field,
    c.SourceStream: source_stream,
    c.SourceSchema: source_schema,
    c.ConnectionCheck: connection_check,
    c.FileSnapshotWindow: file_snapshot_window,
    c.WatermarkWindow: watermark_window,
    c.FullScanWindow: full_scan_window,
    c.ApiCursorWindow: api_cursor_window,
    c.FilePosition: file_position,
    c.KeysetPosition: keyset_position,
    c.CursorPosition: cursor_position,
    c.Checkpoint: checkpoint,
    c.ColumnProfile: column_profile,
    c.SourceProfile: source_profile,
    c.FieldMetadata: field_metadata,
    c.DriftItem: drift_item,
    c.DriftReport: drift_report,
    c.DestinationRef: destination_ref,
    c.SourceRef: source_ref,
    c.TransformStep: transform_step,
    c.FieldMapping: field_mapping,
    c.ParentLink: parent_link,
    c.ForeignKey: foreign_key,
    c.TargetColumn: target_column,
    c.StreamConfig: orders_stream,
    c.QuarantinePolicy: quarantine_policy,
    c.ValidationPolicy: validation_policy,
    c.Schedule: schedule,
    c.IntegrationConfig: integration_config,
    c.TransformSpec: transform_spec,
    c.MatchContext: match_context,
    c.Evidence: evidence,
    c.MappingCandidate: mapping_candidate,
    c.MappingProposal: mapping_proposal,
    c.TransformRecommendation: transform_recommendation,
    c.FailureInput: failure_input,
    c.FailureExplanation: failure_explanation,
    c.AITrace: ai_trace,
    c.RunRecord: run_record,
    c.BatchCheckpoint: batch_checkpoint,
    c.StageMetric: stage_metric,
    c.QuarantineRecord: quarantine_record,
    c.ChildCollectionSummary: child_collection_summary,
    c.StreamSummary: stream_summary,
    c.RunReport: run_report,
    c.TaskError: task_error,
    c.AsyncTask: async_task,
}
