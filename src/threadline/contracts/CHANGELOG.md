# threadline.contracts changelog

Core Data Contracts section 11: every pull request that edits a contract updates this file.
Stored contracts change additively only; enum values are only ever added.

## Unreleased

### Added (P1-04)
- `ErrorCode.EMAIL_TAKEN` (HTTP 409) for `POST /auth/signup` with an email already in use;
  the section 12 catalogue listed the 409 without a code.

### Added (P1-01)
- Every domain contract of Core Data Contracts v1.0 sections 1-9, in the section 1 layout,
  including the Execution Specification section 12 additions (`RunRecord.heartbeat_at`,
  `cancel_requested_at`, `scheduled_for`; error codes `worker_lost`, `schedule_missed`,
  `cancelled_by_user`, `upload_too_large`; task types `export`, `purge`).
- `IntegrationConfig` at `schema_version` 2.
- `ErrorCode` (the section 10 catalogue) and `QuarantineReason` (the section 8 catalogue).
