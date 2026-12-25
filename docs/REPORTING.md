# Bounded, role-aware reporting pilot

`GET /api/v2/institutions/:institutionId/reports/summary?days=7|30|90`
returns counts for cases **filed** within the selected rolling UTC duration,
evaluated using their **current** state and current authorized scope at
request time. Default 30 days. It is not historical throughput, a resolution
rate, an SLA compliance rate, or all-time data. Register filters and
pagination are deliberately independent.

- Student: own verified cases only. Resolver: assigned cases only.
  Triage: intake only. Supervisor: all cases in their verified institution.
  Auditor: redacted current-state counts only. InstitutionAdmin: denied.
- Snapshot transaction revalidates active account and current membership or
  enrollment. Policy-derived identifiers are cast explicitly before aggregate
  (Mongoose does not cast aggregation pipelines). No client-selected identity,
  department, raw search, sort, projection or arbitrary date predicates.
- Maximum 5,000 matching cases, 2.5-second aggregate limit, fixed state labels.
  Larger reports fail with REPORT_TOO_LARGE instead of silently truncating.
  Compound scope/createdAt index definitions must be created by the isolated
  database operator. No unbounded export, drilldown, personal metrics, free
  text, case IDs, evidence, or external notification delivery.
- Non-auditor responses include counts of active overdue, escalated, or
  unknown deadline status; resolved/rejected cases are excluded from these
  active SLA signals. Auditor query never computes SLA values.
- The responsive report is optional, fetched only in the protected pilot;
  old report data clears when new scope, range, refresh or error occurs.
  Counts and labels remain available without relying on color. No public demo
  network calls or real production records are used.

Production gates: independently verify protected UI, resource/rate limits
across instances, index/migration plan, retention governance, and real
permission and privacy review. This bounded synchronous report is not a
replacement for a production analytics warehouse.
