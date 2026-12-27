# Canonical grievance queue usability

The local canonical grievance workspace now has four role-specific metrics derived only from its currently loaded, authorized page (maximum 25 records). Search matches loaded titles only; status and priority filters, deadline/priority sorting, and previous/next navigation do not query or imply an institution-wide aggregate. The UI explicitly labels these limits. Auditors continue to use the redacted case-reference audit path and receive no queue cards or narrative data.

The server still decides scope, role, allowed transitions and current revision. Pagination uses only the verified response cursor with a local history stack, resets on refresh or confirmed mutation, and clears on error. No search terms, case rows or role data are persisted. No API route, database schema, or access policy changed.

Local verification: 56 frontend tests, lint, both preview builds and the actual seven-account canonical grievance browser workflow passed (91 viewport states at 320, 390, 600, 768, 1024, 1280 and 1920 px). The real browser test covers search/no-result/reset, disabled boundary pagination, unchanged case count, case lifecycle, tenant isolation and redacted audit. Three new unit tests cover filter scope, immutable sorting, auditor denial and cursor navigation. These are synthetic local verification results, not hosted or production acceptance.
