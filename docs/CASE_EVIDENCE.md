# Private case evidence (isolated pilot)

This is a synthetic-data-only capability under the existing disabled-by-default
v2 workflow gate. No production MongoDB, external hosting/upload provider, or
email delivery is involved. Existing case visibility rules apply on every request.

- A verified student may attach a fictional UTF-8 text file to their own active
  case. The assigned resolver may attach one in assigned, in-progress, or
  awaiting-student states. Triage and supervisors can read within their current
  scope but cannot upload; auditors and institution administrators cannot read
  attachment metadata or content. Closed cases are read-only.
- Exact JSON payload: expectedRevision, filename, text. Maximum 16 KiB UTF-8
  per file, five immutable attachments per case. Safe ASCII .txt filenames;
  controls, malformed Unicode, binary data and URL schemes are rejected.
  No delete, overwrite, inline preview or public asset route.
- Create the CaseEvidence collection and unique institutionId/caseId/ordinal
  index in an isolated database before use. Missing unique index denies access.
  A transaction fences account/membership, case scope/state/revision,
  count/ordinal and event capacity, then appends the redacted event and evidence.
  Existing cases without evidenceCount use zero; mismatches fail closed.
- Download verifies stored byte length and SHA-256, then returns a private,
  non-cacheable attachment with plain text content type and nosniff. Lists
  explicitly omit content, uploader ID and hash; audit exposes event type only.
  Scope and account permissions are rechecked against current committed data on
  every new request (already-downloaded files cannot be recalled).
- Do not attach actual identity, incident or credential data in the pilot.
  Before any real deployment, require reviewed storage encryption/key
  management, institution-level quotas and distributed abuse limits,
  retention/deletion/legal policy, and independent access-control testing.
  Expanded document/image formats require isolated quarantine, malware
  scanning, file-type verification and safe storage delivery. No claim is made
  that accepting plain text prevents users from including sensitive information.
