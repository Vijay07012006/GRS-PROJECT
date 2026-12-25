# Institution administration

The isolated workflow pilot includes a tenant control plane. A verified InstitutionAdmin can create a campus and its departments, rename units, archive units and read membership metadata. Auditors can read redacted structure-change events without access to grievance contents or account email/password. No role self-grant, institution creation over HTTP, hard deletion, enrollment verification or real email is exposed. A separately verified owner can govern operational staff invitations through the separate [membership governance workflow](MEMBERSHIP_GOVERNANCE.md).

## Security model

- All operations use the existing session validation and transaction-scoped current account/membership checks. Institution identity is taken from the validated tenant context, never from arbitrary request fields.
- Every lookup and mutation includes the institution ID. Exact, bounded payloads reject mass assignment and operator injection. Permanent scoped codes are unique even after archiving.
- Departments require a verified active campus in the same institution. The parent document is fenced during child creation, so a concurrent archive conflicts rather than leaving an active department under an archived campus.
- Renames and archival are optimistic-revision mutations, with a change event appended within the same Mongo transaction. Events store actor reference internally; response DTOs omit actor identity and all arbitrary content. Archives are non-destructive. This is a transactional audit record, not a tamper-proof ledger against database administrators.
- No case, student personal data, email or password is returned from administration routes. The public demo remains disconnected from the API. Production activation remains blocked by the workflow feature gate.

## Endpoints

All under `/api/v2/institutions/:institutionId/administration` and only enabled in the isolated workflow pilot.

| Method | Route | Authorized actor |
|---|---|---|
| GET | `/units` | InstitutionAdmin |
| POST | `/units` | InstitutionAdmin |
| POST | `/units/:unitId/changes` | InstitutionAdmin |
| GET | `/memberships` | InstitutionAdmin |
| GET | `/events` | InstitutionAdmin, Auditor |

Collection lists support `limit` (1–50) and an opaque `before` object-ID cursor. Create accepts exactly `kind`, `code`, `name`, `parentCampusId` (null for campus). Changes accept `action`, `expectedRevision`, and `name` for rename only. Archived units cannot be renamed/reused. This directory remains read-only; membership changes are governed by dedicated endpoints and a distinct owner grant.

## Local setup and verification

The disposable integration and UI fixture create the new collections and indexes explicitly. An eventual release requires controlled migration to create collections and unique indexes before enabling the gated routes. Administration requests fail closed if required non-partial unique indexes are absent. No production environment variable or secret needs to be changed for this increment. The isolated test suite exercises tenant isolation, permission denial, concurrent revision, parent checks, unique code, redacted DTOs and browser cookie/origin requirements against the synthetic replica-set database.

Further work: verified account provisioning and last-owner recovery, MFA and password reset, then a separately validated migration and deployment. Never enable the isolated pilot on the current production service.
