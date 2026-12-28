# Private canonical grievance HTTP API

This adapter is for the guarded canonical pilot runtime only. It creates no new network listener, deployment, public route, authentication bypass or provider. It consumes the private `core.grievances` service and the existing canonical session and CSRF helpers; no client role or identity override is accepted. Production enablement remains a separately reviewed gate.

## Routes

All URLs begin with `/api/pilot/grievances/:institutionId/:kind/cases`, where institutionId and caseId are 24 lowercase hexadecimal characters and kind is student or staff. The server resolves the real role and authorization transactionally. Every request, **including GET**, requires the guarded canonical `X-GRS-Pilot: 1` header, the session/CSRF cookies and a matching `X-GRS-CSRF` header. The existing origin, host, proxy, cookie, JSON-size and rate guards remain mandatory. Unlisted verbs including HEAD are rejected.

- POST base: exact body {title, description, category}; 201 case detail, only an active enrolled student can submit.
- GET base: optional single limit (1–50, default 25) and before case cursor; 200 {items, nextCursor}. No GET body, duplicate/unknown query keys, search selectors or arbitrary filters.
- GET /:caseId: case detail; staff cannot read outside their role's current case scope.
- POST /:caseId/transition: exact {action, expectedRevision, input}; 200 updated detail or minimal post-assignment Triage receipt {id,state,revision}. A stale revision, role or institution fails closed, not a client-authorized mutation.
- GET /:caseId/audit: Supervisor or Auditor only; 200 {id,revision,events}, containing event kind, role, states, revision and timestamp. No actor identities or notes.

Request input keys are exact per action: triage priority; assign assigneeId; reassign assigneeId and note; start empty object; request_information, provide_information, propose_resolution, approve_resolution, return_for_work, reject, reopen, escalate note; submit_feedback rating and note. Assignment accepts an explicit resolver identity ID, not a name or email; the service independently verifies its active school-scoped Resolver authority. There is no arbitrary identity discovery route.

Detail outputs deliberately allowlist case metadata, description, bounded lifecycle events, and authorized feedback; student output never includes assignee ID, staff note/actor ID, or internal proposal/return/reassign/escalate narrative. Only the explicit student-visible message kinds (request/provide information, approve/reject, reopen) may include `studentMessage`. Listing omits details and notes entirely. Error responses use the canonical redacted contract. Never expose credentials, raw source proof/receipt, provider identity or database fields.

## Verification

`node --test server/test/canonical-grievance-http.test.js`: local HTTP fixture tests strict route/query/input handling and independent DTO allowlist, including unexpected internal fields.

`node --test server/integration/canonical-grievance-http-mongo.test.js`: real canonical HTTP guard and migrated Mongo disposable replica; actual login cookies and CSRF, two adapter race, tenant and role isolation, case lifecycle, assignment, audit redaction, membership/enrollment and school revocation. Uses only synthetic identity/receipt specimens in the fixed marker-owned loopback replica. No hosted DB or live user accounts.
