# Institution-scoped grievance workflow
**Implementation status:** permission/transition policy, dedicated MongoDB models, transactional repository, scoped membership projection and gated HTTP routes implemented. Policy, isolated HTTP and real MongoDB replica-set tests pass; authenticated browser and HTTPS release checks remain pending. Existing GRS routes are not represented as tenant-safe by this design.

## Case lifecycle

```mermaid
stateDiagram-v2
  [*] --> submitted
  submitted --> triaged: Triage / Supervisor
  triaged --> assigned: Assign verified Resolver
  assigned --> in_progress: Assigned Resolver starts
  in_progress --> awaiting_student: Request information
  awaiting_student --> in_progress: Student responds
  in_progress --> resolution_proposed: Assigned Resolver
  resolution_proposed --> resolved: Supervisor approves
  resolution_proposed --> in_progress: Supervisor returns
  triaged --> rejected: Supervisor rejects
  resolution_proposed --> rejected: Supervisor rejects
  resolved --> reopened: Student appeals
  rejected --> reopened: Student appeals
  reopened --> triaged: Triage / Supervisor
```

All state changes include prior state, scoped institution, resource identity and expected revision in the atomic update filter. Assignment only accepts an enabled, verified Resolver in the same institution. Unrecognized role/action/field and status changes fail closed. A supervisor may reassign active assigned, in-progress or waiting cases; the previous assignee loses access. Reopening clears assignment for fresh triage. Never treat a client-supplied role, student ID, institution ID or assignment as proof of authority.

The institution admin manages approved memberships/config, not complaint text. Auditor reads redacted event evidence only. Triage can read the intake queue (submitted/triaged/reopened). Resolver reads only assigned cases. Supervisor reads institution cases, Student reads own cases. Every new route must implement and test these scopes. Staff roles require independently verified database membership, including institution and active account. Student institution must come from authenticated, verified enrollment data, not registration fields. Unknown legacy accounts should remain disabled for the new workflow.

## Data and audit requirements
- Case snapshot includes immutable institution/student ownership, category, priority, assigned resolver, state and revision.
- A bounded in-document event array (max 500 transitions; no silent truncation) can make a state update and its event atomic in one MongoDB operation. At capacity, refuse changes and require controlled archival/continuation; document this operational limit. Never offer event mutation/delete routes. Case notes are potentially sensitive and are explicitly visible to the case participants; auditor views strip notes, actor IDs, student information and assignee IDs. Independent audit immutability and retention controls are later release gates, not guaranteed by an array.
- Use allowlisted data DTOs and indexes covering institution + student/assignee + sort. Bounded queries and cursor pagination, no unscoped search or export.
- Add current-account membership and revocation checks to each request; use isolated synthetic fake institutions for policy/integration tests. A legacy-wide Admin route is unsuitable for tenant isolation: keep v2 disabled by default until legacy surfaces have been retired or separately scoped.
- No migration or real database/user account provisioning is authorized by a test run. Release requires a controlled migration of verified memberships, private backups, and approval of the exact target environment.

## Implemented isolated workflow API
The following routes exist under `/api/v2/institutions/:institutionId`, but the server disables them by default; production startup refuses activation. In the isolated pilot, legacy student/admin data routes are blocked rather than providing a second unscoped path. Credential/session maintenance routes remain available.

| Method / path | Scope |
|---|---|
| GET `/context` | Verified membership / verified student enrollment in requested institution |
| GET `/cases?limit=20&before=<caseId>` | Student own cases; Triage intake; Resolver assigned; Supervisor institution |
| POST `/cases` | Student only; body `title, description, category` |
| GET `/cases/:id` | Same scoped case filter; no unscoped existence disclosure |
| POST `/cases/:id/transitions` | Body `action, expectedRevision, input`; named policy and revision check |
| GET `/audit/:id` | Supervisor/Auditor; redacted event evidence only |

The v2 data model uses dedicated collections (`WorkflowCase`, `WorkflowMembership`) with compound index definitions. Before activation, a verified operator must create collections and indexes in a deliberately isolated DB; there is no public role-grant or enrollment-verification endpoint. Staff membership and current enabled account are read from MongoDB; student enrollment must have a verified timestamp and matching institution. Every case mutation uses a replica-set transaction, a guarded current account/membership write fence, a scoped state/revision filter, and an event append. Assignment also fences the target account/membership. These mechanisms passed an actual isolated MongoDB replica-set integration suite.

Origin/Cookie security from Phase 1 remains mandatory. No client-supplied actor role, institution ownership, arbitrary update fields, raw database error, or student identity is trusted. Audit reads project only kind/role/state/revision/time.

## Isolated integration test
On a machine with a working Docker daemon and Node/npm, from the repository root:
1. Ensure loopback TCP port `27029` is unused. Start the disposable database: `docker compose -p grs-verify -f compose.integration.yml up -d --wait`.
2. Initialize the dedicated replica set: `docker compose -p grs-verify -f compose.integration.yml exec -T mongo mongosh --quiet --port 27029 --eval 'rs.initiate({_id:"grsrs",members:[{_id:0,host:"localhost:27029"}]})'`. Wait for `db.hello().isWritablePrimary` to return true.
3. Run `npm ci --prefix server` then `npm run test:integration --prefix server`. The harness refuses other endpoints, generates a unique synthetic database name, asserts that it starts empty, and cleans up only that marked database. It does not consume production connection strings.
4. After confirming that `grs-verify` is your newly created disposable test project, stop only that project and remove its dedicated scratch volumes: `docker compose -p grs-verify -f compose.integration.yml down --volumes`. Never use this cleanup command for another project or existing volumes. The pinned MongoDB 8.0 image digest matches the actual successful synthetic test.

Cloud execution lacked a dedicated MongoDB instance. A subsequent Windows Docker run reached replica-set primary but the small RAM-backed filesystem failed MongoDB’s minimum free-space requirement during index creation. After switching only the fresh synthetic project to disk-backed scratch volumes on D:, the actual 107a356 integration passed: index creation, scoped reads, role boundaries, concurrent revision check, assignment, approval, redacted audit and revocation. Test resources were removed and the pre-existing Docker inventory remained intact. The expanded suite at dc5696d also passed on December 25, including SLA, feedback, role-drift separation of duties and context/audit checks; the isolated volumes were removed and the original Docker inventory verified unchanged.

## Workspace and portfolio demo
- `/workflow` requires the current first-party cookie session **and** the isolated pilot flag. The server returns the user's verified memberships from `GET /api/v2/context` (bounded to 25), then re-evaluates role and scope for every case/audit request. The institution selection is never a grant of access.
- `GET /api/v2/institutions/:institutionId/resolvers` is available only to Triage/Supervisor; it returns active verified officer identifiers and non-personal labels (bounded to 50). Assignment is still authorized transactionally by the server.
- `GET /api/v2/institutions/:institutionId/audit` returns only scoped redacted metadata, paginated, for authorized Supervisor/Auditor. Individual audit detail excludes narratives, names and actor/assignee identifiers.
- The role UI shows only possible actions for the current visible case state. Backend policy is authoritative; conflicts and denied states must be refreshed, and unconfirmed requests never show a successful transition. Institution administrators have no case content access.
- `/demo` is an independent in-memory fictional scenario with role switching, case submission, state transitions, resolution, reopening and redacted audit simulation. It deliberately does not use the live API, browser storage or real credentials. Counts are explicitly for the loaded page, not institution-wide live analytics.
- The real MongoDB suite passed twice against a disposable Docker replica set; continue testing only against that dedicated loopback setup, never real records.

## SLA, escalation, feedback and independent approval
- Resolution targets (calendar hours): low 120, normal 72, high 24, urgent 8. Server time sets the original deadline; priority changes never extend an existing deadline. Reopening resets the SLA cycle and clears assignment, escalation and feedback. These are demonstrative policy targets, not a contractual institutional SLA.
- Supervisor may explicitly escalate an overdue active case once per cycle, with a visible note and atomic event. No automated worker or external delivery is active.
- Approval requires evidence of a proposal from a different actor even if the same account changes role. Missing proposal evidence fails closed.
- A student may submit one rating (1–5) and optional comment per resolved cycle. Feedback content is projected only to the owner and supervisor; auditors receive event metadata only.
- Notification previews contain generic audience and text, not personal records or credentials. All previews are explicitly marked not sent; there is no mail provider or background delivery configured.

Private text evidence pilot: see [Evidence handling](CASE_EVIDENCE.md) for trust boundaries and release prerequisites.
