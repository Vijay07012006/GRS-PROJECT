# GRS · Grievance Redressal System

A full-stack case management system for educational institutions, built as a self-learning portfolio project by Vijay Kumar. GRS replaces scattered, informal complaint follow-up with accountable intake, ownership, resolution and review.

**[Try the hosted fictional portfolio demo](https://grs-portfolio-demo.onrender.com/#/demo).** This is a separately deployed, interactive six-role snapshot from 25 December 2026 (`aa30c20`), not a live school system. The separately access-gated canonical preview exercises actual API and database workflows with synthetic accounts. On 28 December 2026, the latest application release (`08f9e1d`, PR #14) passed CI and hosted institution-administrator sign-in and membership verification. See [release readiness](docs/SHOWCASE_READINESS.md) for evidence, limitations and the real-institution release gates.

## What it does

- Students file grievances, track their own case history, respond to requests, rate resolved cases and appeal a decision.
- Triage coordinators prioritize incoming cases and assign verified resolution officers.
- Resolution officers investigate assigned cases and propose resolutions; supervisors independently review, reassign or escalate overdue cases.
- Institution administrators have no default access to complaint text; auditors see redacted event evidence, not private narratives.
- Server-controlled SLA targets, optimistic revision checks and atomic case/event updates support traceability.
- Every verified role can manage its own account security and system/light/dark appearance. Authenticator enrollment supports a locally generated QR; passkey registration and removal require fresh password and authenticator proof.
- The canonical preview supports independently verified synthetic owner, staff and student onboarding, role-scoped grievances and account security. Invitation lookup distinguishes the overall invitation expiry from its short-lived mailbox code; a fresh authorized revoke and replacement is available when needed.
- Notification previews and demo mailbox capture are synthetic. A separate private release candidate supports signed, recipient-bound owner/member email verification, role approval and protected casework. It remains disabled in ordinary runtime; the current hosted demo is not that candidate and no real student data may be imported.

## Private institution release candidate

The protected candidate uses a certified database, institution-bound owner/member sessions, independently authorized account and membership verification, staff invitation and enrollment workflows, and an active-role React grievance workspace. A separate signed operator command interface manages school and department registration, signer rotation and access disablement without deletion or public registration. All actual provider delivery remains restricted to separately approved recipients and is not exercised against real mailboxes in CI.

[Private runtime and release controls](docs/PRIVATE_PILOT_RUNTIME_AND_MIGRATION.md) • [Release readiness](docs/SHOWCASE_READINESS.md)

## Architecture

```mermaid
flowchart LR
  Browser[React workspace] -->|Same-origin cookie and exact Origin| API[Express API]
  API --> Auth[Session and verified membership]
  Auth --> Policy[Role and case transition policy]
  Policy --> Tx[Scoped transaction and revision check]
  Tx --> Mongo[(MongoDB replica set)]
  Tx --> Audit[Redacted audit projection]
  Demo[Public fictional demo] --> Model[In-memory simulation only]
```

```mermaid
stateDiagram-v2
  [*] --> Submitted
  Submitted --> Triaged
  Triaged --> Assigned
  Assigned --> Investigating
  Investigating --> Waiting_for_student
  Waiting_for_student --> Investigating
  Investigating --> Proposal
  Proposal --> Resolved: Independent review
  Proposal --> Investigating: Return
  Triaged --> Rejected
  Proposal --> Rejected
  Resolved --> Reopened: Appeal
  Rejected --> Reopened: Appeal
  Reopened --> Triaged
```

## Technology

| Layer | Stack |
|---|---|
| Client | React, Vite, React Router, Bootstrap, CSS |
| API | Node.js 24, Express 5, REST |
| Data | MongoDB replica set, Mongoose, scoped indexes and transactions |
| Security | HttpOnly cookie sessions, bcrypt, TOTP, WebAuthn, JWT issuer/audience/version, Helmet, exact-Origin checks, named permissions |
| Quality | Node test runner, ESLint, npm audit, Gitleaks |
| Delivery | GitHub Actions verification, Docker multi-stage candidate, isolated Compose integration |

## Run locally

Install Node 24.24.0 and npm. The fictional demo does not require MongoDB or credentials.

```sh
npm ci --prefix client
npm run dev --prefix client
```

Open `http://127.0.0.1:5173/demo`. For the private canonical preview, follow [the isolated local preview runbook](docs/LOCAL_CANONICAL_PREVIEW.md) using a separate, fresh, marker-owned synthetic replica namespace. Do not reuse or import existing project credentials or datasets. See [the protected case workflow](docs/CASE_WORKFLOW.md) for the original pilot architecture and [security guidance](docs/SECURITY.md). The ordinary production runtime deliberately refuses real canonical pilot activation. [Hosted preview](docs/HOSTED_CANONICAL_PREVIEW.md) requires a separate exact origin, verified ingress and least-privilege Atlas target.

## Verification

```sh
npm ci --prefix server
npm test --prefix server
npm test --prefix client
npm run lint --prefix client
npm run build --prefix client
npm run build:private-casework --prefix client
```

GitHub Actions verifies the locked dependency trees, secret prevention, isolated MongoDB replica-set integration, backup/restore, browser behavior, and the release container. The public static demo is checked separately for protected API and network isolation. Browser acceptance covers all six permitted roles; account security testing uses disposable synthetic identities and a virtual authenticator. Review the exact commit's [CI runs](https://github.com/Vijay07012006/GRS-PROJECT/actions) for recorded results rather than relying on a historical test count. Security scans are point-in-time evidence, not a guarantee.

## Documentation

- [Case workflow & API](docs/CASE_WORKFLOW.md)
- [Role and access model](docs/ROLE_MODEL.md)
- [Institution administration](docs/INSTITUTION_ADMINISTRATION.md)
- [Membership governance](docs/MEMBERSHIP_GOVERNANCE.md)
- [Verified identity provisioning](docs/IDENTITY_PROVISIONING.md)
- [Staff password recovery](docs/STAFF_RECOVERY.md)
- [Staff multifactor authentication](docs/STAFF_MFA.md)
- [Managed student enrollment](docs/STUDENT_ENROLLMENT.md)
- [Student password recovery](docs/STUDENT_RECOVERY.md)
- [Student multifactor authentication](docs/STUDENT_MFA.md)
- [Account preferences, credential management and passkeys](docs/ACCOUNT_SECURITY.md)
- [Hosted synthetic staging](docs/HOSTED_STAGING.md)
- [Identity and account-recovery release gates](docs/IDENTITY_RELEASE_GATES.md)
- [Shared request limits and recovery runbook](docs/RELIABILITY.md)
- [Separate fictional static release](docs/PUBLIC_DEMO_RELEASE.md)
- [Department-linked case routing and search](docs/CASE_ROUTING_SEARCH.md)
- [Versioned institutional SLA policy](docs/SLA_POLICY.md)
- [Private text evidence pilot](docs/CASE_EVIDENCE.md)
- [Responsive workspace interaction design](docs/WORKSPACE_UI.md)
- [Role-scoped reporting](docs/REPORTING.md)
- [Security and operator guidance](docs/SECURITY.md)
- [Engineering checks and delivery](docs/DEVOPS.md)
- [Release checklist](docs/SHOWCASE_READINESS.md)

**Release boundary:** The fictional demo is separate from private data. Do not connect this prototype to live student data or expose legacy unscoped endpoints. Production migration, secure provisioning, HTTPS and operational controls require independent verification.
