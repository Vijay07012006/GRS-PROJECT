# GRS · Grievance Redressal System

A full-stack case management system for educational institutions, built as a self-learning portfolio project by Vijay Kumar. GRS replaces scattered, informal complaint follow-up with accountable intake, ownership, resolution and review.

**Portfolio demo:** Run the client and open `/demo` to explore a completely fictional, interactive six-role workspace. The authenticated workflow is an isolated engineering pilot, not a public production service.

## What it does

- Students file grievances, track their own case history, respond to requests, rate resolved cases and appeal a decision.
- Triage coordinators prioritize incoming cases and assign verified resolution officers.
- Resolution officers investigate assigned cases and propose resolutions; supervisors independently review, reassign or escalate overdue cases.
- Institution administrators have no default access to complaint text; auditors see redacted event evidence, not private narratives.
- Server-controlled SLA targets, optimistic revision checks and atomic case/event updates support traceability.
- Notification previews are explicitly marked **not sent**. There is no active email or messaging integration.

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
| Security | HttpOnly cookie sessions, bcrypt, JWT issuer/audience/version, Helmet, exact-Origin checks, named permissions |
| Quality | Node test runner, ESLint, npm audit, Gitleaks |
| Delivery | GitHub Actions verification, Docker multi-stage candidate, isolated Compose integration |

## Run locally

Install Node 24.24.0 and npm. The fictional demo does not require MongoDB or credentials.

```sh
npm ci --prefix client
npm run dev --prefix client
```

Open `http://127.0.0.1:5173/demo`. For the authenticated local pilot, create a **fresh synthetic replica set** and follow [the isolated workflow documentation](docs/CASE_WORKFLOW.md) and [security guidance](docs/SECURITY.md). Copy `server/.env.example` to a private local `server/.env`; use the exact fixed loopback replica-set URI, a fresh marked synthetic database and a random high-entropy signing secret. Never put secrets in frontend variables or Git. The production runtime deliberately refuses pilot activation.

## Verification

```sh
npm ci --prefix server
npm test --prefix server
npm test --prefix client
npm run lint --prefix client
npm run build --prefix client
```

At the reviewed candidate: **29 local tests passed**, lint/build passed, both locked dependency audits reported zero findings, and actual isolated MongoDB integration passed (including concurrent revision conflict, role/tenant denials, revocation, SLA and feedback). Security scans are point-in-time results, not a guarantee. The prior candidate also passed actual Chrome browser verification of all six fictional and authenticated roles, MongoDB-backed case lifecycle, reload, logout, feedback persistence, audit redaction and 390px layout. Two follow-up UI regressions were added for correct demo SLA and intake scope; rerun the browser against the final revision. Remote CI includes an isolated container smoke step; hosted HTTPS remains a release gate.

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
