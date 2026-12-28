# Release readiness

GRS is a portfolio engineering candidate. The public fictional demo, legacy synthetic hosted staging, guarded canonical local preview and future real-institution pilot are distinct trust boundaries. No production certification or permission to process real student data is implied.

## Current release milestone — 28 December 2026

The application source tested and merged to main is [`08f9e1d`](https://github.com/Vijay07012006/GRS-PROJECT/commit/08f9e1de7e328d5ca81f21dc30c31a60b3fc08ba) ([PR #14](https://github.com/Vijay07012006/GRS-PROJECT/pull/14)). Main's [engineering workflow](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/52316816270) passed all 59 recorded steps and [secret prevention](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/52316816323) passed all five recorded steps. Counts are workflow steps, not a count of individual test cases.

| Evidence | Verified scope |
| --- | --- |
| Hosted private preview | The Render application runtime deployed from the exact tested application commit. Existing edge access controls remained active. Unauthenticated asset and direct origin access were denied; approved GitHub sign-in and private access worked. |
| Human acceptance | 28 December: existing synthetic owner signed in and obtained a server-confirmed institution administrator role; staff invitation and student eligibility actions were visible. This is hosted role acceptance, not a fresh manual execution of every staff/student case workflow. |
| Integrated private candidate | CI covers institution registry, signed administrative operations, staff/student membership and recipient-bound verification, active-role casework and tenant boundaries. Real-school activation and provider delivery remain separately gated. |
| Public demo | [Hosted fictional demo](https://grs-portfolio-demo.onrender.com/#/demo), separate snapshot [`aa30c20`](https://github.com/Vijay07012006/GRS-PROJECT/commit/aa30c20cdfc0113cd4a47e8400e953b8941c8801) from 25 December; HTTP availability checked on 28 December. Do not interpret the public demo as the latest private runtime or a real school installation. |

No real student data or school onboarding is authorized. Independent provider authorization, privacy and retention review, hosted recovery objectives and monitoring, and coordinated reproducible deployment verification remain real-institution release gates. No private portal links or institution references belong in public showcase materials.

## Historical evidence — 26 December 2026

### Verified canonical candidate

Source commit: [531ba414](https://github.com/Vijay07012006/GRS-PROJECT/commit/531ba414e85b9ba7322c3c2a0cd2a17b2ad9dbee), draft [PR #7](https://github.com/Vijay07012006/GRS-PROJECT/pull/7), 2026-12-26. Both exact commit workflows passed: [secret prevention](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/51975301711) and [engineering checks](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/51975301726). These results describe the tested source commit, not later commits or the current deployed application.

| Evidence | Verified scope |
| --- | --- |
| Quality | Locked installs, client and server unit tests, lint, client build, production and development dependency audit |
| Database | Isolated actual MongoDB replica integration, transaction and scope regressions |
| Browser | Ten successful workflow markers: staff, canonical React, passkey, owner UI, student UI, account UI, grievance UI, local preview, security UI, staff status recovery |
| Recovery | Expired staff code after owner sign-out; authenticated status, fresh revoke, replacement and synthetic recipient acceptance |
| Data lifecycle | Disposable and full canonical backup/restore; build and smoke-test of release container |
| Secrets | Exact commit secret prevention passed; historical scanner alerts require distinct incident verification |

The [MongoDB and browser job](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/51975301726/job/160699202754) ran actual isolated Chromium and database flows, including role boundaries, responsive states and virtual authenticator challenges. These are controlled synthetic tests, not evidence of real mailbox delivery, real school enrollment, a hosted proxy contract, production backup recovery or release availability.

## Historical hosted engineering acceptance (2026-12-27)

Candidate tested on 27 December: [104c91ad](https://github.com/Vijay07012006/GRS-PROJECT/commit/104c91ad84ba77a80ca67b9055fa111d7babff27), stacked draft [PR #8](https://github.com/Vijay07012006/GRS-PROJECT/pull/8) (base: PR #7). Exact-commit [engineering](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/52099229639) and [secret prevention](https://github.com/Vijay07012006/GRS-PROJECT/actions/runs/52099229712) workflows passed. The private hosted synthetic preview uses a reviewed signed ingress and isolated database. Human acceptance confirmed GitHub access, private operator access, first-time owner setup, synthetic mailbox proof, authenticator and owner sign-in, and server-confirmed institution-administrator membership. Direct-origin and unauthenticated asset access remained denied in the recorded rehearsal. The complete staff/student grievance flow has isolated CI evidence, but a new hosted human grievance walkthrough is still pending.

This is preview acceptance only. Production institutional identity verification, real canonical email, data governance, backup retention and recovery objectives, operational monitoring and separate release authorization are not established. No real school identities or records are permitted yet. At that time, main remained unchanged pending stacked review and deployment authorization; see the current release milestone above.

### Workspace navigation and responsive presentation

The workspace describes its current institution access state, shows role-specific verified actions, separates onboarding from the active workflow, and provides explicit navigation back to the school reference. Editing that reference clears the prior role and workflow view; the server still independently authorizes every operation. No school reference, membership or workflow data is persisted in browser storage. The compiled edge frontend was checked in an isolated browser with fictional response fixtures at 390, 768 and 1440 px. Actual database-backed browser acceptance remains an independent CI gate.

## Acceptance and release gates

| Gate | Status |
| --- | --- |
| Account settings, authentication, passkeys, role-bound staff/student onboarding | Verified in isolated canonical CI; physical-device passkey behavior separately exercised on an earlier local preview |
| Invitation expiry recovery | Verified on the exact source candidate; fresh human walkthrough pending |
| Tenant-scoped case lifecycle and redacted auditing | Verified in isolated CI; real institutional authorization and privacy policies pending |
| Browser responsiveness and accessibility regression | Automated representative viewport and interaction checks passed; independent real-device/assistive review pending |
| Hosted canonical preview | Private synthetic edge preview: ingress and isolated database verified; 28 December owner and institution-administrator acceptance completed; latest hosted grievance walkthrough not independently repeated |
| Real provider email and recovery | Canonical preview captures synthetic codes only; live controlled delivery, sender verification and independent recovery procedure remain gates |
| Backup/recovery and operational assurance | Synthetic rehearsal passed; hosted encrypted retention, recovery ownership, monitored incident response and actual recovery objectives remain unverified |
| Real-school pilot and public showcase | Not approved; explicit release review and authorization required |

## Safe next steps

1. Keep existing deployments, real databases and active local sessions untouched until the exact target is independently reviewed. A local preview restart discards only its owned synthetic state; obtain confirmation before replacing the active session.
2. Preserve the completed hosted owner access evidence. If additional hosted workflow acceptance is needed before institutional release, target only unverified staff/student grievance workflows with fictional identities and narratives; do not repeat account creation or completed login checks.
3. Resolve outstanding historical credential alerts by exact occurrence, not by inferring safety from a green current scan. Review cross-tenant isolation, session/recovery policy, privacy/retention, dependency risk and restricted backup restore. See [identity release gates](IDENTITY_RELEASE_GATES.md), [production roadmap](PRODUCTION_ROADMAP.md) and [provider and principal gates](PRODUCTION_PILOT_PROVIDER_AND_PRINCIPALS.md).
4. Independently verify exact trusted ingress and service prerequisites before any private hosted preview. Never relax an ingress, role, identity or schema guard just to complete a deployment. No real email or student record until the separate approval and provider/institution checks pass.
5. Obtain separate approval for merge, deployment, real-data pilot or showcase. Public materials use the separate fictional demo and authorized redacted artifacts, never a private portal session or actual school data.

Security scanning and automated tests are point-in-time evidence. No software can be declared free of every vulnerability.
