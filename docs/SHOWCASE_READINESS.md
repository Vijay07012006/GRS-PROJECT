# Release readiness

GRS is a portfolio engineering candidate. The fictional demo is a standalone simulation and the protected workflow is an isolated pilot. Neither is a certification for real student data.

## Verified locally (2026-12-25)
- Frozen dependency installs, 23 backend tests and 6 client tests, lint and production client build passed.
- Actual isolated MongoDB 8.0 replica-set test at 107a356 and expanded test at dc5696d passed on Docker: case scope, role boundaries, concurrent revisions, event integrity, assignment, independent approval even after role drift, SLA, feedback, context/resolver and redacted audit, revocation. Only disposable project volumes were removed; existing containers and volumes preserved.
- npm audit reported zero findings in both locked trees at review time. Redacted Gitleaks checks are required on tree and introduced commits; any historical exposure needs rotation and separate incident remediation.
- Actual Chrome browser test passed against dc5696d: all six demo and authenticated roles, real MongoDB case lifecycle, persisted feedback, logout, reload, HttpOnly SameSite=Strict and no JavaScript token storage, redacted audit and 390px layout. Subsequent UI corrections add two local regressions; final revision browser recheck pending.
- CI definitions parse and upstream action commits were verified; Dockerfile base digest is pinned from official registry metadata. The CI workflow now builds and smoke-tests the isolated release container; remote run still pending.

## Release decisions

| Gate | Status |
|---|---|
| Unit, HTTP policy and actual database integration | Passed locally |
| Browser verification against authenticated fixture | Passed on dc5696d; final UI recheck pending |
| Docker container build/runtime with fresh synthetic DB | Pending |
| Remote CI & branch review | Pending |
| Public hosting | Not deployed by this review |
| Real student data / multi-institution production | Not approved |

## Safe deployment plan
1. Keep current production and existing databases untouched. Check repository hosting auto-deploy triggers before any remote push.
2. Publish a separate fictional static demo only after browser review; expose no API routes, login or real records on that host. Use the interactive demo route and label every metric as simulated.
3. If a protected pilot is later approved, provision an isolated synthetic database with TLS, least-privilege app access, reviewed indexes and membership/enrollment provisioning. Supply only server-side `MONGO_URI`, separately generated `JWT_SECRET`, exact HTTPS `FRONTEND_URL`, reviewed `TRUST_PROXY`, `NODE_ENV` and `PUBLIC_REGISTRATION_ENABLED=false`; never share values in chat/screenshots/logs. The production startup guard currently refuses `GRS_WORKFLOW_ENABLED=true`; do not bypass it.
4. Retire or scope legacy routes, verify HTTPS cookies/origin/CSP, secure role provisioning, backups/restore, retention, privacy and shared rate limits; test cross-institution isolation on the release candidate. Review migration and rollback before any real data.
5. Run remote CI and container checks, review exact deployment target and obtain approval before actual release. No production deployment, GitHub push or merge occurred during this local review.

No green test can prove absence of every vulnerability. Keep dependency and secret checks continuously active, with targeted regression cases for every access-control change.
