# Security and operator guidance

GRS is a learning and portfolio engineering project, not a certified service for real student records.

## Defenses
- Auth version 4 uses first-party HttpOnly, SameSite=Strict cookies (Secure and __Host- prefix on HTTPS production). The client does not receive or persist bearer tokens. Server verifies current account, issuer, audience, subject, algorithm and session generation; logout/password change revoke the session.
- Exact frontend Origin is required for unsafe requests, including login; missing or wrong Origin is rejected. Script CSP is restricted to self, no external script CDN, and authenticated responses are not cached. Inline styles remain permitted for existing UI styles. No defense eliminates all XSS risk.
- The isolated case workflow independently validates tenant membership, verified enrollment, active roles, assignment and state on each request. Transactions fence current account/membership and assignment target; case updates require matching revision and append evidence atomically. Auditor data is deliberately redacted.
- Legacy broad data routes are blocked when the isolated workflow pilot is active. Production startup refuses pilot activation. Do not bypass this guard.
- Public registration defaults off. Rate limits, allowlisted inputs, bounded queries and sanitized errors reduce abuse. Multi-instance production needs shared rate limiting and reviewed proxy trust.

## Operator steps
Never use real student records for demos. Rotate previously exposed secrets with their providers; removing a value from Git does not invalidate historical copies. Do not put replacement values in issues, logs, commits, screenshots or chat.

Initial legacy administrator provisioning is a separate one-time CLI for a fresh isolated database only. Configure the required variables in `server/.env.example` privately, use a securely generated password (16 characters minimum, 72 UTF-8 bytes maximum) and run `node seed-admin.js` in the server directory as the authorized operator. It refuses incomplete config or an existing administrator. Remove bootstrap variables immediately. It is not a password reset tool or a public staff membership endpoint.

For the scoped pilot, use only the disposable synthetic fixture described in [workflow verification](CASE_WORKFLOW.md). Do not run any seed against an existing or production database.

Privately report concerns to the repository owner with affected route/file, expected behavior and a synthetic reproduction. Do not include secrets or real records.
