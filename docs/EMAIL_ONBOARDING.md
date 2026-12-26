# Verified email onboarding (design and integration gates)

Email ownership, institutional membership, and authentication are separate decisions.
The isolated hosted staging remains synthetic-only; the existing mandatory authenticator and passkey policies are unchanged. The new email challenge and transactional adapter are independent, unmounted modules; no real emails or live registrations are enabled by adding them.

## Identity lifecycle

- Institution administrators initiate constrained staff invitations. An invitation fixes the institution, intended normalized email and role; invited users may not choose their own privilege. Revocation, expiry and duplicate conflicts must fail closed.
- Student applicants submit a minimum-information pending record. An email ownership check alone cannot establish enrollment. A scoped institutional reviewer verifies eligibility, then a transaction creates the managed identity and enrollment record. No credentials or membership exist for an unapproved applicant.
- Verification proves only that the applicant can receive a code. Login still requires the configured authentication policy, including mandatory authenticator enrollment; email must not become a bypass for TOTP or recovery.

## Challenge and delivery contract

- CSPRNG six-digit OTP, unique challenge ID, keyed HMAC over tenant, pending identity, exact normalized email, purpose, challenge and expiry, ten-minute deadline. A distinct 32-byte server-only key will be required; it must not be reused as JWT or MFA encryption material.
- Never expose the code through HTTP, logs, telemetry, analytics, client storage or database plaintext. The secret is passed only to the private transport. Keep provider/request diagnostics categorical and redacted.
- The matcher is intentionally a predicate. The pending repository must atomically increment attempts (including failures) or consume proof once, using a compare-and-set for the exact challenge snapshot. Resend must replace the previous challenge atomically and preserve both aggregate and per-source limits. Expiration must be checked in the database predicate, not only in application code.
- Apply rate limits per source, per normalized email+tenant+purpose and globally before generation/delivery. Responses for unknown, duplicate, revoked, expired, and unapproved identities should not reveal membership. Confirm concurrent attempts cannot create multiple identities.
- Fixed Brevo HTTPS endpoint, fixed text-only templates and exactly one configured test recipient. Default sandbox mode applies Brevo’s `X-Sib-Sandbox: drop` in the JSON body (no actual email or delivery log); 201 is then `sandbox_validated`. Controlled-test mode requires an injected durable, atomic quota reservation before each attempt; the application caps GRS at three attempts per UTC day, including ambiguous failures, rather than using the account-wide free allowance. The optional startup sandbox probe has a separate three-per-UTC-day durable MongoDB quota using the existing uniquely indexed rate bucket collection. Live delivery remains unmounted and must use its own durable reservation. Do not add the real user mailbox to synthetic login accounts. No follow of redirects, no raw provider response body or error propagation, bounded request timeout. HTTP 201 means provider accepted, not delivered. Unknown outcomes are not blindly retried. An approved retry/resend policy must suppress expired or superseded challenges.

## Deployment gates

1. Verify dedicated transactional sender in provider account, check no-cost plan and sender/authentication requirements. Store API credentials in the server environment, never frontend or repository. No live send until approved configuration and an allowlisted test mailbox exist.
2. Separate production service/origin, database and least-privilege database user from synthetic staging. Complete scoped network allowlist review, backup/restore, schema migration and role-specific identity policy review before real student data is processed.
3. Build pending, invite, enrollment and email verification state with atomic transitions, revocation, per-tenant unique constraints and security audit records. Do not relax existing `.invalid` checks in the staged environment.
4. Run adversarial tests for replay, brute force, cross-tenant/role confusion, invalid inputs, concurrent operations, stale invitation and enrollment/role escalation. Run real browser workflows with fictional records and a mock provider. Perform a separate constrained provider delivery test after sender verification.
5. Release only with explicit environment approval and rollback plan; never migrate a fictional account to a real owner by changing its email. Establish the initial verified institution owner through an auditable privileged bootstrap in the separate production environment.

## Hosted no-send probe setup

Only the protected, synthetic `grs-staging` Render service may use the optional startup check. Configure four server-only variable names in that service, not environment groups: `GRS_BREVO_MODE=sandbox`, `GRS_BREVO_API_KEY` (private restricted credential), `GRS_BREVO_SENDER_EMAIL`, and `GRS_BREVO_TEST_RECIPIENT` (the same verified personal mailbox). Do not commit actual values. Use Save only until the reviewed candidate is ready. After deployment, Render logs one bounded categorical probe status such as `sandbox_validated`, `configuration_error` or `test_quota_exhausted`; an unrecognized source IP may require reviewing the provider alert. Keep account-wide IP protection enabled. The readiness endpoint is independent of optional email connectivity. No actual email, OTP enrollment, signup or new identity activation occurs.
