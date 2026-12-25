# Student account recovery (isolated pilot)

Recovery is separate from staff recovery: dedicated student token/event
collections, dedicated reset route, exact account/institution binding and
student-model session version. It cannot reset or authenticate a staff
account. No real email, public issue endpoint, or identity-search endpoint.

Before testing, provision StudentRecovery and StudentRecoveryEvent collections
and unique indexes in the isolated marked replica set. Existing student
loginKey uniqueness is required. The operator must independently verify the
fictional student's enrollment and identity. Only then run the existing
isolated interactive operator with mode issue-student-recovery, entering
the verified institution and account IDs and explicit confirmation when
prompted. The CLI refuses production, unmarked DBs and non-loopback targets.
The operator may revoke a pending request with revoke-student-recovery,
institution, account and request ID. Never print a token in logs, copy it
into a URL, screenshot it, or send it to an unrelated recipient.

The student opens /recover-student and privately submits the one-time token,
verified synthetic email and a new passphrase (16 characters, <=72 UTF-8
bytes). The API accepts only these three fields. Only a 256-bit random token's
SHA-256 digest is stored, expiry is 15 minutes, and one pending request per
account is enforced. Issue/reset fence active verified enrollment and active
department/campus; reset checks the exact account, institution and issued
session version, then atomically changes the password, consumes the request
and appends metadata-only audit evidence. Existing sessions are invalidated;
the client receives no new session. Wrong email, token, role, expired,
revoked or stale requests fail closed. Tokens are never shared across
staff/student collections. Existing MFA data (when added) must remain intact.

This is an operator-assisted synthetic workflow, **not production identity
verification** or an account-recovery service for real student identities.
Before real rollout: reviewed operator verification procedure, secure delivery
and retention, distributed rate limits, availability/monitoring, student MFA
and lost-authenticator policy, and independently tested backup and recovery.
