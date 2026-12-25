# Student multifactor authentication (isolated pilot)

Student and staff MFA have distinct challenge/event collections, routes,
independent encryption keys, account models and AES-256-GCM authenticated
context. Student encryption binds both institution and account ID and cannot
decrypt a staff ciphertext, even if configured with the same material (key
configuration also rejects identical staff/student keys). TOTP uses interoperable
30-second codes. Only real successful verification can grant a student
assurance-bearing session.

For a disposable, marked local test replica set only, the operator creates
StudentMfaChallenge and StudentMfaEvent collections and unique indexes. Set
GRS_WORKFLOW_ENABLED=true in test/development, disable public registration,
and set GRS_REQUIRE_STUDENT_MFA=true with a separate 32-random-byte canonical
base64url GRS_STUDENT_MFA_ENCRYPTION_KEY. Keep it outside source control; never
paste keys into chat, logs or screenshots. No settings change to live Render.
The flag defaults false; already-enrolled students require MFA even if the
flag is turned off. Missing/wrong key fails closed.

After correct password, the server revalidates session version and active
student enrollment, campus and department, then issues an ephemeral 256-bit
challenge. The first enrollment response includes a private setup key; user
enters a fresh authenticator code. Challenge expires in five minutes, is
stored only as a SHA-256 digest and limited to five invalid attempts.
The enrollment secret is encrypted until consumed; subsequent challenge
responses contain no setup key. Transactional account/session fences and
monotonically advancing accepted TOTP timestep reject replay and competing
confirmations. JWTs carry role-specific assurance only after confirmation;
password recovery increments session version but preserves MFA. All event
records contain only metadata; no credentials or TOTP plaintext.

This is an isolated pilot, not a real-identity enrollment or authenticator
recovery system. Initial MFA enrollment requires independently verified
operator-provisioned synthetic accounts; production rollout must establish
a stronger enrollment and lost-authenticator recovery process, secure key
rotation/retention, distributed rate limits, backup/restore, and independent
protected-browser verification. Do not enable the isolated pilot in production.
