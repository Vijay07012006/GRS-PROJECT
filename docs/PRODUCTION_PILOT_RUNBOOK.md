# Private institution pilot: release runbook

**Not a deployment instruction or approval to process student data.** The protected hosted staging deployment uses a synthetic-only database marker, test identities and a private gate. Its existing startup checks must remain unchanged. Real-school deployment is a separate milestone, not a change to staging environment variables.

## 1. Establish the target before credentials

- Get explicit approval from the school and an authorized accountable owner. Identify the person who verifies student enrollment, who handles confidential grievances and who can respond to incidents. Establish what data is necessary, retention/deletion rules, access policies and any applicable student/guardian privacy obligations with the institution.
- Use a separate private application origin, a dedicated database and scoped runtime principal. No shared staging connection URI, marker, cookie, encryption key or token. Ensure database routing from the application is restricted to the intended network and that broader network allowlists have been reviewed across existing projects before modification. Never delete a shared credential, allowlist or database because its name looks obsolete.
- Use a separately reviewed migration/provisioning principal, not an application account with cluster administration rights. Initial migration establishes strict collections/indexes/marker; runtime principal cannot create unexpected schema or modify ownership metadata. Verify actual privileges and backup/restore before using sensitive data.
- Confirm hosting and email provider boundaries, quotas, reliability and budget. Free-tier limits are a constraint, not an SLA. Keep legacy, synthetic staging and fictional portfolio demo isolated. A new paid service or real-school launch requires a separate explicit decision.

## 2. Application release gates

The existing `hostedStagingConfig`/`assertHostedTarget` paths enforce a synthetic marker, staging-named database, staging principal, exact HTTPS origin and mandatory MFA. Do not relax them. A future production pilot uses a distinct, reviewed runtime mode and target validation with all of the following conditions before authenticated school routes mount:

- Exact HTTPS origin and separate cookie audience/namespace; no cross-origin credential leakage. Explicit production mode independent of staging/development and no legacy public registration.
- Exact dedicated database and principal, verified connection target/primary/replica identity, marker bound to intended schema and approved deployment. Marker and required indexes are checked before route initialization. Missing or mismatched settings must fail closed without secrets in diagnostics.
- Distinct server-side session, encryption, provider and email-proof keys, secure storage/rotation and no real values in source, build, telemetry, screenshot or chat. Only variable names and categorical validation status may appear in diagnostics.
- Canonical identity and tenant membership integration, verified owner bootstrap, constrained invitations, pending student enrollment and independent approval, mandatory MFA and access-control checks integrated end-to-end. New mailbox proof never independently gains privileges. No alternate legacy route may bypass these checks.
- Distributed rate limits, bounded provider delivery, replay/revocation fences, redacted audit and failure paths. Test startup with invalid target, missing indexes, wrong marker, mixed modes, foreign identity, spoofed forwarded origin and unavailable critical dependencies.

## 3. Verification and go/no-go

1. Run CI against disposable replica and synthetic browser workflows. Verify all roles and cross-school isolation, concurrent writes, session invalidation, email verification/approval, recovery, redacted export, uploads and quota handling. Verify frontend accessibility and representative device sizes. Preserve separate CI results for each candidate commit.
2. Rehearse migration and recovery in an isolated fixture from an empty database. Do not restore real student records into development, stage or demo. Capture only aggregate counts/checksums that have been approved for the recovery exercise, without identity or grievance content.
3. Once code, configuration and identity proofing are reviewed, provide the accountable owner the exact manual configuration steps privately. Keep provider credentials and connection strings in the trusted service UI/password manager. Do not send them in chat. Verify names, expected target and successful categorized startup, not raw values.
4. Verify directly in the private production deployment using only approved fictional test records. Run a constrained email round trip and approved physical authenticator/passkey tests. Validate security alerts, audit and no active public registration path. Do not use the staging access token as a production credential.
5. Explicit go/no-go with the owner and security reviewer before importing or accepting real student identities. Begin with a small agreed pilot cohort; document rollback, incident response, support contacts and handling of confidential complaints. Do not publish production screenshots or links in the portfolio. Only fictional/demo material or expressly authorized redacted artifacts may be public.

## 4. Failure handling

A failed migration, any unverified owner/tenant boundary, uncontrolled send, unexpected data exposure, unresolved credential alert or failed required security test means stop rollout. Preserve evidence privately without sensitive payloads, contain/revoke affected scopes as appropriate with owner approval, and verify recovery before retry. Never weaken an authorization guard or disable secret prevention to make a test pass. A failed email-provider sandbox quota check alone must not grant access or trigger repeated sends.

Related decisions: [Production identity architecture](PRODUCTION_IDENTITY_ARCHITECTURE.md), [Production roadmap](PRODUCTION_ROADMAP.md), [Identity release gates](IDENTITY_RELEASE_GATES.md), [Hosted staging](HOSTED_STAGING.md), [Security](SECURITY.md).
