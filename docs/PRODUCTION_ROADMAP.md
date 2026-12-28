# GRS: institutional pilot and production readiness

GRS exists to give an institution a dependable, privacy-conscious way to receive, triage, resolve and review grievances. A real school pilot is a different trust boundary from the fictional public demonstration or the protected synthetic staging environment.

## Release phases

| Phase | Scope | Acceptance evidence |
| --- | --- | --- |
| 1 | Account preferences, password change, authenticator setup and session protection | Role-scoped account settings; fresh proof for sensitive mutations; revocation tests |
| 2 | WebAuthn/passkeys | Exact-origin and account-bound credentials; replay and removal tests; real device verification |
| 3 | Verified email and identity onboarding | Controlled provider delivery, pending email proof, institution-bound staff invitations, verified enrollment approval, safe email changes; no privilege from email alone |
| 4 | Production tenancy and data lifecycle | Separate origin, database and app principal; tenant-scoped access with indexes; migration, backup/restore and retention tests |
| 5 | Permissions and institutional governance | Explicit role/permission matrix, independently authorized owner bootstrap, least privilege and revocation tests |
| 6 | Grievance operations | Triage, assignment, escalation, resolution, appeal, confidential evidence, audited reporting and bounded notifications |
| 7 | Accessible, responsive and efficient interaction | Role-specific browser scenarios across phone, tablet and desktop; keyboard navigation, bounded overflow, measured bundle and response targets |
| 8 | Release assurance | Security regression, secret/dependency checks, staged deployment, rollback, incident response and independent review |

The protected staging and canonical preview continue to use synthetic identities. The current canonical candidate has isolated CI evidence across identity, tenancy, permissions, grievance operations, browser behavior and release checks; the production-specific acceptance criteria are not all complete. Real email delivery, institution verification, hosted tenancy, production operational controls and the final release decision remain separate gates. See [current release readiness](SHOWCASE_READINESS.md) for exact-commit evidence and remaining obligations. No phase is a guarantee of complete security.

## The institution owns membership, not personal credentials

The initial real institution owner must be created through a separately authorized, audited bootstrap after independent verification of the institution and owner; never repurpose a fictional account or overwrite an existing password or email directly in MongoDB. A verified email alone establishes mailbox control, not authorization to manage a school.

Staff invitations bind the immutable institution and intended role server-side. Enrollment requests remain pending until mailbox proof and independent institutional eligibility review both succeed. A student's public registration must never grant staff privileges. Users prove ownership of a new email before a change becomes active; an institution administrator approves membership-linked changes, and the service revokes affected sessions and records the change. Notify the previous verified channel where appropriate and do not disclose confidential records, raw credentials, or verification codes.

An institution administrator cannot view passwords, authenticator secrets, passkey private keys, or another institution's data. Support and recovery are distinct authorized workflows with auditability, not database edits or universal administrative bypasses.

## Tenant data and pilot boundaries

- Resolve tenant from the authenticated membership and server authorization context. Every case, evidence, user membership, enrollment, report and write predicate must enforce that tenant; do not trust a client-supplied tenant identifier alone.
- Use explicit indexes and unique constraints appropriate to each tenant, with cross-tenant negative tests and transactional consistency checks. Keep owner grants, membership and identity lifecycle separate from grievance content.
- Before processing real student records, agree with the institution on permissions, confidential grievance handling, retention/deletion, recovery, privacy obligations and incident notification. Minimize enrollment evidence and collect only what is required. Do not copy real records into staging, fixtures, screenshots, logs, or the public demo.
- Keep production credentials, database users, network allowlists, origin, environment and provider quotas separate or appropriately scoped; build secrets stay server-side. Require independent review before a real-school pilot.
- The public portfolio should use fictional or expressly authorized redacted material. It does not receive access to a school's private application.

## Pilot acceptance

1. Confirm institution approval, accountable owner and operator/security contacts; create an isolated production tenant and backup/recovery test.
2. Exercise all roles with fictional records, including denial of cross-tenant reads/writes, duplicate/replayed verification, incorrect permissions and confidential case access.
3. Verify real email onboarding only with explicitly approved recipients and capped delivery. Test user consent, rejection and recovery paths.
4. Verify responsive UI from narrow mobile to desktop, keyboard/assistive access, real-browser login and session revocation. Establish realistic performance measurements before making claims.
5. Start with a small approved cohort, monitor reliability and access audit, and define the escalation and rollback contacts. Expand only after review; free hosting is not an uptime SLA or a reason to process student data without review.

Related: [Identity release gates](IDENTITY_RELEASE_GATES.md), [email onboarding](EMAIL_ONBOARDING.md), [role model](ROLE_MODEL.md), [security](SECURITY.md), [reliability](RELIABILITY.md), and [DevOps](DEVOPS.md).
