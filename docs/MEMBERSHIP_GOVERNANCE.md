# Membership governance

The protected development/test workflow supports invitation-only **joining of pre-provisioned staff identities**. It does not expose public account creation, general-purpose staff searches, self-grant, privilege editing, owner transfer, email delivery or password reset. This boundary is intentional: account identity is provisioned through separately verified operators, not by possession of a shared link. An isolated synthetic [operator provisioning procedure](IDENTITY_PROVISIONING.md) creates canonical staff identities and initial owner grants. Production identity verification, recovery and MFA remain separate work. An inviter must have both a current verified InstitutionAdmin membership and a separately provisioned, active institution-owner grant. A normal InstitutionAdmin retains campus/department administration but cannot invite or revoke staff.

## Authority matrix and lifecycle

| Authority | Allowed | Explicitly denied |
|---|---|---|
| Institution owner + InstitutionAdmin | Invite independently verified account ID into operational role; cancel invite; revoke operational membership; view invitation register and audit | Self-invite, creation of owner/InstitutionAdmin grants, cross-institution changes, account-wide deletion |
| Pre-provisioned authenticated staff | Share own opaque account ID privately; accept token addressed to own identity | Choosing role or institution, reuse or forwarding token to a different account, signup as staff |
| Ordinary InstitutionAdmin | Scoped directory and unit administration | Invitation issuance or revocation |
| Auditor | Redacted membership event API | Account IDs, token/hash, grievance narratives and writes |

Issued roles: Triage, Resolver, Supervisor, Auditor. Each invitation is random 256-bit material, returned once in a no-store response; only SHA-256 digest is stored. The recipient must sign in as the named pre-provisioned account and paste the token into the protected invitation acceptance page. Never embed it into URLs, logs, source, screenshots, clipboard automation, or public channels. There is no email notification. The 24-hour expiry is enforced in both the lookup and atomic consume update. A cancelled or expired invitation cannot create membership. A pending unique index prevents duplicate pending invites for an institution/account. An expired pending invitation can be transitioned to expired and reissued. Accepted or historically revoked members cannot be reinvited by the current HTTP workflow. Revocation keeps historical membership and invalidates institution-scoped access at the next authorization check; it does not disable an account globally or reassign old cases automatically.

The transaction checks current recipient session version, current issuer owner/membership/account status, and fences actor and membership documents. Token consume, membership creation and audit event creation commit together. Revocation updates the same fenced membership row used by workflow operations; concurrent use of a revoked grant must re-evaluate authorization. Actor identifiers are stored in the database for internal accountability. Redacted auditor DTOs expose subject reference, kind, role and time only. Logs never include tokens or identities. This is not a guarantee against privileged database tampering.

## Routes

`/api/v2/institutions/:institutionId/governance` (protected pilot only):
- GET `/capability`, `/invitations`, `/events`; `events` also available to scoped Auditor.
- POST `/invitations` with `targetAccountId`, operational `role`; return secret token once.
- POST `/invitations/:invitationId/revoke` or `/memberships/:membershipId/revoke` with an empty body.
- POST `/api/v2/invitations/accept` with `token` only and a current staff session; same-origin policy and rate limit apply. No invite token is a login credential by itself.

## Provisioning and release

The isolated integration/browser fixtures create required collections and indexes and assign one synthetic owner. The application fails closed when required unique/index predicates do not exist. The production feature gate remains OFF and refuses activation in production. Do not provision actual staff or copy actual account IDs into test fixtures. Before future release, design and independently test a verified initial-owner/staff provisioning and recovery procedure, identity proofing, MFA, session controls, credential rotation, backup and migration. Real account provisioning requires operator approval and separate private setup; no new production environment variable or actual invitation is required for this increment. Keep the existing Render configuration and production data unchanged.
