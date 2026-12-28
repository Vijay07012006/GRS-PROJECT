# Production identity architecture proposal

**Status: proposed; not enabled in hosted staging.** Current synthetic `Admin` and `Student` models use separate global `loginKey` indexes and separate credential state. Direct modification of either model's email field is not a safe identity migration. Institution membership and identity must remain separate. The following design is a release gate for real school data, not an instruction to run a migration today.

## Decision: stable, global identity; tenant-scoped relationships

Each verified person has an opaque stable account ID. Canonical verified email is globally unique for new interactive accounts; email is a mutable verified contact address, not the identity primary key. A person can hold approved school-specific memberships and student enrollment profiles without duplicating the authentication factors. An authenticated account can select only institutions returned by its current verified membership/enrollment query. The server must derive the effective tenant and role from that relationship for every protected operation. Never infer ownership from a mailbox domain or a URL parameter. A school may require additional verified institutional contact information, but it does not own the user's login credentials.

This prevents a person with memberships at two schools from being forced into duplicate passwords. It also avoids collisions between current Admin and Student collections during an explicit migration. Do not merge pre-existing identities by matching an unverified email; a conflict requires independent verification and review. A real school may need shared family contact addresses or students without direct email; those cases require a separately reviewed guardian/delegated access flow, not one account pretending to be several students.

## Logical model

| Object | Scope and invariants |
| --- | --- |
| Identity | Stable opaque ID; canonical verified login key unique; disabled/session revision; no school-derived privilege |
| Credential | Identity ID; password hash, MFA encryption and passkey public credentials isolated from profile DTOs; session invalidation |
| School | Stable tenant ID, separate verified owner grant and operational status |
| Membership | School + identity + approved staff role; unique composite key, revision and revocation fence; owner grant separate |
| Enrollment | School + student identity + school-assigned opaque enrollment reference; department, verified eligibility, status; no grievance data in identity record |
| Pending enrollment | School + immutable pending reference, email proof state and independent approval; expiration and bounded retention |
| Staff invitation | School + canonical target email + intended operational role + issuer grant revision + expiry; no user-selected role |
| Email change | Identity + immutable old-address revision and proposed email, approval context, proof state and expiry; no direct admin overwrite |
| Security/administration audit | Scoped event ID, actor/reference, outcome and timestamp; minimum necessary metadata, no raw OTP, password, token or grievance text |

## Staff invitation: proof, approval, activation

1. School owner with verified current InstitutionAdmin membership and fresh password + authenticator proof issues an invite for one allowed operational role. The server fixes the school, target canonical address, expiry and issuer grant/revision; rate-limit issuance and reserve provider quota before delivery.
2. Deliver by verified channel; keep the secret out of URL queries, logs, analytics and public interfaces. A recipient proves control of the exact address. If an existing global identity already owns it, require their own authentication; otherwise follow reviewed account establishment and MFA setup. Proof is neither an authentication session nor membership.
3. In a transaction, fence active issuer authority, intended role, recipient identity, exact proof state and membership uniqueness. Consume once, create the school membership and append a minimal audit event. Revocation or expiration must prevent acceptance. Unknown delivery outcomes must not create another invite automatically.
4. Owner can revoke membership only within their own school. A revoke must not disable the same person's global identity or other school membership. Never allow an operational role to self-grant InstitutionAdmin or owner privileges.

## Email change: controlled approval, not administrative impersonation

A user who wants to change their verified login email must initiate the request from a current authenticated session and confirm fresh password + enrolled MFA. A school administrator approves changes to membership-linked institutional contact records, but cannot silently change a global login identity on someone's behalf. For a global login email, require the user's proof of the new mailbox, an old-address security notification when possible, and independent owner/recovery approval if the old credential cannot be used. If a school has an explicit reviewed policy that requires admin approval of login changes, store the school-specific approval and never expose accounts belonging to other schools.

The transaction must recheck account status, existing email revision, unused proof, unique canonical email and required approvals. Atomically update verified email, consume the request, increment session version, invalidate obsolete recovery/verification challenges and audit the transition. Keep passkeys and membership attached to the stable account ID. Notify verified old/new channels without including sensitive records. An address conflict must not reveal the conflicting person's identity or memberships. Recovery, ownership transfer, forced email changes and guardian accounts require separate documented authorization, not a direct database write.

## Activation gates

- New production origin, restricted database principal, migration/rollback plan, reviewed indexes, scoped provider configuration and authenticated sender, production data retention, school approval, privacy/security review and operational recovery. Existing synthetic and public demo environments never receive real student records.
- Prove tenant access independently of email; test duplicate/conflicting addresses, unverified recipient, stale issuer/session, cross-tenant acceptance, concurrent proof consumption, enumeration, expiration, revoke/accept races, recovery, session invalidation and passkey continuity. Keep a provable fail-closed boundary until the production identity and delivery path are implemented and independently reviewed.
- Delivery limits and institution approval are operational prerequisites; a free hosting or mail tier does not establish real-school privacy, security, or availability guarantees.
