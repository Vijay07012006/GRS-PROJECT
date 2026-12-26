# Personal account security and authentication

The authenticated GRS workspace is a synthetic-only, access-gated hosted staging environment. The public portfolio demo remains separate and makes no authentication requests. Real enrollment, mailbox verification, consent, institutional identity proofing and production release are not enabled by these changes.

## Role-independent settings

Student, Triage, Resolver, Supervisor, Auditor and Institution Admin use the same authenticated account settings surface, without inheriting one another's permissions. The server derives account identity from a verified session, never from an arbitrary account ID in a request. Profile identification and current workspace role are read-only. The system/light/dark preference is device-local and is the only new value persisted in browser storage.

## Password and authenticator

The initial enrollment challenge presents a locally generated QR and manual Base32 setup key on demand. Both contain the same TOTP enrollment secret and are sensitive; scan privately, never screenshot, log, transmit to a QR service, or store them in browser storage. Confirm the six-digit code to enroll. Codes expire and used time steps cannot be replayed. Mandatory MFA is not user-disableable in hosted staging. There is no public MFA-reset or privileged bypass.

Change password in Account & Security using the current password, a new distinct passphrase (at least 16 characters, no more than 72 UTF-8 bytes) and a fresh authenticator code. The server verifies the current account, proof and expected state, hashes the new password, atomically changes the credential and session version, and clears the active cookie. All previous sessions become invalid; sign in again with the updated password. Legacy password-change routes must not bypass this control in the protected workflow. The security activity display exposes bounded, allowlisted events for the signed-in account only.

## Passkeys (WebAuthn)

An already enrolled, verified synthetic student or staff account may register up to eight passkeys in Account & Security. Use the current password and a fresh, unused TOTP code to authorize registration or removal. The authenticator creates and retains its private key; GRS stores only the public credential material, opaque account handle, device label, sign counter, backup status and timestamps in a bounded embedded account record. Raw credentials and outstanding challenge values are not included in account DTOs or logs. Challenge digests expire after five minutes and are atomically consumed; the server checks the purpose and session version. Registration and authentication require user verification, exact HTTPS origin and relying-party ID (or explicit loopback test origin), valid challenge, expected type, and account/role binding. Unsupported or cancelled browser flows fail without changing the existing login path.

Passkey sign-in requires the account's assigned email, a discoverable credential with the matching opaque user handle, and verification by the device. It is available only after mandatory TOTP enrollment, with active institution membership or verified student enrollment. No passwordless bypass of the enrollment boundary exists. Credential removal consumes fresh proof, invalidates all sessions, and clears pending challenges. The existing password + authenticator flow remains available. A passkey enrolled on the staging domain cannot be silently reused on a different production domain; re-enrollment is required after migration.

The staging deployment uses the existing validated database and account documents, with no separate passkey collection, database credential or network service. Real hardware passkeys should be checked by the owner during manual acceptance; automated Chromium tests use a disposable virtual authenticator, not the owner's device or credentials.

## Verification and release

Exercise with disposable synthetic identities only. Check the settings on all six roles, theme persistence and mobile layout, successful and rejected password changes, TOTP replay, wrong account/session/role and stale-session denial, recovery and logout. Ensure the static portfolio artifact still has no protected API routes. Run unit and real isolated replica-set integration tests, browser verification, dependency and secret scans, and live access-gate/health checks before a staging release. Keep auto-deploy off and leave old services and databases untouched.

No real mailbox or identity should be provisioned until the independently verified production release gates in [IDENTITY_RELEASE_GATES.md](IDENTITY_RELEASE_GATES.md) have been satisfied.
