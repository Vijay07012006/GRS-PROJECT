# Identity, enrollment and account-recovery release gates

The protected v2 workflow is an isolated synthetic pilot, not a real identity
proofing system. A reserved .invalid account or operator confirmation does not
prove a real person's identity. The default and production configuration keep
the pilot disabled.

## Enforced isolation

- Protected HTTP startup requires the exact fixed loopback synthetic replica
  URI, a randomly named disposable database, its private ownership marker,
  test/development mode, exact loopback frontend origin, no reverse proxy,
  and public enrollment disabled. Before listening, the DB connection must
  match the expected host/port, DB name, replica identity, primary and marker.
  Automatic schema/index creation is disabled for this protected path.
- Managed sign-in and provisioning require canonical reserved .invalid
  identities. The operator CLI refuses remote, unmarked and production targets.
  No public identity issuance or self-grant route. Existing role/account
  provisioning and reset services are scoped and transactional.
- Password recovery does not remove MFA, change owner, bypass authorization
  or issue a session. No public or operator shortcut to clear enrolled MFA.
  If a test authenticator is lost, stop that synthetic session and use a new
  explicitly provisioned fictional identity in the disposable fixture; never
  weaken lookup or authorization to regain access.

## Human and institution obligations before any real rollout

1. Institution designates an accountable identity/records officer and a
   separate security reviewer. Verify the institution, authorized staff,
   student enrollment and role assignment through approved institutional
   records and a trusted independent channel; do not trust self-submitted
   identity assertions or publicly available personal information.
2. Record only the minimum proof type, verification outcome, authorized
   verifier and time in a protected audit system; avoid storing identity
   document images or passwords in case records. Set retention, access,
   correction and deletion rules with the institution's privacy review.
3. Deliver initial enrollment through a time-limited, account-bound private
   channel, with independently confirmed possession and MFA setup. Do not
   directly map an unverified email domain or self-service registration to
   an institution role.
4. Password recovery requires a verified account and enrollment, one-time
   delivery, rate limits and revocation. Lost-authenticator recovery and
   owner transfer require separate independent human authorization,
   documented proof-and-review process, cooldown, access suspension,
   recovery audit, user notification via a previously verified channel,
   and post-recovery re-enrollment/revocation. Those real workflows are
   not implemented or authorized by this isolated demonstration.
5. Review role/tenant boundaries, backups, key rotation, access logging,
   distributed abuse controls and independent security/QA evidence before
   approving any production architecture or data migration.

No public data or real accounts should be imported into this project until
all applicable gates are satisfied and a separately authorized production
implementation exists. A public portfolio release may contain fictional static
demo interactions only, with no protected or real-data endpoint enabled.
