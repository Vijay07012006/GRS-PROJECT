# Private canonical pilot: real migration and guarded health startup

**Status: executable separate private migration/connector/health-only runtime; real school identity, provider and data routes remain closed.** This release path is no longer a hypothetical configuration manifest: the new entrypoints validate dedicated environment, establish an explicit separate connection, observe actual authenticated principal privileges *before* reading marker/catalog or constructing routes, provision a fresh private catalog, accept an independently signed release certificate and expose a protected health check. No command has been run against a real provider or database. Local tests inject no-network driver contracts; exact disposable CI exercises the real marker BSON validator. Existing `npm start` remains legacy/staging and refuses all private pilot targets and environment flags.

## Security boundary and sequence

- The real marker is `canonical-private-pilot-v8`, version 8, syntheticOnly false, health-only scope. It is not the synthetic v8 marker and cannot be substituted. Real schema/index digest is derived at execution from the exact canonical collection validators, ordered indexes and app/migrator privilege plans; the marker validator itself is distinct. Marker binding is domain-separated HMAC over exact host, replica identity, private HTTPS origin, approval reference and catalog digest with a private marker key. No school records are inserted.
- **Migration:** `pilot:migrate:init` requires exact separately authenticated migration principal and empty dedicated database. It creates marker first as exclusive reservation, then the actual collections, strict BSON validators and exact indexes. It observes catalog indexes/options/validators and emptiness; provisioned marker only after pass. Any existing/synthetic/partial namespace refuses. No drop, upgrade-in-place, account creation, role creation or provider send. `pilot:migrate:inspect` rechecks authenticated migrator and same provisioned empty catalog without DDL. A partial or failed migration stays stopped; do not retry, clear or delete anything until reviewed.
- **Independent certificate:** accountable school/security reviewer checks actual schema, approved principals, privacy and deployment, then signs a fixed-purpose Ed25519 receipt for *private-health-only* scope, not real-data authorization. Certificate exact schema/version/digest/binding/origin/approval/activation-key digest/issuedAt/expiry; maximum seven days. The independent signing private key never enters Render, Atlas or migration process. `pilot:migrate:certify` re-observes exact empty catalog as authenticated migrator, checks signature/freshness and changes provisioned marker to ready atomically. No certificate renewal, upgrade or automatic retry is allowed in this increment.
- **Runtime:** `pilot:runtime` requires authenticated dedicated app principal; no catalog metadata grants needed by runtime. It verifies the independently signed exact ready marker and private activation key digest before constructing Express. The app role can only read marker; its effective privileges are independently observed through `connectionStatus`. The migration principal has exact metadata grants required to inspect catalog. Health rechecks authenticated roles and marker/certificate per request. Certificate expiry or privilege/marker drift refuses readiness. No public health, legacy admin/student, owner/registration, staff/student, provider or arbitrary route injection exists. A health-only certificate cannot authorize school data operations.
- Exact approved external HTTPS host, verified exact proxy ingress IP(s), forwarded-proto HTTPS, no wildcard/multi-hop/spoofed headers, no proxy trust in Express. Protected GET `/health/private` requires separate bearer key, no-store/redacted response. Unauthorized direct socket/host/Origin/proxy/key refuses; other routes 404. No public health response containing database, host, marker or credential. Render ingress source addresses and single-hop header behavior must be independently confirmed; if the provider cannot supply an exact verified stable ingress boundary, do not activate. Use a private authenticated health monitor or TCP-only platform readiness if supported; do not make a sensitive readiness endpoint public to satisfy hosting.

## Exact manual values (only after separate approval, not now)

No user setup is required yet. Do not change currently working Render/Atlas projects. The following are consumed by the new private entrypoints when a distinct private pilot is approved:

| Common setting | Source and intended value |
| --- | --- |
| NODE_ENV | production |
| GRS_CANONICAL_PILOT_MODE | private-migrate for migration or private-runtime for health runtime |
| GRS_PILOT_ORIGIN | exact dedicated private Render HTTPS origin, grs-pilot...onrender.com; no path, port or legacy/staging reuse |
| GRS_PILOT_ATLAS_HOST | exact dedicated approved Atlas SRV hostname |
| GRS_PILOT_MARKER | privately generated 64 hex characters (32 bytes), same dedicated pilot marker material only in app and migrator |
| GRS_PILOT_APPROVAL_ID | opaque uppercase 8–64 character approved institutional/security reference (not student data) |
| GRS_PILOT_RELEASE_PUBLIC_KEY | independent officer Ed25519 public SPKI DER encoded base64url; never the private key |

**Migration environment:** distinct `GRS_PILOT_MIGRATION_URI` with exact user `grs_pilot_migrator`, database `grs_production_pilot`, exact approved host, `retryWrites=true&w=majority&tls=true&authSource=admin`; enter only through trusted private tool/secret manager. No app URI or legacy credentials. Set `GRS_PILOT_MIGRATION_CONFIRMATION` to CREATE_EMPTY_PRIVATE_PILOT_V8 for init, INSPECT_PRIVATE_PILOT_V8 for inspect, or CERTIFY_PRIVATE_HEALTH_ONLY_V8 for certify. Only certify receives `GRS_PILOT_RELEASE_CERTIFICATE` as base64url-encoded signed JSON receipt.

**Runtime environment:** distinct `GRS_PILOT_APP_URI` with exact `grs_pilot_app` user and otherwise same private target/options, distinct `GRS_PILOT_ACTIVATION_KEY` and `GRS_PILOT_HEALTH_KEY` private 64-hex values, never copied to chat/logs; `GRS_PILOT_RUNTIME_CONFIRMATION=PRIVATE_HEALTH_ONLY_V8`, `GRS_PILOT_TRUSTED_PROXY_IPS` comma-separated exact verified unicast IPv4 ingress addresses (no wildcard/CIDR/loopback), platform-provided `RENDER=true`, exact `RENDER_EXTERNAL_URL` and valid `PORT`. All three private key values distinct. No unused provider/auth credentials in this health-only runtime. Future actual identity routes require separately reviewed configuration; do not add them here.

**Independent signing:** the init/inspect result provides non-secret catalog/binding digests, approved reference, origin, scope/version and provisioned time. Generate activation-key digest offline with the exported `activationDigest` function; share only that digest with independent officer, never activation key. Officer signs exact canonical byte encoding returned by `payloadBytes` in `server/identity/private-pilot-catalog.js` (purpose grs-private-pilot-release-v8, scope private-health-only, approvalId, schemaVersion 8, catalogDigest, bindingDigest, origin, activationDigest, issuedAt, expiresAt; issuedAt at/after provisioned time, expiry maximum 7 days). Receipt is `{payload,signature}` where signature is Ed25519 base64url; pass base64url JSON privately for certify. Never use a locally fabricated school approval in a real deployment. This certificate proves a reviewed health-only release, not user identity or school authorization for actual records.

## Commands and go/no-go

These are intentionally separate from `npm start`:
- `npm run pilot:migrate:init` — exact empty approved database, independently authenticated migrator, creates real catalog and provisioned marker.
- `npm run pilot:migrate:inspect` — observes empty catalog and reports private review metadata.
- `npm run pilot:migrate:certify` — independently signed receipt + observed catalog; ready marker.
- `npm run pilot:runtime` — verifies actual least-privilege app principal and ready signed marker before listening; protected health only.

Do not run on real infrastructure before independent school/security sign-off, verified exact role definitions/actual effective privileges, private network ingress, backup/restore and incident plan. No actual role provisioning or authenticated Atlas live test is claimed. The current mock contract tests deliberately fail closed on wrong host/credentials/roles, invalid certificate, v6 synthetic marker, nonempty/partial DB, drift, expired certificate, activation mismatch and direct/foreign health requests.

## Next grouped feature integration (not a bypass)

Canonical staff invitation and student verified enrollment services should now use the shared v8 pilot catalog, stable account identity and server-derived current session/tenant authority. The existing synthetic fixture variants remain regression references. The future production adapter must introduce separately reviewed real email/identity/guardian/recovery policy, real provider and independent school signer governance, enforce transactional owner/staff/student scope and exact roles on every endpoint, and migrate or provision only approved accounts. A new reviewed production release scope/certificate and explicit route factory are needed before mounting any identity or grievance endpoint; the present health-only factory cannot accept arbitrary injected routes. School approval, privacy/retention, authenticated role tests and provider live-proof/recovery remain real blockers, not optional environment toggles.

## Separate, reviewed owner-mailbox provider candidate (v8)

`openIdentityProviderBoundary` is an unmounted server-side constructor, not a public route or command. It accepts the dedicated private configuration `private-provider-candidate` / `PRIVATE_PROVIDER_CANDIDATE_V8`; health-only and legacy entrypoints refuse that mode. The constructor verifies the same exact authenticated app principal and current signed real v8 marker before reading the actual registered institution and current owner-purpose signer. It refuses absent, disabled or changed institution/signer, wrong public key fingerprint, wrong registry digest, invalid/expired certificate, role drift and any change of the verified replica-set identity. A further independently signed release receipt, scope `private-identity-provider-v8` (maximum one day), binds the exact identity proposal digest, all three distinct reviewer public-key fingerprints, and a distinct private reservation-key digest. The release key cannot equal the three reviewer keys. The registry receipt is signed by the actual current registered school owner-purpose signer. This release is permission for a single reviewed owner-mailbox **delivery policy only**, not general identity route or account activation permission. The existing readiness verifier still returns `activationApproved:false`.

No secrets or real recipients are needed now. Future approved private process must load these **separately** from the base health config, from a private secret manager (not from HTTP input, GitHub, Vercel client variables or chat): `GRS_PILOT_PROVIDER_MODE` (`sandbox` or `live`), `GRS_PILOT_PROVIDER_BREVO_API_KEY` (dedicated provider credential), `GRS_PILOT_PROVIDER_SENDER`, `GRS_PILOT_PROVIDER_DOMAIN` (independently verified sender domain), `GRS_PILOT_PROVIDER_RECIPIENT` (one consenting initial owner), `GRS_PILOT_PROVIDER_INSTITUTION_ID`, `GRS_PILOT_PROVIDER_CONSENT_DIGEST` (approved evidence SHA256), `GRS_PILOT_PROVIDER_DAILY_LIMIT` (1–3), `GRS_PILOT_PROVIDER_RESERVATION_KEY` (distinct 32-byte private key, stable over restart). `readCanonicalProviderConfig` rejects other or missing names, legacy/provider sharing, invalid addresses or unsupported limits. The exact `providerPolicyDigest` includes mode, sender/domain, recipient, institution, fixed purpose, consent digest, daily limit and hardcoded Brevo HTTPS API endpoint; changing any value invalidates the signature review and requires a new release. Registry digest is derived by `providerRegistryDigest` from the observed active institution and signer IDs, revisions and registered key fingerprint. Reviewers sign the existing proposal/evidence contracts; the release officer signs `providerReleaseBytes` using the approved release key. No raw recipient or secret is in release receipts/evidence digests. Never send private inputs to the signing officer. Sandbox acceptance and actual provider acceptance are deliberately different statuses.

`createCanonicalBrevoDelivery` requires the opaque boundary capability and exact signed policy, with injected transport; there is no default network transport. `send` requires exact institution, recipient, purpose, 6-digit OTP, stable 48-hex challenge ID and a bounded server-clock expiry. It checks authorization before reserving and again before transport. Durable Mongo unique request claim is persisted before a daily quota increment; duplicate, failed quota, timeout, ambiguity or crash consumes the attempt (never automatic retry). Requests use no raw OTP, email or API key in reservation records. The key must remain stable across restart and overlapping releases; changing it can invalidate old duplicate/quota binding and therefore requires planned expiry/rotation. The adapter returns only bounded status: `provider_accepted` for live HTTP 201, `sandbox_validated` for sandbox HTTP 201, neither is mailbox possession or identity authorization. Redirects rejected, no provider response body consumed, no retry, 10s maximum timeout. Tests use generated fictional addresses, fake transport and disposable Mongo only; no real send, actual Atlas principal/provider check, or real recipient consent asserted.

**Remaining production work, not manual setup yet:** mount the v8 canonical core through a dedicated real-runtime implementation that does not reuse the disposable `.invalid` guard; require observed registry and governed institution/department/signer state on every operation; The existing canonical mailbox engine now has a separate real challenge constructor `createPrivateOwnerMailboxChallenge`: it accepts only the branded live adapter, derives the exact database and tenant/recipient from the signed provider capability, checks the pre-existing prepared ceremony and handle/CSRF, persists a policy-bound HMAC, accepts `provider_accepted` only for delivery, and verifies the user's code with limited attempts and atomic state transitions. Sandbox and synthetic transports cannot use it. It exposes only start/verify/dispose, not receipt signing, account activation, or routes. A separate `createPrivateOwnerActivation` service composes that challenge with an explicit `private-owner-activation-v8` release signature bound to the reviewed proposal, provider policy and three key digests. Provider-only release cannot create accounts. It prepares a tenant-bound ceremony; requires verified mailbox possession, fresh TOTP and a school signer’s ceremony-specific approval; fences current registry rows; and atomically consumes the proof/ceremony while creating the scoped owner account, credential, grant, authority and redacted audit. This code path is still unmounted and requires independent institutional/privacy/security approval and a reviewed release before any real data or credentials are used. A separate `private-owner-session-v8` release scope binds the reviewed proposal, exact school and owner identity, isolated session/MFA/rate keys and expiry. `openPrivateOwnerSessionRuntime` exposes only owner login, session/context, logout and revoke-all APIs after verified real DB principal, signed marker, approved registry and trusted HTTPS ingress. It uses distinct secure host-only cookies, same-origin/CSRF enforcement, durable replay/rate limits and registry/owner fences. No current executable mounts it; a dedicated reviewed real UI/launch path, recovery, staff/student live delivery and broader route authorization remain pending. Existing disposable owner issuer must continue refusing this production adapter. Staff invitation, student verification and nonowner account delivery require separately approved consented recipient policies, stable persisted challenge ID at each call, scoped school authority and purpose-specific templates; canonical membership delivery now includes the exact persisted challenge ID and institution ID, including verification in the private synthetic capture, but the live provider still permits only the reviewed owner purpose. Staff/student transport and real account activation remain disabled. No arbitrary email, signup or provider activation via inherited health-only cert. Provision actual private DB roles and registry only after operational review, independent school authority, consent, backup/restore, hosting ingress and exact runtime tests. Do not paste any new secrets or provision real student/staff accounts now.

### Private owner browser candidate

Two separate, unmounted factories now implement the real owner browser flow.
The existing health-only executable, synthetic preview and public demo still
do not load these factories.

- `openPrivateOwnerActivationRuntime` uses the exact signed provider boundary
  **and** independent activation release. It serves the fixed `/owner` setup
  interface and same-origin prepare, mailbox start/verify and completion APIs.
  The approved mailbox receives the code only when the signed live policy is
  enabled. The setup handle is HTTP-only; the separate CSRF cookie must match
  the request header. After creation, both ceremony cookies are cleared.
- `openPrivateOwnerSessionRuntime` requires the separately signed release bound
  to the newly created owner ID. It serves `/owner-sign-in`, login, session
  context, logout and revoke-all. The session cookie is HTTP-only and uses a
  separate CSRF cookie. It exposes no grievance, staff, student or public
  registration routes. A completed setup is not permission to start this
  separate runtime automatically.
- Both factories allow only fixed, no-store, same-origin browser assets at the
  exact HTTPS trusted ingress. API requests still require the pilot header,
  same-origin mutation and the appropriate CSRF proof; cross-site navigation
  is denied. Browser forms use no local storage, third-party scripts or dynamic
  HTML. The QR generator is bundled locally for the owner setup.
- All live-provider traffic, deployment, keys, real institution setup and
  access review remain separately authorized. Integration CI uses the owned
  disposable Mongo replica and mocked provider, including exact route denial,
  cookie handling, real transaction race and session revocation. Browser asset
  contract tests are not evidence of a hosted or real-mail release.

Before a real institution can operate GRS, finish staff/student identity
onboarding and membership-bound application routes, independent school
approval, recovery, privacy/retention, production backup/restore and release
verification. Keep the existing synthetic preview and original fallback until
the approved final runtime has passed deployment checks.

### Private staff/student account candidate

The same independently reviewed delivery framework now distinguishes owner
mailbox, staff-account and student-account purposes. Real member account
creation requires the exact live recipient and institution, a distinct
platform-signed member-account release binding the provisioning and MFA keys,
and a fresh signed approval from the institution's active provisioning signer.
The existing synthetic account-provisioning service cannot accept this live
delivery capability. The owner-only activation capability cannot use it.

The separate `openPrivateMemberRuntime` factory serves `/member/setup` and
bounded begin/verify/complete/revoke endpoints. It uses the existing atomic
account provisioning store, purpose-bound OTP digest, strict trusted HTTPS
ingress, host-only HTTP-only setup cookie and matching CSRF proof. It creates
one verified credential and records the audit outcome; **it does not grant
staff privileges or activate student enrollment**. A distinct institution
membership/eligibility workflow must grant access to a separately verified
account. No real member session, role, enrollment, external mail, or runtime
deployment is automatically enabled. Browser asset verification uses
intercepted requests, and the Mongo integration uses only the owned disposable
replica and mocked delivery.

### Member sign-in boundary

Verified accounts may sign in through a separate private member-session
candidate only after a platform-signed release **and** a school provisioning
signer's receipt bound to the exact release digest, institution, account ID
and staff/student purpose. The browser uses distinct host-only session/CSRF
cookies and the member-session API namespace. Password and TOTP replay
protection, rate limits, session version revocation and tenant-bound context
reuse the owner session mechanism without exposing owner authority.

The account is explicitly pending until a valid persisted membership or
enrollment exists. The member session does not create a relation or expose
grievance endpoints. It rejects owner identity, mismatched role type,
unapproved or revoked relation and foreign institution context. Actual
institution staff invitation and student eligibility activation routes still
need their own guarded owner/member workflow. No new deployments or external
email are enabled by this source change.

### Private membership approval workflow (review candidate)
The signed, institution-bound member and owner session adapters can optionally
attach canonical membership routes with a separately reviewed, recipient-bound
membership delivery capability and dedicated 32-byte proof material. The
existing account-provisioning delivery cannot be used for membership OTPs.
The private fixture binds the same database marker and release authority across
the provider and actor sessions; owner and member use different secure cookies.
Only the owner can issue, review or revoke, and only the approved member can
verify and accept their invitation or activate their approved enrollment.
Student eligibility evidence is independently signed by the active records
officer, separate from owner and account-provisioning signers. A completed
account setup alone never grants membership. The candidate reuses canonical
revision fences, transactions, challenge quotas, and source receipts.

The standard health-only and legacy entrypoints remain unchanged. No hosted
membership routes, real email, or actual student records are enabled by this
candidate. The disposable Mongo integration test exercises the two paths through
HTTP with simulated delivery and a monotonic test clock. Deployment requires
separate operational approval and verification.


### Institution administration and role-bound casework

The separate private registry operator capability verifies the authenticated
runtime principal and certified database marker. Each signed governance
command is bound to that marker, has a short expiry and one-time command ID.
It can register or disable school/department records and manage school
signers; it does not publish them, delete student records, or mount an HTTP
operator endpoint. The public/demo and private databases remain separate.

When an independently approved member runtime is explicitly constructed with
casework enabled, it serves the fixed, locally compiled React workspace at
`/member-casework` and mounts canonical grievance endpoints. Use
`npm run build:private-casework --prefix client` before starting this candidate.
The loader accepts only the exact manifest and its script/style files.
Pending or revoked members cannot access any cases; the server derives tenant,
role and membership from the signed session and persisted source proof.
Case creation, assignment, resolution, feedback and redacted audit retain the
canonical role and revision checks. No case data is stored in browser storage.
The normal health-only runtime remains unchanged; this candidate is not a
production school release until the exact build, HTTPS ingress, authorized
operator workflow, backup/restore, privacy approvals, and access paths have
been separately checked.
