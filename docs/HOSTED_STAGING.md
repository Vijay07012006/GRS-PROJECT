# Hosted authenticated staging release track

This is a real full-stack staging candidate: first-party HTTPS UI, Express API, a dedicated Atlas replica-set database, and synthetic test accounts. It is **not** the public fictional demo and is **not** an approved real-institution production deployment. The previous production service remains off for auto-deploy. The local operator retains its exact loopback-only target.

## Security boundaries

- Separate `grs-staging` Render service (or `grs-staging-*`), explicit mode, exact HTTPS origin and dedicated Atlas `grs_staging` database and `grs_staging_app` user. MongoDB SRV/TLS, pinned Atlas hostname, writable replica primary, verified hashed owner marker and rate-limit indexes are mandatory. Ordinary production cannot use the staging DB if hosted mode is disabled.
- The one-time initializer is interactive only, rejects a nonempty DB, creates the expected indexes and provisions six separate password-protected synthetic identities transactionally. It never deletes a database, accepts credentials via command arguments, writes plaintext passwords or creates real student records. An unfinished marker refuses HTTP startup and must be reviewed; no automatic destructive retry.
- A private staging access key gates the app and APIs before normal login. The gateway serves a static, accessible, first-party form with a stylesheet hash CSP. Its document-only same-origin referrer policy is necessary for native browser form POST Origin serialization; missing, null, and foreign origins are still denied. The gate cookie is separate from the app session (Secure, HttpOnly, SameSite Strict, bounded expiry); it grants no role. Gate/global-auth and per-source authentication limits are shared in DB, with fail-closed behavior. Both student and staff MFA are mandatory. No public registration or legacy unscoped endpoints.
- Initial first-party UI/API deployment is on the **same Render origin**. Vercel's existing UI stays separate; do not route real API traffic to it until secure proxy/session/CSRF behavior is independently verified.

## Owner setup (after CI passes)

1. Confirm Atlas Cluster1 and the dedicated user `grs_staging_app` with `readWrite` only on `grs_staging` and restricted to Cluster1. Review all applications affected by project-level IP rules; remove the wildcard after verified replacement routes. Allow only the new Render service's outbound ranges and a temporary current operator `/32` for initialization. Remove the temporary operator rule afterward. Do not use an Atlas admin credential.
2. Make five distinct random values locally with Node crypto: JWT signing key, staging marker and access key each 32 random bytes as lowercase hex; staff/student MFA keys each 32 random bytes as canonical base64url. Save privately in password manager. Do not put values in terminal history, source, frontend, screenshots or chat.
3. Use the Atlas Drivers SRV URI for `grs_staging_app`, specifying `/grs_staging` before the query. Only approved URL options: `retryWrites=true`, `w=majority`, `tls=true`, `authSource=admin`, `readPreference=primary`, `appName` (safe letters/digits/hyphen/underscore). Percent-encode the password if needed. Save privately. The exact SRV hostname is the non-credential hostname after `@` and before the database slash.
4. From the verified checkout, install with `npm ci --prefix server`, then run `node server/provision-hosted-staging.js` in a private interactive terminal. Enter hostname, URI and marker when prompted; choose six different strong passphrases (minimum 16 characters, maximum 72 UTF-8 bytes), stored securely. Confirm `INITIALIZE_EMPTY_GRS_STAGING`. The receipt lists six synthetic addresses and roles only. Stop if refused; do not create collections or reset/drop DB to force a retry.
5. Configure a new manually deployed free Render Node service targeting verified source, root repo, build `npm ci --prefix server --no-fund --no-audit && npm ci --prefix client --include=dev --no-fund --no-audit && npm run build --prefix client`, start `node server/server.js`, health `/health`. Use exact service origin in `FRONTEND_URL`. `RENDER` and `RENDER_EXTERNAL_URL` are supplied by Render. Do not override or fake them. Set:

| Key | Value or source |
|---|---|
| NODE_ENV | production |
| GRS_HOSTED_STAGING_ENABLED | true |
| GRS_WORKFLOW_ENABLED | true |
| GRS_DISTRIBUTED_RATE_LIMIT | true |
| GRS_REQUIRE_STAFF_MFA | true |
| GRS_REQUIRE_STUDENT_MFA | true |
| PUBLIC_REGISTRATION_ENABLED | false |
| TRUST_PROXY | 1 |
| FRONTEND_URL | exact new Render HTTPS origin |
| GRS_STAGING_ATLAS_HOST | exact Atlas SRV hostname |
| MONGO_URI | staging SRV URI, private |
| JWT_SECRET | private 64 lowercase hex |
| GRS_STAGING_MARKER | same private 64 lowercase hex used in initializer |
| GRS_STAGING_ACCESS_KEY | separate private 64 lowercase hex |
| GRS_MFA_ENCRYPTION_KEY | separate private canonical base64url 32 bytes |
| GRS_STUDENT_MFA_ENCRYPTION_KEY | separate private canonical base64url 32 bytes |

6. Verify HTTPS health, native browser submission at the private access gate (including invalid-key and cross-origin denial), first-time MFA enrollment with an authenticator on all six accounts, role scopes, cross-tenant/role denials, case lifecycle and refresh persistence, report/evidence, recovery, logout and rate limits. Browser integration must verify the actual hosted ingress rate-limit source behavior and fail-safe global cap. Confirm no UI or API access without the gate, no live institutional data, no credentials in logs, and manual release only. Then determine supported Vercel integration separately.

No release with real student records until institutional verification, separate lawful identity/recovery/retention review, backup and recovery, operational security and migration gates in IDENTITY_RELEASE_GATES.md are satisfied. Free infrastructure has cold starts, quotas, and inactive Atlas managed backups. No claim of perfect security or production readiness.
