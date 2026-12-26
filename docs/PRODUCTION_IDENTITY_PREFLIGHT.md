# Canonical identity: production migration contract and offline preflight

**Status: reserved, not runnable. No real-school deployment or database changes.** The working browser-tested canonical staff invitation uses disposable Mongo and a test-only identity boundary. It cannot be mounted into real school infrastructure or repurposed by changing .invalid validation. The existing hosted staging and legacy application retain their current modes. The reserved pilot database `grs_production_pilot`, app principal `grs_pilot_app`, migration principal `grs_pilot_migrator` and `grs-pilot*.onrender.com` origin are refused by the current runtime, independent of the workflow flag.

## Executable contract

Run the synthetic preflight tests from the server workspace:
```sh
node --test test/production-preflight.test.js
```

The offline CLI `npm run preflight:identity` accepts a proposed version-7 catalog JSON plan on standard input, at most 64 KiB, using configuration only from its process environment. It never reads dotenv, opens a database or provider connection, writes files, detects actual deployed privileges, executes migration, creates accounts or enables routes. Do not run it with existing staging/legacy environment values. The v7 plan includes durable owner ceremony, mailbox proof, passkey challenge storage, canonical memberships and non-owner account provisioning, and cannot approve an in-place v1–v6 upgrade. A matching proposed plan exits 2 and reports configuration/catalog PASS but **releaseApproved:false**; malformed/unmatching input exits 1. The command is not a deployment readiness approval. Optional dedicated provider configuration is OFF by default or sandbox-only; report contains categorical status only. See PRODUCTION_PILOT_PROVIDER_AND_PRINCIPALS.md for exact variables and authenticated privilege verification.

The input shape and exact collection/index/action contract are executable in `server/config/production-preflight.js`; `server/test/production-preflight.test.js` constructs an entirely synthetic valid plan at runtime without stored keys. The contract requires exact collection names, strict-error validator mode, unique indexes (including ordered compound keys), open-only partial indexes and session/rate-limit TTL indexes. The implicit Mongo _id index is excluded from the plan. A marker and audit are separately permissioned: runtime marker find only, audit find/insert only. The plan contains requested actions, not a verified Mongo role grant or validator body. It does not assert actual privilege or data correctness. All standard identity mutation collections are currently planned find/insert/update; deletion, schema changes and extra privileges are denied, with session/rate-limit remove allowed. Further per-collection restrictions and validators require independent review.

### Private future configuration (names only)

| Setting | Intended value |
|---|---|
| NODE_ENV | production |
| GRS_CANONICAL_PILOT_MODE | preflight; active/unknown modes refuse |
| GRS_PILOT_ORIGIN | exact dedicated HTTPS Render origin, no path/port |
| GRS_PILOT_ATLAS_HOST | exact dedicated approved Atlas SRV hostname |
| GRS_PILOT_APP_URI | SRV URI scoped to the reserved pilot database and app principal, retryWrites=true, w=majority; TLS cannot be weakened |
| GRS_PILOT_SESSION_KEY, GRS_PILOT_MFA_KEY, GRS_PILOT_CEREMONY_KEY, GRS_PILOT_EMAIL_PROOF_KEY, GRS_PILOT_RATE_KEY, GRS_PILOT_MARKER | separate privately generated 32-byte hex values; do not copy existing staging/legacy values |

No actual values needed now. Do not enter these in Render until separately approved. The preflight manifest marker digest is domain-separated SHA-256 over the private marker; the marker plaintext and supplied inputs are never reported. A strict plan match does not prove independent generation, cluster ownership or that no same credentials exist elsewhere.

## Migration sequence and integration gates

1. **Institution authorization and threat/privacy assessment.** Identify the independent owner and security reviewer, agree student/guardian policy, retention and restore/incident plan. Review provider quotas, anti-abuse and data processing; free tier is not a production reliability or privacy undertaking.
2. **Separate database and least privilege.** Use a dedicated approved database/cluster policy, separate scoped migration/runtime principals, private origin and keys; no shared passwords or staging records. A migration utility must confirm exact SRV target, replica primary, immutable marker, empty pilot namespace, schema version and distinct approved migration authority; create strict collection validators and exact indexes, certify privileges and marker as ready only after verification. Rehearse failure and rollback with disposable DB. The runtime app must be incapable of changing marker/schema. This preflight does not create resources or implement the migration.
3. **Canonical production models and auth.** Define new collection-bound schemas with explicitly reviewed normalized email rules (no reuse/relaxation of fixture-only models), durable server-side sessions and token digest, MFA encryption/key version, password work factor, independent owner authority and passkey credential with exact RP ID. Build separate production adapter; verify current session/credential, fresh user proof and exact session revision server-side. Apply secure HttpOnly SameSite cookies, CSRF, distributed rate limits, strict DTOs, origin/forwarded header validation, no raw email/OTP logs. Retain current fixtures as security regression harness.
4. **Migration and owner bootstrap.** Never copy legacy/staging role or password hashes by matching email. Real owner must be approved via independent institutional records and mailbox possession, password/MFA setup and owner grant with separate authority. Provide an empty-database first-owner ceremony, auditable dual control and rollback. Legacy records, if ever imported, require explicit mapping, conflict handling and re-verification, no automatic identity merges or role inference. Prefer a fresh pilot instead of copying synthetic identities.
5. **Mount canonical routes only in a distinct runtime.** Begin with owner sign-in and school selection, staff invitation proof/acceptance, student enrollment/independent review and dual-mailbox account changes. Bind every operation to server-derived current credential, school/department membership and revocation fences; no alternate legacy auth endpoints. Confirm membership and enrollment are separate from global identity. Keep provider delivery off until transport/outbox quota, purpose-bound OTP, recovery, audit and redaction are independently reviewed. Separate institution contact approvals from global login email changes.
6. **Go/no-go.** Exact real Mongo schema validator/index/role verification, runtime startup guard and immutable ready marker, synthetic end-to-end tests before deployment; approved private fictional pilot tests for MFA/passkeys, mail, session revocation, cross-tenant isolation, abuse, backup/restore. Obtain independent security review and explicit institutional go/no-go before real student records. No public rollout or showcase until separate approval.

The existing pilot fixtures, pending proofs and workflows remain unchanged; the synthetic tests do not represent an operational production activation.
