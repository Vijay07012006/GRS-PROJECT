# Signed edge preview Stage C1: isolated target, role and catalog contract

Base: GRS review commit `302262ac2c5d22a37aa90f02f0fefd71d84de60f`. This is an offline contract, not a release or migration. No Atlas connector, network requests, DDL, actual owner, email, school data, runtime route or deploy. Existing canonical v8 source remains unchanged; the legacy target reservation alone adds refusal of the new names and mode. Existing local, hosted, real health-only and staging resources must remain untouched. Never use this contract as a production approval.

## Separate configuration

Use one new database `grs_canonical_edge_preview`, app principal `grs_edge_preview_app`, migration principal `grs_edge_preview_migrator`, and exact custom roles `grs_edge_preview_runtime` / `grs_edge_preview_schema_migrator`. Roles are authenticated in admin with precisely scoped effective actions on that named database. All extra, inherited, repeated, wildcard or foreign resources/actions refuse. Existing identities, roles, URIs and databases are not accepted.

Do **not** generate real values yet. Later, only after migration, runtime, proxy/cookie and browser integration CI passes and the owner explicitly approves a separate hosted synthetic pilot, use these runtime/migration inputs privately:

| Both modes | Meaning |
|---|---|
| NODE_ENV | production |
| GRS_CANONICAL_EDGE_MODE | private-edge-preview for runtime; edge-preview-migrate for migration |
| GRS_EDGE_CONFIRMATION | PRIVATE_SYNTHETIC_EDGE_V1 for runtime; CREATE_EMPTY_SYNTHETIC_EDGE_V1 for migration |
| GRS_EDGE_EXTERNAL_ORIGIN | exact lower-case HTTPS Worker/account workers.dev origin; no slash, alias, query or port |
| GRS_EDGE_BACKEND_ORIGIN | exact dedicated HTTPS grs-canonical-edge-preview[-suffix].onrender.com origin |
| GRS_EDGE_ATLAS_HOST | exact new SRV host scope approved independently |
| GRS_EDGE_REPLICA_SET | exact measured Atlas replica identity, not a value guessed or inferred from URI; fixed Atlas shard-style syntax |
| GRS_EDGE_PUBLIC_SPKI | canonical 59-character base64url Ed25519 public DER/SPKI, verify public key only |
| GRS_EDGE_KEY_ID | lowercase SHA-256 of canonical public SPKI DER |
| GRS_EDGE_AUDIENCE_DIGEST | independently derived Access audience digest |
| GRS_EDGE_SUBJECT_ALIAS | random opaque 256-bit alias, not an email or Access token |
| GRS_EDGE_MARKER | independent random 256-bit marker secret |
| GRS_EDGE_FIXTURE_SEED | independent random 256-bit synthetic fixture seed |
| Runtime only | GRS_EDGE_APP_URI, GRS_EDGE_ACCESS_KEY, GRS_EDGE_OPERATOR_KEY, platform RENDER=true, RENDER_EXTERNAL_URL equal backend (not Worker), PORT 1024–65535 |
| Migration only | GRS_EDGE_MIGRATION_URI, no Render flags or PORT |

Both URIs must be exact MongoDB SRV, exact host/principal/path, nonempty credential, exactly one of each approved query parameter retryWrites=true, w=majority, tls=true, authSource=admin, readPreference=primary, no extra option, fragment or arbitrary database. Store privately; never send in chat/log/screenshots/commit. Runtime never receives migrator URI or Worker signing private key. All unapproved GRS_ vars and known legacy connection/provider values refuse, even if empty. No broad trusted-proxy configuration. The config exposes only branded public metadata in enumerable fields, with explicit internal access to secret material; do not log the config or access material for display. This is a source plan and not proof that Atlas has capacity, the hostname/replica corresponds to a newly approved synthetic cluster, a principal is provisioned or the Access policy exists.

## Catalog and limits

The exact canonical v8 schema digest is pinned to `72b89876bfea33599bf126654b6330a624a7171a2e47e685823a8a7ad7c07c07`. The edge catalog clones all canonical v8 collection/index definitions, substitutes a distinct `canonical-edge-preview-v1` ready/initializing marker contract, and restricts canonical address field validators in this dedicated synthetic target to reserved .invalid addresses. This is an additional data-layer defense, not a substitute for the canonical service synthetic identity guards. Two new collections:

- `pilot_edge_nonces`: exact keyId and domain-separated nonce digest, dates, ObjectId, exact expiresAt=receivedAt+10 minutes; unique ordered keyId+nonceDigest, TTL expiry zero. Runtime insert only; no search, update or removal privilege.
- `pilot_edge_quotas`: exact domain-separated bucket digest, subject/global scope, general/asset/total lane, minute/day period, aligned UTC window start, hits and exact expiry window end+10 minute grace. Ordered unique bucketDigest+windowStart, TTL zero. Per-scope and lane max enforced by strict validator; runtime find/insert/update only, no removal. Subject: 20 general/minute, 60 assets/minute, 1000 total/day; global: 30 general/minute, 80 assets/minute, 1200 total/day. Assets have separate bounded minute budget; share daily total across all lanes. These are conservative **unmeasured candidate limits**, not release SLA. Quota key digest excludes key ID to prevent signing-key rotation resetting budget. Request classification comes from exact B1 manifest, never client field. Future durable storage must atomically reserve all four counters in one majority transaction, compare current count below cap and never retry an ambiguous result. No quota store or transaction implemented here. Runtime no nonce reads or TTL manual deletion. No existing quota permissions are broadened.

Migration role: enumerate exact target catalog/index metadata; find/create collection/create index on enumerated collections; marker insert/update only. Empty-only migration must refuse pre-existing marker, collection, partial initialization, foreign target, wrong authenticated principal/host/replica, and observed drift. No automatic drop/retry, broad role grants or production startup DDL. Runtime read-only marker and existing narrowly enumerated canonical actions; no metadata privilege expansion for runtime. Catalog digest binds all validators, ordered indexes, exact role plan, base version and quota limits. Observed metadata check rejects extra/missing collections, validator options, unexpected index modifiers/ordering, TTL drift, and when supplied, nonempty collection counts other than exactly one marker. It compares metadata supplied to it and cannot independently measure a live database. A later separately authenticated migration checker must obtain actual rows/indexes/counts itself, not accept a claimed manifest from API input or a caller supplied mock. Catalog verification is separately certified before runtime; runtime must verify scoped marker on startup and protected request. No runtime role can self-issue a ready marker. The contract returns releaseApproved:false.

Marker HMAC binds exact catalog and fixture digests, dedicated DB and both user/role names, exact Atlas host and independently pinned replica identity, Worker/browser and Render/backend origins, pinned Ed25519 public key hash, Access audience digest and opaque subject alias. Exact fields/state/time required and HMAC checked constant time. Ready marker does not by itself authorize release, Access user or real school data. Migration marker uses syntheticOnly:true, ready has exact creation/readiness dates, initializing cannot pass ready check. No actual marker rows written.

## Remaining integration gates

1. Runtime and migration must call separate authenticated connector, compare exact driver SRV host and TLS/user/authSource/db, actual hello replica and primary, actual effective privileges then exact observed catalog before marker readiness. Exact catalog digests must be tied to independent reviewed migration evidence; no application startup DDL, no broad role.
2. Separate branded runtime capability after scope verification. Preserve unrelated existing modes; reject edge config from all old entrypoints (legacy target guard already extends; audit all standalone mode-specific parsers during integration). Recheck marker before protected work, never accept fixture assertion as real provider/role evidence.
3. Durable atomic quota + nonce adapters, raw B2 admission, canonical route/session/CSRF body bridge and exact edge-specific browser cookie/RP. Existing B2 disposable adapter is CI-only, not usable by hosted runtime.
4. Actual emulated Worker/Access + Mongo/browser acceptance, tenant and role checks, signed assets, owner/staff/student workflows, passkeys, revocation, no direct unsigned Render path. Confirm actual Access configured policy/aliases and free provider account quotas, dedicated new target and exact roles. Stop on unavailable role actions, unsafe network scope, mixed environment, drift, actual provider mismatch, unexpected charges or a request to use real data.
5. No manual setup or secret generation while C1 is standalone. No public hosting or school data. The approved next hosted phase must explicitly prove private synthetic boundaries and user approval.

## Offline verification

`node --test server/identity/edge-preview-contract.test.js` — 7 tests passed. Verified independent config branding and redacted enumerable secret material, strict modes/origin/URI/SPKI/role/replica parameters, legacy refusal of reserved edge targets, marker binding and tamper/initializing/refusal, exact effective role privileges, strict observed metadata/index/TTL and synthetic email constraints, bounded four-counter plans and total limits. All keys and synthetic mock URI credential components generated per run; no real URI or provider call. Syntax checks passed. No actual Atlas roles, migration, Mongo schema acceptance, quota concurrency/TTL or runtime admission asserted by these pure tests.
