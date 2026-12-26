# Durable owner ceremony and canonical HTTP boundary

The canonical migration is now **v8, fresh isolated namespace only**. Existing v1/v2/v3/v4/v5/v6/v7/legacy/staging databases cannot be upgraded in place or used by this adapter. A dedicated collection stores the expiring owner setup ceremony. Its strict validator enforces prepared (encrypted seed required), claimed (seed removed and private claim digest required), and completed/failed (no seed or claim digest) states. Unique opaque handle/ceremony identifiers and a TTL index are inspected from the actual Mongo catalog. A dedicated root key derives separate AES-GCM seed and HMAC handle/claim subkeys; the seed envelope is bound to the exact institution, synthetic email, ceremony and timestamps. No plaintext seed or raw bearer is stored. The setup bearer is sent only as a Secure host-only HttpOnly cookie; the TOTP setup key is disclosed once in the private successful setup response. Setup is not a login or owner privilege.

The completion call atomically claims a current ceremony and removes its encrypted seed, then proves both independent school and mailbox signed receipts, strong password and TOTP. Same claim/identity/time/proofs are rechecked inside the account/credential/owner-grant/authority/audit transaction; receipt completes only when those inserts commit. Invalid claims become terminal; if interrupted, claimed remains non-reusable and TTL removes it. The expiry guard is immediate, Mongo TTL cleanup is eventual. A new adapter with the same trusted keys can complete a still-prepared ceremony across restart. Concurrent completion has one winner.

## HTTP contract (unmounted elsewhere)

`server/identity/production-auth-http.js` is an actual Express adapter exercising the same canonical service/DB, not a client-only simulation. It can listen only in the existing disposable loopback rehearsal with exact Host and Origin, loopback remote socket, no proxy forwarding, same-origin fetch metadata/custom header, bounded JSON, redacted responses and no-store. Session/ceremony cookies are Secure, host-only, HttpOnly, SameSite Strict and path=/; the CSRF cookie is Secure host-only SameSite Strict and is compared with an exact header plus the persisted HMAC digest. Missing, duplicate and malformed cookies refuse. Login returns no raw bearer/CSRF in JSON. Logout/revoke invalidate the session and clear cookies. Auth transport has source limits; the core maintains durable global/identity rates. The test uses a manual HTTP client over fixed loopback with real cookies and Mongo, not an HTTPS browser certification. The production runtime refuses reserved pilot target, and no hosted path mounts the adapter.

| Endpoint (under /api/pilot) | Private action |
| --- | --- |
| POST /owner/prepare | Create setup ceremony, private TOTP setup key and cookie |
| POST /owner/complete | Consume cookie-bound ceremony, independently signed school approval, internally verified/consumed mailbox proof, password and TOTP |
| POST /login | Verify password/TOTP and issue session plus CSRF cookies |
| GET /session | Current account session summary |
| GET /context/:institutionId | Current independent owner grant + authority for exact school |
| POST /logout | CSRF-protected revoke one session |
| POST /revoke-all | CSRF/fresh password/TOTP-protected version bump and revoke all |

## CI evidence and remaining gates

The real Mongo tests exercise concurrent completion across core instances, failed/expired claim denial, ciphertext-only persistence, exact role and session fences. Real HTTP integration creates the ceremony via one adapter, shuts it down, creates another over the same migrated replica, completes with independent signed synthetic receipts, logs in, checks own/foreign school, tests wrong/missing/duplicate cookies and CSRF, logs out and rejects replay. No external email or school data, no actual provider calls or browser/TLS production claim. Production route mounting still requires reviewed dedicated HTTPS origin/host/reverse proxy, production migration and independently authenticated least-privilege app/migrator, durable source-based distributed limits, independent school authority signing service with rotation and revocation, actual mailbox proof via verified sender/provider sandbox, privacy/security/recovery and school approval.

Canonical passkey registration/sign-in now has its own persistent challenge collection and exact localhost browser rehearsal. Next: verified mailbox OTP issuer with delivery quota/abuse fences, then staff invitation and student enrollment adapters with fresh server-derived owner authority checks. No manual credentials or new paid resource needed now.
