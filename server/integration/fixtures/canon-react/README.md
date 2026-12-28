# Real canonical staff React HTTP fixture

This is **only an owned disposable loopback integration test**, not a new route in the deployed GRS app. It imports the actual reusable React invitation component. Vite compiles the entry into a unique temporary directory, reads exactly named JavaScript/CSS asset bytes and removes that build directory. The existing test-only Express factory can serve those in-memory bytes at `/canon-react/` and exact allowlisted asset names. It refuses unrelated Host/origin values and unowned/non-loopback data. No runtime/server entry, public demo or release container imports this fixture; the existing `server/integration` Docker exclusion covers it.

The React shell resolves an actual HttpOnly cookie session, keeps the fixture CSRF token only inside a transport closure, uses same-origin and no-store fetch, refuses redirects and arbitrary paths, clears proofs immediately, aborts on session/scope changes and never mocks API responses. The UI's synthetic school-reference/operation selector is **not authority**; the existing server rechecks current identity, password/TOTP, owner grant, membership and recipient. The current fixture context endpoint lists actual operational memberships only; a real owner UI needs a reviewed separate capability/context endpoint. Invitation delivery remains a fake mailbox in the Node harness; no provider request or OTP-reading HTTP route exists.

The Persistent Chromium suite compiles this entry, opens the real fixture with its owned Mongo replica and tests separate owner/staff/outsider/other-school accounts; exact issued, verified, accepted and revoked receipts; staff access matching the accepted membership; wrong recipient and school denial; current owner proof, stale revocation, revoked invitation refusal, missing CSRF rejection, HttpOnly cookie isolation, no local/session storage, reflow at seven widths, no external request/page errors and sign-out isolation. The only configured browser route interception is to **block** external origins, never to fulfill fixture API responses.

## Run

CI, after its existing disposable replica and locked Playwright browser installation:

```sh
node --test server/integration/canon-react-transport.test.js
node server/integration/canon-react-browser.js
```

Use the existing CI integration environment and `GITHUB_ACTIONS` flag. For local compile-only/protocol checks without a replica:

```sh
node --test server/integration/canon-react-transport.test.js
GRS_ISOLATED_BROWSER_TEST=true node server/integration/canon-react-browser.js --compile-only
```

Compile-only is explicitly disallowed in CI. On the local development environment these checks passed (four transport tests, two allowlisted build assets); the actual Mongo-backed Chromium run must be verified in CI because the local database binary is blocked by the executor. No live/staging/release test is implied.

## Student UI handoff: exact current service contracts, not new HTTP routes

The production identity bootstrap/session and student HTTP adapters remain separate work. The current disposable service contracts are:

| Operation | Current service input | Response / UI requirement |
| --- | --- | --- |
| Start pending mailbox proof | `prepare({institutionId,departmentId,email})`, synthetic only | Private result contains scope with generated pending ID **and delivery OTP/challenge**. The reviewed HTTP adapter must never return the delivery object. Provide an exact pending/status receipt with selected school/department, opaque pending reference and expiry/attempt information only if the backend authoritatively supports it. |
| Settle provider outcome | `settle(scope,challengeId,outcome)`, internal only | `accepted` or `failed` is a provider outcome, not verified identity. No caller-supplied success or automatic retry. |
| Verify mailbox | `verify(scope,suppliedCode)`; scope is exact school, department, pending ID, synthetic email | Current result `{state:'email_verified'}` grants **no access**. Production must derive the scope and address/identity revision from authenticated persisted records rather than client address or role claims. |
| Independent eligibility review | `status(actor,org,pendingId)`; `decide(actor,org,pendingId,{departmentId,expectedRevision,decision,reason,eligibilityConfirmed,currentPassword,authenticatorCode})` | Exact `reviewDTO`: pending/school/department IDs, revision, state, verified timestamp, review deadline, reviewable flag, and closed decision/reason/decidedAt; activation timestamp when terminal. Choices are approve + `enrollment_verified` or deny + `enrollment_unconfirmed\|duplicate_application\|ineligible`. Fresh proof and explicit eligibility confirmation; no client reviewer, approval role, or default grant. Current reviewer is separately authorized *legacy synthetic* fixture, so do not pretend it is a canonical production owner. |
| Student activation | `activate(credential,{institutionId,departmentId,pendingId,expectedRevision})` | Response exact state `enrollment_activated`, next revision, enrollment ID, institution ID, department ID. Credential identity and session revision must be server-derived from current authenticated account; require fresh own password/TOTP. UI consumes exact approved receipt and never lets a user pick the revision, school, department or role independently. |
| Student context | `context(credential,{institutionId})` | Current private service returns identity ID, school and department IDs, enrollment ID/revision, role Student. Reviewed HTTP layer must explicitly allowlist only needed context fields. Context authority derives from current active enrollment and receipt. |

Before mounting real screens: implement a reviewed recipient account establishment/login, independent current owner authority, institution/campus/department eligibility, account/address-revision-bound proof at initiation, safely scoped status and review list endpoints (minimal private data, no public account discovery), exact state/expiry/version responses, distributed abuse limits/provider quota, secure cookie/session/CSRF, guardian/delegated access rules, retention, and production tenant separation. Replace the obsolete legacy registration workflow only after this boundary is proven. Keep all school/role/eligibility claims server-authorized.
