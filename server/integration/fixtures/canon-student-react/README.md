# Canonical student React integration fixture

The unmounted `CanonicalStudentEnrollment` client component uses the actual v6 private pilot membership contract. This isolated entry exists solely for the persistent Chromium integration harness. The harness compiles exact JS/CSS bytes to a private temporary directory, serves them under an exact allowlist on its disposable loopback HTTP wrapper, and forwards every real API request to `createCanonicalPilotHttp`. No deployed runtime, route, public demo, release bundle, account schema or provider is changed.

The shell uses actual canonical login/session/logout, Secure Host-only HttpOnly session cookie, exact same-origin double-submit CSRF cookie/header, no browser storage, and generic errors. Its school/department reference and applicant/reviewer selectors are requests, not authority. On generic 401 it checks the real session only; it never retries a mutation. A changed identity or CSRF cookie clears the UI session. Independent signed eligibility JSON is masked, cleared after submit, never put in UI state or browser storage. The server independently verifies signature, current authority, scope, exact revision and account/session binding.

The actual browser test uses owned disposable Mongo migration, actual private synthetic account provisioning, independent generated school/mailbox/registrar signing keys, fake mailbox capture and fresh TOTP. It exercises separate applicant/owner/foreign-owner/outsider sessions, inaccessible pending scope, wrong then correct mailbox code, invalid then valid independent signed eligibility receipt, exact review-to-activation, current active role context, revocation invalidating that context, CSRF rejection, no stored proofs, keyboard receipt focus, responsive 320–1920 px reflow and logout isolation. API requests are never intercepted or fulfilled; only external requests are blocked.

After the existing disposable Mongo replica and locked Chromium installation:

```sh
node --test server/integration/canonical-student-react-transport.test.js
node server/integration/canonical-student-react-browser.js
```

For local compile-only setup without Mongo, set `GRS_ISOLATED_BROWSER_TEST=true` and append `--compile-only`; CI explicitly refuses skipping actual verification. The local component mock-only matrix passed 91 viewport/state checks across seven widths and 27 frontend tests, lint and both unchanged release bundles. No local actual Mongo-backed browser pass is claimed; the executor has previously refused to start fresh Mongo. The persistent integration must pass in CI before reporting true HTTP/Mongo browser evidence.
