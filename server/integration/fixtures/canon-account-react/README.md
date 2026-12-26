# Governed nonowner account React integration fixture

This standalone test-only UI uses the actual v7 signed canonical account provisioning HTTP API and the existing canonical student transport for independent sign-in and optional student application. The fixture compiles to a temporary in-memory allowlisted asset set and forwards every real API request to the guarded loopback adapter. It is not imported by a production route, public demo, release bundle or container.

A governed synthetic school and its distinct owner, provisioning and eligibility signers are registered using the actual fixture registry helper. The nonowner approval is independently signed and mailbox verification uses the canonical mock capture, not a real mail provider. The separate HttpOnly/Secure account ceremony cookie and readable anti-CSRF cookie are used only for exact account actions. A duplicate/invalid capability, changed cookie, missing prepare capability, unconfirmed closure or aborted request fails closed without replay. The current contract has no status/recovery endpoint: a reloaded existing ceremony cannot reconstruct private setup material, so explicit revoke is offered instead. Expiry and unknown outcome do not grant access or automatically retry.

The reusable component masks signed receipts, codes and password fields; clears them on submit; holds authenticator material only in ephemeral private memory, reveals a local geometry-only QR or manual key only on explicit request, and erases it on completion/revoke/expiry/unmount. Password confirmation is local, never sent. Account creation only confirms account purpose: no role, membership, enrollment or session. The user separately signs in, then follows the approved student enrollment or staff invitation workflow. The fixture exercises the actual student application transition and confirms a separate staff sign-in still grants no staff/student relation. Staff invitation UI mapping to the canonical private routes remains separate work.

Persistent real Chromium integration checks independently signed wrong/valid approval, cookie/CSRF, wrong then correct mailbox proof, local QR/key reveal and clearing, password confirmation, real account creation, no implicit role/session, separate sign-in for both purposes, actual student application without enrollment, existing-cookie reload and revoke/replay refusal, expired proof refusal and independent logout. The browser never fulfills API requests; external origins are blocked.

After the existing CI-owned disposable replica and locked browser installation:

```sh
node --test server/integration/canonical-account-react-transport.test.js
node server/integration/canonical-account-react-browser.js
```

The browser script refuses compile-only execution in CI. Local compile-only setup uses `GRS_ISOLATED_BROWSER_TEST=true` with `--compile-only`. Local component tests exercised 84 viewport/state checks at 320–1920 px with a temporary mock-only exact-contract adapter, and all 31 frontend tests/lint/release builds passed with unchanged bundle artifacts. The actual Mongo-backed browser test awaits CI: the local executor previously refused to start disposable Mongo. No real provider, public or production test is claimed.
