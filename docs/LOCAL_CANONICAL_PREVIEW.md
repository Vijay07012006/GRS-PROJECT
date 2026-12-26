# Local human-test canonical preview (v8)

This is the zero-cloud-cost alternative while free Render's inbound proxy identity/header contract remains unverified. It serves the same compiled private React UI and actual canonical owner, credential/passkey, staff/student, grievance/account-security APIs against a fresh, disposable MongoDB replica namespace. There are no external email requests, real credentials, real school records, or linked hosted/legacy databases. It does not establish production or hosted readiness. Never put real records or personal data into narrative fields.

## Guard and cleanup

`preview:local` binds only `127.0.0.1` and uses a fixed browser origin `http://localhost:4080` (or one explicit valid local port). Chromium treats loopback localhost as a secure context; passkeys retain user verification and exact `localhost` RP, secure HttpOnly cookies and same-origin CSRF. No HTTPS certificate warning override, public tunnel or LAN bind. Existing hosted origin, proxy and real-school guard remain unchanged; local env is refused by legacy/hosted/real modes. Foreign hosts, foreign origins, all forwarded headers, wrong access/operator keys and stale cookies deny. Use a dedicated clean Chrome/Edge browser profile with no other untrusted localhost apps running (cookies are host-scoped, not port-scoped), not a remote browser or Safari; verify `window.isSecureContext` in the browser if passkeys unavailable. Do not disable certificate or browser security features.

The CLI never accepts a Mongo URI, Atlas credentials, host override, alternate database or external sender. It uses the existing fixed `127.0.0.1:27029`, `grsrs` owned-disposable guard, generates a fresh random `grs_test_*` namespace, migrates v8, and seeds only fictional governance. A new run creates new fixture accounts and keys. Normal Ctrl+C closes the app and reports CLOSED only after the exact verified owned disposable database drop is acknowledged and its catalog is empty; if cleanup is refused or interrupted, do not manually drop anything: report the redacted status and stop only the dedicated Docker project after confirming its identity. No real database deletion is possible through this CLI. Separate access and operator gate keys are used only in the local process. Captured `.invalid` codes are private operator-only, one-read, expire and do not survive restart. The current synthetic recovery policy requires independent manual review (no automatic bypass).

## Invitation recovery and preview version changes

After signing in again, an authorized owner or intended recipient can load an exact invitation reference in the staff invitation panel. The server reports the invitation deadline separately from the mailbox-code deadline; an expired code alone is not membership approval or overall invitation expiry. If the code is no longer usable and the invitation is still open, the owner reviews the current revision and explicitly revokes using fresh owner credentials, then issues a replacement. The recipient reloads the new reference and verifies it with their own fresh proof. Do not issue duplicate invitations, share a code or use another role's authenticator. The current invitation-status browser test exercises this sequence against actual disposable MongoDB.

A running local preview does not hot-upgrade its server or preserve its in-memory mailbox and gate state across restart. A fresh run creates a new owned disposable namespace. Before closing an older preview, confirm the user accepts discarding its fictional test state; do not patch active assets, import its database externally, bypass guards or stop unrelated services. Use one verified preview at a time on memory-constrained devices.

## Windows manual steps (after exact CI and user approval)

1. Use a separate reviewed source checkout, not your existing project workspace. Open PowerShell in its root. Confirm Docker Desktop engine is running, then `Get-NetTCPConnection -LocalPort 27029 -State Listen -ErrorAction SilentlyContinue`. If anything is listening, stop here and ask for help; **do not stop or reuse any existing service**. Confirm local browser port 4080 is free too; if needed choose another port in explicit `GRS_LOCAL_PREVIEW_PORT`, not a different Mongo port.
2. Use existing pinned `compose.integration.yml` in this exact checkout. Choose a unique disposable compose project name in this PowerShell session, for example `$p='grs-local-preview-'+([Guid]::NewGuid().ToString('N').Substring(0,8))`. Run `docker compose -p $p -f compose.integration.yml config --quiet`, then `docker compose -p $p -f compose.integration.yml up -d --wait --wait-timeout 100`. Verify `docker compose -p $p -f compose.integration.yml port mongo 27029` returns exactly `127.0.0.1:27029`; if not, refuse to start app. The pinned service is isolated with 1 GiB limit, single replica, local-only port and volumes unique to the compose project; no existing service, named volume or external DB reused. Do not use `docker system prune` or `docker compose down` on another project.
3. Initialize once using PowerShell stdin (avoids previous native argument quote issue):

   ```powershell
   @'
   const r=rs.initiate({_id:"grsrs",members:[{_id:0,host:"localhost:27029"}]});
   if(r.ok!==1)quit(1);
   '@ | docker compose -p $p -f compose.integration.yml exec -T mongo mongosh --quiet --port 27029
   ```

   Wait a moment, then run:

   ```powershell
   'print(db.hello().isWritablePrimary===true?"PRIMARY":"WAIT")' | docker compose -p $p -f compose.integration.yml exec -T mongo mongosh --quiet --port 27029
   ```

   Continue only when `PRIMARY` appears. If initialization refuses, do not reconfigure an existing replica. Report redacted error.
4. Install and build the reviewed locked packages: `npm ci --prefix server --no-fund --no-audit`, `npm ci --prefix client --no-fund --no-audit`, `npm run build:preview --prefix client`. No deployment, `.env` import or real provider config. Ensure local `MONGO_URI`/legacy/hosted app env variables are not set in this terminal; the CLI refuses them rather than reusing them.
5. Generate and save two independent 64-character lowercase hex random values privately in password manager (local access and local operator only; not existing passwords or Render keys). Enter through a masked prompt, never paste to chat/history or print. In the same dedicated PowerShell terminal:

   ```powershell
   function Read-LocalPreviewKey($label) {
     $s=Read-Host $label -AsSecureString
     $ptr=[Runtime.InteropServices.Marshal]::SecureStringToBSTR($s)
     try { [Runtime.InteropServices.Marshal]::PtrToStringBSTR($ptr) }
     finally { [Runtime.InteropServices.Marshal]::ZeroFreeBSTR($ptr); $s.Dispose() }
   }
   try {
     $env:GRS_LOCAL_PREVIEW_CONFIRMATION='LOCAL_SYNTHETIC_ONLY_V8'
     $env:GRS_LOCAL_PREVIEW_PORT='4080'
     $env:GRS_LOCAL_PREVIEW_ACCESS_KEY=Read-LocalPreviewKey 'Local preview access key'
     $env:GRS_LOCAL_PREVIEW_OPERATOR_KEY=Read-LocalPreviewKey 'Separate local operator key'
     npm run preview:local --prefix server
   } finally {
     Remove-Item Env:GRS_LOCAL_PREVIEW_CONFIRMATION,Env:GRS_LOCAL_PREVIEW_PORT,Env:GRS_LOCAL_PREVIEW_ACCESS_KEY,Env:GRS_LOCAL_PREVIEW_OPERATOR_KEY -ErrorAction SilentlyContinue
   }
   ```

   The app prints only `LOCAL_SYNTHETIC_PREVIEW_READY http://localhost:4080/access`. If it refuses, report that status, not secrets. Use Chrome on the same laptop. Open exact `/access` URL, enter access key. Open `/operator` in another tab and enter independent operator key, obtain fixture IDs and test-only codes. Use `/owner` to create fictional owner `owner@grs-preview.invalid`, verified synthetic OTP, authenticator QR/code and operator-issued owner approval receipt. Return to `/preview`, sign in, register passkey, provision staff/student and test grievance lifecycle/account settings. The operator page's codes and receipts are for fake accounts only. No automatic emails or actual school setup.
6. Account logout then gate logout (or gate logout with exact canonical CSRF). Ctrl+C the app. On `LOCAL_SYNTHETIC_PREVIEW_CLOSED` and after confirming the *same unique* `$p` project with `docker compose -p $p -f compose.integration.yml ps`, you may stop only that project (`docker compose -p $p -f compose.integration.yml stop`). If you intentionally want to remove only the disposable project's volumes, first confirm project identity and no other data; the stopped project is otherwise safe to leave. Do not delete existing project containers, volumes or DBs. Keep generated keys private and discard when done.

## Verification

Local contract tests check strict configuration exclusion, exact host/socket and forwarded headers, independent key scopes, duplicate/tampered/expired cookie denial. Actual integration test connects only to fixed local disposable replica, exercises real HTTP/Mongo owner setup, synthetic operator capture, login/session and revoke-on-gate-logout. Chromium test uses actual built React preview entry, same-origin secure-context localhost gate cookies and actual virtual-authenticator passkey registration/assertion with replay denial. See [current release readiness](SHOWCASE_READINESS.md) for exact combined CI evidence. CI browser results are synthetic automated acceptance, not confirmation of a later manual run on an older checkout.

Hosted prerequisite references: [Render Web Services](https://render.com/docs/web-services), [Render inbound IP rules](https://render.com/docs/inbound-ip-rules), [Render outbound IPs](https://render.com/docs/outbound-ip-addresses), [Render Free](https://render.com/docs/free), [W3C Secure Contexts](https://www.w3.org/TR/secure-contexts/). Render's outbound ranges are not inbound proxy identities; don't infer trusted ingress from them or from a single sample.

Native access/operator form documents use `Referrer-Policy: same-origin` so the browser preserves the exact same-origin `Origin` header on form POST; cross-origin referrers remain omitted. Other responses retain `no-referrer`. Null, foreign, missing form Origin and proxy/host mismatch remain denied. No keys or credentials are in URLs.
