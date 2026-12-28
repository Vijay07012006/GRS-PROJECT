# Stage C3: combined synthetic edge transport

This review-only harness exercises the exact Stage A, B1 and B2 code from PR 8 head 302262ac2c5d22a37aa90f02f0fefd71d84de60f, without mounting the real GRS runtime, creating provider resources, or touching school/account data.

## Execution

- `node --test edge/signed-edge-combined.test.mjs` starts an ephemeral Node HTTP listener on 127.0.0.1 and uses explicit mock Access context and an in-memory shared nonce set. It proves combined transport, not durable persistence.
- `node --test edge/signed-edge-combined.integration.test.mjs` uses the existing CI-only independently observed pinned Docker/Mongo boundary and random owned test namespace. Add this exact command to the existing `mongo-replica-set` CI job after Docker is initialized; never spoof CI flags or run against Atlas. It uses two independent connections, exact replay across a newly created connection after the original admission instances are disposed, majority unique nonce inserts, catalog verification, and owned namespace cleanup.

Both tests exercise the same harness. The Worker receives mock Access (including exact configured audience and identity), signs actual request bytes and selected headers, and sends through an injected transport. Transport refuses any destination except the configured synthetic Render origin, maps that target to the owned ephemeral loopback socket, and explicitly sets the synthetic Host. There is no DNS lookup or real Render/Cloudflare traffic. Origin performs real raw Node HTTP admission before inert fixture dispatch. These responses deliberately simulate redirect, cookie, JSON and HTML transport only; **no login, session, tenant, school or role authorization exists here**. Synthetic quota is an explicit counter; not a durable quota acceptance test.

Assertions:
- Direct unsigned origin GET and POST deny before quota, nonce or fixture dispatch.
- Wrong/missing Access audience or identity never initiates origin transport.
- Signed access POST returns exact relative 303; a subsequent separate request receives signed private HTML. No upstream CORS or edge signature leakage.
- Actual B1 login-path fixture request strips Access JWT/identity, Authorization, forwarded IP and non-GRS cookies; forwarded known cookie is exact. Independent Set-Cookie headers preserve Secure/Strict and HttpOnly/readable-CSRF distinction.
- Exact same signed wire request sent concurrently to distinct B2 adapters: one 200, one 403, one fixture dispatch and nonce row. Modified body denied before quota. Disposed original adapters plus recreated repository client still deny exact replay.
- Only three successful fixture dispatches and three nonce rows, no retry or user data.

No actual provider, canonical runtime, browser, passkey, durable quota, real auth, or hosted policy acceptance is claimed. Real provider normalized URL/header behavior, runtime gate/cookie binding, durable quota, actual canonical browser/membership/grievance tests and separate hosted deployment approval remain mandatory. Existing live/staging resources remain untouched.
