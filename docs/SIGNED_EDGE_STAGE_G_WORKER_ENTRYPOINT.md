# G fixed Worker entrypoint, inert review template

This is code preparation only. No Cloudflare account, Worker deployment, Access policy, external network request, credentials, Render configuration or new resources have been created. Existing services untouched. The checked-in `wrangler.edge-preview.example.jsonc` is not the default Wrangler config, has empty non-secret variables, disables both workers.dev exposure and version URLs, declares no routes/assets/service bindings/Access dev policy, and disables Worker observability to avoid request/identity log retention. Do not deploy it. Explicit release approval and independent provider configuration inspection remain necessary.

## Exact binding contract

Shared public configuration (same byte-exact values observed in the D1/F2 backend contract):
- GRS_EDGE_EXTERNAL_ORIGIN: exact HTTPS grs-canonical-edge-preview.<account>.workers.dev origin, no port/alias.
- GRS_EDGE_BACKEND_ORIGIN: exact dedicated HTTPS grs-canonical-edge-preview[-suffix].onrender.com origin.
- GRS_EDGE_PUBLIC_SPKI: canonical base64url RFC 8410 Ed25519 SPKI DER, 44 bytes, 59 chars; GRS_EDGE_KEY_ID: SHA-256 lowercase hex fingerprint.
- GRS_EDGE_AUDIENCE_DIGEST: SHA-256 lowercase hex of exact raw Access audience UTF-8; GRS_EDGE_SUBJECT_ALIAS: independent random opaque lowercase 64-hex internal subject.
- GRS_WORKER_MODE: fixed private-synthetic-edge-v1. No other binding permitted.

Worker-only encrypted secrets (no values in config/template/source/screenshots/chat):
- GRS_WORKER_ACCESS_AUDIENCE: exact 64-lowercase-hex Access application audience.
- GRS_WORKER_APPROVED_EMAIL: exact normalized lower-case approved user identity.
- GRS_WORKER_APPROVED_USER_UUID: exact actual Access user_uuid (canonical lower-case UUID format; if actual provider identity differs, stop and review, not omit).
- GRS_WORKER_SIGNING_PKCS8: canonical base64url Ed25519 RFC 8410 PKCS#8 DER, exactly 48 bytes / 64 chars; generated privately. No raw key, PEM, legacy algorithm or alternate key format accepted.

Worker holds the private key only in its own binding; imports as nonextractable sign-only WebCrypto key and zeroes decoded DER bytes. Render receives verify-only public SPKI and fingerprint, audience digest and opaque subject, not private PKCS#8 or actual Access user identity/audience. Worker receives no Atlas URI, gate keys, fixture seed, marker, Render env secrets or provider API token. Exact mixed/unknown/missing bindings refuse. Cache only a domain-separated SHA-256 fingerprint of the exact ordered binding strings and the initialized B1 handler per isolate; raw binding array and PKCS8 string are not retained by the cache. Temporary encoded digest bytes and decoded DER bytes are zeroed; platform-owned immutable env strings cannot be zeroed. B1 retains only the imported signer and necessary pinned public/Access identity policy (email/audience/UUID) in its closure, not the raw private key. Every request rehashes the exact binding values and changed digest rejects with no fallback. This adds one WebCrypto SHA-256 over a small fixed configuration record per request; actual Worker CPU and isolate behavior under the 10 ms free limit still need measurement, and no hosted acceptance is claimed.

The default fetch entrypoint always uses native runtime ctx.access and fixed generated manifest. B1 enforces exact audience/email/stable ID, rejects missing/unknown context and aliases; wrapper rejects service-token identity fields. It does not parse Access JWT/header or accept caller-supplied identity. Worker strips inbound Access authorization/identity/forwarding and unknown cookies in B1, signs exact selected request/body/headers/cookie hash, and forwards only to fixed Render origin. No Static Assets binding, Vite Worker plugin, or service-bound invocation because those can omit ctx.access. No alternate public route, health endpoint, fallback, redirect following or retry.

## Asset generator

After the exact reviewed edge client build, run offline `node edge/generate-worker-assets.mjs` from repository root (no arguments, no network). Existing fixed E4 `readEdgeAssets` validates exact dist-edge-preview manifest/root, bytes, HTML/JS edge cookie contract and absence of legacy assets; generator writes only the two allowed exact JS/CSS paths and content digest into fixed `edge/worker-assets.generated.mjs`. The committed placeholder is deliberately inert and all requests fail closed until generated. It must not be filled by browser input or environment/remote URL. Compare the generated digest and exact paths against the independently built F2 release artifact before eventual approved deployment. Worker cannot verify remote asset contents itself in this stage; no claim of cryptographically matching a deployed Render release until actual comparison. No auto deploy or new CI publication step.

## Offline verification

`node --test edge/edge-worker-entrypoint.test.mjs`: ephemeral Ed25519 keys only; signed request verifies against actual B1/A fields; wrong/missing/mixed config, wrong key, invalid encoding, bad manifest, missing Access, wrong identity/audience/UUID, service-token, alias and unlisted assets denied before origin transport. No external fetch; mock only through explicit review factory. The offline generator was exercised against existing isolated reviewed edge build, exact two paths and 64-hex digest observed, inert placeholder restored. Actual Wrangler bundling/workerd/provider behavior, Access policy scope, raw URL/header normalization, actual free-plan CPU/memory, secret setup and actual Render release matching still unverified.

## Official references

- https://developers.cloudflare.com/workers/configuration/cloudflare-access/ — direct authenticated ctx.access, audience and identity semantics; static-assets/service-binding and incomplete WARP limitations; worker-level policy hierarchy and coverage, actual policy independently inspect.
- https://developers.cloudflare.com/cloudflare-one/access-controls/applications/http-apps/authorization-cookie/application-token/ — user_uuid and service-token identity fields.
- https://developers.cloudflare.com/workers/runtime-apis/web-crypto/ — standard Ed25519 WebCrypto import/sign/verify support (no legacy algorithm fallback).
- https://developers.cloudflare.com/workers/wrangler/configuration/ — explicit compatibility date, required secret names, encrypted secrets, vars and version URL config.
- https://developers.cloudflare.com/workers/versions-and-deployments/version-urls/ — disable preview URLs explicitly and independently verify alias/version coverage before enabling exact workers.dev.
- https://developers.cloudflare.com/workers/best-practices/ — secrets must not appear in source/config. Provider limits and costs require actual approved configuration/measurement; local Node fixture is not provider acceptance.
