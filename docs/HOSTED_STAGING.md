# Hosted authenticated staging (release track)

The protected GRS workflow remains loopback-only until this release track is independently verified. The separate public portfolio demo is unchanged. Hosted staging is a real HTTP/API/MongoDB workflow for operator-controlled synthetic test accounts, not permission to import real student records or advertise production readiness.

## Foundation (this pull request)

- Reject any URI except a TLS-enforced Atlas SRV URI for the dedicated `grs_staging` database and `grs_staging_app` principal; pin the hostname and reject unapproved URL options.
- Require explicit hosted staging mode, same-origin HTTPS on a separate Render hostname, mandatory distinct staff/student MFA keys, signing secret, and distributed limits. Public registration remains disabled.
- Verify the connected driver's SRV target, database, writable replica primary, and hashed owner marker bound to cluster/replica and synthetic-only schema.
- The new guard is not yet invoked by the HTTP runtime. Local operator and current production refusal remain unchanged.

## Gates before deployment

1. Inventory Atlas project dependencies; replace the existing all-IP allowance with reviewed Render outbound ranges and any temporary operator IPs. Do not delete entries that another app relies upon. Confirm only dedicated least-privilege staging credentials are used. No broad Atlas admin credential in runtime.
2. Implement a separate, explicit operator-only initializer for an empty marked staging database. It must create required models/indexes, verify target and marker, provision six synthetic roles through tested workflows, never drop a database or print secrets, and refuse an existing unmarked database. No HTTP bootstrap.
3. Integrate the hosted configuration as a separate opt-in path, retain all loopback guards and protected routes; require HTTPS secure cookies, bounded source-based shared rate limits, MFA, server-side role isolation, strict origin, independent readiness and no legacy routes. Verify runtime source IP behavior on Render; test failure, unauthorized actions and credential redaction.
4. Deploy separate free Render service in the verified region with exact origin, manual deployment, secure environment values, and a dedicated staging DB. Serve built UI and API from the same origin initially to prevent cross-site cookie leakage. No Vercel API forwarding until that path is verified. Actual login, MFA enrollment and all role workflows are release criteria.
5. Validate full browser-to-API-to-Atlas behavior: six roles, denial checks, complete complaint lifecycle, persistence after reload, reports, private evidence, recovery, logout/session revocation and rate limits. Verify replica-set transactions; exercise synthetic backup/restore separately. Free infrastructure has cold starts and limits; Atlas backups are inactive, so this cannot yet carry live institutional data.
6. Only after staging acceptance, review the independent real identity/consent/recovery/retention and production migration gates in IDENTITY_RELEASE_GATES.md. Never enable the previous production service just to make the UI work.

Secrets are entered by the owner privately in the final service's environment configuration, never in Git, chat, a screenshot, a command history or client variables.
