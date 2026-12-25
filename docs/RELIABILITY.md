# Shared request limits and recovery runbook

Protected startup requires the shared Mongo rate-limit flag, the marked local
fixture, and explicit provisioned unique and TTL indexes on RateLimitBucket.
The demo and legacy production behavior do not use this protected pilot store.
Do not configure the protected pilot on Render or a real database.

- The existing Express-rate-limit normalized IP/subnet key is HMACed using a
  scope-specific key derived from the shared server signing secret. MongoDB
  receives no raw source IP, email, token or password. Auth endpoints share
  eight requests per fifteen-minute window; API endpoints share 180 requests
  per minute. Fixed windows are UTC server-clock based, not rolling windows.
- Each atomic counter update uses a unique hash/window pair, bounded
  execution time and majority write concern. Contending first upserts retry
  only on duplicate key; counts saturate at limit + 1. All instances with the
  same signing secret, clock windows and database share the same budget. TTL
  removes expired rows eventually; expired windows never count toward the
  current bucket, even if TTL cleanup is delayed.
- Missing index, DB outage, invalid counter or write failure fails closed with
  a generic 503, never a memory fallback in shared mode. Limit exhaustion
  returns 429. Credential rotation changes HMAC namespace and resets effective
  counters; coordinate rotation and monitor burst exposure. No public reset.
- Keep raw network identity out of logs and diagnostics. Production requires
  reviewed trusted-proxy configuration, clock synchronization, capacity
  tests, abuse/telemetry retention and independent privacy review; current
  protected startup deliberately refuses proxies and hosted databases.

## Disposable backup and restore rehearsal

The CI script runs only against that workflow's isolated Mongo replica set,
creates two randomly named synthetic databases, and verifies ownership marker
and replica primary. It dumps a fictional two-record collection and its index
into a private temporary archive, restores into a distinct disposable
namespace, compares data and unique index, then removes only databases with
the matching marker and the temporary archive. This rehearses database tools
and verification without reading, copying or changing any user's real data.
CI resource cleanup is scoped to the workflow's own compose project.

## Future migration / fallback checklist

1. Inventory schema, data classification and identity/tenant entitlements;
   never import legacy unverified records or real evidence into the pilot.
2. Agree backup retention, encryption, access and tested RPO/RTO. Verify
   full backup/restore against a separate approved destination. The synthetic
   rehearsal is not evidence of real backup coverage or recovery timing.
3. Validate exact release commit, dependency/secret checks, schema and index
   changes in staging. Create missing indexes only after checking existing
   duplicates; do not remove/rebuild live indexes automatically. Record the
   pre-change version, backup ID and rollback decision.
4. Use an explicit approved cutover, test low-risk health/role checks, and
   monitor authentication faults, latency, failed operations and rate limits.
   Abort on data mismatch, permission regression or repeated 5xx.
5. Roll back code to the last verified version without destructively rolling
   back data. If data recovery is required, verify source/target and restore
   into a separate namespace; reconcile writes before switching traffic.
   Never overwrite/delete existing production databases without a reviewed
   independent authorization and recovery plan.

These are release gates, not a certification that real infrastructure,
backups or identity verification have already been configured.
