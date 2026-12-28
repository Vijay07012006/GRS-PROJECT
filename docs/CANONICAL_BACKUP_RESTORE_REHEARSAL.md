# Canonical backup and restore acceptance

## What is tested

The dedicated CI-only rehearsal complements the existing small fictional backup smoke test. It migrates a fresh, marker-owned canonical database on the exact disposable Compose replica; registers two synthetic schools and departments; inserts schema-valid synthetic identities and originating relationship specimens; signs in through the real canonical core; and exercises submission, priority, assignment, proposal, independent resolution and case audit. It backs up the complete canonical database using the MongoDB Database Tools. No live data, real addresses, cloud credentials, external provider, hosted database, or production backup is accessed.

The source and target are independently reserved using the existing disposable ownership guard. The destination has its own marker before any restore. The dump is made inside the CI container; restore enumerates **only** the current canonical catalog collection namespaces from the source to the exact destination. It never restores the source ownership marker, users or roles, and never uses `--drop`. Every canonical collection is compared, including empty collections, with bounded exact BSON-aware document fingerprints and metadata/index fingerprints held in memory. The compound key order is preserved in metadata comparisons. Strict schema validation, expected indexes and exact role privileges are also verified by the existing canonical observer.

The original canonical migration marker must be byte-semantically identical before its ownership digest is rebound to the independently verified target marker. Database-specific runtime and migration role contracts are recreated for the destination, not copied from the source. The restored core verifies student case detail and audit parity, separate school data, denial for a different student and wrong-school staff, denial for foreign-school audit/forged scope, current role context and logout enforcement. Logging out on the restored database must not affect the source.

## Run boundary and cleanup

From the repository root, **only in the existing isolated replica CI job**, after the replica and Database Tools are available:

`node --test server/integration/canonical-backup-restore-mongo.test.js`

The script requires the exact GitHub Actions Compose project naming convention, local Unix Docker socket, and mapped loopback replica port. It rejects ordinary/manual environments. The source and destination must both pass the fixed replica and ownership guard. The archive is temporary, random and local to the disposable Mongo container; it is removed in cleanup, then both independently marker-owned databases and their exact custom roles are removed via the existing scoped cleanup helper. No document values, key material, database names, archive names or raw database errors are printed; only bounded stage names and aggregate pass counts.

## Production boundary

This proves a quiescent **synthetic** database backup and isolated restore, not a hosted Atlas backup, production point-in-time recovery, RPO/RTO guarantee, availability or live student data readiness. Quiescent CI captures are not evidence of consistency under concurrent writes; production requires a separately authorized provider-supported backup strategy, encrypted restricted retention, documented recovery ownership, session/credential revocation and key recovery, external disaster-recovery exercises, and school data-protection/privacy review. The synthetic fixture's in-memory auth key material is used only temporarily to test restored access semantics; a real recovery should not resume stale sessions. No release approval is implied.
