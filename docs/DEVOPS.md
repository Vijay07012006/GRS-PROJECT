# Engineering verification & delivery
The project separates verification, candidate packaging, and production release. No CI job deploys or accesses live credentials.

## Reproducible local checks
```sh
npm ci --prefix client --no-audit --no-fund
npm ci --prefix server --no-audit --no-fund
npm test --prefix client
npm run lint --prefix client
npm run build --prefix client
npm test --prefix server
npm audit --prefix client --audit-level=high
npm audit --prefix server --audit-level=high
```
Install checksum-verified Gitleaks 8.30.1 and set `GITLEAKS_BIN` to the binary if needed; run `bash scripts/secret-check.sh`. The GitHub workflow also examines all newly introduced commits, including intermediate additions and removals. Historical secret exposure requires separate rotation and history remediation; no scanner proves zero leakage.

Latest local npm audit after removing the unused nodemon development dependency in favor of Node's native watch mode: zero reported vulnerabilities across both locked trees at the time of the check. This is not a permanent security guarantee.

CI uses immutable upstream action commits checked against their [checkout release](https://github.com/actions/checkout/releases/tag/v7.0.1) and [setup-node release](https://github.com/actions/setup-node/releases/tag/v7.2.0). Jobs use read-only repository permissions, no persisted Git credentials, pinned Node 24.24.0, frozen dependency installs, tests, lint, build, dependency advisory checks and a separate actual MongoDB replica-set job with a container build and smoke step. Pull requests are not trusted with repository secrets. No GitHub Actions execution is claimed until a remote run passes.

## Docker integration
See [case workflow verification](CASE_WORKFLOW.md). The integration image digest was observed in the successful isolated MongoDB test. Dedicated temporary volumes rather than a limited tmpfs meet MongoDB's minimum index-build disk requirement. Bind only to 127.0.0.1:27029, no production URI. The test creates a random marked database and removes only its own test namespace. Use a newly named Compose project and clean up only that project; never run global prune commands.

## Candidate container
The multi-stage Dockerfile builds Vite, installs backend production-only dependencies, serves first-party static assets from Express, runs non-root and checks the readiness endpoint. It excludes Git history, local environment/key files, logs, tests and build artifacts from the Docker context. The official multi-architecture Node 24.24.0 Bookworm Slim image digest has been verified from registry metadata and pinned. The container build and runtime smoke test are still release gates. Runtime `MONGO_URI`, `JWT_SECRET` and exact HTTPS `FRONTEND_URL` are supplied externally, never as build args or Vite variables.

The institution-scoped workflow is deliberately production-disabled until migration, membership provisioning, real browser and HTTPS tests, and release approval. No candidate can safely be treated as a finished public multi-tenant service before those gates. The fictional `/demo` requires no DB or login and has no external side effects. If publishing a portfolio demo separately, do not expose the old unscoped legacy API or real institution data.

## Isolated browser fixture
The dedicated `server/integration/fixture-server.js` script uses the same fixed local replica set, creates a random marked database, and seeds only fictional accounts and cases. It requires an ephemeral `GRS_FIXTURE_PASSWORD` supplied privately by the test runner, a built client, and the isolated MongoDB service; it binds exclusively to localhost:43198 and terminates after ten minutes. No real student, user credentials or production DB may be supplied. After verification, stop only the fixture server and remove its dedicated testing Compose project. Do not deploy this script.
