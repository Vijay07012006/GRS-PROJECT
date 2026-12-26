# Stage H: dedicated signed-edge container (review candidate only)

The existing `Dockerfile`, `.dockerignore`, legacy application and hosting settings are unchanged. Build **only** `Dockerfile.edge-preview` for the separate private synthetic edge runtime. It hard-pins the same reviewed Node image digest, uses `npm ci` with each committed lock, compiles only C2 `dist-edge-preview`, and copies only the F3 launcher, necessary server module directories, four signed-edge protocol/bridge modules, production dependencies and the exact edge manifest/assets. Source is root-owned; execution is `node` (nonroot). The dedicated ignore starts deny-by-default and then excludes private material, generated bundles, tests and node_modules from permitted source directories. No secret build arguments, default port, hosting variables, alternate startup or HTTP health endpoint.

## CI-only build and no-network refusal smoke

Run on an authorized ephemeral Linux CI runner with Docker, after the exact revision's source/lock, static security and signed-edge actual integration checks pass. Image build needs normal pulls of the already-pinned base and locked npm dependencies; never pass runtime credentials to build. Do not push the image or deploy it in this stage.

```sh
set -eu
image=grs-private-edge-ci:local
docker build --pull --file Dockerfile.edge-preview --tag "$image" .
test "$(docker image inspect --format '{{.Config.User}}' "$image")" = node
test "$(docker image inspect --format '{{json .Config.Entrypoint}}' "$image")" = '["node","/app/server/edge-preview-runtime.js"]'
case "$(docker image inspect --format '{{json .Config.Cmd}}' "$image")" in '[]'|null) ;; *) exit 1 ;; esac
# No configuration, no external connectivity, no database contact.
for arg in '' '--unexpected'; do
  set +e
  if [ -z "$arg" ]; then
    output=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image" 2>&1)
  else
    output=$(docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges "$image" "$arg" 2>&1)
  fi
  status=$?
  set -e
  test "$status" = 1
  test "$output" = 'EDGE_PREVIEW_STARTUP_REFUSED'
  unset output
done
# Offline inspect exactly the in-image pinned manifest and module loading;
# override ENTRYPOINT for this read-only CI inspection only, never in hosting.
docker run --rm --network none --read-only --cap-drop ALL --security-opt no-new-privileges --entrypoint node "$image" -e 'const assert=require("node:assert/strict"); const fs=require("node:fs"); const assets=require("/app/server/identity/edge-preview-assets").readEdgeAssets(); assert(assets.assetPaths.length>0); assert(!fs.existsSync("/app/client/dist-preview")); assert(!fs.existsSync("/app/server/server.js")); assert(!fs.existsSync("/app/server/integration")); assert.equal(typeof require("/app/server/identity/edge-preview-runtime").createEdgePreviewRuntime,"function"); console.log("EDGE_CONTAINER_ASSET_MODULE_OK");'
docker image rm "$image"
```

A real provider startup is **not** proven by this smoke. Later, only after independent release approval and measured actual CI evidence, F3 requires the exact dedicated configuration and TCP-only readiness on the configured port. No unsigned HTTP health endpoint. Do not provision or call Atlas, Render, Cloudflare or any real provider for this container preparation.
