#!/usr/bin/env bash
set -euo pipefail
cd "$(git rev-parse --show-toplevel)"
scratch="$(mktemp -d)"
trap 'rm -rf "$scratch"' EXIT
# Fail before scanning any tracked private config filename, even if its value is weak.
while IFS= read -r -d '' tracked; do
  name="${tracked##*/}"
  case "$name" in
    .env.example|.env.sample|.env.template) ;;
    .env|.env.*|*.pem|*.key|*.p12|*.pfx)
      printf 'Private configuration/key filename tracked: %s\n' "$tracked" >&2
      exit 1;;
  esac
done < <(git ls-files -z)
mkdir "$scratch/tracked"
# Snapshot the staged index, not the worktree or an untracked private .env.
git checkout-index --all --prefix="$scratch/tracked/"
scanner="${GITLEAKS_BIN:-gitleaks}"
if ! command -v "$scanner" >/dev/null || [[ "$("$scanner" version)" != '8.30.1' ]]; then
  printf 'Install checksum-verified Gitleaks 8.30.1 (or set GITLEAKS_BIN) before committing.\n' >&2
  exit 1
fi
printf '[extend]\nuseDefault = true\n' >"$scratch/scanner.toml"
: >"$scratch/empty-ignore"
"$scanner" dir "$scratch/tracked" --config "$scratch/scanner.toml" \
  --gitleaks-ignore-path "$scratch/empty-ignore" --ignore-gitleaks-allow \
  --redact=100 --no-banner --max-archive-depth 2 --max-target-megabytes 50 --timeout 120
