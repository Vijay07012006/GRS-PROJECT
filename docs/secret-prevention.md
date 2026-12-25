# Secret prevention

The GitHub workflow scans the tracked checkout using checksum-pinned Gitleaks 8.30.1 and rejects private config/key filenames even when scanner rules miss their values. It scans with redaction, archive depth 2, a 50 MB per-file cap and a 120-second time limit. A successful scan is evidence of the configured checks, not proof that every credential or vulnerability is absent.

For local prevention, install Gitleaks 8.30.1 from the official release and verify its release archive against the published checksum for your operating system: https://github.com/gitleaks/gitleaks/releases/tag/v8.30.1. In Git Bash or another Bash environment, enable the tracked hook with:

```bash
git config core.hooksPath .githooks
```

The hook scans the staged index before committing; it fails if the expected scanner is unavailable. Run it manually using `bash scripts/secret-check.sh`. Set `GITLEAKS_BIN` to your verified local executable if it isn't on PATH.

Keep local environment values, passwords, JWT signing material and keys out of commits, logs and chat. Examples contain blanks, not valid secrets. Treat any previously published real secret as exposed: rotate it through the provider and invalidate affected sessions. A current-tree change cannot erase historical copies. Report concerns privately to the owner; do not publish secret values in issues.
