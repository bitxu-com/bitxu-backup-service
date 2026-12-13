#!/usr/bin/env bash
set -euo pipefail

ROOT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
echo "==> Validant bitxu-backup-service (tests + zero secrets)..."

if grep -rnE "sk_live_|whsec_[A-Za-z0-9]{16,}" "$ROOT_DIR/src" "$ROOT_DIR/k8s" >/dev/null 2>&1; then
  echo "ERROR: possible secret real detectat al repositori"
  exit 1
fi

(cd "$ROOT_DIR" && RUSTFLAGS="-D warnings" cargo test)
echo "✓ bitxu-backup-service validat correctament"
