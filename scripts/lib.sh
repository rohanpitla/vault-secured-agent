#!/usr/bin/env bash
# Shared helpers. Every script runs the vault CLI through v():
#   - on the server (default): inside the vault container via docker compose
#   - locally / in tests:      set VAULT_CLI=local to use a vault binary on PATH
set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)"
APPROLE_DIR="${APPROLE_DIR_HOST:-$ROOT/secrets/approle}"

v() {
  if [[ "${VAULT_CLI:-docker}" == "local" ]]; then
    vault "$@"
  else
    docker compose -f "$ROOT/docker-compose.yml" exec -T \
      -e VAULT_TOKEN="${VAULT_TOKEN:-}" vault vault "$@"
  fi
}

require_token() {
  if [[ -z "${VAULT_TOKEN:-}" ]]; then
    echo "VAULT_TOKEN is not set. Export an admin token first (see README, 'Admin access')." >&2
    exit 1
  fi
}

valid_client() {
  # Client IDs become Vault paths and policy names: keep them boring.
  [[ "$1" =~ ^[a-z0-9][a-z0-9-]{1,40}$ ]] || {
    echo "Client id must be lowercase letters, digits and dashes (got: '$1')" >&2
    exit 1
  }
}
