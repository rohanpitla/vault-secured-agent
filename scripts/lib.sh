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
    echo "VAULT_TOKEN is not set. Export an admin token first (see README, 'Deploy on a VPS')." >&2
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

write_creds() {
  # write_creds <client> <role_id> <secret_id>
  # Written to a temp file and moved into place, so the agent never reads a
  # half-written file during rotation. Mode 600, owned by the agent
  # container's user (uid 10001) so it can read the file and nobody else can.
  local file="$APPROLE_DIR/$1.json" tmp
  mkdir -p "$APPROLE_DIR"
  tmp=$(umask 077; mktemp "$APPROLE_DIR/.tmp.XXXXXX")
  printf '{"role_id": "%s", "secret_id": "%s"}\n' "$2" "$3" > "$tmp"
  if [[ "${VAULT_CLI:-docker}" != "local" ]]; then
    chown "${AGENT_UID:-10001}" "$tmp" || {
      rm -f "$tmp"
      echo "Could not hand $file to the agent's user (uid ${AGENT_UID:-10001}). Run this script with sudo." >&2
      exit 1
    }
  fi
  mv "$tmp" "$file"
}
