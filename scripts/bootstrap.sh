#!/usr/bin/env bash
# One-time setup of a fresh Vault: initialize, unseal, enable the pieces we use.
#   ./scripts/bootstrap.sh
# Prints the unseal key and root token ONCE. Store them offline (password manager),
# never in the repo, never on the server.
source "$(dirname "$0")/lib.sh"

STATUS=$(v status -format=json 2>/dev/null || true)   # exits non-zero while sealed
if echo "$STATUS" | grep -q '"initialized": true'; then
  echo "Vault is already initialized."
  if echo "$STATUS" | grep -q '"sealed": true'; then
    echo "It is sealed. Run ./scripts/unseal.sh first." >&2; exit 1
  fi
else
  echo "Initializing Vault (1 key share for a single-operator setup)..."
  INIT=$(v operator init -key-shares=1 -key-threshold=1 -format=json)
  UNSEAL_KEY=$(echo "$INIT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["unseal_keys_b64"][0])')
  ROOT_TOKEN=$(echo "$INIT" | python3 -c 'import sys,json;print(json.load(sys.stdin)["root_token"])')
  v operator unseal "$UNSEAL_KEY" >/dev/null
  echo
  echo "================ SAVE THESE NOW, THEY ARE NOT SHOWN AGAIN ================"
  echo "Unseal key: $UNSEAL_KEY"
  echo "Root token: $ROOT_TOKEN"
  echo "==========================================================================="
  echo
  export VAULT_TOKEN="$ROOT_TOKEN"
fi

require_token

# Secrets live in a versioned key-value store mounted at clients/ (one folder per client).
v secrets list -format=json | grep -q '"clients/"' || v secrets enable -path=clients -version=2 kv
# Machines (the agent) log in with AppRole, one role per client.
v auth list -format=json | grep -q '"approle/"' || v auth enable approle
# Every request is written to an audit log. Secret values are HMAC'd, never stored in clear.
v audit list -format=json 2>/dev/null | grep -q '"file/"' || v audit enable file file_path=/vault/logs/audit.log

echo "Bootstrap complete: kv-v2 at clients/, approle auth, file audit log."
