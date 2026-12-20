#!/usr/bin/env bash
# End-to-end proof against a REAL Vault server (Docker needed, ~30 seconds):
#   1. client A's agent can read client A's keys
#   2. client A's agent is denied client B's keys
#   3. agent tokens expire after 15 minutes
#   4. a rotated secret_id kills the old one
#   5. a copied credentials file is refused from outside the agent's network
#   6. the audit log records every access without storing secret values in clear
#
#   ./tests/isolation_test.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
NAME=vault-iso-test
PORT=18200
TMP=$(mktemp -d)
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; FAILED=1; }
FAILED=0

cleanup() { docker rm -f "$NAME" >/dev/null 2>&1 || true; rm -rf "$TMP"; }
trap cleanup EXIT

echo "Starting a throwaway Vault (dev mode)..."
docker run -d --name "$NAME" --cap-add IPC_LOCK -p 127.0.0.1:$PORT:8200 \
  -e VAULT_DEV_ROOT_TOKEN_ID=root hashicorp/vault:2.2.2 >/dev/null
for _ in $(seq 1 30); do curl -sf "http://127.0.0.1:$PORT/v1/sys/health" >/dev/null && break; sleep 1; done

# Route the repo's scripts to this container.
mkdir -p "$TMP/bin"
cat > "$TMP/bin/vault" <<EOF
#!/usr/bin/env bash
exec docker exec -i -e VAULT_ADDR=http://127.0.0.1:8200 -e VAULT_TOKEN="\$VAULT_TOKEN" $NAME vault "\$@"
EOF
chmod +x "$TMP/bin/vault"
# This test logs in from the host, which Vault sees as the Docker bridge network.
# Requests made from inside the Vault container (127.0.0.1) are "somewhere else".
BRIDGE_CIDR=$(docker network inspect bridge -f '{{(index .IPAM.Config 0).Subnet}}')
export PATH="$TMP/bin:$PATH" VAULT_CLI=local VAULT_TOKEN=root APPROLE_DIR_HOST="$TMP/approle" AGENT_CIDRS="$BRIDGE_CIDR"

"$ROOT/scripts/bootstrap.sh" >/dev/null
for c in client-a client-b; do
  "$ROOT/scripts/add-client.sh" "$c" >/dev/null
  vault kv put -mount=clients "$c/llm" api_key="sk-$c-do-not-leak" >/dev/null
done

login() {  # prints a token for the given client's AppRole file
  curl -s -X POST "http://127.0.0.1:$PORT/v1/auth/approle/login" -d @"$1" \
    | python3 -c 'import sys,json;a=json.load(sys.stdin).get("auth") or {};print(a.get("client_token") or "NONE", a.get("lease_duration",0))'
}
read_status() { curl -s -o /dev/null -w '%{http_code}' -H "X-Vault-Token: $1" "http://127.0.0.1:$PORT/v1/clients/data/$2/llm"; }

echo "Running checks:"
read -r TOKEN_A TTL_A < <(login "$TMP/approle/client-a.json")
[[ "$TOKEN_A" != NONE ]] && pass "client-a logs in with its AppRole" || fail "client-a login"
[[ "$(read_status "$TOKEN_A" client-a)" == 200 ]] && pass "client-a reads its own keys" || fail "client-a own read"
[[ "$(read_status "$TOKEN_A" client-b)" == 403 ]] && pass "client-a is DENIED client-b's keys" || fail "cross-client read was not denied"
[[ "$TTL_A" == 900 ]] && pass "agent token expires in 15 minutes (ttl=${TTL_A}s)" || fail "unexpected token ttl $TTL_A"

cp "$TMP/approle/client-a.json" "$TMP/old-a.json"
"$ROOT/scripts/rotate-secret-id.sh" client-a >/dev/null
read -r OLD_TOKEN _ < <(login "$TMP/old-a.json")
read -r NEW_TOKEN _ < <(login "$TMP/approle/client-a.json")
[[ "$OLD_TOKEN" == NONE ]] && pass "old secret_id is dead after rotation" || fail "old secret_id still works"
[[ "$NEW_TOKEN" != NONE ]] && pass "new secret_id works" || fail "new secret_id login"

# Day-to-day admin without root: issue an admin token, revoke root, then run
# the full client lifecycle with the admin token only.
ADMIN=$("$ROOT/scripts/create-admin-token.sh")
VAULT_TOKEN=root vault token revoke -self >/dev/null
vault token lookup >/dev/null 2>&1 && fail "root token still works after revoke" || pass "root token revoked; admin token takes over"
export VAULT_TOKEN="$ADMIN"
if "$ROOT/scripts/add-client.sh" client-c >/dev/null \
   && vault kv put -mount=clients client-c/llm api_key=sk-c >/dev/null \
   && "$ROOT/scripts/rotate-secret-id.sh" client-c >/dev/null \
   && echo client-c | "$ROOT/scripts/offboard-client.sh" client-c >/dev/null \
   && ! vault kv get -mount=clients client-c/llm >/dev/null 2>&1; then
  pass "admin token onboards, rotates and offboards a client"
else
  fail "client lifecycle with the admin token"
fi
vault policy write evil - <<<'path "*" { capabilities = ["sudo","read","update","create","delete","list"] }' >/dev/null 2>&1 \
  && fail "admin token could write an arbitrary policy" || pass "admin token cannot grant itself new powers"

# Same valid credentials, presented from an address outside AGENT_CIDRS.
STOLEN=$(docker exec -i "$NAME" sh -c 'wget -qO- --post-data="$(cat)" http://127.0.0.1:8200/v1/auth/approle/login 2>/dev/null' \
  < "$TMP/approle/client-a.json" || true)
[[ "$STOLEN" != *client_token* ]] && pass "credentials refused from outside the agent's network" || fail "login worked from an unbound address"

AUDIT=$(docker exec "$NAME" cat /vault/logs/audit.log)
grep -q 'clients/data/client-b/llm' <<<"$AUDIT" && pass "audit log recorded the denied cross-client attempt" || fail "audit entry missing"
grep -q 'sk-client-a-do-not-leak' <<<"$AUDIT" && fail "secret value stored in clear in audit log" || pass "audit log holds no secret values in clear"

echo
[[ $FAILED == 0 ]] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
