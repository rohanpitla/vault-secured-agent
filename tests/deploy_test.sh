#!/usr/bin/env bash
# The production path end to end, exactly as the README deploys it:
# docker compose up, bootstrap, admin token, revoke root, onboard a client,
# start the agent, check what it can and can't do, back up. ~2 minutes.
#   ./tests/deploy_test.sh
set -euo pipefail
ROOT="$(cd "$(dirname "$0")/.." && pwd)"
cd "$ROOT"
export COMPOSE_PROJECT_NAME=vsa-deploy-test
pass() { echo "  PASS  $1"; }
fail() { echo "  FAIL  $1"; FAILED=1; }
FAILED=0
cleanup() { docker compose down -v >/dev/null 2>&1 || true; rm -rf "$ROOT/secrets" "$ROOT/backups" "$ROOT/.env"; }
trap cleanup EXIT
cleanup

docker compose up -d --build vault >/dev/null 2>&1
for _ in $(seq 1 30); do docker compose exec -T vault vault status >/dev/null 2>&1 && break
  [[ $? == 2 ]] && break; sleep 1; done   # exit 2 = sealed but answering

OUT=$(./scripts/bootstrap.sh)
export VAULT_TOKEN=$(awk '/Root token:/{print $3}' <<<"$OUT")
ROOT_TOKEN=$VAULT_TOKEN
export VAULT_TOKEN=$(./scripts/create-admin-token.sh)
docker compose exec -T -e VAULT_TOKEN="$ROOT_TOKEN" vault vault token revoke -self >/dev/null

./scripts/add-client.sh acme-hvac >/dev/null
docker compose exec -T -e VAULT_TOKEN="$VAULT_TOKEN" vault \
  vault kv put -mount=clients acme-hvac/llm api_key=sk-deploy-test >/dev/null
cp .env.example .env
docker compose up -d --build agent >/dev/null 2>&1
for _ in $(seq 1 60); do curl -sf http://127.0.0.1:8080/healthz >/dev/null && break; sleep 1; done

echo "Running checks:"
agent_py() { docker compose exec -T agent python -c "$1" 2>&1; }
[[ "$(agent_py "from vault_client import VaultRegistry; print(VaultRegistry().for_client('acme-hvac').read('llm')['api_key'])")" == sk-deploy-test ]] \
  && pass "agent reads its client's key through Vault" || fail "agent read"
[[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST http://127.0.0.1:8080/t/nobody/sms)" == 404 ]] \
  && pass "unknown client gets 404" || fail "unknown client"
[[ "$(curl -s -o /dev/null -w '%{http_code}' -X POST -d 'From=%2B15551234&Body=hi' http://127.0.0.1:8080/t/acme-hvac/sms)" == 503 ]] \
  && pass "client without Twilio keys fails closed (503)" || fail "missing twilio keys"
WRITE=$(agent_py "open('/app/x','w')" || true)   # expected to raise
grep -q "Read-only file system" <<<"$WRITE" \
  && pass "agent root filesystem is read-only" || fail "agent filesystem writable"
[[ "$(docker compose exec -T agent id -u)" == 10001 ]] && pass "agent runs as uid 10001" || fail "agent uid"
ROUTES=$(docker compose exec -T vault sh -c 'ip route')
grep -q default <<<"$ROUTES" \
  && fail "vault has a route to the internet" || pass "vault has no route to the internet"
stat -c '%u %a' secrets/approle/acme-hvac.json | grep -qx "10001 600" \
  && pass "credentials file: uid 10001, mode 600" || fail "credentials file ownership"
./scripts/backup.sh >/dev/null && ls backups/vault-*.snap >/dev/null 2>&1 \
  && [[ "$(stat -c %a backups/vault-*.snap)" == 600 ]] \
  && pass "backup snapshot saved, mode 600" || fail "backup"
docker compose exec -T -e VAULT_TOKEN="$ROOT_TOKEN" vault vault token lookup >/dev/null 2>&1 \
  && fail "root token still valid" || pass "root token is revoked"

echo
[[ $FAILED == 0 ]] && echo "ALL CHECKS PASSED" || { echo "SOME CHECKS FAILED"; exit 1; }
