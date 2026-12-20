#!/usr/bin/env bash
# Onboard a client: its own policy, its own AppRole, its own credential file.
#   ./scripts/add-client.sh acme-hvac
source "$(dirname "$0")/lib.sh"
require_token

CLIENT="${1:?usage: add-client.sh <client-id>}"
valid_client "$CLIENT"

POLICY="client-$CLIENT"
sed "s/__CLIENT__/$CLIENT/g" "$ROOT/vault/policies/client.hcl.tpl" | v policy write "$POLICY" -

# Tokens the agent gets for this client live 15 minutes (renewable to 1 hour).
# The secret_id expires after 30 days, so a leaked one stops working on its own.
# Both the secret_id and the tokens only work from the agent's address on the
# private Docker network, so a copied credentials file is useless anywhere else.
AGENT_CIDRS="${AGENT_CIDRS:-172.28.0.10/32}"
v write "auth/approle/role/$CLIENT" \
  token_policies="$POLICY" \
  token_ttl=15m token_max_ttl=1h \
  secret_id_ttl=720h \
  secret_id_bound_cidrs="$AGENT_CIDRS" \
  token_bound_cidrs="$AGENT_CIDRS" \
  token_type=service >/dev/null

ROLE_ID=$(v read -field=role_id "auth/approle/role/$CLIENT/role-id")
SECRET_ID=$(v write -f -field=secret_id "auth/approle/role/$CLIENT/secret-id")

mkdir -p "$APPROLE_DIR"
umask 077
printf '{"role_id": "%s", "secret_id": "%s"}\n' "$ROLE_ID" "$SECRET_ID" > "$APPROLE_DIR/$CLIENT.json"

echo "Client '$CLIENT' added."
echo "  policy:     $POLICY (read-only: clients/$CLIENT/*)"
echo "  approle:    auth/approle/role/$CLIENT (token TTL 15m, secret_id TTL 30d, usable only from $AGENT_CIDRS)"
echo "  creds file: $APPROLE_DIR/$CLIENT.json (mode 600)"
echo "Next: ./scripts/put-secret.sh $CLIENT twilio  and  ./scripts/put-secret.sh $CLIENT llm"
