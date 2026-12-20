#!/usr/bin/env bash
# Offboard a client in one step: revoke every live token, remove its login,
# its policy and all versions of its secrets.
#   ./scripts/offboard-client.sh lj-flooring
source "$(dirname "$0")/lib.sh"
require_token

CLIENT="${1:?usage: offboard-client.sh <client-id>}"
valid_client "$CLIENT"
read -r -p "Permanently remove all of '$CLIENT' from Vault? Type the client id to confirm: " ok
[[ "$ok" == "$CLIENT" ]] || { echo "Aborted."; exit 1; }

# Revoke only this client's live tokens (tokens carry the AppRole name in their metadata).
revoked=0
for acc in $(v list -format=json auth/token/accessors 2>/dev/null | python3 -c 'import sys,json;print(" ".join(json.load(sys.stdin)))' || true); do
  role=$(v token lookup -format=json -accessor "$acc" 2>/dev/null \
    | python3 -c 'import sys,json;d=json.load(sys.stdin)["data"];print((d.get("meta") or {}).get("role_name",""))' || true)
  if [[ "$role" == "$CLIENT" ]]; then
    v token revoke -accessor "$acc" >/dev/null && revoked=$((revoked+1))
  fi
done
echo "Revoked $revoked live token(s) for '$CLIENT'."
v delete "auth/approle/role/$CLIENT" >/dev/null || true
v policy delete "client-$CLIENT" >/dev/null || true
for kind in $(v kv list -mount=clients -format=json "$CLIENT" 2>/dev/null | python3 -c 'import sys,json;print(" ".join(json.load(sys.stdin)))' || true); do
  v kv metadata delete -mount=clients "$CLIENT/$kind" >/dev/null
done
rm -f "$APPROLE_DIR/$CLIENT.json"
echo "Client '$CLIENT' offboarded. Also revoke its keys at Twilio and the LLM provider."
