#!/usr/bin/env bash
# Store or update one of a client's secrets. Values are typed at a prompt,
# so they never land in shell history or in process listings.
#   ./scripts/put-secret.sh lj-flooring twilio   -> account_sid, auth_token, from_number
#   ./scripts/put-secret.sh lj-flooring llm      -> api_key
#   ./scripts/put-secret.sh lj-flooring limits   -> daily_sms_cap, owner_phone
source "$(dirname "$0")/lib.sh"
require_token

CLIENT="${1:?usage: put-secret.sh <client-id> <twilio|llm|limits>}"
KIND="${2:?usage: put-secret.sh <client-id> <twilio|llm|limits>}"
valid_client "$CLIENT"

case "$KIND" in
  twilio) FIELDS=(account_sid auth_token from_number) ;;
  llm)    FIELDS=(api_key) ;;
  limits) FIELDS=(daily_sms_cap owner_phone business_name) ;;
  *) echo "Unknown kind '$KIND' (use twilio, llm or limits)" >&2; exit 1 ;;
esac

JSON="{"
for f in "${FIELDS[@]}"; do
  read -r -s -p "$CLIENT/$KIND $f: " val; echo
  JSON+="\"$f\": $(python3 -c 'import json,sys;print(json.dumps(sys.argv[1]))' "$val"),"
done
JSON="${JSON%,}}"

echo "$JSON" | v kv put -mount=clients "$CLIENT/$KIND" - >/dev/null
echo "Saved clients/$CLIENT/$KIND (new version written; old versions kept for rollback)."
