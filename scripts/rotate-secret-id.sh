#!/usr/bin/env bash
# Issue a fresh AppRole secret_id for a client and destroy all the old ones.
# Run on a schedule (cron, monthly) and immediately after any suspected leak.
#   ./scripts/rotate-secret-id.sh lj-flooring
source "$(dirname "$0")/lib.sh"
require_token

CLIENT="${1:?usage: rotate-secret-id.sh <client-id>}"
valid_client "$CLIENT"

OLD_ACCESSORS=$(v list -format=json "auth/approle/role/$CLIENT/secret-id" 2>/dev/null \
  | python3 -c 'import sys,json;print("\n".join(json.load(sys.stdin)))' || true)

ROLE_ID=$(v read -field=role_id "auth/approle/role/$CLIENT/role-id")
NEW_SECRET_ID=$(v write -f -field=secret_id "auth/approle/role/$CLIENT/secret-id")
umask 077
printf '{"role_id": "%s", "secret_id": "%s"}\n' "$ROLE_ID" "$NEW_SECRET_ID" > "$APPROLE_DIR/$CLIENT.json"

for acc in $OLD_ACCESSORS; do
  v write "auth/approle/role/$CLIENT/secret-id-accessor/destroy" secret_id_accessor="$acc" >/dev/null
done

echo "Rotated secret_id for '$CLIENT'; destroyed $(echo "$OLD_ACCESSORS" | grep -c . || true) old secret_id(s)."
echo "The agent picks up the new file on its next login (within 15 minutes, or restart it now)."
