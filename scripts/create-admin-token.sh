#!/usr/bin/env bash
# Install the admin policy and issue an 8-hour admin token, so the root
# token can be revoked. Run once with the root token after bootstrap.sh,
# then whenever you need a new admin session (with a current admin token).
#   ./scripts/create-admin-token.sh
source "$(dirname "$0")/lib.sh"
require_token

# Only root may write the admin policy. With an admin token this step is
# refused and the installed policy is used.
if ! v policy write admin - < "$ROOT/vault/policies/admin.hcl" >/dev/null 2>&1; then
  echo "(admin policy not rewritten: that needs the root token; using the installed one)" >&2
fi
v token create -policy=admin -ttl=8h -orphan -display-name=admin -field=token
