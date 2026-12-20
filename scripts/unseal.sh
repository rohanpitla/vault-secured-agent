#!/usr/bin/env bash
# Vault starts sealed after every restart (server reboot, container update).
# Unseal it with the key from bootstrap. The key is typed, not stored on the server.
#   ./scripts/unseal.sh
source "$(dirname "$0")/lib.sh"
read -r -s -p "Unseal key: " KEY; echo
v operator unseal "$KEY" >/dev/null && echo "Vault unsealed."
