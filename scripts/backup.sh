#!/usr/bin/env bash
# Save an encrypted Raft snapshot of Vault to backups/ on the host.
# The snapshot is encrypted with Vault's own keys: restoring it needs the
# unseal key. Copy it off the server (and keep the unseal key elsewhere).
#   ./scripts/backup.sh            (cron it daily)
# Restore: docker compose cp <file> vault:/tmp/r.snap &&
#          docker compose exec vault vault operator raft snapshot restore /tmp/r.snap
source "$(dirname "$0")/lib.sh"
require_token

DEST="$ROOT/backups"
FILE="vault-$(date -u +%Y%m%dT%H%M%SZ).snap"
mkdir -p "$DEST" && chmod 700 "$DEST"
v operator raft snapshot save "/tmp/$FILE"
docker compose -f "$ROOT/docker-compose.yml" cp "vault:/tmp/$FILE" "$DEST/$FILE"
docker compose -f "$ROOT/docker-compose.yml" exec -T vault rm -f "/tmp/$FILE"
chmod 600 "$DEST/$FILE"
# Keep the 14 newest.
ls -1t "$DEST"/vault-*.snap | tail -n +15 | xargs -r rm -f
echo "Saved $DEST/$FILE ($(wc -c < "$DEST/$FILE") bytes)"
