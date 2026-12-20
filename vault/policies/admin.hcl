# Day-to-day operator policy, so the root token can be revoked after setup.
# Covers exactly what scripts/ need: onboarding, secrets, rotation,
# offboarding, audit and backups. It cannot change auth methods, audit
# devices or seal configuration; those need a root token, which you can
# regenerate with the unseal key (`vault operator generate-root`).

# Per-client policies
path "sys/policies/acl/client-*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

# Per-client AppRoles, their role_ids and secret_ids
path "auth/approle/role/*" {
  capabilities = ["create", "read", "update", "delete", "list"]
}

# Client secrets (kv-v2 mounted at clients/)
path "clients/data/*"     { capabilities = ["create", "read", "update"] }
path "clients/metadata/*" { capabilities = ["read", "list", "delete"] }

# Find and revoke a client's live tokens when offboarding
path "auth/token/accessors"            { capabilities = ["list", "sudo"] }
path "auth/token/lookup-accessor"      { capabilities = ["update"] }
path "auth/token/revoke-accessor"      { capabilities = ["update"] }

# Issue the next admin token before this one expires. sudo is what allows
# -orphan, so the new token doesn't die with the one that created it.
path "auth/token/create" { capabilities = ["update", "sudo"] }

# Read-only views used by bootstrap.sh and for checking state
path "sys/mounts"  { capabilities = ["read"] }
path "sys/auth"    { capabilities = ["read"] }
path "sys/audit"   { capabilities = ["read", "sudo"] }

# Backups
path "sys/storage/raft/snapshot" { capabilities = ["read"] }
