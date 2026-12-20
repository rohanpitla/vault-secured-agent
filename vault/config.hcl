# Vault server config for a single-node deployment on the Setova VPS.
# Integrated (Raft) storage keeps everything in one container with no external database.

storage "raft" {
  path    = "/vault/file"  # exists in the official image, owned by the vault user
  node_id = "setova-vault-1"
}

# Vault only listens on the private Docker network. Nothing outside the
# server can reach it; the agent service talks to it over that network.
# If you ever expose Vault beyond this host, turn TLS on first.
listener "tcp" {
  address     = "0.0.0.0:8200"
  tls_disable = true
}

api_addr     = "http://vault:8200"
cluster_addr = "http://vault:8201"

ui            = false
disable_mlock = true
