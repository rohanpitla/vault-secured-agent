# Policy for one client's agent: read-only access to that client's secrets, nothing else.
# __CLIENT__ is replaced by scripts/add-client.sh.

path "clients/data/__CLIENT__/*" {
  capabilities = ["read"]
}
