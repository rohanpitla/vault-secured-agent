# Vault-Secured Missed-Call Agent

An AI agent that texts back a business's missed callers, with **every client credential held in HashiCorp Vault** instead of in workflow tools, env files or code.

Each client's agent logs in to Vault with its own identity, gets a token that expires in 15 minutes, and can read only that client's keys. Every access is written to an audit log. Rotating or revoking a client's access is one command.

## Why

Small-agency AI automations usually keep every client's Twilio token and LLM API key in one place (an n8n credential store or an `.env` file). One breach exposes every client at once, keys never expire, and nobody can say which workflow used which key.

| | Before | With this repo |
|---|---|---|
| Where keys live | n8n credentials / `.env` on the server | Vault, encrypted at rest |
| Blast radius of one leak | Every client | One client, and only until the token expires |
| Credential lifetime | Forever | Agent tokens: 15 min. Login secrets: 30 days, then dead |
| Who used what | Unknown | Audit log of every read and every denied attempt |
| Offboarding a client | Hunt for keys by hand | `./scripts/offboard-client.sh <client>` |
| Can the LLM leak a key? | Possible if keys reach prompts | No: keys only go in HTTP headers, never in model context |

## How it works

```mermaid
flowchart LR
  caller([Customer calls,\nno answer]) --> twilio[Twilio]
  twilio -- signed webhook --> agent[Agent service\nFastAPI]
  agent -- "AppRole login\n(as this client only)" --> vault[(HashiCorp Vault)]
  vault -- "15-min token\n+ this client's keys" --> agent
  agent -- "customer text only,\nno keys" --> llm[LLM API]
  agent -- reply SMS --> twilio
  vault -. every access .-> audit[[Audit log]]
```

For each incoming request the agent:
1. Logs in to Vault **as that client** (AppRole) and reads `clients/<client>/twilio`, `llm` and `limits`. Its policy allows nothing else.
2. Verifies the webhook's Twilio signature with that client's auth token, so nobody can spoof a request to spend the client's money.
3. Checks the client's daily SMS cap and a 10-message-per-conversation limit; if hit, it stops and texts the owner instead.
4. Asks the LLM for a reply. The prompt holds the customer's words and the business name, never a key.
5. Sends the reply.

## Repository

```
docker-compose.yml        Vault + agent on a private network
vault/config.hcl          Vault server config (Raft storage, private listener)
vault/policies/           One read-only policy template per client
scripts/
  bootstrap.sh            First-time init: kv-v2 at clients/, AppRole auth, audit log
  unseal.sh               Unseal after a restart
  add-client.sh           New client: policy + AppRole + credential file
  put-secret.sh           Store a client's Twilio / LLM / limits (typed at a prompt)
  rotate-secret-id.sh     Issue a new login secret, destroy the old ones
  offboard-client.sh      Revoke tokens, delete role, policy and all secrets
agent/                    The FastAPI agent (vault_client.py, guards.py, app.py)
tests/
  test_agent.py           Unit tests (7): isolation logic, token reuse/expiry, revoked
                          tokens fail closed, Twilio signature, spend caps, no key in LLM calls
  isolation_test.sh       End-to-end proof against a real Vault in Docker
```

## Prove it works (local, about 1 minute)

Needs Docker and Python 3.11+.

```bash
pip install fastapi httpx python-multipart pytest
python -m pytest -q tests/test_agent.py     # 7 unit tests
./tests/isolation_test.sh                   # starts a real Vault, runs 8 checks, cleans up
```

`isolation_test.sh` prints PASS/FAIL for: own-client read allowed, cross-client read **denied**, 15-minute token TTL, old secret_id dead after rotation, new one works, the denied attempt appears in the audit log, and no secret value is stored in clear in the audit log.

## Deploy on the VPS

```bash
git clone <this repo> && cd vault-secured-agent
docker compose up -d vault
./scripts/bootstrap.sh                 # SAVE the unseal key + root token offline
export VAULT_TOKEN=<root token>        # admin session only; unset when done

./scripts/add-client.sh acme-hvac
./scripts/put-secret.sh acme-hvac twilio
./scripts/put-secret.sh acme-hvac llm
./scripts/put-secret.sh acme-hvac limits

echo "PUBLIC_BASE_URL=https://agent.yourdomain.com" > .env
docker compose up -d --build agent
unset VAULT_TOKEN
```

Put Caddy or Nginx with TLS in front of `127.0.0.1:8080`, then in Twilio set the number's webhooks to:
- Voice status callback / Dial action: `https://agent.yourdomain.com/t/acme-hvac/missed-call`
- Messaging: `https://agent.yourdomain.com/t/acme-hvac/sms`

Once a client works through Vault, delete its old keys from n8n and from any `.env` files, then rotate those keys at Twilio and the LLM provider, since the old copies may already be exposed.

### Using it from n8n instead of the Python agent

n8n's built-in Vault integration is an Enterprise feature. On the community edition, give each workflow its client's AppRole file and add two HTTP Request nodes at the start: `POST /v1/auth/approle/login` → `GET /v1/clients/data/<client>/twilio` with the returned token in `X-Vault-Token`. Same isolation, same audit log.

## Operations runbook

| Situation | Do this |
|---|---|
| Server rebooted | `./scripts/unseal.sh` |
| Monthly hygiene | `./scripts/rotate-secret-id.sh <client>` for each client (cron it) |
| A client's key may have leaked | Rotate the key at the provider, `put-secret.sh` the new one, `rotate-secret-id.sh` that client. Check the audit log for who read it. |
| Client leaves | `./scripts/offboard-client.sh <client>`, then revoke their keys at Twilio and the LLM provider |
| Who read what? | `docker compose exec vault cat /vault/logs/audit.log` (values are HMAC'd, not in clear) |

## Security notes and limits

- Single-node Vault with one unseal key: right for a one-person agency, not for a team. A team setup would use auto-unseal (cloud KMS) and multiple key holders.
- Vault listens only on the private Docker network. Turn on TLS before exposing it anywhere else.
- Twilio and most LLM providers issue long-lived API keys, so Vault stores and rotates them on a schedule; it can't make them short-lived. The agent's own access to Vault is short-lived.
- The root token is for setup only. Revoke it (`vault token revoke <root>`) once you have an admin policy and user you prefer.
