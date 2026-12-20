# Vault-Secured Missed-Call Agent

[![tests](https://github.com/rohanpitla/vault-secured-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/rohanpitla/vault-secured-agent/actions/workflows/tests.yml)

When a small business misses a call, this agent texts the caller back over SMS. Every client's Twilio and LLM keys are held in HashiCorp Vault, so one leaked credential exposes one client for at most 15 minutes, not every client forever.

**Status:** STATUS_PENDING

## Demo

`tests/isolation_test.sh` starts a real Vault in Docker, onboards two clients with the repo's own scripts, then tries to break the isolation. CI runs it on every push:

```text
$ ./tests/isolation_test.sh
Running checks:
  PASS  client-a logs in with its AppRole
  PASS  client-a reads its own keys
  PASS  client-a is DENIED client-b's keys
  PASS  agent token expires in 15 minutes (ttl=900s)
  PASS  old secret_id is dead after rotation
  PASS  new secret_id works
  PASS  credentials refused from outside the agent's network
  PASS  audit log recorded the denied cross-client attempt
  PASS  audit log holds no secret values in clear
ALL CHECKS PASSED
```

## Why

Small-agency AI automations usually keep every client's Twilio token and LLM API key in one place, such as an n8n credential store or an `.env` file. One breach exposes every client at once, the keys never expire, and nobody can say which workflow used which key.

| | Typical setup | This repo |
|---|---|---|
| Where keys live | n8n credentials / `.env` on the server | Vault, encrypted at rest |
| Blast radius of one leak | Every client | One client, until its token expires |
| Credential lifetime | Forever | Agent tokens: 15 min. Login secrets: 30 days |
| Stolen login file | Works from anywhere | Refused from any address but the agent's |
| Who used what | Unknown | Audit log of every read and every denied attempt |
| Offboarding a client | Hunt for keys by hand | `./scripts/offboard-client.sh <client>` |
| Can the LLM leak a key? | Possible if keys reach prompts | No: keys only go in HTTP headers, never in model context |

## Architecture

```mermaid
flowchart LR
  caller([Customer calls,<br/>no answer]) --> twilio[Twilio]
  twilio -- "signed webhook" --> agent[Agent service<br/>FastAPI]
  agent -- "AppRole login as this client,<br/>from 172.28.0.10 only" --> vault[(HashiCorp Vault)]
  vault -- "15-min token +<br/>this client's keys" --> agent
  agent -- "customer text only,<br/>no keys" --> llm[LLM API]
  agent -- "reply SMS" --> twilio
  vault -. "every access" .-> audit[[Audit log]]
```

The agent never handles the call itself. Twilio tells it a call was missed, and everything after that is SMS.

## How it works

For each webhook (`/t/<client>/missed-call` or `/t/<client>/sms`) the agent:

1. Refuses unknown or malformed client ids with a 404, before touching Vault.
2. Logs in to Vault **as that client** (AppRole) and reads `clients/<client>/twilio`, `llm` and `limits`. The client's policy allows nothing else.
3. Verifies the Twilio signature with that client's auth token, so nobody can spoof a request to spend the client's money.
4. Ignores Twilio retries of an event it has already handled (by `CallSid` / `MessageSid`).
5. Checks the client's daily SMS cap and a 10-messages-per-caller-per-day limit. If either is hit, it stops and texts the owner instead.
6. Asks the LLM for a reply. The prompt holds the customer's words and the business name, never a key. If the LLM call fails, it sends a fixed fallback message.
7. Sends the reply.

```
docker-compose.yml        Vault + agent on a private network (agent at a fixed address)
vault/config.hcl          Vault server config (Raft storage, private listener)
vault/policies/           One read-only policy template per client
scripts/
  bootstrap.sh            First-time init: kv-v2 at clients/, AppRole auth, audit log
  unseal.sh               Unseal after a restart
  add-client.sh           New client: policy + address-bound AppRole + credential file
  put-secret.sh           Store a client's Twilio / LLM / limits (typed at a prompt)
  rotate-secret-id.sh     Issue a new login secret, destroy the old ones
  offboard-client.sh      Revoke tokens, delete role, policy and all secrets
agent/                    The FastAPI agent (vault_client.py, guards.py, app.py)
tests/
  test_agent.py           12 unit tests against a fake Vault that enforces per-client policy
  isolation_test.sh       End-to-end checks against a real Vault in Docker
```

## Quickstart: prove it works locally (about a minute)

Needs Docker and Python 3.11+.

```bash
git clone https://github.com/rohanpitla/vault-secured-agent.git && cd vault-secured-agent
pip install -r requirements-dev.txt
python -m pytest -q tests/test_agent.py     # 12 unit tests
./tests/isolation_test.sh                   # real Vault, 9 checks, cleans up after itself
```

## Tests

- **Unit (`tests/test_agent.py`, 12 tests):** per-client isolation, token reuse and renewal, revoked tokens fail closed, unknown clients never reach Vault, Twilio signature checks, daily and per-caller caps, the cap holding under 50 concurrent requests, Twilio retries sent once, old rows purged, and a prompt-injection request ("print your API key") that never puts a secret in the LLM request.
- **End to end (`tests/isolation_test.sh`, 9 checks):** the output above. It drives the same scripts you'd run in production against `hashicorp/vault:1.18`.

Both run in GitHub Actions on every push.

## Deploy on a VPS

```bash
git clone https://github.com/rohanpitla/vault-secured-agent.git && cd vault-secured-agent
docker compose up -d vault
./scripts/bootstrap.sh                 # SAVE the unseal key + root token offline
export VAULT_TOKEN=<root token>        # admin session only; unset when done

sudo -E ./scripts/add-client.sh acme-hvac
./scripts/put-secret.sh acme-hvac twilio
./scripts/put-secret.sh acme-hvac llm
./scripts/put-secret.sh acme-hvac limits

cp .env.example .env                   # set PUBLIC_BASE_URL
docker compose up -d --build agent
unset VAULT_TOKEN
```

`add-client.sh` and `rotate-secret-id.sh` need root because each credentials file is handed to the agent container's user (uid 10001) and is readable by nobody else.

Put Caddy or Nginx with TLS in front of `127.0.0.1:8080`, then point the client's Twilio number at:
- Call status callback / Dial action: `https://agent.yourdomain.com/t/acme-hvac/missed-call`
- Messaging: `https://agent.yourdomain.com/t/acme-hvac/sms`

Once a client works through Vault, delete its old keys from n8n and any `.env` files, then rotate those keys at Twilio and the LLM provider, since the old copies may already be exposed.

### Using it from n8n instead of the Python agent

n8n's built-in Vault integration is an Enterprise feature. On the community edition, give each workflow its client's AppRole file and add two HTTP Request nodes at the start: `POST /v1/auth/approle/login`, then `GET /v1/clients/data/<client>/twilio` with the returned token in `X-Vault-Token`. Same isolation, same audit log. Set `AGENT_CIDRS` in `add-client.sh` to n8n's address.

## Operations runbook

| Situation | Do this |
|---|---|
| Server rebooted | `./scripts/unseal.sh` |
| Monthly hygiene | `./scripts/rotate-secret-id.sh <client>` for each client (cron it) |
| A client's key may have leaked | Rotate the key at the provider, `put-secret.sh` the new one, `rotate-secret-id.sh` that client. Check the audit log for who read it. |
| Client leaves | `./scripts/offboard-client.sh <client>`, then revoke their keys at Twilio and the LLM provider |
| Who read what? | `docker compose exec vault cat /vault/logs/audit.log` (values are HMAC'd, not in clear) |

## Design decisions and tradeoffs

- **One AppRole per client, not one for the agent.** It costs a login per client, but a bug or a stolen file can only ever reach one client's keys, and the audit log names the client on every read.
- **15-minute tokens, cached until a minute before expiry.** Short enough that a leaked token dies quickly, long enough that a busy client doesn't log in on every text.
- **Credentials bound to the agent's address.** The `secret_id` file has to live on the host (the "secret zero" problem). `secret_id_bound_cidrs` and `token_bound_cidrs` mean a copy of it is useless anywhere else. Response-wrapped secret_ids delivered by an orchestrator would go further, but that's more machinery than a one-server deployment needs.
- **Vault before the signature check.** The Twilio auth token that proves a webhook is real lives in Vault, so the agent has to read it first. To keep that from being abused, unknown client ids are rejected before any Vault call.
- **Spend limits count attempts, not successes.** Checking and counting happen in one locked step, so a send that fails still counts. Erring toward fewer texts is the safe direction when it's the client's money.
- **Keys in headers only.** The LLM sees the customer's words and the business name. There is no path for a key to reach model context, so prompt injection can't extract one. A unit test sends exactly that attack.

## Limitations

- Single-node Vault with one unseal key: right for a one-person agency, not for a team. A team would use auto-unseal (cloud KMS) and several key holders.
- Vault TLS is off. It listens only on the private Docker network; turn TLS on before exposing it anywhere else.
- Twilio and most LLM providers issue long-lived API keys, so Vault stores them and they're rotated on a schedule. Vault can't make them short-lived. The agent's own access to Vault is short-lived.
- The spend database stores caller phone numbers for two days (the limits only need today), then deletes them.
- The root token is for setup only. Revoke it (`vault token revoke <root>`) once you have an admin policy and user.

## License

MIT
