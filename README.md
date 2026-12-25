# Vault-Secured Missed-Call Agent

[![tests](https://github.com/rohanpitla/vault-secured-agent/actions/workflows/tests.yml/badge.svg)](https://github.com/rohanpitla/vault-secured-agent/actions/workflows/tests.yml)

When a small business misses a call, this agent texts the caller back over SMS. Every client's Twilio and LLM keys are held in HashiCorp Vault, so one leaked credential exposes one client for at most 15 minutes, not every client forever.

**Status:** built and tested, not deployed. The end-to-end tests below run against real Vault and Docker in CI on every push.

## Demo

`tests/isolation_test.sh` starts a real Vault in Docker, onboards clients with the repo's own scripts, revokes the root token, then tries to break the isolation. CI runs it on every push:

```text
$ ./tests/isolation_test.sh
Running checks:
  PASS  client-a logs in with its AppRole
  PASS  client-a reads its own keys
  PASS  client-a is DENIED client-b's keys
  PASS  agent token expires in 15 minutes (ttl=900s)
  PASS  old secret_id is dead after rotation
  PASS  new secret_id works
  PASS  root token revoked; admin token takes over
  PASS  admin token onboards, rotates and offboards a client
  PASS  admin token cannot grant itself new powers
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
5. Stores opt-outs and never texts someone who has opted out. STOP and Twilio's other stop words count, and so do plain requests such as "stop texting me", which Twilio's default filter lets through. START undoes it.
6. Checks the client's daily SMS cap and a 10-messages-per-caller-per-day limit. If either is hit, it stops and texts the owner instead.
7. Asks the LLM for a reply. The prompt holds the customer's words and the business name, never a key. If the LLM call fails, it sends a fixed fallback message.
8. Sends the reply.

```
docker-compose.yml        Vault + agent on a private network (agent at a fixed address)
vault/config.hcl          Vault server config (Raft storage, private listener)
vault/policies/           Read-only policy template per client, plus the admin policy
scripts/
  bootstrap.sh            First-time init: kv-v2 at clients/, AppRole auth, audit log
  unseal.sh               Unseal after a restart
  add-client.sh           New client: policy + address-bound AppRole + credential file
  put-secret.sh           Store a client's Twilio / LLM / limits (typed at a prompt)
  rotate-secret-id.sh     Issue a new login secret, destroy the old ones
  offboard-client.sh      Revoke tokens, delete role, policy and all secrets
  create-admin-token.sh   8-hour admin token, so root can be revoked
  backup.sh               Encrypted Raft snapshot to backups/
agent/                    The FastAPI agent (vault_client.py, guards.py, app.py)
tests/
  test_agent.py           12 unit tests against a fake Vault that enforces per-client policy
  isolation_test.sh       Isolation, rotation and admin-without-root against a real Vault
  deploy_test.sh          The full docker compose deployment, checked from outside
```

## Quickstart: prove it works locally (about a minute)

Needs Docker and Python 3.11+.

```bash
git clone https://github.com/rohanpitla/vault-secured-agent.git && cd vault-secured-agent
pip install -r requirements-dev.txt
python -m pytest -q tests/test_agent.py     # 12 unit tests
./tests/isolation_test.sh                   # real Vault, 12 checks, cleans up after itself
./tests/deploy_test.sh                      # full compose deploy, 9 checks, ~2 min
```

## Tests

- **Unit (`tests/test_agent.py`, 49 tests):** per-client isolation, token reuse and renewal, revoked tokens fail closed, unknown clients never reach Vault, Twilio signature checks, daily and per-caller caps, the cap holding under 50 concurrent requests, Twilio retries sent once, old rows purged, opt-outs honoured and never purged, and a prompt-injection request ("print your API key") that never puts a secret in the LLM request.
- **Vault isolation (`tests/isolation_test.sh`, 12 checks):** the output above. It drives the same scripts you'd run in production against `hashicorp/vault:2.2.2`, including the whole client lifecycle with an admin token after root is revoked.
- **Deployment (`tests/deploy_test.sh`, 9 checks):** brings up the real `docker compose` stack and checks it from outside. The agent reads its key through Vault, unknown clients get 404, a client with missing keys fails closed, the agent's filesystem is read-only and it runs as uid 10001, Vault has no route to the internet, the credentials file is mode 600, backups work, and root is revoked.
- **Security:** `pip-audit` on every pinned dependency and `gitleaks` over the full git history.

All four run in GitHub Actions on every push.

## Deploy on a VPS

```bash
git clone https://github.com/rohanpitla/vault-secured-agent.git && cd vault-secured-agent
docker compose up -d vault
./scripts/bootstrap.sh                 # SAVE the unseal key offline (password manager)
export VAULT_TOKEN=<root token>
export VAULT_TOKEN=$(./scripts/create-admin-token.sh)   # 8-hour admin token
docker compose exec -e VAULT_TOKEN=<root token> vault vault token revoke -self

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
| Admin session | `export VAULT_TOKEN=$(./scripts/create-admin-token.sh)` with a current admin token. All expired? `vault operator generate-root` with the unseal key. |
| Daily backup | `./scripts/backup.sh` (cron it, then copy `backups/` off the server) |
| Monthly hygiene | `./scripts/rotate-secret-id.sh <client>` for each client (cron it) |
| A client's key may have leaked | Rotate the key at the provider, `put-secret.sh` the new one, `rotate-secret-id.sh` that client. Check the audit log for who read it. |
| Client leaves | `./scripts/offboard-client.sh <client>`, then revoke their keys at Twilio and the LLM provider |
| Who read what? | `docker compose exec vault cat /vault/logs/audit.log` (values are HMAC'd, not in clear) |

## Hardening

| Layer | What's in place |
|---|---|
| Network | Vault is on an internal-only Docker network with no route to the internet. The agent joins it at a fixed address and has a separate network for Twilio and the LLM API. Only `127.0.0.1:8080` is published, for a TLS proxy. |
| Identity | One AppRole per client. Tokens last 15 minutes, login secrets 30 days. Both only work from the agent's address. |
| Operators | Root is revoked after setup. The admin policy can manage clients but can't write policies, auth methods or audit devices. |
| Containers | Images pinned by digest. Agent: read-only root filesystem, non-root (uid 10001), all capabilities dropped, no-new-privileges, memory and process limits. Vault: only the capabilities its entrypoint needs to drop to the `vault` user. |
| Requests | Unknown client ids are refused before Vault. Twilio signatures are verified. Retries are deduplicated. Spend caps are checked atomically. Concurrency is capped. |
| Data | Keys exist only in Vault and in memory. Caller numbers are kept two days. Audit log values are HMAC'd. Backups are encrypted snapshots, mode 600. |
| Supply chain | Every Python package pinned. `pip-audit` and `gitleaks` in CI. |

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
- The spend database stores caller phone numbers for two days (the limits only need today), then deletes them. Numbers that opted out are kept, because deleting them would undo the opt-out.
- Plain-language opt-outs are matched by pattern, in English and a few Spanish phrases. Other wordings reach the LLM as normal texts. The first text says "Reply STOP to opt out", and STOP always works.
- The agent relies on Twilio's default opt-out handling to confirm STOP and START. If you turn that off, the opt-out is still stored but nobody gets a confirmation.
- Vault-to-agent traffic is plain HTTP on the internal Docker network. Only someone with root on the host could read it, and they could already read the credentials files and Vault's memory, so TLS there adds little on a single server. Turn it on before splitting Vault onto its own machine.
- Spend caps and dedup state live in SQLite on one host, so this runs as a single agent instance. Running several would need a shared store.
- `scripts/backup.sh` writes snapshots to the same server. Copying them off the box is up to you.

## License

MIT
