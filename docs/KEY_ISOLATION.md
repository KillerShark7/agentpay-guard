# Key Isolation — Preventing Proxy Bypass

## The core rule

**If the AI agent can read the raw wallet private key, sign payment authorizations itself, or call the upstream / facilitator with its own credentials, `agentpay-guard` is just a polite suggestion.**

The guard enforces spending limits, merchant rules, challenge pinning, and audit logging only because `POST /pay` is the **only way the agent can move funds**. Enforcement is a property of the *deployment boundary*, not of the HTTP code: the moment the agent holds a signing key or facilitator credential, a prompt injection, a tool-misuse bug, or a compromised agent process can bypass `POST /pay` entirely and pay anything the key allows.

So the goal is simple: **the agent must be technically unable to pay except through the guard.**

## Two-boundary deployment layout

```
┌────────────────────── Agent container / process ──────────────────────────┐
│  env:  GUARD_URL=http://guard:4020                                        │
│        PAY_BEARER_TOKEN=$AGENT_TOKEN        ← the only credential it has  │
│  NOT present: PRIVATE_KEY / signer creds / DATABASE_URL /                │
│               AUDIT_BEARER_TOKEN / facilitator URL or API keys           │
│  network: agent-net only  (cannot reach Postgres, guard internals,        │
│                            or the x402 facilitator)                       │
└──────────────────────────────────┬─────────────────────────────────────────┘
                                   │  POST /pay  (PaymentRequest + optional
                                   │  PAYMENT-REQUIRED challenge header)
                                   ▼
┌──────────────── agentpay-guard container / process ───────────────────────┐
│  env:  PAY_BEARER_TOKEN       (validates the agent's token)               │
│        AUDIT_BEARER_TOKEN     (operator only — never given to the agent)  │
│        X402_ALLOWED_PAY_TO    (destination allowlist — lives here only)   │
│        PAYMENT_ADAPTER=x402, STRICT_CHALLENGE_AMOUNT=true                 │
│        DATABASE_URL=postgres://…@postgres:5432/agentpay_guard             │
│        PRIVATE_KEY / SIGNER_URL   ← wallet-backed signer lives HERE only  │
│  networks: agent-net (POST /pay, /health) + internal (Postgres)           │
│            + optional egress (facilitator)                                │
└───────────────┬───────────────────────────────────────────┬───────────────┘
                │ internal only                             │ egress (guard only)
                ▼                                           ▼
      PostgreSQL (internal network,            x402 facilitator / paid upstream
        no host port published)                (the agent has no route to it)
                ▲
                │ internal only
      Operator:  GET /audit  (AUDIT_BEARER_TOKEN)
                 npm run reconcile  (DATABASE_URL)
```

### Boundary 1 — the agent

The agent's environment should contain **only**:

| Variable | Purpose |
| --- | --- |
| `GUARD_URL` | e.g. `http://guard:4020` — the guard's `POST /pay` endpoint |
| `PAY_BEARER_TOKEN` (your `AGENT_TOKEN`) | bearer credential for `POST /pay` |

It must **not** contain, mount, or be able to read:

- `PRIVATE_KEY` / wallet seed / keystore / hardware-wallet or signer-service credentials;
- `DATABASE_URL` or any Postgres credentials;
- `AUDIT_BEARER_TOKEN`;
- facilitator API keys or URLs the agent could call directly;
- `X402_ALLOWED_PAY_TO` and other guard policy configuration (the agent may know the price; it must not control the allowlist).

Network policy: the agent can reach `guard:4020` and nothing else it doesn't strictly need. In particular it must have **no route to Postgres and no route to the x402 facilitator / paid upstream** (the mock/real upstream is called by the guard, never by the agent).

### Boundary 2 — the guard

The guard process is the only holder of:

| Secret / config | Notes |
| --- | --- |
| `PRIVATE_KEY` (or `SIGNER_URL`) | consumed by a wallet-backed `X402Adapter` signer. The bundled signer is a **demo placeholder** (offline, not real cryptography) — for production pass a `signer` callback to `X402Adapter` that uses a key or signer endpoint available **only inside the guard**. |
| `DATABASE_URL` | PostgreSQL ledger (audit + idempotency + budget reservations) |
| `X402_ALLOWED_PAY_TO` | comma-separated destination allowlist enforced on every `PAYMENT-REQUIRED` challenge (`CHALLENGE_PAY_TO_NOT_ALLOWED`) |
| `PAY_BEARER_TOKEN` | must equal the agent's `AGENT_TOKEN` |
| `AUDIT_BEARER_TOKEN` | operator-only bearer for `GET /audit`; never shipped to the agent |
| `PAYMENT_ADAPTER=x402`, `STRICT_CHALLENGE_AMOUNT=true` | strict defaults (`npm start` already defaults strict amounts to `true`) |

The guard exposes:

- `POST /pay` (and unauthenticated `GET /health` for probes) to the agent network;
- `GET /audit` on the same port — protected by `AUDIT_BEARER_TOKEN`, which the agent never has. For defence in depth put a reverse proxy / `NetworkPolicy` in front that only forwards `POST /pay` and `GET /health` from the agent network, so `/audit` is never reachable from there at all;
- `npm run reconcile` (and direct DB access) runs **from the operator network only**, using `DATABASE_URL`.

### Honest current limits

- **Shared bearer token today.** The guard currently accepts one `PAY_BEARER_TOKEN` (per-agent scoped API keys are on the roadmap). Until they exist, run one guard deployment per agent/tenant, or use one token per deployment and rotate it.
- **Single HTTP port.** `/pay`, `/audit`, and `/health` are served on one port. Network separation of `/audit` therefore relies on `AUDIT_BEARER_TOKEN` plus a reverse proxy / network policy (or running the guard in a network only the agent and an operator-side proxy can reach).
- **A compromised guard still holds the key.** Isolating the key in the guard removes it from the agent's reach; it does not protect against a compromised guard host. For higher assurance put signing behind a signer service / HSM with its own per-payment policy, and limit what the guard can sign to the same allowlist.

## Reference `docker-compose.key-isolation.yml`

[`docker-compose.key-isolation.yml`](../docker-compose.key-isolation.yml) at the repo root shows the two boundaries with Docker networks:

- `postgres` — attached to `internal` only, no published host port;
- `guard` — `agent-net` + `internal` (+ optional `egress`), holds the signer key, `DATABASE_URL`, `X402_ALLOWED_PAY_TO`, both bearer tokens;
- `reconcile` — operator one-shot job (`profiles: ["ops"]`) attached to `internal` only;
- `agent` — attached to `agent-net` only, env is just `GUARD_URL` + `PAY_BEARER_TOKEN`.

```sh
AGENT_TOKEN=$(openssl rand -hex 16) \
OPS_AUDIT_TOKEN=$(openssl rand -hex 16) \
POSTGRES_PASSWORD=$(openssl rand -hex 16) \
GUARD_ALLOWED_PAY_TO=0x7a3f9c2e5b1d4a6f8e0c2b4d6f8a0c2e4b6d8f0a \
GUARD_SIGNER_KEY=0x... \
docker compose -f docker-compose.key-isolation.yml up -d

# Operator-only jobs (internal network):
docker compose -f docker-compose.key-isolation.yml run --rm reconcile --list
docker compose -f docker-compose.key-isolation.yml run --rm reconcile \
  --key <idempotencyKey> --status settled --tx 0x… --reason "verified on chain" --by ops@example.com
```

The compose file is illustrative: the `build:` entries are placeholders for your own guard and agent images (the guard entrypoint runs `npm start`, which serves port 4020; wire a wallet-backed signer inside the guard image for production).

## Deployment checklist

- [ ] `PRIVATE_KEY` / signer credentials exist only in the guard's environment or secret store — never in the agent's env, image layers, mounted files, or logs.
- [ ] `DATABASE_URL` is reachable only from the guard and operator jobs (internal network, no public port).
- [ ] The agent network has no route to Postgres and no route to the x402 facilitator / paid upstream.
- [ ] `AUDIT_BEARER_TOKEN` is set on the guard and absent from the agent; `/audit` is additionally restricted by proxy/network policy if possible.
- [ ] `X402_ALLOWED_PAY_TO` is configured in the guard, not derived from anything the agent controls.
- [ ] `npm run reconcile` runs from an operator-only container/network.
- [ ] Verify from inside the agent container: `env` shows only `GUARD_URL` + the agent token, and connecting to `postgres:5432` or the facilitator fails.
- [ ] Rotate `AGENT_TOKEN` / `AUDIT_BEARER_TOKEN` on a schedule; restart the guard after rotation.

### Kubernetes equivalent

The same boundaries map to separate namespaces/ServiceAccounts + `NetworkPolicy` (default-deny): agent pods may only egress to the guard's `POST /pay` (and `/health`); the guard may egress to Postgres and the facilitator; operator access to `/audit` and `reconcile` is restricted to the ops namespace. Wallet/signer secrets are mounted only into the guard's ServiceAccount — never into agent pods.
