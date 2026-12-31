# agentpay-guard

`agentpay-guard` is a platform-agnostic payment firewall and audit control plane for autonomous AI agents, focused on x402 crash recovery and double-pay prevention. It sits between your agent and any paid API (Stripe, x402, or your own billing endpoint), decides every payment against spending limits and merchant rules before anything is charged, and writes a durable audit entry for every attempt (see [Crash-Recovery Demo](#crash-recovery-demo)).

```
  AI Agent
     │  POST /pay  (PaymentRequest)
     ▼
  agentpay-guard (:4020)
     │  ──▶ Policy Engine  (merchant block/allow lists, spend limits)
     │  ──▶ Audit Ledger   (append-only-by-convention, mutable lifecycle states, idempotency keys)
     │
     │  allowed only: POST /charge
     ▼
  Upstream paid API (:4021)   (mock: /charge settles, /data returns 402 Payment Required)
```

```
  AI Agent  ──▶  agentpay-guard (:4020)  ──▶  Policy Engine & Audit Ledger  ──▶  Upstream (:4021)
                 ▲  blocked → 403, never forwarded
```

## Policy precedence

Every `POST /pay` is evaluated by a pure, fail-closed `evaluatePolicy(request, rules, context)`. Rules with `enabled: false` are ignored. Checks run in this order:

1. **`NO_ACTIVE_RULES`** — no enabled rules at all → blocked (never fail open).
2. **`INVALID_AMOUNT`** — amount must be a positive integer in minor units; `0`, negative, fractional, `NaN`, `Infinity` are blocked.
3. **Blocklist → `MERCHANT_BLOCKED`** — an enabled `merchant` rule with `mode: "blocklist"` matches (`merchantIds` or `categories`). Blocklist always beats allowlist.
4. **Allowlist → `MERCHANT_NOT_ALLOWED`** — if at least one enabled allowlist rule exists and the merchant matches none of them.
5. **Spending limits** (every enabled `spending_limit` rule):
   - `maxPerTransaction`: `CURRENCY_MISMATCH` if the rule's currency differs from the payment's, `EXCEEDS_TRANSACTION_LIMIT` if `amount > limit`.
   - `maxPerWindow` (rolling `hour` / `day` / `week` / `month`): `CURRENCY_MISMATCH` if the limit or recorded spend is in another currency, `EXCEEDS_WINDOW_LIMIT` if `recordedSpend + amount > limit`.
6. **`ALLOWED`** — all checks passed (`ruleId: null`).

Window spend is summed from prior `allowed` audit entries for the same `agentId` and currency. Blocked attempts and entries whose upstream charge failed (`upstreamOk === false`) do not consume budget.

### 402 challenge negotiation

`POST /pay` accepts an optional `X-Payment-Required` header carrying the challenge the agent received from the paid resource:

```
X-Payment-Required: 500 USD; payTo=0xAbC123; chain=base; token=0xUSDC
```

Only the `<amount> <CURRENCY>` part is required — `<CURRENCY>` is 3–6 uppercase letters, covering ISO 4217 codes (`USD`, `EUR`) and token tickers (`USDC`, `USDT`). Optional pinning parameters: `payTo` (destination address), `chain` (alias `network`), `token` (alias `asset`). Unknown, duplicate, or malformed parameters are rejected as `CHALLENGE_MALFORMED`. When present, the guard verifies the challenge before policy evaluation or any settlement, failing closed:

| Check | Error code | When |
| --- | --- | --- |
| Header matches `<positive integer minor units> <CURRENCY>[; key=value]…` | `CHALLENGE_MALFORMED` | always |
| Challenge amount is greater than zero | `CHALLENGE_INVALID_AMOUNT` | always |
| Challenge currency equals the payment currency | `CHALLENGE_CURRENCY_MISMATCH` | always |
| `X-Payment-Required` header is present | `CHALLENGE_REQUIRED` | when `allowedPayTo` is configured, or when the x402 adapter is used with `strictChallengeAmount: true` |
| Challenge amount equals the payment amount | `CHALLENGE_AMOUNT_MISMATCH` | when `strictChallengeAmount` is true — **the default in `npm start`** (`STRICT_CHALLENGE_AMOUNT=false` opts out); `createGuardServer` defaults it to false |
| Challenge pins a `payTo` that is in the configured allowlist | `CHALLENGE_PAY_TO_NOT_ALLOWED` | only when `allowedPayTo` (or `X402_ALLOWED_PAY_TO`) is configured — a challenge with no `payTo` also fails closed |

A failed check is a blocked decision: HTTP `403`, audited as a blocked entry (so it never consumes spend-window budget and idempotent replays keep the `403`), and nothing is signed or settled. A valid challenge is passed to the payment adapter — `X402Adapter` forwards the raw `X-Payment-Required` value to settlement.

**Challenge pinning & drift detection:** on success `checkPaymentChallenge` returns a deterministic `challengeHash` (SHA-256 of canonical JSON `{amount, currency, payTo, chain, token}`; the raw header text is not hashed). The guard attaches it to the challenge it hands to the adapter. Immediately before signing, `X402Adapter` recomputes the hash and compares it with any `challengeHash` already on the challenge; a mismatch returns `ok: false` with `error: "CHALLENGE_DRIFT"` — the signer is never invoked and upstream is never contacted. The signer receives the verified challenge (including `challengeHash`) in its input.

#### Official x402 v2 Base64 headers

Alongside the legacy demo header above, `POST /pay` accepts the official **x402 v2** Base64 JSON headers (all matched **case-insensitively**, zero new dependencies — `Buffer` + `crypto` only; codec in [src/x402-v2.ts](src/x402-v2.ts)):

| Header | Direction | Payload |
| --- | --- | --- |
| `PAYMENT-REQUIRED` | agent → guard (on `/pay`) and guard → upstream | `PaymentRequired` — `{ x402Version: 2, resource: { url, … }, accepts: [ … ] }` |
| `PAYMENT-SIGNATURE` | guard → upstream (v2 settlement call) | Base64 JSON of the signed authorization bound to the selected requirement and `challengeHash` |
| `PAYMENT-RESPONSE` | upstream → guard | `SettlementResponse` — `{ success, transaction?, network?, payer?, errorReason? }` |

- The codec accepts padded standard Base64 and Base64URL (padding optional), rejects values over **131,072 chars**, and rejects malformed encodings / invalid UTF-8 / non-JSON cleanly.
- `PAYMENT-REQUIRED` is strictly validated: `x402Version === 2`, absolute http(s) `resource.url`, non-empty `accepts`, and per entry a non-empty `scheme`, **CAIP-2** `network` (e.g. `eip155:8453`), positive-integer-string `amount` (atomic units), non-empty `asset`/`payTo` (20-byte `0x` hex for `eip155:` networks), and a positive integer `maxTimeoutSeconds`. Invalid payloads are blocked with `CHALLENGE_MALFORMED`.
- The request amount must equal an `accepts[].amount` (`CHALLENGE_AMOUNT_MISMATCH` otherwise); when `allowedPayTo` is configured the selected entry must pay an allowlisted address (`CHALLENGE_PAY_TO_NOT_ALLOWED`).
- The `challengeHash` for v2 is `SHA-256({ x402Version: 2, scheme, network, amount, asset, payTo, resourceUrl })` with EVM `0x` addresses lowercased (`computeChallengeHashV2`); `X402Adapter` re-verifies it before signing and attaches `PAYMENT-SIGNATURE` (its `transaction` becomes `paymentTxHash`).
- `PAYMENT-RESPONSE` mapping: `success: true` on 2xx → `signed / settled / delivered`; `success: true` on a non-2xx (e.g. 500/422) → `signed / settled / error_after_settlement` (budget stays consumed); `errorReason: "settlement_pending"` → settlement `pending`; `success: false` **with** a `transaction` hash → settlement `unknown`. `pending` and `unknown` both keep the budget reserved (fail-closed).

`parsePaymentChallengeStrict` / `checkPaymentChallenge` / `computeChallengeHash` in `src/adapter.ts` expose the validation; the older `parsePaymentChallenge` remains as a lenient, best-effort helper that never exposes invalid amounts.

### Three-state payment lifecycle & atomic budget reservation

Every audit entry records three lifecycle states (persisted as `auth_state` / `settlement_state` / `fulfillment_state` columns in `PgLedger`, added to pre-existing tables via `ALTER TABLE … ADD COLUMN IF NOT EXISTS` inside the locked `init()` transaction; legacy rows keep NULL and read back without the fields):

| State | Values |
| --- | --- |
| `authState` | `pending` · `signed` · `rejected` |
| `settlementState` | `none` · `pending` · `settled` · `failed` · `unknown` |
| `fulfillmentState` | `none` · `delivered` · `error_after_settlement` |

How the guard fills them:

- **Blocked by policy or challenge** → `rejected` / `none` / `none`.
- **Pre-signing reservation** (inserted by `admitBudget` before the signer/adapter runs) → `pending` / `none` / `none`. It counts toward the budget until `finalizeEntry` records the settlement outcome.
- **2xx settlement** (other than 202) → `signed` / `settled` / `delivered`.
- **HTTP 202 Accepted** → `signed` / `pending` / `none` — accepted, not confirmed: budget stays reserved.
- **Non-2xx WITH settlement evidence** (receipt id, `X-Payment-Receipt`, tx hash, `X-Payment-Tx` in headers or body) → `signed` / `settled` / `error_after_settlement` — a "paid but failed" discrepancy. Funds moved, so the amount still counts toward the spend window.
- **Definitively proven non-execution** — adapter `nonSettlementProof: true` (e.g. refused to sign: `CHALLENGE_DRIFT`) or an explicit client-error rejection (`400/401/402/403/404/405/413/415/429`) → `signed` / `failed` / `none` — the ONLY cases that release the reservation.
- **Everything else is ambiguous → `unknown`** (budget stays reserved, fail-closed): receipt-less `422`, `408`, `500/502/503/504`, socket errors, and timeouts (`status: 0`). Ambiguity never releases budget. Responses and replays for an `unknown` entry carry `{ code: "SETTLEMENT_UNKNOWN", budgetReserved: true, safeToResubmitPayment: false, nextAction: "CHECK_PAYMENT_STATUS" }`.

Settlement evidence extracted by the adapter is persisted on the entry (`paymentReceipt`, `paymentTxHash`, `upstreamStatus` → columns `payment_receipt`, `payment_tx_hash`, `upstream_status`). `finalizeEntry` is guarded (`WHERE settlement_state IN ('pending','unknown') OR (settlement_state = 'none' AND auth_state = 'pending')`) so a confirmed `settled` row can never be silently downgraded to `failed` by a stale finalization — stale transitions are ignored and the current row is returned unchanged. Operators can list discrepancies with `GET /audit?fulfillmentState=error_after_settlement`.

**Atomic budget reservation & exposure aging:** budget admission (`AuditLog.admitBudget`) serializes check-and-reserve per principal — in `PgLedger` one transaction holds `pg_advisory_xact_lock(hashtext('budget:' || agentId))` around reading window spend and inserting the entry — so two concurrent requests cannot both pass the same rolling-window limit. An admitted payment is inserted as a pre-signing reservation (`authState: "pending"`, `settlementState: "none"`); after settlement `finalizeEntry` moves it to its final state. Budget accounting separates two classes: confirmed spend (`settled`, or legacy `upstreamOk !== false`) counts only inside its rolling window, while **outstanding unresolved exposures** (`settlementState` `pending`/`unknown`, or `authState: "pending"` before finalization) **always count toward available budget regardless of age** — an `unknown` payment from months ago keeps reducing the limit until it is reconciled or resolved, so uncertainty can never age out of the windows. While another request is mid-settlement, an idempotent duplicate waits (polling) for the reservation to finalize and then replays it, or answers `409 PAYMENT_IN_PROGRESS` if it doesn't finalize within ~5s. (`InMemoryLedger.admitBudget` is atomic by construction: the read-and-insert runs synchronously.)

### Idempotency & replay

If a request carries an `idempotencyKey`, a repeat for the same `agentId` + key is never re-charged. The cached audit entry is replayed with header `x-idempotent-replay: true` and body `{ decision, auditId, upstream, replayed: true }`, using the HTTP status of the original result:

| Original result | Replay status | Extra fields |
| --- | --- | --- |
| blocked | `403` | — |
| allowed, upstream 2xx | `200` | — |
| allowed, definitive failure (`failed`) | `502` | `error: "UPSTREAM_ERROR"` |
| allowed, `unknown` settlement | `502` | `error: "UPSTREAM_ERROR"` + `code: "SETTLEMENT_UNKNOWN"`, `budgetReserved: true`, `safeToResubmitPayment: false`, `nextAction: "CHECK_PAYMENT_STATUS"` |

**Idempotency keys are bound to the payment intent.** Every entry stores a deterministic SHA-256 `intentFingerprint` (persisted as `intent_fingerprint`) over the normalized intent: `agentId`, amount, currency, merchant id + category, and description (request id, timestamps, the key itself, and the display-only merchant name are excluded). On every replay path (initial lookup, pending poll, and `23505` recovery):

- same key + same fingerprint → replay the stored outcome;
- same key + **different** fingerprint (different amount, destination, or description) → HTTP `409` `{ code: "IDEMPOTENCY_CONFLICT", safeToResubmitPayment: false }` — nothing is replayed or charged. (Legacy rows written before fingerprints existed replay unverified.)

Concurrent requests with the same key are serialized in-process so only the first reaches upstream.

### Reconciling Stuck Payments

Unresolved exposures — `settlement_state` `pending`/`unknown` rows and pre-signing `auth_state: "pending"` reservations (for example, left behind when a guard process is `SIGKILL`ed mid-payment) — intentionally **never age out** of the rolling spend window. After checking the upstream / chain, an operator resolves them explicitly with the reconcile CLI (`npm run reconcile -- …`; uses `DATABASE_URL`, and `AUDIT_TABLE` if your table is not `audit_entries`):

```sh
# List every unresolved row with its age in seconds
DATABASE_URL=postgres://localhost:5432/agentpay_guard npm run reconcile -- --list

# Resolve as settled: requires --tx <hash> or --receipt <id>; budget STAYS consumed
DATABASE_URL=postgres://localhost:5432/agentpay_guard npm run reconcile -- \
  --key <idempotencyKey> --status settled --tx 0xabc… --reason "verified on chain" --by ops@example.com

# Resolve as definitively failed: requires --reason; RELEASES the held budget
DATABASE_URL=postgres://localhost:5432/agentpay_guard npm run reconcile -- \
  --key <idempotencyKey> --status failed --reason "facilitator confirmed no settlement"
```

Example `--list` output (empty table prints `No unresolved payments.`):

```
Unresolved payments (1):
KEY              AGENT          REQUEST        AMOUNT       AUTH     SETTLEMENT  AGE(s)  AUDIT ID
sigkill-abc123   agent_sigkill  pay-sigkill-…  100000 USD   pending  none        42      4f2c…
```

Rules: transitions are allowed only from unresolved states (`settlement_state IN ('pending','unknown')` or `settlement_state = 'none'` with `auth_state = 'pending'`). Already-terminal rows are refused with `RECONCILIATION_CONFLICT` (a `settled` row can never be "reconciled" to `failed` and vice versa). `--status settled` sets `authState = signed`, `settlementState = settled`, keeps `fulfillmentState` as `error_after_settlement` if it was already set (otherwise `none`), and merges `--receipt` / `--tx` into `payment_receipt` / `payment_tx_hash`. `--status failed` sets `settlementState = failed`, `fulfillmentState = none`, releasing the reservation. Every reconciliation stamps `reconciled_at`, `reconciled_by` (`--by`, defaults to `cli`), and `reconciliation_reason` (columns added via `ALTER TABLE … ADD COLUMN IF NOT EXISTS` in `PgLedger.init()`). `--agent <agentId>` disambiguates when two agents share the same idempotency key.

## Background Reconciliation Worker

`src/reconciler.ts` provides a zero-dependency `ReconciliationWorker` that periodically checks unresolved payments and resolves them through the same guarded `ledger.reconcileEntry()` used by the reconcile CLI:

```ts
import { ReconciliationWorker } from "./reconciler.js";

const worker = new ReconciliationWorker({
  ledger: pgLedger, // any AuditLog (PgLedger / InMemoryLedger)
  checker: {
    // StatusChecker: your facilitator / chain oracle
    check: async (entry) => ({ status: "settled", paymentTxHash: "0x…" }),
    // or { status: "failed", reason } | { status: "pending" }
  },
  intervalMs: 30_000, // default 30s
  minAgeMs: 60_000, // only rows older than this are checked (default 60s)
  batchSize: 50, // max rows listed per pass
  operator: "reconciliation-worker", // recorded as reconciledBy
  onError: (err, entry) => console.error(entry?.id, err),
});
worker.start(); // setInterval loop: overlap-protected + timer.unref()
// worker.stop(); or: await worker.runOnce() for a single pass
```

Each pass (`runOnce()` returns `{ checked, settled, failed, skipped, errors }`):

- lists `ledger.list({ unresolved: true, limit: batchSize })` and skips rows younger than `minAgeMs` (so in-flight settlements finish first);
- `settled` → `reconcileEntry({ resolution: "settled", paymentTxHash, paymentReceipt, reason, operator })` — budget stays consumed;
- `failed` → `reconcileEntry({ resolution: "failed", reason, operator })` — held budget released;
- `pending` → left untouched and retried next pass;
- per-entry errors — checker throw, `ReconciliationConflictError` (an operator resolved the row concurrently), a `settled` verdict without receipt/tx evidence, or an unresolved row with no idempotency key — are reported to `onError` and never abort the rest of the batch;
- `start()` is idempotent, never starts a pass while the previous one is still running, and `unref()`s its timer so it does not keep Node alive; `stop()` halts the loop (an in-progress pass finishes).

## Seller-Side Middleware

`src/middleware/seller.ts` is a zero-dependency seller-side counterpart to the proxy: a `node:http` request guard for paid (x402) API endpoints that **validates inputs BEFORE settling** and **replays saved responses/receipts on dropped-connection retries** instead of double-charging:

```ts
import { createServer } from "node:http";
import { createSellerGuard } from "./middleware/seller.js";

const server = createServer(
  createSellerGuard({
    validateInput: (req, body) => ({ ok: true }), // return { ok: false, status: 422, body } to reject before any settlement
    settle: async (req, paymentHeader) => ({ ok: true, paymentTxHash: "0x…", paymentReceipt: "rcpt_…", paymentResponseHeader }),
    fulfill: async (req, body, settlement) => ({ status: 200, body: { result: "…" } }),
    // store: optional SellerReceiptStore (defaults to InMemorySellerReceiptStore)
  }),
);
```

Request flow:

1. **Retry key**: `Idempotency-Key` header → else `payment-identifier` → else SHA-256 of the payment credential (`PAYMENT-SIGNATURE`, or legacy `X-Payment`). No credential and no key → `402 PAYMENT_REQUIRED`, nothing runs.
2. **Replay**: a completed receipt in the store is replayed immediately with `X-Idempotent-Replay: true` and the original `PAYMENT-RESPONSE` header — `settle` and `fulfill` are never called again.
3. **In-flight**: the same key currently being settled (same process) → `409 PAYMENT_IN_PROGRESS` (`safeToResubmitPayment: false`) rather than double-settling.
4. **Validate first**: `validateInput` runs before settlement; a rejection (e.g. 400/422) is returned as-is with zero settlement calls and is not cached.
5. **Settle**: only after validation passes. A failed settlement returns `402 SETTLEMENT_FAILED` without calling `fulfill` (and is not cached, so a retry may settle again).
6. **Fulfill**: the response is persisted in the `SellerReceiptStore` (pluggable interface; default `InMemorySellerReceiptStore`) along with the `PAYMENT-RESPONSE` / receipt / tx hash. If `fulfill` throws **after settlement succeeded**, a `500` record (`FULFILLMENT_FAILED_AFTER_SETTLEMENT`) carrying the receipt/tx hash and `PAYMENT-RESPONSE` is persisted and returned — retries replay it and can inspect the receipt instead of re-settling.

## Quickstart

Requires Node.js 20+ and npm. No runtime dependencies.

```sh
npm install
npm start                     # boots mock upstream :4021 + guard :4020 and prints ready-to-run curls
DATABASE_URL=postgres://localhost:5432/agentpay_guard npm start   # optional: persist the audit log in PostgreSQL 16
PAYMENT_ADAPTER=x402 npm start    # optional: settle via the x402 adapter (default: http)
npx tsx src/demo-agent.ts     # simulated agent: reads the 402 price, pays, retries, prints the audit table
npm test                      # unit + integration tests (node:test, ephemeral ports)
DATABASE_URL=postgres://localhost:5432/agentpay_guard npm test    # also runs the PgLedger tests against Postgres
npm run typecheck
```

**Ledger:** without `DATABASE_URL` the guard uses `InMemoryLedger` (zero config, process lifetime only). With `DATABASE_URL` set it uses `PgLedger`, which runs an idempotent `init()` to create the `audit_entries` table and its indexes — including a partial unique index on `(agent_id, idempotency_key)` that rejects duplicate charges across processes — and closes its pool on `SIGINT`/`SIGTERM`.

**Payment adapters:** settlement goes through a `PaymentAdapter` (`src/adapter.ts`); startup logs the active one as `[agentpay-guard] payment adapter: <name>`. Adapters never alter policy decisions — a non-2xx response or network error is simply `ok: false`, so the entry keeps `upstreamOk: false` and replays stay `502`. Whether the budget is released depends on what the adapter can prove: only definitive non-execution (`nonSettlementProof`, or an explicit client-error rejection such as 402) releases it; ambiguous failures keep the budget reserved as `unknown`.

- `PAYMENT_ADAPTER=http` (default) — `HttpChargeAdapter`: generic `POST {upstreamUrl}/charge` JSON call.
- `PAYMENT_ADAPTER=x402` — `X402Adapter`: supports the **official x402 v2 Base64 transport headers** (`PAYMENT-REQUIRED`, `PAYMENT-SIGNATURE`, `PAYMENT-RESPONSE` — see above) alongside the legacy demo `X-Payment-Required` header flow — signs a payment authorization and POSTs it to the settlement path (`/charge`) with the challenge context and `Idempotency-Key` (when present). Header names default to `X-Payment` / `X-Payment-Signature` and are configurable (`paymentHeaderName`, `signatureHeaderName`), as is the `signer` callback. Without a custom signer it uses an offline, deterministic **demo signer** — not real cryptography (no viem/ethers); it has not yet been interoperability-tested against a live facilitator.

### Configuration & hardening

| Variable | Default | Purpose |
| --- | --- | --- |
| `DATABASE_URL` | unset | Use `PgLedger` (PostgreSQL) instead of the in-memory ledger. |
| `PAYMENT_ADAPTER` | `http` | `http` or `x402`. |
| `AUDIT_BEARER_TOKEN` | unset | When set, `GET /audit` requires `Authorization: Bearer <token>` (constant-time comparison, 401 otherwise). `POST /pay`, `GET /health`, and unknown routes are unaffected; unset keeps local dev open. `demo-agent.ts` sends the same env var as its bearer credential. |
| `PAY_BEARER_TOKEN` | unset | When set, `POST /pay` requires `Authorization: Bearer <token>` (constant-time comparison, 401 before the body is read or anything is audited/settled). Independent of `AUDIT_BEARER_TOKEN`; `GET /audit`, `GET /health`, and unknown routes are unaffected. `demo-agent.ts` sends the same env var on `/pay`. |
| `X402_ALLOWED_PAY_TO` | unset | Comma-separated destination addresses. When set, an `X-Payment-Required` challenge MUST be present (`CHALLENGE_REQUIRED` if the header is missing) and must pin a `payTo` in this list, or the payment is blocked with `CHALLENGE_PAY_TO_NOT_ALLOWED` (equivalent to `allowedPayTo` on `createGuardServer`). |
| `STRICT_CHALLENGE_AMOUNT` | `true` | `npm start` defaults strict challenge amounts on (challenge amount must equal request amount). Set `false` to disable. |
| `DATABASE_SSL` | unset | `true` enables TLS to PostgreSQL with certificate verification. |
| `DATABASE_SSL_REJECT_UNAUTHORIZED` | `true` | Set to `false` to allow self-signed / unverified server certificates (useful with `DATABASE_SSL=true` on managed PG). |
| `DATABASE_STATEMENT_TIMEOUT_MS` | server default | PostgreSQL `statement_timeout` in ms. |
| `DATABASE_CONNECTION_TIMEOUT_MS` | pg default | Pool `connectionTimeoutMillis` in ms. |

All of the above can also be passed programmatically: `new PgLedger(url, { ssl, statementTimeoutMs, connectionTimeoutMs, tableName, onPoolError })` and `createGuardServer({ ..., authToken, payAuthToken })`. `tableName` (default `audit_entries`) must match `/^[a-z_][a-z0-9_]*$/`; index names are derived from it, which lets test suites or environments each use an isolated table in the same database. `PgLedger` attaches a pool `error` listener so idle-client disconnects are logged (with the connection string and password redacted) instead of crashing the process. Startup failures and unhandled server errors are logged as redacted one-line messages — never raw headers, tokens, or connection strings — and error responses carry no internal details.

`npm start` runs the stack with a demo ruleset:

- allowlist `acme` (merchant id) and the `cloud` category
- blocklist `sketchy-shop`
- max `$25.00` per transaction
- max `$50.00` per rolling day

### HTTP API

| Method | Path | Notes |
| --- | --- | --- |
| `POST` | `/pay` | Body: `PaymentRequest` JSON; optional `X-Payment-Required` challenge header. Requires `Authorization: Bearer <token>` when `PAY_BEARER_TOKEN` is set (401 otherwise). Returns `200` / `403` / `502` with `{ decision, auditId, … }`. |
| `GET` | `/audit` | Filters: `?agentId=`, `?merchantId=`, `?outcome=allowed\|blocked`, `?fulfillmentState=none\|delivered\|error_after_settlement`, `?limit=`. Newest first. Requires `Authorization: Bearer <token>` when `AUDIT_BEARER_TOKEN` is set (401 otherwise). |
| `GET` | `/health` | `{ "ok": true }`. Always unauthenticated (for probes). |

Mock upstream (`:4021`): `POST /charge` → `{ charged: true, receiptId, amount, merchant }`; `GET /data` → `402 Payment Required` with `X-Payment-Required: 500 USD`.

```sh
curl -sS -i -X POST http://localhost:4020/pay \
  -H 'content-type: application/json' \
  -d '{"id":"req_001","agentId":"agent_001","merchant":{"id":"acme","name":"Acme Cloud","category":"cloud"},"amount":{"amount":1000,"currency":"USD"},"idempotencyKey":"order-001"}'

curl -sS 'http://localhost:4020/audit?agentId=agent_001&limit=10'
```

## Key Isolation (Preventing Proxy Bypass)

`agentpay-guard` only enforces spending limits if **the agent literally cannot pay without it**. If the AI agent can read the raw wallet private key, sign x402 authorizations itself, or call the facilitator with its own credentials, the guard is just a polite suggestion — a prompt injection or buggy tool call can bypass `POST /pay` entirely.

The recommended deployment is two boundaries:

- **Agent container/process** — receives only `GUARD_URL` and a scoped bearer token (`PAY_BEARER_TOKEN` = your `AGENT_TOKEN`). No `PRIVATE_KEY` / signer credentials, no `DATABASE_URL`, no `AUDIT_BEARER_TOKEN`, and no network route to Postgres or the x402 facilitator.
- **Guard container/process** — holds the signer (`PRIVATE_KEY` / `SIGNER_URL` for a wallet-backed `X402Adapter` signer), `DATABASE_URL`, and `X402_ALLOWED_PAY_TO`. It exposes `POST /pay` (and `/health`) to the agent network; `GET /audit` is protected by `AUDIT_BEARER_TOKEN` (never given to the agent) and `npm run reconcile` runs from an operator-only network.

See [docs/KEY_ISOLATION.md](docs/KEY_ISOLATION.md) for the full boundary rules, an honest list of current limits (single shared `PAY_BEARER_TOKEN` today, `/pay` + `/audit` on one port, demo signer placeholder), a deployment checklist, and the Kubernetes equivalent. An illustrative reference deployment is in [docker-compose.key-isolation.yml](docker-compose.key-isolation.yml) (internal Postgres networking, separate env for `agent`, `guard`, and the operator `reconcile` job).

## Crash-Recovery Demo

`agentpay-guard` focuses on **x402 crash recovery and double-pay prevention**: it makes a payment retried after a mid-flight crash or network drop replay the stored outcome instead of charging again. Its audit log is a **durable append-only-by-convention PostgreSQL audit table** (`audit_entries`): rows are inserted once and only the lifecycle/finalization fields (states, upstream result, receipt/tx evidence) are updated afterwards. It is **not strictly immutable** — there are no database triggers enforcing that, and no external anchoring, hash-chaining, or blockchain-backed immutability — "append-only" is an application convention, not tamper-evidence.

Run the self-contained demo (its own `crash_demo_entries` table, ephemeral ports, in-memory mock seller, no real funds):

```sh
DATABASE_URL=postgres://localhost:5432/agentpay_guard npm run demo:crash
```

What it does: a mock x402 seller quotes `0.10 USDC` (`100000 USDC` minor units, pinned `payTo` / `chain=base` / token); the agent pays through agentpay-guard backed by PostgreSQL; the seller **settles the charge and then drops the TCP connection before responding**; the guard records `settlementState: "unknown"` and answers `502`; the guard HTTP server and its `PgLedger` pool are torn down and recreated from scratch (the database is the only surviving state); the agent retries the exact same request with the same idempotency key, and the new guard replays the stored outcome with `x-idempotent-replay: true` without contacting the seller. Example output:

```
Crash-recovery demo — agentpay-guard
  ledger: PostgreSQL (table crash_demo_entries)
  seller: http://127.0.0.1:60675  price: 0.10 USDC

1. GET /resource -> 402 Payment Required
   X-Payment-Required: 100000 USDC; payTo=0x7a3f9c2e5b1d4a6f8e0c2b4d6f8a0c2e4b6d8f0a; chain=base; token=0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913

2. POST /pay via guard #1 (idempotencyKey=crash-demo-…)
   guard reserved the amount, called the seller, seller SETTLED the charge
   and dropped the connection before responding (HTTP body never sent)
   guard finalized: authState=signed settlementState=unknown fulfillmentState=none -> HTTP 502 UPSTREAM_ERROR

3. Guard process torn down: HTTP server closed, PgLedger pool ended.
   (every bit of in-memory state is gone; PostgreSQL is all that remains)

4. New guard process started (fresh PgLedger pool + HTTP server).
   POST /pay retry with the exact same body + idempotencyKey=crash-demo-…
   -> HTTP 502 replayed=true (x-idempotent-replay: true); seller NOT contacted

Summary
  Seller settlements ........................ 1   (required: 1)
  Seller /charge requests ................... 1
  Dropped connections ....................... 1
  Total charged ............................. 0.10 USDC
  Extra charged on retry .................... 0.00 USDC   (required: 0.00 USDC)
  First response ............................ HTTP 502 UPSTREAM_ERROR
  Retry response ............................ HTTP 502 replayed=true (same auditId: yes)
  Ledger rows for this idempotency key ...... 1
  Final ledger row .......................... authState=signed settlementState=unknown fulfillmentState=none
  RESULT: PASS — the retry replayed the stored outcome; the seller was charged exactly once.
```

The demo exits non-zero unless the seller settled exactly once and the retry added `0.00 USDC`. The same flow is exercised by `crash-recovery.test.ts` whenever `DATABASE_URL` is set (so it runs in CI against the `postgres:16` service). If PostgreSQL is not reachable it prints setup instructions (`createdb agentpay_guard`, or `docker compose up -d`).

## CI & optional Docker Postgres

Every push to `main` and every pull request runs [`.github/workflows/ci.yml`](.github/workflows/ci.yml) on Node 22: `npm ci`, `npm run typecheck`, the database-free `npm test`, and then `npm test` again with `DATABASE_URL` pointing at a `postgres:16` service container so the `PgLedger`, multi-process `23505`, and restart-persistence suites run on every change.

On a Mac with Homebrew PostgreSQL (`postgres://localhost:5432/agentpay_guard`) there is nothing else to install. If you prefer a throwaway container, a minimal [`docker-compose.yml`](docker-compose.yml) is included:

```sh
docker compose up -d
DATABASE_URL=postgres://postgres:postgres@localhost:5432/agentpay_guard npm start
docker compose down          # add -v to also delete the data volume
```

The compose service binds host port `5432` as `postgres` / `postgres` with database `agentpay_guard` — stop the Homebrew Postgres first (or remap the host port and `DATABASE_URL`) if it already owns 5432.

## Project layout

```
src/
  types.ts          shared types: PaymentRequest, PolicyRule, PolicyDecision, AuditEntry
  policy.ts         evaluatePolicy — pure, fail-closed rule engine
  adapter.ts        PaymentAdapter interface, HttpChargeAdapter, X402Adapter (+ demo signer)
  x402-v2.ts        x402 v2 Base64 header codec + strict schema validation
  ledger.ts         AuditLog interface + InMemoryLedger (idempotency lookup, queries)
  pg-ledger.ts      PgLedger — PostgreSQL-backed AuditLog (audit_entries table + indexes)
  server.ts         createGuardServer — POST /pay, GET /audit, GET /health
  mock-upstream.ts  mock paid API (POST /charge, GET /data → 402)
  index.ts          local entry point (`npm start`)
  demo-agent.ts     simulated autonomous agent
  redact.ts         secret redaction helpers for logs and startup errors
  demo/crash-recovery.ts  self-contained crash-recovery demo (`npm run demo:crash`)
  cli/reconcile.ts        stuck-payment reconciliation CLI (`npm run reconcile -- …`)
  cli/guard-process.ts    headless guard runner used by the SIGKILL crash test
  middleware/seller.ts    seller-side validate-before-settle middleware + receipt stores
  reconciler.ts     background reconciliation worker (StatusChecker, runOnce/start/stop)
  *.test.ts         unit + integration tests (node:test)
docs/
  KEY_ISOLATION.md  preventing proxy bypass: key isolation & two-boundary deployment guide
docker-compose.key-isolation.yml   illustrative key-isolated reference deployment
```

## Limitations & roadmap to production

- **Ledger persistence** — the default `InMemoryLedger` loses all audit data and idempotency keys on restart. Set `DATABASE_URL` to use `PgLedger` (PostgreSQL 16): `audit_entries` stores flat columns plus `jsonb` snapshots for `request`, `decision`, and `upstream`, and a partial unique index on `(agent_id, idempotency_key)` rejects duplicate charges with SQLSTATE 23505 (the guard turns a concurrent 23505 into an idempotent replay of the winner). Schema management is `CREATE TABLE IF NOT EXISTS` plus `ALTER TABLE … ADD COLUMN IF NOT EXISTS` inside the locked `init()` transaction — a real migration tool (e.g. `node-pg-migrate`) is still needed for schema evolution. A `pending` reservation whose process crashed mid-settlement is not automatically reaped (it keeps holding budget until reconciled).
- **Payment rails** — two adapters ship today: `HttpChargeAdapter` (generic `POST /charge`) and `X402Adapter`, which understands the official x402 v2 Base64 transport headers (`PAYMENT-REQUIRED` / `PAYMENT-SIGNATURE` / `PAYMENT-RESPONSE`, with a strict zero-dependency codec) as well as the legacy demo `X-Payment-Required` header, with a pluggable signer (the bundled signer is a demo placeholder — no viem/ethers). It has not yet been run against a live x402 facilitator; production needs a wallet-backed signer, verified facilitator interoperability, and automatic 402 challenge negotiation. A Stripe / Agentic Commerce Protocol (ACP) adapter is next when needed — implement `PaymentAdapter` and pass it as `adapter` to `createGuardServer`.
- **Coarse authentication** — optional shared bearer tokens (`PAY_BEARER_TOKEN`, `AUDIT_BEARER_TOKEN`) protect the endpoints; production needs per-agent API keys or mTLS and per-agent rate limits.
- **Static rules** — rules are hard-coded in `src/index.ts`; load them from a config file or database with versioning.
- **Window approximation** — a rolling `month` is treated as 30 days.
- **Upstream failures** — recorded as `allowed` with `upstreamOk: false` and returned as `502`, with lifecycle states distinguishing `failed` (budget released), `unknown` (budget held, fail-closed), and `settled` + `error_after_settlement` (paid but failed, budget consumed). There is no automatic retry or reconciliation job for `unknown` charges yet — `GET /audit?fulfillmentState=error_after_settlement` and the settlement columns are the operator surface.
- **Observability** — no structured logs, metrics, or tracing yet.
