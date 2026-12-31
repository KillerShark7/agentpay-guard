/**
 * agentpay-guard local dev entry point (`npm start`).
 *
 * Boots:
 *   - mock paid upstream on :4021  (POST /charge, GET /data -> 402)
 *   - agentpay-guard proxy on :4020 (POST /pay, GET /audit, GET /health)
 *
 * Ledger: PostgreSQL when DATABASE_URL is set (e.g.
 * `DATABASE_URL=postgres://localhost:5432/agentpay_guard npm start`),
 * otherwise in-memory.
 *
 * Payment adapter: PAYMENT_ADAPTER=http (default) or PAYMENT_ADAPTER=x402.
 *
 * Hardening env vars:
 *   AUDIT_BEARER_TOKEN                require `Authorization: Bearer` on GET /audit
 *   PAY_BEARER_TOKEN                  require `Authorization: Bearer` on POST /pay
 *   DATABASE_SSL=true                 TLS to PostgreSQL (cert verified unless next var is false)
 *   DATABASE_SSL_REJECT_UNAUTHORIZED  "false" disables cert verification (self-signed PG)
 *   DATABASE_STATEMENT_TIMEOUT_MS     PostgreSQL statement_timeout
 *   DATABASE_CONNECTION_TIMEOUT_MS    pool connectionTimeoutMillis
 *   X402_ALLOWED_PAY_TO               comma-separated payTo allowlist for 402 challenges
 *   STRICT_CHALLENGE_AMOUNT           "false" to disable strict challenge amounts (default true)
 */
import type { Server } from "node:http";
import { HttpChargeAdapter, X402Adapter, type PaymentAdapter } from "./adapter.js";
import { InMemoryLedger, type AuditLog } from "./ledger.js";
import { createMockUpstream } from "./mock-upstream.js";
import { PgLedger, type PgLedgerOptions } from "./pg-ledger.js";
import { connectionSecrets, redactSecrets } from "./redact.js";
import { createGuardServer } from "./server.js";
import type { PolicyRule } from "./types.js";

const UPSTREAM_PORT = 4021;
const GUARD_PORT = 4020;
const UPSTREAM_URL = `http://localhost:${UPSTREAM_PORT}`;
const GUARD_URL = `http://localhost:${GUARD_PORT}`;

/** Default demo ruleset: allow acme/cloud, block sketchy-shop, $25/tx, $50/day. */
const rules: PolicyRule[] = [
  {
    id: "allow-acme-cloud",
    description: "Only acme and the cloud category are allowed.",
    type: "merchant",
    mode: "allowlist",
    merchantIds: ["acme"],
    categories: ["cloud"],
  },
  {
    id: "block-sketchy-shop",
    description: "Sketchy Shop is always blocked (blocklist beats allowlist).",
    type: "merchant",
    mode: "blocklist",
    merchantIds: ["sketchy-shop"],
  },
  {
    id: "max-per-transaction",
    description: "At most $25.00 per payment.",
    type: "spending_limit",
    maxPerTransaction: { amount: 2500, currency: "USD" },
  },
  {
    id: "max-per-day",
    description: "At most $50.00 per rolling day.",
    type: "spending_limit",
    maxPerWindow: { limit: { amount: 5000, currency: "USD" }, window: "day" },
  },
];

function listen(server: Server, port: number, label: string): Promise<void> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, () => {
      server.off("error", reject);
      console.log(`[${label}] listening on http://localhost:${port}`);
      resolve();
    });
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve) => {
    server.close(() => resolve());
  });
}

interface LedgerHandle {
  ledger: AuditLog;
  close: () => Promise<void>;
}

function parsePositiveIntEnv(name: string): number | undefined {
  const raw = process.env[name];
  if (raw === undefined || raw.trim() === "") return undefined;
  const value = Number(raw);
  if (!Number.isInteger(value) || value <= 0) {
    throw new Error(`${name} must be a positive integer (milliseconds).`);
  }
  return value;
}

/** Maps DATABASE_* hardening env vars onto PgLedger pool options. */
function pgOptionsFromEnv(): PgLedgerOptions {
  const options: PgLedgerOptions = {};

  const sslRaw = (process.env["DATABASE_SSL"] ?? "").trim().toLowerCase();
  if (sslRaw !== "" && sslRaw !== "false" && sslRaw !== "0") {
    const rejectRaw = (process.env["DATABASE_SSL_REJECT_UNAUTHORIZED"] ?? "true").trim().toLowerCase();
    options.ssl = { rejectUnauthorized: rejectRaw !== "false" && rejectRaw !== "0" };
  }

  const statementTimeoutMs = parsePositiveIntEnv("DATABASE_STATEMENT_TIMEOUT_MS");
  if (statementTimeoutMs !== undefined) options.statementTimeoutMs = statementTimeoutMs;
  const connectionTimeoutMs = parsePositiveIntEnv("DATABASE_CONNECTION_TIMEOUT_MS");
  if (connectionTimeoutMs !== undefined) options.connectionTimeoutMs = connectionTimeoutMs;

  return options;
}

/**
 * Uses PostgreSQL when DATABASE_URL is set (schema created via init());
 * otherwise falls back to the zero-config in-memory ledger.
 */
async function createLedger(): Promise<LedgerHandle> {
  const databaseUrl = process.env["DATABASE_URL"];
  if (databaseUrl !== undefined && databaseUrl !== "") {
    const pgLedger = new PgLedger(databaseUrl, pgOptionsFromEnv());
    await pgLedger.init();
    console.log("[agentpay-guard] using PostgreSQL ledger");
    return { ledger: pgLedger, close: () => pgLedger.close() };
  }
  return { ledger: new InMemoryLedger(), close: async () => {} };
}

/** Extra curl line for the pay token; references the env var, never its value. */
function payAuthHeader(payAuthEnabled: boolean): string {
  return payAuthEnabled ? ` \\\n  -H "Authorization: Bearer $PAY_BEARER_TOKEN"` : "";
}

function allowedCurl(payAuthEnabled: boolean): string {
  return `curl -sS -i -X POST ${GUARD_URL}/pay \\
  -H 'content-type: application/json'${payAuthHeader(payAuthEnabled)} \\
  -d '{"id":"req_001","agentId":"agent_001","merchant":{"id":"acme","name":"Acme Cloud","category":"cloud"},"amount":{"amount":1000,"currency":"USD"},"description":"GPU compute","idempotencyKey":"order-001"}'`;
}

function blockedCurl(payAuthEnabled: boolean): string {
  return `curl -sS -i -X POST ${GUARD_URL}/pay \\
  -H 'content-type: application/json'${payAuthHeader(payAuthEnabled)} \\
  -d '{"id":"req_002","agentId":"agent_001","merchant":{"id":"acme","name":"Acme Cloud","category":"cloud"},"amount":{"amount":3000,"currency":"USD"},"description":"Annual plan ($30.00 > $25.00 limit)","idempotencyKey":"order-002"}'`;
}

function auditCurl(auditAuthEnabled: boolean): string {
  // Never print the token itself — reference the env var instead.
  const authHeader = auditAuthEnabled ? ` \\\n  -H "Authorization: Bearer $AUDIT_BEARER_TOKEN"` : "";
  return `curl -sS${authHeader} '${GUARD_URL}/audit?agentId=agent_001&limit=10'`;
}

function printCurls(auditAuthEnabled: boolean, payAuthEnabled: boolean): void {
  console.log("\nReady. Try these:\n");
  console.log(`# 1. Allowed payment ($10.00 to acme/cloud) -> 200 with 200 receipt`);
  console.log(allowedCurl(payAuthEnabled));
  console.log(`\n# 2. Blocked by limit ($30.00 exceeds $25.00 per-transaction cap) -> 403`);
  console.log(blockedCurl(payAuthEnabled));
  console.log(`\n# 3. Inspect the audit log for agent_001`);
  console.log(auditCurl(auditAuthEnabled));
  console.log("\n(Optional: GET /data on the mock upstream returns 402 Payment Required.)");
}

/** PAYMENT_ADAPTER=http (default) | x402 */
function createAdapter(upstreamUrl: string): PaymentAdapter {
  const choice = (process.env["PAYMENT_ADAPTER"] ?? "http").trim().toLowerCase();
  if (choice === "http") return new HttpChargeAdapter(upstreamUrl);
  if (choice === "x402") return new X402Adapter({ upstreamUrl });
  throw new Error(`Unknown PAYMENT_ADAPTER "${choice}" (expected "http" or "x402").`);
}

async function main(): Promise<void> {
  const { ledger, close: closeLedger } = await createLedger();
  const adapter = createAdapter(UPSTREAM_URL);
  console.log(`[agentpay-guard] payment adapter: ${adapter.name}`);
  const authToken = process.env["AUDIT_BEARER_TOKEN"];
  const auditAuthEnabled = authToken !== undefined && authToken !== "";
  console.log(
    `[agentpay-guard] /audit auth: ${auditAuthEnabled ? "bearer token required" : "disabled (set AUDIT_BEARER_TOKEN to enable)"}`,
  );
  const payAuthToken = process.env["PAY_BEARER_TOKEN"];
  const payAuthEnabled = payAuthToken !== undefined && payAuthToken !== "";
  console.log(
    `[agentpay-guard] /pay auth: ${payAuthEnabled ? "bearer token required" : "disabled (set PAY_BEARER_TOKEN to enable)"}`,
  );
  // X402_ALLOWED_PAY_TO=0xabc,0xdef pins x402 destination addresses.
  const allowedPayTo = (process.env["X402_ALLOWED_PAY_TO"] ?? "")
    .split(",")
    .map((entry) => entry.trim())
    .filter((entry) => entry.length > 0);
  if (allowedPayTo.length > 0) {
    console.log(`[agentpay-guard] x402 allowedPayTo: ${allowedPayTo.length} address(es) pinned`);
  }
  // Strict challenge amounts by default: the challenge amount must equal the
  // request amount. Opt out with STRICT_CHALLENGE_AMOUNT=false.
  const strictChallengeAmount =
    (process.env["STRICT_CHALLENGE_AMOUNT"] ?? "true").trim().toLowerCase() !== "false";
  console.log(`[agentpay-guard] strictChallengeAmount: ${strictChallengeAmount}`);
  const upstream = createMockUpstream();
  const guard = createGuardServer({
    rules,
    ledger,
    upstreamUrl: UPSTREAM_URL,
    adapter,
    strictChallengeAmount,
    ...(auditAuthEnabled ? { authToken } : {}),
    ...(payAuthEnabled ? { payAuthToken } : {}),
    ...(allowedPayTo.length > 0 ? { allowedPayTo } : {}),
  });

  await listen(upstream, UPSTREAM_PORT, "mock-upstream");
  await listen(guard, GUARD_PORT, "agentpay-guard");
  printCurls(auditAuthEnabled, payAuthEnabled);

  let shuttingDown = false;
  const shutdown = async (signal: string): Promise<void> => {
    if (shuttingDown) return;
    shuttingDown = true;
    console.log(`\n[agentpay-guard] ${signal} received, shutting down...`);
    guard.closeAllConnections();
    upstream.closeAllConnections();
    await Promise.all([closeServer(guard), closeServer(upstream), closeLedger()]);
    process.exit(0);
  };
  process.once("SIGINT", () => void shutdown("SIGINT"));
  process.once("SIGTERM", () => void shutdown("SIGTERM"));
}

main().catch((err: unknown) => {
  // Never print raw connection strings or tokens from startup failures.
  const message = err instanceof Error ? err.message : String(err);
  const databaseUrl = process.env["DATABASE_URL"];
  const secrets = [
    process.env["AUDIT_BEARER_TOKEN"],
    process.env["PAY_BEARER_TOKEN"],
    ...(databaseUrl !== undefined ? connectionSecrets(databaseUrl) : []),
  ];
  console.error("Failed to start agentpay-guard:", redactSecrets(message, secrets));
  process.exitCode = 1;
});
