/**
 * agentpay-guard crash-recovery demo.
 *
 *   DATABASE_URL=postgres://localhost:5432/agentpay_guard npm run demo:crash
 *
 * Proves a mid-payment crash/disconnect never causes a double-spend:
 *
 *   1. A mock x402 seller quotes 0.10 USDC (100000 minor units) via a 402
 *      challenge pinned to a payTo address, chain, and token.
 *   2. The agent pays through agentpay-guard backed by PostgreSQL.
 *   3. The seller SETTLES the charge, then drops the TCP connection before
 *      returning the HTTP body. The guard records `settlementState: "unknown"`
 *      (outcome ambiguous — budget stays held) and answers 502.
 *   4. The guard HTTP server and its PgLedger pool are torn down completely
 *      and recreated from scratch (a full process restart; the database is
 *      the only surviving state).
 *   5. The agent retries the exact same request with the same idempotency
 *      key. The new guard replays the stored outcome with
 *      `x-idempotent-replay: true` — the seller is never contacted again.
 *
 * Self-contained: ephemeral ports, its own `crash_demo_entries` table, and
 * no real funds. The seller's "settlement" is in-memory bookkeeping.
 *
 * Exported as `runCrashRecoveryDemo` so tests can drive the same flow.
 */
import { randomBytes } from "node:crypto";
import {
  createServer,
  type IncomingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import { pathToFileURL } from "node:url";
import pg from "pg";

import { X402Adapter } from "../adapter.js";
import { PgLedger } from "../pg-ledger.js";
import { createGuardServer } from "../server.js";
import type { PaymentRequest, PolicyRule } from "../types.js";

// --- Demo constants ---------------------------------------------------------

/** Dedicated table so the demo never touches real audit data. */
const TABLE = "crash_demo_entries";
const AGENT_ID = "crash-demo-agent";
const MERCHANT_ID = "x402-seller";

const CURRENCY = "USDC";
/** USDC has 6 decimals: 100000 minor units = 0.10 USDC. */
const PRICE_MINOR = 100_000;
const SELLER_PAY_TO = "0x7a3f9c2e5b1d4a6f8e0c2b4d6f8a0c2e4b6d8f0a";
const SELLER_CHAIN = "base";
const SELLER_TOKEN = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const CHALLENGE_HEADER = `${PRICE_MINOR} ${CURRENCY}; payTo=${SELLER_PAY_TO}; chain=${SELLER_CHAIN}; token=${SELLER_TOKEN}`;

const RULES: PolicyRule[] = [
  {
    id: "allow-x402-seller",
    description: "Only the demo x402 seller is allowed.",
    type: "merchant",
    mode: "allowlist",
    merchantIds: [MERCHANT_ID],
  },
  {
    id: "max-per-transaction",
    description: "At most 0.20 USDC per payment.",
    type: "spending_limit",
    maxPerTransaction: { amount: 200_000, currency: CURRENCY },
  },
  {
    id: "max-per-day",
    description: "At most 0.50 USDC per rolling day.",
    type: "spending_limit",
    maxPerWindow: { limit: { amount: 500_000, currency: CURRENCY }, window: "day" },
  },
];

// --- Helpers ----------------------------------------------------------------

function formatUsdc(minor: number): string {
  return `${(minor / 1_000_000).toFixed(2)} USDC`;
}

function listen(server: Server): Promise<string> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const address = server.address() as AddressInfo;
      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

function headerValue(value: IncomingHttpHeaders[string]): string | undefined {
  if (Array.isArray(value)) return value[0];
  return value;
}

interface PayBody {
  decision?: { outcome: string; code: string };
  auditId?: string;
  upstream?: { error?: string } | null;
  error?: string;
  replayed?: boolean;
}

function postPay(
  guardUrl: string,
  payment: PaymentRequest,
  challengeHeader: string,
): Promise<Response> {
  return fetch(`${guardUrl}/pay`, {
    method: "POST",
    headers: {
      "content-type": "application/json",
      "x-payment-required": challengeHeader,
    },
    body: JSON.stringify(payment),
  });
}

// --- Mock x402 seller -------------------------------------------------------

interface SellerState {
  /** Every POST /charge received (first attempt + any accidental retries). */
  chargeRequests: number;
  /** Actual charges settled (the number that must stay 1). */
  settlementCount: number;
  /** Total minor units actually charged. */
  chargedMinor: number;
  /** Connections dropped after settlement, before the HTTP body was written. */
  droppedConnections: number;
  /** idempotencyKey -> settlement receipt (tx hash). */
  receipts: Map<string, string>;
  /** Drop the TCP connection after the next settlement instead of responding. */
  dropNextSettlement: boolean;
}

function createSeller(state: SellerState): Server {
  return createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      try {
        const url = new URL(req.url ?? "/", "http://seller.local");

        if (req.method === "GET" && url.pathname === "/resource") {
          sendJson(
            res,
            402,
            { error: "PAYMENT_REQUIRED", price: `${PRICE_MINOR} ${CURRENCY}` },
            { "x-payment-required": CHALLENGE_HEADER },
          );
          return;
        }

        if (req.method === "POST" && url.pathname === "/charge") {
          state.chargeRequests += 1;
          const payment = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as PaymentRequest;
          const key = headerValue(req.headers["idempotency-key"]) ?? `anonymous-${state.chargeRequests}`;

          const existing = state.receipts.get(key);
          if (existing !== undefined) {
            // Already settled for this idempotency key: idempotent replay,
            // no second charge.
            sendJson(
              res,
              200,
              { charged: true, receiptId: existing, txHash: existing, deduped: true },
              { "x-payment-receipt": existing },
            );
            return;
          }

          // Settle the charge — the money moves here (in-memory bookkeeping).
          state.settlementCount += 1;
          state.chargedMinor += payment.amount.amount;
          const txHash = `0x${randomBytes(16).toString("hex")}`;
          state.receipts.set(key, txHash);

          if (state.dropNextSettlement) {
            // Simulate a mid-flight network failure RIGHT AFTER settlement:
            // kill the socket before any HTTP response body is written.
            state.dropNextSettlement = false;
            state.droppedConnections += 1;
            res.destroy();
            return;
          }

          sendJson(
            res,
            200,
            { charged: true, receiptId: txHash, txHash },
            { "x-payment-receipt": txHash },
          );
          return;
        }

        sendJson(res, 404, { error: "NOT_FOUND" });
      } catch (err) {
        if (!res.headersSent) {
          sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
        }
      }
    });
  });
}

// --- Guard process ----------------------------------------------------------

interface GuardProcess {
  url: string;
  ledger: PgLedger;
  stop: () => Promise<void>;
}

/** A complete guard "process": its own PgLedger pool + HTTP server. */
async function startGuardProcess(databaseUrl: string, sellerUrl: string): Promise<GuardProcess> {
  const ledger = new PgLedger(databaseUrl, { tableName: TABLE });
  try {
    await ledger.init();
    const server = createGuardServer({
      rules: RULES,
      ledger,
      upstreamUrl: sellerUrl,
      adapter: new X402Adapter({ upstreamUrl: sellerUrl }),
      allowedPayTo: [SELLER_PAY_TO],
      strictChallengeAmount: true,
    });
    const url = await listen(server);
    return {
      url,
      ledger,
      stop: async () => {
        server.closeAllConnections();
        await closeServer(server);
        await ledger.close(); // pool fully ended — nothing survives in memory
      },
    };
  } catch (err) {
    await ledger.close().catch(() => {});
    throw err;
  }
}

// --- Demo flow --------------------------------------------------------------

export interface CrashRecoveryOptions {
  databaseUrl?: string;
  /** Suppress terminal output (used by tests). */
  silent?: boolean;
}

export interface CrashRecoveryResult {
  /** Overall demo verdict: all safety assertions held. */
  ok: boolean;
  /** Actual charges settled by the seller (must be 1). */
  settlementCount: number;
  /** Every POST /charge the seller received (1 = the retry never reached it). */
  chargeRequests: number;
  droppedConnections: number;
  /** Total minor units charged across the whole demo. */
  chargedMinor: number;
  /** Minor units charged on the retry beyond the single price (must be 0). */
  extraChargedMinor: number;
  firstResponseStatus: number;
  retryResponseStatus: number;
  retryReplayed: boolean;
  sameAuditId: boolean;
  /** Audit rows recorded for this idempotency key (must be 1). */
  ledgerRowCount: number;
  finalStates: {
    authState: string | undefined;
    settlementState: string | undefined;
    fulfillmentState: string | undefined;
  };
}

export async function runCrashRecoveryDemo(
  options: CrashRecoveryOptions = {},
): Promise<CrashRecoveryResult> {
  const databaseUrl = options.databaseUrl ?? process.env["DATABASE_URL"];
  if (databaseUrl === undefined || databaseUrl === "") {
    throw new Error("DATABASE_URL is not set");
  }
  const log = options.silent === true ? (): void => {} : (line = ""): void => void console.log(line);

  // Reproducible run: drop the demo's dedicated table; init() recreates it.
  const admin = new pg.Pool({ connectionString: databaseUrl });
  try {
    await admin.query(`DROP TABLE IF EXISTS ${TABLE}`);
  } finally {
    await admin.end();
  }

  const state: SellerState = {
    chargeRequests: 0,
    settlementCount: 0,
    chargedMinor: 0,
    droppedConnections: 0,
    receipts: new Map(),
    dropNextSettlement: true,
  };
  const seller = createSeller(state);
  const sellerUrl = await listen(seller);

  try {
    log("Crash-recovery demo — agentpay-guard");
    log(`  ledger: PostgreSQL (table ${TABLE})`);
    log(`  seller: ${sellerUrl}  price: ${formatUsdc(PRICE_MINOR)}`);
    log("");

    // ----- Guard process #1 -------------------------------------------------
    const guard1 = await startGuardProcess(databaseUrl, sellerUrl);
    let firstStatus: number;
    let firstBody: PayBody;
    let payment: PaymentRequest;
    let idempotencyKey: string;
    let challengeHeader: string;
    try {
      // 1. The agent reads the 402 challenge from the x402 resource.
      const resource = await fetch(`${sellerUrl}/resource`);
      const rawChallenge = resource.headers.get("x-payment-required");
      if (resource.status !== 402 || rawChallenge === null) {
        throw new Error(`expected a 402 challenge from the seller, got HTTP ${resource.status}`);
      }
      challengeHeader = rawChallenge;
      log("1. GET /resource -> 402 Payment Required");
      log(`   X-Payment-Required: ${challengeHeader}`);
      log("");

      // 2. Pay through guard #1. The seller settles, then the connection drops.
      const runId = `${Date.now().toString(36)}-${randomBytes(3).toString("hex")}`;
      idempotencyKey = `crash-demo-${runId}`;
      payment = {
        id: `pay-${runId}`,
        agentId: AGENT_ID,
        merchant: { id: MERCHANT_ID, name: "x402 Demo Seller", category: "data" },
        amount: { amount: PRICE_MINOR, currency: CURRENCY },
        description: "Crash-recovery demo purchase",
        idempotencyKey,
        createdAt: new Date().toISOString(),
      };

      log(`2. POST /pay via guard #1 (idempotencyKey=${idempotencyKey})`);
      const firstResponse = await postPay(guard1.url, payment, challengeHeader);
      firstStatus = firstResponse.status;
      firstBody = (await firstResponse.json()) as PayBody;
      const afterDrop = await guard1.ledger.findByIdempotencyKey(AGENT_ID, idempotencyKey);
      log("   guard reserved the amount, called the seller, seller SETTLED the charge");
      log(`   and dropped the connection before responding (HTTP body never sent)`);
      log(
        `   guard finalized: authState=${afterDrop?.authState} settlementState=${afterDrop?.settlementState} fulfillmentState=${afterDrop?.fulfillmentState} -> HTTP ${firstStatus} ${firstBody.error ?? ""}`,
      );
      log("");
    } finally {
      // 3. Full process teardown: HTTP server closed, PgLedger pool ended.
      await guard1.stop();
    }
    log("3. Guard process torn down: HTTP server closed, PgLedger pool ended.");
    log("   (every bit of in-memory state is gone; PostgreSQL is all that remains)");
    log("");

    // ----- Guard process #2 (fresh pool, fresh server) ----------------------
    const guard2 = await startGuardProcess(databaseUrl, sellerUrl);
    try {
      log("4. New guard process started (fresh PgLedger pool + HTTP server).");
      const retryResponse = await postPay(guard2.url, payment, challengeHeader);
      const retryStatus = retryResponse.status;
      const retryBody = (await retryResponse.json()) as PayBody;
      const retryReplayed =
        retryResponse.headers.get("x-idempotent-replay") === "true" && retryBody.replayed === true;
      log(`   POST /pay retry with the exact same body + idempotencyKey=${idempotencyKey}`);
      log(
        `   -> HTTP ${retryStatus} replayed=${String(retryBody.replayed === true)} (x-idempotent-replay: ${retryResponse.headers.get("x-idempotent-replay") ?? "absent"}); seller NOT contacted`,
      );
      log("");

      const finalEntry = await guard2.ledger.findByIdempotencyKey(AGENT_ID, idempotencyKey);
      const ledgerRowCount = (await guard2.ledger.list({ agentId: AGENT_ID })).length;
      const sameAuditId =
        typeof firstBody.auditId === "string" && firstBody.auditId === retryBody.auditId;
      const extraChargedMinor = Math.max(0, state.chargedMinor - PRICE_MINOR);
      const ok =
        state.settlementCount === 1 &&
        state.chargedMinor === PRICE_MINOR &&
        extraChargedMinor === 0 &&
        retryReplayed &&
        sameAuditId &&
        ledgerRowCount === 1;

      log("Summary");
      log(`  Seller settlements ........................ ${state.settlementCount}   (required: 1)`);
      log(`  Seller /charge requests ................... ${state.chargeRequests}`);
      log(`  Dropped connections ....................... ${state.droppedConnections}`);
      log(`  Total charged ............................. ${formatUsdc(state.chargedMinor)}`);
      log(
        `  Extra charged on retry .................... ${formatUsdc(extraChargedMinor)}   (required: ${formatUsdc(0)})`,
      );
      log(`  First response ............................ HTTP ${firstStatus} ${firstBody.error ?? ""}`);
      log(
        `  Retry response ............................ HTTP ${retryStatus} replayed=${String(retryBody.replayed === true)} (same auditId: ${sameAuditId ? "yes" : "NO"})`,
      );
      log(`  Ledger rows for this idempotency key ...... ${ledgerRowCount}`);
      log(
        `  Final ledger row .......................... authState=${finalEntry?.authState} settlementState=${finalEntry?.settlementState} fulfillmentState=${finalEntry?.fulfillmentState}`,
      );
      log(
        ok
          ? "  RESULT: PASS — the retry replayed the stored outcome; the seller was charged exactly once."
          : "  RESULT: FAIL — double-charge protection did not hold; see the trace above.",
      );

      return {
        ok,
        settlementCount: state.settlementCount,
        chargeRequests: state.chargeRequests,
        droppedConnections: state.droppedConnections,
        chargedMinor: state.chargedMinor,
        extraChargedMinor,
        firstResponseStatus: firstStatus,
        retryResponseStatus: retryStatus,
        retryReplayed,
        sameAuditId,
        ledgerRowCount,
        finalStates: {
          authState: finalEntry?.authState,
          settlementState: finalEntry?.settlementState,
          fulfillmentState: finalEntry?.fulfillmentState,
        },
      };
    } finally {
      await guard2.stop();
    }
  } finally {
    seller.closeAllConnections();
    await closeServer(seller);
  }
}

// --- CLI entry point (`npm run demo:crash`) ---------------------------------

function connectionHelp(): string {
  return [
    "The crash-recovery demo needs a PostgreSQL 16 database so the audit ledger",
    "survives the simulated guard restart.",
    "",
    "  Homebrew Postgres: createdb agentpay_guard",
    "                     export DATABASE_URL=postgres://localhost:5432/agentpay_guard",
    "  Docker (optional): docker compose up -d",
    "                     export DATABASE_URL=postgres://postgres:postgres@localhost:5432/agentpay_guard",
  ].join("\n");
}

async function main(): Promise<void> {
  const databaseUrl = process.env["DATABASE_URL"];
  if (databaseUrl === undefined || databaseUrl === "") {
    console.error("DATABASE_URL is not set.\n");
    console.error(connectionHelp());
    process.exitCode = 1;
    return;
  }
  try {
    const result = await runCrashRecoveryDemo({ databaseUrl });
    if (!result.ok) process.exitCode = 1;
  } catch (err) {
    const message = err instanceof Error ? err.message : String(err);
    const code = (err as { code?: unknown }).code;
    console.error(`\nCrash-recovery demo failed: ${message}`);
    const looksLikeConnectionFailure =
      typeof code === "string" && ["ECONNREFUSED", "ENOTFOUND", "ETIMEDOUT", "EHOSTUNREACH"].includes(code);
    if (looksLikeConnectionFailure || /connect|timeout|refused/i.test(message)) {
      console.error("\n" + connectionHelp());
    }
    process.exitCode = 1;
  }
}

const entry = process.argv[1];
if (entry !== undefined && import.meta.url === pathToFileURL(entry).href) {
  void main();
}
