import { after, before, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { execFile, spawn, type ChildProcess } from "node:child_process";
import { randomBytes } from "node:crypto";
import { once } from "node:events";
import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import { fileURLToPath } from "node:url";
import pg from "pg";

import { PgLedger } from "./pg-ledger.js";
import type { PaymentRequest, PolicyRule } from "./types.js";

const DATABASE_URL = process.env["DATABASE_URL"];
const SKIP: string | false =
  DATABASE_URL === undefined || DATABASE_URL === "" ? "DATABASE_URL is not set" : false;

/** Dedicated table so this file can run in parallel with the other PG suites. */
const TABLE = "sigkill_crash_entries";
const AGENT = "agent_sigkill";

const REPO_ROOT = fileURLToPath(new URL("..", import.meta.url));
const GUARD_SCRIPT = fileURLToPath(new URL("./cli/guard-process.ts", import.meta.url));
const RECONCILE_SCRIPT = fileURLToPath(new URL("./cli/reconcile.ts", import.meta.url));

const RULES: PolicyRule[] = [
  { id: "allow-seller", type: "merchant", mode: "allowlist", merchantIds: ["seller"] },
  { id: "max-per-transaction", type: "spending_limit", maxPerTransaction: { amount: 500_000, currency: "USD" } },
  // Daily limit 150000: the 100000 reservation leaves only 50000, so a 60000
  // payment is blocked by policy only while the reservation/unknown holds budget.
  { id: "max-per-day", type: "spending_limit", maxPerWindow: { limit: { amount: 150_000, currency: "USD" }, window: "day" } },
];

// --- Mock seller (lives in the test process) --------------------------------

const seller = {
  chargeRequests: 0,
  settlementCount: 0,
  txByKey: new Map<string, string>(),
  hangingResponses: [] as ServerResponse[],
};
let sellerServer: Server;
let sellerUrl = "";

function resetSeller(): void {
  seller.chargeRequests = 0;
  seller.settlementCount = 0;
  seller.txByKey = new Map();
  seller.hangingResponses = [];
}

function createSeller(): Server {
  return createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      try {
        if (req.method !== "POST" || req.url !== "/charge") {
          res.writeHead(404, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "NOT_FOUND" }));
          return;
        }
        seller.chargeRequests += 1;
        const raw = Buffer.concat(chunks).toString("utf8");
        const payment = JSON.parse(raw || "{}") as PaymentRequest;
        const header = req.headers["idempotency-key"];
        const key = (Array.isArray(header) ? header[0] : header) ?? payment.id ?? `anon-${seller.chargeRequests}`;

        if (!seller.txByKey.has(key)) {
          // Settle the charge ONCE per idempotency key (money moves here).
          seller.settlementCount += 1;
          seller.txByKey.set(key, `0x${randomBytes(16).toString("hex")}`);
        }
        // Hang the response forever: the guard is left mid-flight until it
        // is SIGKILLed (or the socket is torn down by the test).
        seller.hangingResponses.push(res);
      } catch (err) {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: err instanceof Error ? err.message : String(err) }));
      }
    });
  });
}

// --- Child-process helpers ---------------------------------------------------

interface SpawnedGuard {
  url: string;
  child: ChildProcess;
}

/** Spawns a real Node child process running the guard server against Postgres. */
function spawnGuard(): Promise<SpawnedGuard> {
  return new Promise((resolve, reject) => {
    const child = spawn(process.execPath, ["--import", "tsx", GUARD_SCRIPT], {
      cwd: REPO_ROOT,
      env: {
        ...process.env,
        DATABASE_URL: DATABASE_URL ?? "",
        UPSTREAM_URL: sellerUrl,
        PORT: "0",
        AUDIT_TABLE: TABLE,
        GUARD_RULES: JSON.stringify(RULES),
      },
      stdio: ["ignore", "pipe", "pipe"],
    });
    let stdout = "";
    let stderr = "";
    const timer = setTimeout(() => {
      child.kill("SIGKILL");
      reject(
        new Error(`guard child did not become READY in time\nstdout: ${stdout}\nstderr: ${stderr}`),
      );
    }, 15_000);
    let settled = false;
    child.stdout?.on("data", (chunk: Buffer) => {
      stdout += chunk.toString("utf8");
      const match = /READY (http:\/\/\S+)/.exec(stdout);
      if (match !== null && !settled) {
        settled = true;
        clearTimeout(timer);
        resolve({ url: match[1] ?? "", child });
      }
    });
    child.stderr?.on("data", (chunk: Buffer) => {
      stderr += chunk.toString("utf8");
    });
    child.once("exit", (code, signal) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      reject(
        new Error(
          `guard child exited before READY (code=${String(code)}, signal=${String(signal)})\n${stderr}`,
        ),
      );
    });
  });
}

interface CliResult {
  code: number;
  stdout: string;
  stderr: string;
}

function runReconcileCli(args: string[]): Promise<CliResult> {
  return new Promise((resolve) => {
    execFile(
      process.execPath,
      ["--import", "tsx", RECONCILE_SCRIPT, ...args],
      {
        cwd: REPO_ROOT,
        env: { ...process.env, DATABASE_URL: DATABASE_URL ?? "", AUDIT_TABLE: TABLE },
      },
      (error, stdout, stderr) => {
        const code = error === null ? 0 : typeof error.code === "number" ? error.code : 1;
        resolve({ code, stdout, stderr });
      },
    );
  });
}

// --- Payment helpers ---------------------------------------------------------

function makePayment(opts: { id: string; amount: number; idempotencyKey?: string }): PaymentRequest {
  const payment: PaymentRequest = {
    id: opts.id,
    agentId: AGENT,
    merchant: { id: "seller", name: "Mock Seller" },
    amount: { amount: opts.amount, currency: "USD" },
    description: "SIGKILL crash-recovery test payment",
    createdAt: "2027-01-01T00:00:00.000Z",
  };
  if (opts.idempotencyKey !== undefined) payment.idempotencyKey = opts.idempotencyKey;
  return payment;
}

function postPay(guardUrl: string, payment: PaymentRequest): Promise<Response> {
  return fetch(`${guardUrl}/pay`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(payment),
  });
}

async function waitUntil(cond: () => boolean, timeoutMs: number, what: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (cond()) return;
    await new Promise((resolve) => setTimeout(resolve, 25));
  }
  throw new Error(`timed out waiting for ${what}`);
}

// --- Test suite --------------------------------------------------------------

describe("SIGKILL crash recovery with a real child guard process (PostgreSQL)", { skip: SKIP }, () => {
  let admin!: pg.Pool;

  before(async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    admin = new pg.Pool({ connectionString: DATABASE_URL });
    const setup = new PgLedger(DATABASE_URL, { tableName: TABLE });
    await setup.init();
    await setup.close();

    sellerServer = createSeller();
    await new Promise<void>((resolve) => sellerServer.listen(0, "127.0.0.1", () => resolve()));
    const address = sellerServer.address() as AddressInfo;
    sellerUrl = `http://127.0.0.1:${address.port}`;
  });

  beforeEach(async () => {
    await admin.query(`DELETE FROM ${TABLE}`);
    resetSeller();
  });

  after(async () => {
    sellerServer.closeAllConnections();
    await new Promise<void>((resolve) => sellerServer.close(() => resolve()));
    await admin.query(`DROP TABLE IF EXISTS ${TABLE}`);
    await admin.end();
  });

  test("SIGKILL mid-flight never double-charges; the reservation stays unresolved, holds budget, and reconciles cleanly", async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    const ledger = new PgLedger(DATABASE_URL, { tableName: TABLE });
    await ledger.init();
    const children: ChildProcess[] = [];
    const killAll = async (): Promise<void> => {
      for (const child of children) {
        if (child.exitCode === null && child.signalCode === null) {
          child.kill("SIGKILL");
          await once(child, "exit");
        }
      }
    };

    try {
      // ---- Guard process #1: real child Node process ------------------------
      const guard1 = await spawnGuard();
      children.push(guard1.child);

      const idempotencyKey = `sigkill-${Date.now().toString(36)}-${randomBytes(2).toString("hex")}`;
      const payment = makePayment({ id: `pay-${idempotencyKey}`, amount: 100_000, idempotencyKey });

      // Fire the payment and do NOT await it: the seller settles, then hangs.
      const inFlight = postPay(guard1.url, payment);
      inFlight.catch(() => {
        // The socket dies when the child is SIGKILLed — expected.
      });

      // Wait until the seller has actually settled the charge once.
      await waitUntil(() => seller.settlementCount === 1, 10_000, "seller to settle the first charge");
      assert.equal(seller.chargeRequests, 1);
      const txHash = seller.txByKey.get(idempotencyKey);
      assert.ok(txHash !== undefined && txHash.startsWith("0x"), "seller recorded a tx hash");

      // While the child hangs mid-flight, the reservation is pending in Postgres.
      const midFlight = await ledger.findByIdempotencyKey(AGENT, idempotencyKey);
      assert.equal(midFlight?.authState, "pending");
      assert.equal(midFlight?.settlementState, "none");

      // ---- SIGKILL: no finally blocks, no graceful shutdown ----------------
      guard1.child.kill("SIGKILL");
      await once(guard1.child, "exit");
      assert.equal(guard1.child.signalCode, "SIGKILL");

      // The reservation survives the killed process as an unresolved row.
      const stuck = await ledger.findByIdempotencyKey(AGENT, idempotencyKey);
      assert.equal(stuck?.authState, "pending", "killed mid-signing: still auth-pending");
      assert.equal(stuck?.settlementState, "none");
      assert.equal(stuck?.upstreamOk, undefined, "no finally block ran: nothing was finalized");
      assert.equal(typeof stuck?.intentFingerprint, "string");

      // Visible via the reconciliation CLI's --list, with age in seconds.
      const listed = await runReconcileCli(["--list"]);
      assert.equal(listed.code, 0, listed.stderr);
      assert.match(listed.stdout, /Unresolved payments \(1\)/);
      assert.match(listed.stdout, /AGE\(s\)/);
      assert.ok(listed.stdout.includes(idempotencyKey), listed.stdout);

      // ---- Fresh guard process #2 on the same Postgres database ------------
      const guard2 = await spawnGuard();
      children.push(guard2.child);

      // Retry the EXACT same request with the same idempotency key: the
      // unresolved reservation is waited on, then answered with 409.
      const retry = await postPay(guard2.url, payment);
      assert.equal(retry.status, 409);
      const retryBody = (await retry.json()) as {
        code?: string;
        error?: string;
        safeToResubmitPayment?: boolean;
      };
      assert.equal(retryBody.code, "PAYMENT_IN_PROGRESS");
      assert.equal(retryBody.error, "PAYMENT_IN_PROGRESS");
      assert.equal(retryBody.safeToResubmitPayment, false);
      // Never double-charged: the seller was not contacted again.
      assert.equal(seller.settlementCount, 1);
      assert.equal(seller.chargeRequests, 1);

      // The unresolved reservation holds budget: a new $60 payment is blocked
      // by the $150/day limit (100000 reserved + 60000 > 150000) before any settlement.
      const blocked = await postPay(
        guard2.url,
        makePayment({ id: "pay-other", amount: 60_000, idempotencyKey: "other-key" }),
      );
      assert.equal(blocked.status, 403);
      assert.equal(
        ((await blocked.json()) as { decision?: { code?: string } }).decision?.code,
        "EXCEEDS_WINDOW_LIMIT",
      );
      assert.equal(seller.settlementCount, 1, "the held budget blocked the follow-up payment");

      // ---- Operator reconciliation via the CLI ------------------------------
      const reconciled = await runReconcileCli([
        "--key",
        idempotencyKey,
        "--status",
        "settled",
        "--tx",
        txHash,
        "--reason",
        "verified on mock seller ledger after SIGKILL",
        "--by",
        "ops@example.com",
      ]);
      assert.equal(reconciled.code, 0, reconciled.stderr);
      assert.match(reconciled.stdout, /settlementState=settled/);

      const finalRow = await ledger.findByIdempotencyKey(AGENT, idempotencyKey);
      assert.equal(finalRow?.authState, "signed");
      assert.equal(finalRow?.settlementState, "settled");
      assert.equal(finalRow?.fulfillmentState, "none");
      assert.equal(finalRow?.paymentTxHash, txHash);
      assert.equal(finalRow?.reconciledBy, "ops@example.com");
      assert.equal(finalRow?.reconciliationReason, "verified on mock seller ledger after SIGKILL");
      assert.equal(typeof finalRow?.reconciledAt, "string");

      // No longer listed as unresolved.
      const listedAfter = await runReconcileCli(["--list"]);
      assert.equal(listedAfter.code, 0, listedAfter.stderr);
      assert.match(listedAfter.stdout, /No unresolved payments/);

      // Budget stays consumed after reconciliation to settled: the same $60
      // payment is still blocked (100000 settled + 60000 > 150000).
      const stillBlocked = await postPay(
        guard2.url,
        makePayment({ id: "pay-other-2", amount: 60_000, idempotencyKey: "other-key-2" }),
      );
      assert.equal(stillBlocked.status, 403);
      assert.equal(
        ((await stillBlocked.json()) as { decision?: { code?: string } }).decision?.code,
        "EXCEEDS_WINDOW_LIMIT",
      );

      // A replay of the original request afterwards is served from the ledger
      // (the row is settled now, so the replay is the 200 success replay).
      const replay = await postPay(guard2.url, payment);
      assert.equal(replay.status, 200);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      const replayBody = (await replay.json()) as { replayed?: boolean; auditId?: string };
      assert.equal(replayBody.replayed, true);
      assert.equal(replayBody.auditId, finalRow?.id);
      assert.equal(seller.settlementCount, 1, "the seller was charged exactly once end-to-end");
      assert.equal(seller.chargeRequests, 1);
    } finally {
      await killAll();
      await ledger.close();
    }
  });
});
