import { after, before, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import pg from "pg";

import { X402Adapter } from "./adapter.js";
import { PgLedger } from "./pg-ledger.js";
import { createGuardServer } from "./server.js";
import type { PaymentRequest, PolicyRule } from "./types.js";

const DATABASE_URL = process.env["DATABASE_URL"];
const SKIP: string | false =
  DATABASE_URL === undefined || DATABASE_URL === "" ? "DATABASE_URL is not set" : false;

const AGENT = "agent_restart";

/** Dedicated table so this file can run in parallel with the other PG suites. */
const TABLE = "rolling_window_entries";

const RULES: PolicyRule[] = [
  { id: "allow-acme-cloud", type: "merchant", mode: "allowlist", merchantIds: ["acme"], categories: ["cloud"] },
  { id: "max-per-transaction", type: "spending_limit", maxPerTransaction: { amount: 2500, currency: "USD" } },
  { id: "max-per-day", type: "spending_limit", maxPerWindow: { limit: { amount: 5000, currency: "USD" }, window: "day" } },
];

// --- Helpers ----------------------------------------------------------------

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

function sendJson(res: ServerResponse, status: number, body: unknown): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
  });
  res.end(payload);
}

interface PayBody {
  decision?: { outcome: string; code: string; ruleId?: string | null; requestId?: string };
  auditId?: string;
  upstream?: { charged?: boolean; receiptId?: string; error?: string } | null;
  error?: string;
  replayed?: boolean;
}

function postPay(
  url: string,
  payment: PaymentRequest,
  headers: Record<string, string> = {},
): Promise<Response> {
  return fetch(`${url}/pay`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(payment),
  });
}

function makePayment(opts: { id: string; amount: number; idempotencyKey?: string }): PaymentRequest {
  const payment: PaymentRequest = {
    id: opts.id,
    agentId: AGENT,
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: opts.amount, currency: "USD" },
    createdAt: "2026-01-01T00:00:00.000Z",
  };
  if (opts.idempotencyKey !== undefined) payment.idempotencyKey = opts.idempotencyKey;
  return payment;
}

// --- Harness ----------------------------------------------------------------

let admin!: pg.Pool;
let upstream!: Server;
let upstreamUrl!: string;
/** Payment ids the upstream actually received a POST /charge for, in order. */
let chargeRequestIds: string[] = [];

function createUpstream(): Server {
  return createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      try {
        if (req.method !== "POST" || req.url !== "/charge") {
          sendJson(res, 404, { error: "NOT_FOUND" });
          return;
        }
        const payment = JSON.parse(Buffer.concat(chunks).toString("utf8") || "{}") as { id?: string };
        const id = payment.id ?? "unknown";
        chargeRequestIds.push(id);
        if (id === "req_failed") {
          // 402 Payment Required = definitive non-execution (no funds moved):
          // the only kind of receipt-less failure that releases the budget.
          sendJson(res, 402, { error: "PAYMENT_REQUIRED" });
          return;
        }
        sendJson(res, 200, { charged: true, receiptId: `rcpt_${id}` });
      } catch (err) {
        sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
      }
    });
  });
}

interface GuardInstance {
  url: string;
  stop: () => Promise<void>;
}

/** Boots a complete guard process-equivalent: fresh PgLedger pool + fresh HTTP server. */
async function startGuard(): Promise<GuardInstance> {
  assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
  const ledger = new PgLedger(DATABASE_URL, { tableName: TABLE });
  await ledger.init();
  const server = createGuardServer({
    rules: RULES,
    ledger,
    upstreamUrl,
    adapter: new X402Adapter({ upstreamUrl }),
  });
  const url = await listen(server);
  return {
    url,
    stop: async () => {
      server.closeAllConnections();
      await closeServer(server);
      await ledger.close(); // pool fully ended — nothing survives in memory
    },
  };
}

describe("rolling window + restart persistence (PostgreSQL)", { skip: SKIP }, () => {
  before(async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    admin = new pg.Pool({ connectionString: DATABASE_URL });
    // Ensure the dedicated table exists before the first beforeEach cleanup.
    const setup = new PgLedger(DATABASE_URL, { tableName: TABLE });
    await setup.init();
    await setup.close();
    upstream = createUpstream();
    upstreamUrl = await listen(upstream);
  });

  beforeEach(async () => {
    await admin.query(`DELETE FROM ${TABLE}`);
    chargeRequestIds = [];
  });

  after(async () => {
    upstream.closeAllConnections();
    await closeServer(upstream);
    await admin.query(`DROP TABLE IF EXISTS ${TABLE}`);
    await admin.end();
  });

  test("window capacity and idempotent replays survive a full guard + PgLedger restart", async () => {
    const auditIds: Record<string, string> = {};
    let failedUpstreamPayload: unknown;

    // ------------------------------------------------------------------
    // Phase 1 — original guard process
    // ------------------------------------------------------------------
    const first = await startGuard();
    try {
      // 1) Allowed + settled $20.00 -> consumes window (used: 2000).
      const settled1 = await postPay(
        first.url,
        makePayment({ id: "req_settled_1", amount: 2000, idempotencyKey: "settled-1" }),
      );
      assert.equal(settled1.status, 200);
      const settled1Body = (await settled1.json()) as PayBody;
      assert.equal(settled1Body.decision?.outcome, "allowed");
      assert.equal(settled1Body.upstream?.receiptId, "rcpt_req_settled_1");
      auditIds["settled-1"] = settled1Body.auditId ?? "";

      // 2) Allowed by policy, upstream rejects definitively (402) -> 502,
      //    MUST NOT consume window (otherwise used would be 2000 + 2500 = 4500).
      const failed = await postPay(
        first.url,
        makePayment({ id: "req_failed", amount: 2500, idempotencyKey: "failed-1" }),
      );
      assert.equal(failed.status, 502);
      const failedBody = (await failed.json()) as PayBody;
      assert.equal(failedBody.decision?.outcome, "allowed");
      assert.equal(failedBody.error, "UPSTREAM_ERROR");
      assert.equal(failedBody.upstream?.error, "PAYMENT_REQUIRED");
      auditIds["failed-1"] = failedBody.auditId ?? "";
      failedUpstreamPayload = failedBody.upstream;

      // 3) Blocked 403 (per-transaction limit) -> MUST NOT consume window.
      const blockedLimit = await postPay(
        first.url,
        makePayment({ id: "req_blocked_limit", amount: 3000, idempotencyKey: "blocked-limit-1" }),
      );
      assert.equal(blockedLimit.status, 403);
      const blockedLimitBody = (await blockedLimit.json()) as PayBody;
      assert.equal(blockedLimitBody.decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
      auditIds["blocked-limit-1"] = blockedLimitBody.auditId ?? "";

      // 4) Blocked 403 (CHALLENGE_* mismatch, $10.00) -> MUST NOT consume window.
      const challenge = await postPay(
        first.url,
        makePayment({ id: "req_challenge", amount: 1000, idempotencyKey: "challenge-1" }),
        { "x-payment-required": "500 EUR" },
      );
      assert.equal(challenge.status, 403);
      const challengeBody = (await challenge.json()) as PayBody;
      assert.equal(challengeBody.decision?.code, "CHALLENGE_CURRENCY_MISMATCH");
      auditIds["challenge-1"] = challengeBody.auditId ?? "";

      // 5) Allowed + settled $20.00. Used must now be 4000, not 6500: if the
      //    failed $25 or any blocked attempt had been counted, this would be
      //    blocked with EXCEEDS_WINDOW_LIMIT.
      const settled2 = await postPay(
        first.url,
        makePayment({ id: "req_settled_2", amount: 2000, idempotencyKey: "settled-2" }),
      );
      assert.equal(settled2.status, 200);
      const settled2Body = (await settled2.json()) as PayBody;
      assert.equal(settled2Body.decision?.code, "ALLOWED");
      auditIds["settled-2"] = settled2Body.auditId ?? "";

      // Upstream saw only the two settlements plus the one failing attempt.
      assert.deepEqual(chargeRequestIds, ["req_settled_1", "req_failed", "req_settled_2"]);
    } finally {
      await first.stop();
    }

    // ------------------------------------------------------------------
    // Phase 2 — brand-new guard process: fresh PgLedger pool, fresh server,
    // fresh in-flight map. The database is the ONLY shared state.
    // ------------------------------------------------------------------
    const second = await startGuard();
    try {
      // a) Idempotent replays of pre-restart entries keep their original
      //    status, auditId, and payload — and never settle again.

      const replaySettled = await postPay(
        second.url,
        makePayment({ id: "req_settled_1", amount: 2000, idempotencyKey: "settled-1" }),
      );
      assert.equal(replaySettled.status, 200);
      assert.equal(replaySettled.headers.get("x-idempotent-replay"), "true");
      const replaySettledBody = (await replaySettled.json()) as PayBody;
      assert.equal(replaySettledBody.replayed, true);
      assert.equal(replaySettledBody.auditId, auditIds["settled-1"]);
      assert.equal(replaySettledBody.upstream?.receiptId, "rcpt_req_settled_1");

      const replayBlocked = await postPay(
        second.url,
        makePayment({ id: "req_blocked_limit", amount: 3000, idempotencyKey: "blocked-limit-1" }),
      );
      assert.equal(replayBlocked.status, 403);
      assert.equal(replayBlocked.headers.get("x-idempotent-replay"), "true");
      const replayBlockedBody = (await replayBlocked.json()) as PayBody;
      assert.equal(replayBlockedBody.replayed, true);
      assert.equal(replayBlockedBody.auditId, auditIds["blocked-limit-1"]);
      assert.equal(replayBlockedBody.decision?.code, "EXCEEDS_TRANSACTION_LIMIT");

      const replayFailed = await postPay(
        second.url,
        makePayment({ id: "req_failed", amount: 2500, idempotencyKey: "failed-1" }),
      );
      assert.equal(replayFailed.status, 502);
      assert.equal(replayFailed.headers.get("x-idempotent-replay"), "true");
      const replayFailedBody = (await replayFailed.json()) as PayBody;
      assert.equal(replayFailedBody.replayed, true);
      assert.equal(replayFailedBody.auditId, auditIds["failed-1"]);
      assert.equal(replayFailedBody.error, "UPSTREAM_ERROR");
      assert.deepEqual(replayFailedBody.upstream, failedUpstreamPayload);

      const replayChallenge = await postPay(
        second.url,
        makePayment({ id: "req_challenge", amount: 1000, idempotencyKey: "challenge-1" }),
        { "x-payment-required": "500 EUR" },
      );
      assert.equal(replayChallenge.status, 403);
      assert.equal(replayChallenge.headers.get("x-idempotent-replay"), "true");
      const replayChallengeBody = (await replayChallenge.json()) as PayBody;
      assert.equal(replayChallengeBody.replayed, true);
      assert.equal(replayChallengeBody.auditId, auditIds["challenge-1"]);
      assert.equal(replayChallengeBody.decision?.code, "CHALLENGE_CURRENCY_MISMATCH");

      // No replay reached the upstream.
      assert.deepEqual(chargeRequestIds, ["req_settled_1", "req_failed", "req_settled_2"]);

      // b) Remaining window capacity is exactly $50.00 - $40.00 = $10.00.

      // $15.00 is under the per-tx cap but over the remaining window -> 403, audited.
      const over = await postPay(second.url, makePayment({ id: "req_restart_over", amount: 1500 }));
      assert.equal(over.status, 403);
      const overBody = (await over.json()) as PayBody;
      assert.equal(overBody.decision?.outcome, "blocked");
      assert.equal(overBody.decision?.code, "EXCEEDS_WINDOW_LIMIT");
      assert.equal(overBody.decision?.ruleId, "max-per-day");
      assert.equal(typeof overBody.auditId, "string");

      // $10.00 fits exactly and settles.
      const exact = await postPay(second.url, makePayment({ id: "req_restart_exact", amount: 1000 }));
      assert.equal(exact.status, 200);
      const exactBody = (await exact.json()) as PayBody;
      assert.equal(exactBody.decision?.code, "ALLOWED");
      assert.equal(exactBody.upstream?.receiptId, "rcpt_req_restart_exact");

      // One more cent now exceeds the window.
      const oneCent = await postPay(second.url, makePayment({ id: "req_restart_cent", amount: 1 }));
      assert.equal(oneCent.status, 403);
      assert.equal(((await oneCent.json()) as PayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");

      // Only one new settlement happened after the restart.
      assert.deepEqual(chargeRequestIds, [
        "req_settled_1",
        "req_failed",
        "req_settled_2",
        "req_restart_exact",
      ]);

      // c) Database state: one row per idempotency key, 8 rows total, and the
      //    settled-spend sum equals exactly the $50.00 window limit.
      const duplicates = await admin.query<{ idempotency_key: string; n: number }>(
        `SELECT idempotency_key, count(*)::int AS n
         FROM ${TABLE}
         WHERE agent_id = $1 AND idempotency_key IS NOT NULL
         GROUP BY idempotency_key
         HAVING count(*) > 1`,
        [AGENT],
      );
      assert.equal(duplicates.rows.length, 0, "no duplicate idempotency rows");

      const breakdown = await admin.query<{ outcome: string; code: string; n: number }>(
        `SELECT outcome, decision->>'code' AS code, count(*)::int AS n
         FROM ${TABLE}
         WHERE agent_id = $1
         GROUP BY outcome, decision->>'code'
         ORDER BY outcome, code`,
        [AGENT],
      );
      assert.deepEqual(breakdown.rows, [
        { outcome: "allowed", code: "ALLOWED", n: 4 }, // settled-1, failed-1 (502), settled-2, restart_exact
        { outcome: "blocked", code: "CHALLENGE_CURRENCY_MISMATCH", n: 1 }, // pre-restart challenge-1
        { outcome: "blocked", code: "EXCEEDS_TRANSACTION_LIMIT", n: 1 }, // pre-restart blocked-limit-1 ($30 > $25 per-tx)
        { outcome: "blocked", code: "EXCEEDS_WINDOW_LIMIT", n: 2 }, // post-restart over ($15 > $10 left) + one-cent
      ]);

      const used = await admin.query<{ used: number }>(
        `SELECT coalesce(sum((request->'amount'->>'amount')::int), 0)::int AS used
         FROM ${TABLE}
         WHERE agent_id = $1 AND outcome = 'allowed' AND upstream_ok IS NOT FALSE`,
        [AGENT],
      );
      assert.equal(used.rows[0]?.used, 5000, "only settled payments count toward the window");
    } finally {
      await second.stop();
    }
  });
});
