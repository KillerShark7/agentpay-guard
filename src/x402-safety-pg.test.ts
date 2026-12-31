import { after, before, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import {
  createServer,
  type IncomingHttpHeaders,
  type Server,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";
import pg from "pg";

import {
  computeChallengeHash,
  parsePaymentChallengeStrict,
  X402Adapter,
  type AdapterChargeInput,
  type X402Signer,
} from "./adapter.js";
import { PgLedger } from "./pg-ledger.js";
import { createGuardServer } from "./server.js";
import type { AuditEntry, PaymentRequest, PolicyRule } from "./types.js";

const DATABASE_URL = process.env["DATABASE_URL"];
const SKIP: string | false =
  DATABASE_URL === undefined || DATABASE_URL === "" ? "DATABASE_URL is not set" : false;

/** Dedicated table so this file can run in parallel with the other PG suites. */
const TABLE = "x402_safety_entries";
const AGENT = "agent_x402";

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

interface PayBody {
  decision?: { outcome: string; code: string; ruleId?: string | null; requestId?: string };
  auditId?: string;
  upstream?: unknown;
  error?: string;
  replayed?: boolean;
}

function postPay(url: string, payment: PaymentRequest, challengeHeader?: string): Promise<Response> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (challengeHeader !== undefined) headers["x-payment-required"] = challengeHeader;
  return fetch(`${url}/pay`, {
    method: "POST",
    headers,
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

// --- Upstream + harness -----------------------------------------------------

interface Captured {
  method: string;
  url: string;
  headers: IncomingHttpHeaders;
  body: string;
  payment: { id?: string };
}

interface UpstreamReply {
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

const defaultRespond = (payment: { id?: string }): UpstreamReply => ({
  status: 200,
  body: { charged: true, receiptId: `rcpt_${payment.id ?? "unknown"}` },
});

let admin!: pg.Pool;
let upstream!: Server;
let upstreamUrl!: string;
let captured: Captured[] = [];
let respond: (payment: { id?: string }) => UpstreamReply = defaultRespond;

interface GuardHandle {
  url: string;
  stop: () => Promise<void>;
}

/** Boots a guard backed by its own PgLedger pool on the shared test table. */
async function startGuard(
  options: { allowedPayTo?: string[]; signer?: X402Signer } = {},
): Promise<GuardHandle> {
  assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
  const ledger = new PgLedger(DATABASE_URL, { tableName: TABLE });
  await ledger.init();
  const adapter = new X402Adapter({
    upstreamUrl,
    ...(options.signer !== undefined ? { signer: options.signer } : {}),
  });
  const server = createGuardServer({
    rules: RULES,
    ledger,
    upstreamUrl,
    adapter,
    ...(options.allowedPayTo !== undefined ? { allowedPayTo: options.allowedPayTo } : {}),
  });
  const url = await listen(server);
  return {
    url,
    stop: async () => {
      server.closeAllConnections();
      await closeServer(server);
      await ledger.close();
    },
  };
}

interface RowSummary {
  outcome: string;
  auth_state: string | null;
  settlement_state: string | null;
  fulfillment_state: string | null;
  upstream_ok: boolean | null;
  idempotency_key: string | null;
  code: string;
  receipt: string | null;
  payment_receipt: string | null;
  payment_tx_hash: string | null;
  upstream_status: number | null;
  intent_fingerprint: string | null;
}

async function rowFor(requestId: string): Promise<RowSummary | undefined> {
  const result = await admin.query<RowSummary>(
    `SELECT outcome, auth_state, settlement_state, fulfillment_state, upstream_ok,
            idempotency_key, decision->>'code' AS code, upstream->>'receiptId' AS receipt,
            payment_receipt, payment_tx_hash, upstream_status, intent_fingerprint
     FROM ${TABLE}
     WHERE request->>'id' = $1`,
    [requestId],
  );
  return result.rows[0];
}

describe("x402 safety + lifecycle + budget reservation (PostgreSQL)", { skip: SKIP }, () => {
  before(async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    admin = new pg.Pool({ connectionString: DATABASE_URL });
    const setup = new PgLedger(DATABASE_URL, { tableName: TABLE });
    await setup.init();
    await setup.close();

    upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (chunk: Buffer) => chunks.push(chunk));
      req.on("end", () => {
        try {
          const body = Buffer.concat(chunks).toString("utf8");
          const payment = JSON.parse(body || "{}") as { id?: string };
          captured.push({
            method: req.method ?? "",
            url: req.url ?? "",
            headers: req.headers,
            body,
            payment,
          });
          const reply = respond(payment);
          sendJson(res, reply.status, reply.body, reply.headers ?? {});
        } catch (err) {
          sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
        }
      });
    });
    upstreamUrl = await listen(upstream);
  });

  beforeEach(async () => {
    await admin.query(`DELETE FROM ${TABLE}`);
    captured = [];
    respond = defaultRespond;
  });

  after(async () => {
    upstream.closeAllConnections();
    await closeServer(upstream);
    await admin.query(`DROP TABLE IF EXISTS ${TABLE}`);
    await admin.end();
  });

  test("payTo mismatch is rejected fail-closed, never settles, and is audited as rejected in PostgreSQL", async () => {
    const guard = await startGuard({ allowedPayTo: ["0xgood"] });
    try {
      const bad = await postPay(
        guard.url,
        makePayment({ id: "req_bad_payto", amount: 500 }),
        "500 USD; payTo=0xbad; chain=base",
      );
      assert.equal(bad.status, 403);
      const badBody = (await bad.json()) as PayBody;
      assert.equal(badBody.decision?.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");
      assert.equal(badBody.decision?.ruleId, null);

      // Challenge without payTo fails closed when an allowlist is configured.
      const missing = await postPay(
        guard.url,
        makePayment({ id: "req_missing_payto", amount: 500 }),
        "500 USD; chain=base",
      );
      assert.equal(missing.status, 403);
      assert.equal(
        ((await missing.json()) as PayBody).decision?.code,
        "CHALLENGE_PAY_TO_NOT_ALLOWED",
      );

      assert.equal(captured.length, 0, "mismatched or unpinned payTo must never settle");

      for (const id of ["req_bad_payto", "req_missing_payto"]) {
        const row = await rowFor(id);
        assert.equal(row?.outcome, "blocked");
        assert.equal(row?.auth_state, "rejected");
        assert.equal(row?.settlement_state, "none");
        assert.equal(row?.fulfillment_state, "none");
        assert.equal(row?.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");
        assert.equal(row?.upstream_ok, null);
      }

      // Pinned, allowed destination settles and is persisted as delivered.
      const header = "500 USD; payTo=0xgood; chain=base";
      const good = await postPay(guard.url, makePayment({ id: "req_good_payto", amount: 500 }), header);
      assert.equal(good.status, 200);
      assert.equal(captured.length, 1);
      assert.equal(captured[0]?.headers["x-payment-required"], header);
      const row = await rowFor("req_good_payto");
      assert.equal(row?.outcome, "allowed");
      assert.equal(row?.auth_state, "signed");
      assert.equal(row?.settlement_state, "settled");
      assert.equal(row?.fulfillment_state, "delivered");

      // Blocked attempts did not consume budget: only the $5 payment counts.
      const spent = await admin.query<{ total: number }>(
        `SELECT coalesce(sum((request->'amount'->>'amount')::int), 0)::int AS total
         FROM ${TABLE}
         WHERE agent_id = $1 AND outcome = 'allowed'
           AND settlement_state IN ('pending', 'settled', 'unknown')`,
        [AGENT],
      );
      assert.equal(spent.rows[0]?.total, 500);
    } finally {
      await guard.stop();
    }
  });

  test("paid-but-failed (non-2xx with receipt) is persisted as settled + error_after_settlement and keeps the budget consumed", async () => {
    respond = (payment) => {
      if (payment.id === "req_fulfil_err") {
        return { status: 422, body: { error: "FULFILLMENT_FAILED", receiptId: "rcpt_partial" } };
      }
      return defaultRespond(payment);
    };
    const guard = await startGuard();
    try {
      const payment = makePayment({ id: "req_fulfil_err", amount: 2500, idempotencyKey: "err-1" });
      const res = await postPay(guard.url, payment);
      assert.equal(res.status, 502);
      const body = (await res.json()) as PayBody;
      assert.equal(body.error, "UPSTREAM_ERROR");

      const row = await rowFor("req_fulfil_err");
      assert.equal(row?.outcome, "allowed");
      assert.equal(row?.upstream_ok, false);
      assert.equal(row?.auth_state, "signed");
      assert.equal(row?.settlement_state, "settled");
      assert.equal(row?.fulfillment_state, "error_after_settlement");
      assert.equal(row?.receipt, "rcpt_partial");

      // Funds moved: the $25 counts toward the $50 day window.
      assert.equal((await postPay(guard.url, makePayment({ id: "req_next", amount: 2500 }))).status, 200);
      const over = await postPay(guard.url, makePayment({ id: "req_over", amount: 1 }));
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as PayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");

      // Operators can surface the discrepancy via the audit filter.
      const flaggedRes = await fetch(`${guard.url}/audit?fulfillmentState=error_after_settlement`);
      assert.equal(flaggedRes.status, 200);
      const flagged = (await flaggedRes.json()) as AuditEntry[];
      assert.equal(flagged.length, 1);
      assert.equal(flagged[0]?.requestId, "req_fulfil_err");
      assert.equal(flagged[0]?.fulfillmentState, "error_after_settlement");
      const delivered = (await (
        await fetch(`${guard.url}/audit?fulfillmentState=delivered`)
      ).json()) as AuditEntry[];
      assert.equal(delivered.length, 1);

      // Replay of the paid-but-failed entry keeps 502 + replay header + same auditId.
      const replay = await postPay(guard.url, payment);
      assert.equal(replay.status, 502);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      assert.equal(((await replay.json()) as PayBody).auditId, body.auditId);
      assert.equal(captured.length, 2, "replay must not settle again");
    } finally {
      await guard.stop();
    }
  });

  test("challengeHash is computed and pinned before x402 signing in the PostgreSQL-backed flow", async () => {
    const signerInputs: AdapterChargeInput[] = [];
    const guard = await startGuard({
      signer: (input) => {
        signerInputs.push(input);
        return { payment: "pinned-token", signature: "pinned-sig" };
      },
    });
    try {
      const header = "500 USD; payTo=0xgood; chain=base; token=0xUSDC";
      const res = await postPay(guard.url, makePayment({ id: "req_hash", amount: 500 }), header);
      assert.equal(res.status, 200);

      assert.equal(signerInputs.length, 1);
      const signedChallenge = signerInputs[0]?.paymentChallenge;
      assert.ok(signedChallenge !== undefined);
      assert.equal(signedChallenge.payTo, "0xgood");
      assert.equal(signedChallenge.chain, "base");
      assert.equal(signedChallenge.token, "0xUSDC");

      const parsed = parsePaymentChallengeStrict(header);
      assert.ok(parsed.ok);
      if (parsed.ok) {
        assert.equal(signedChallenge.challengeHash, computeChallengeHash(parsed.challenge));
      }
      assert.match(signedChallenge.challengeHash ?? "", /^[0-9a-f]{64}$/);

      // Any drift in the pinned fields yields a different hash; the adapter
      // refuses to sign when a quoted hash no longer matches (CHALLENGE_DRIFT).
      assert.notEqual(
        computeChallengeHash({ ...signedChallenge, payTo: "0xattacker" }),
        signedChallenge.challengeHash,
      );

      assert.equal(captured[0]?.headers["x-payment-required"], header);
      assert.equal(captured[0]?.headers["x-payment"], "pinned-token");
      const row = await rowFor("req_hash");
      assert.equal(row?.settlement_state, "settled");
      assert.equal(row?.fulfillment_state, "delivered");
    } finally {
      await guard.stop();
    }
  });

  test("two concurrent requests across two guard instances cannot overspend the remaining rolling window", async () => {
    const guardA = await startGuard();
    const guardB = await startGuard();
    try {
      for (let round = 1; round <= 3; round++) {
        await admin.query(`DELETE FROM ${TABLE}`);
        captured = [];

        const seed = await postPay(guardA.url, makePayment({ id: `seed-${round}`, amount: 2500 }));
        assert.equal(seed.status, 200);

        // $25 remaining of the $50 day window; each concurrent payment is $20:
        // individually they fit (2500 + 2000 <= 5000), together they would not (6500).
        const [resA, resB] = await Promise.all([
          postPay(
            guardA.url,
            makePayment({ id: `race-a-${round}`, amount: 2000, idempotencyKey: `budget-a-${round}` }),
          ),
          postPay(
            guardB.url,
            makePayment({ id: `race-b-${round}`, amount: 2000, idempotencyKey: `budget-b-${round}` }),
          ),
        ]);

        const statuses = [resA.status, resB.status].sort((x, y) => x - y);
        assert.deepEqual(statuses, [200, 403], `round ${round}: exactly one payment may proceed`);
        const loser = resA.status === 403 ? resA : resB;
        const loserBody = (await loser.json()) as PayBody;
        assert.equal(loserBody.decision?.code, "EXCEEDS_WINDOW_LIMIT", `round ${round}`);
        assert.equal(loserBody.decision?.outcome, "blocked");

        // Only the seed and the single winner reached upstream.
        assert.equal(captured.length, 2, `round ${round}: the loser must never settle upstream`);

        const totals = await admin.query<{ total: number; allowed: number; blocked: number }>(
          `SELECT coalesce(sum((request->'amount'->>'amount')::int) FILTER (
                    WHERE outcome = 'allowed'
                      AND settlement_state IN ('pending', 'settled', 'unknown')
                  ), 0)::int AS total,
                  count(*) FILTER (WHERE outcome = 'allowed')::int AS allowed,
                  count(*) FILTER (WHERE outcome = 'blocked')::int AS blocked
           FROM ${TABLE}
           WHERE agent_id = $1 AND request->>'id' LIKE $2`,
          [AGENT, `%-${round}`],
        );
        assert.equal(totals.rows[0]?.total, 4500, `round ${round}: spend capped at 2500 + 2000`);
        assert.equal(totals.rows[0]?.allowed, 2, `round ${round}: seed + one winner`);
        assert.equal(totals.rows[0]?.blocked, 1, `round ${round}: one loser`);

        const pending = await admin.query<{ n: number }>(
          `SELECT count(*)::int AS n FROM ${TABLE} WHERE settlement_state = 'pending'`,
        );
        assert.equal(pending.rows[0]?.n, 0, `round ${round}: no reservation may be left pending`);
      }
    } finally {
      await guardA.stop();
      await guardB.stop();
    }
  });

  test("header-only X-Payment-Receipt / X-Payment-Tx evidence is persisted in PostgreSQL", async () => {
    respond = (payment) => {
      if (payment.id === "req_hdr_receipt") {
        // Receipt evidence ONLY in the header (no receiptId in the body).
        return {
          status: 500,
          body: { error: "UPSTREAM_INTERNAL" },
          headers: { "x-payment-receipt": "rcpt_hdr_only" },
        };
      }
      if (payment.id === "req_hdr_tx") {
        // Tx-hash evidence ONLY in the header.
        return {
          status: 503,
          body: { error: "UPSTREAM_UNAVAILABLE" },
          headers: { "x-payment-tx": "0xhash_hdr_only" },
        };
      }
      return defaultRespond(payment);
    };
    const guard = await startGuard();
    try {
      const receiptRes = await postPay(guard.url, makePayment({ id: "req_hdr_receipt", amount: 1000 }));
      assert.equal(receiptRes.status, 502);
      const txRes = await postPay(guard.url, makePayment({ id: "req_hdr_tx", amount: 1000 }));
      assert.equal(txRes.status, 502);

      const receiptRow = await rowFor("req_hdr_receipt");
      assert.equal(receiptRow?.settlement_state, "settled");
      assert.equal(receiptRow?.fulfillment_state, "error_after_settlement");
      assert.equal(receiptRow?.upstream_status, 500);
      assert.equal(receiptRow?.payment_receipt, "rcpt_hdr_only");
      assert.equal(receiptRow?.payment_tx_hash, null);

      const txRow = await rowFor("req_hdr_tx");
      assert.equal(txRow?.settlement_state, "settled");
      assert.equal(txRow?.fulfillment_state, "error_after_settlement");
      assert.equal(txRow?.upstream_status, 503);
      assert.equal(txRow?.payment_tx_hash, "0xhash_hdr_only");
      assert.equal(txRow?.payment_receipt, null);

      // The evidence also comes back through the ledger read path / GET /audit.
      const audit = (await (await fetch(`${guard.url}/audit?agentId=${AGENT}`)).json()) as AuditEntry[];
      const byRequest = new Map(audit.map((e) => [e.requestId, e]));
      assert.equal(byRequest.get("req_hdr_receipt")?.paymentReceipt, "rcpt_hdr_only");
      assert.equal(byRequest.get("req_hdr_receipt")?.upstreamStatus, 500);
      assert.equal(byRequest.get("req_hdr_tx")?.paymentTxHash, "0xhash_hdr_only");
      assert.equal(byRequest.get("req_hdr_tx")?.upstreamStatus, 503);
    } finally {
      await guard.stop();
    }
  });

  test("an unknown payment older than the rolling-window cutoff still reduces available budget (PostgreSQL)", async () => {
    const sixtyDaysAgo = new Date(Date.now() - 60 * 24 * 60 * 60 * 1000).toISOString();
    const aged = makePayment({ id: "req_aged_unknown", amount: 2500 });
    await admin.query(
      `INSERT INTO ${TABLE}
         (id, created_at, agent_id, merchant_id, outcome, request, decision,
          upstream_ok, auth_state, settlement_state, fulfillment_state)
       VALUES ($1, $2, $3, $4, 'allowed', $5, $6, false, 'signed', 'unknown', 'none')`,
      [
        "aged-unknown-pg",
        sixtyDaysAgo,
        aged.agentId,
        aged.merchant.id,
        JSON.stringify(aged),
        JSON.stringify({
          outcome: "allowed",
          ruleId: null,
          code: "ALLOWED",
          reason: "aged unknown fixture",
          requestId: aged.id,
          evaluatedAt: sixtyDaysAgo,
        }),
      ],
    );

    const guard = await startGuard();
    try {
      // Today's $25 fits exactly alongside the 60-day-old unknown (2500 + 2500 = 5000)...
      const ok = await postPay(guard.url, makePayment({ id: "req_today_ok", amount: 2500 }));
      assert.equal(ok.status, 200);
      // ...and one cent more is blocked. If the old unknown had aged out of the
      // 30-day window, only 2500 would be used and this would be allowed.
      const over = await postPay(guard.url, makePayment({ id: "req_today_over", amount: 1 }));
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as PayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await guard.stop();
    }
  });
});
