import { after, before, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";
import pg from "pg";

import { createAuditEntry, type AuditLog } from "./ledger.js";
import { PgLedger } from "./pg-ledger.js";
import { evaluatePolicy } from "./policy.js";
import { createGuardServer } from "./server.js";
import type { AuditEntry, PaymentRequest, PolicyRule } from "./types.js";

const DATABASE_URL = process.env["DATABASE_URL"];
const SKIP: string | false =
  DATABASE_URL === undefined || DATABASE_URL === "" ? "DATABASE_URL is not set" : false;

const RULES: PolicyRule[] = [
  { id: "allow-acme-cloud", type: "merchant", mode: "allowlist", merchantIds: ["acme"], categories: ["cloud"] },
  { id: "max-per-transaction", type: "spending_limit", maxPerTransaction: { amount: 2500, currency: "USD" } },
  { id: "max-per-day", type: "spending_limit", maxPerWindow: { limit: { amount: 5000, currency: "USD" }, window: "day" } },
];

/** Dedicated table so this file can run in parallel with the other PG suites. */
const TABLE = "mp_idempotency_entries";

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
  decision?: {
    outcome: string;
    code: string;
    ruleId?: string | null;
    requestId?: string;
  };
  auditId?: string;
  upstream?: { charged?: boolean; receiptId?: string; deduped?: boolean } | null;
  replayed?: boolean;
}

function postPay(url: string, body: unknown): Promise<Response> {
  return fetch(`${url}/pay`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

function makePayment(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    id: "req_1",
    agentId: "agent_race",
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: 500, currency: "USD" },
    createdAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// Shared harness: two guard servers, two PgLedger pools, one deduping upstream
// ---------------------------------------------------------------------------

let admin!: pg.Pool;
let ledgerA!: PgLedger;
let ledgerB!: PgLedger;
let serverA!: Server;
let serverB!: Server;
let urlA!: string;
let urlB!: string;
let upstream!: Server;
let upstreamUrl!: string;

/** Upstream that settles once per Idempotency-Key and replays the receipt after. */
let chargesByKey = new Map<string, string>();
let actualCharges = 0;
/** Test hook run once inside the next /charge call (for deterministic races). */
let onChargeHook: ((request: PaymentRequest) => Promise<void> | void) | null = null;

function createDedupingUpstream(): Server {
  async function handle(req: IncomingMessage, res: ServerResponse, raw: string): Promise<void> {
    if (req.method !== "POST" || req.url !== "/charge") {
      sendJson(res, 404, { error: "NOT_FOUND" });
      return;
    }
    const parsed = JSON.parse(raw || "{}") as PaymentRequest;
    if (onChargeHook !== null) {
      const hook = onChargeHook;
      onChargeHook = null;
      await hook(parsed);
    }
    const headerValue = req.headers["idempotency-key"];
    const key = Array.isArray(headerValue) ? headerValue[0] : headerValue;
    const existing = key !== undefined ? chargesByKey.get(key) : undefined;
    if (existing !== undefined) {
      // Deduped: same receipt, no additional settlement.
      sendJson(res, 200, { charged: true, receiptId: existing, deduped: true });
      return;
    }
    actualCharges += 1;
    const receiptId = `rcpt_${actualCharges}`;
    if (key !== undefined) chargesByKey.set(key, receiptId);
    sendJson(res, 200, { charged: true, receiptId });
  }

  return createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      void handle(req, res, Buffer.concat(chunks).toString("utf8")).catch((err: unknown) => {
        if (!res.headersSent) {
          sendJson(res, 500, { error: err instanceof Error ? err.message : String(err) });
        }
      });
    });
  });
}

describe("multi-process idempotency (PostgreSQL)", { skip: SKIP }, () => {
  before(async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    admin = new pg.Pool({ connectionString: DATABASE_URL });
    ledgerA = new PgLedger(DATABASE_URL, { tableName: TABLE });
    ledgerB = new PgLedger(DATABASE_URL, { tableName: TABLE });
    await Promise.all([ledgerA.init(), ledgerB.init()]);

    upstream = createDedupingUpstream();
    upstreamUrl = await listen(upstream);

    // Two independent guard instances: separate pools, separate in-flight
    // maps — exactly what two processes behind a load balancer look like.
    serverA = createGuardServer({ rules: RULES, ledger: ledgerA, upstreamUrl });
    serverB = createGuardServer({ rules: RULES, ledger: ledgerB, upstreamUrl });
    [urlA, urlB] = await Promise.all([listen(serverA), listen(serverB)]);
  });

  beforeEach(async () => {
    await admin.query(`DELETE FROM ${TABLE}`);
    chargesByKey = new Map();
    actualCharges = 0;
    onChargeHook = null;
  });

  after(async () => {
    serverA.closeAllConnections();
    serverB.closeAllConnections();
    upstream.closeAllConnections();
    await Promise.all([
      closeServer(serverA),
      closeServer(serverB),
      closeServer(upstream),
      ledgerA.close(),
      ledgerB.close(),
    ]);
    await admin.query(`DROP TABLE IF EXISTS ${TABLE}`);
    await admin.end();
  });

  test("concurrent same-key payments across two servers settle once, share one auditId, and write one row", async () => {
    const ROUNDS = 5;
    const auditIds = new Set<string>();

    for (let round = 1; round <= ROUNDS; round++) {
      const key = `race-${round}`;
      const payment = makePayment({ id: `req-${round}`, idempotencyKey: key });

      const [resA, resB] = await Promise.all([postPay(urlA, payment), postPay(urlB, payment)]);
      assert.equal(resA.status, 200, `round ${round}: server A status`);
      assert.equal(resB.status, 200, `round ${round}: server B status`);

      const bodyA = (await resA.json()) as PayBody;
      const bodyB = (await resB.json()) as PayBody;

      // Both responses describe the exact same winning entry.
      assert.ok(typeof bodyA.auditId === "string" && bodyA.auditId.length > 0);
      assert.equal(bodyA.auditId, bodyB.auditId, `round ${round}: auditId must match across servers`);
      auditIds.add(bodyA.auditId);

      // Both report the winner's receipt (never the loser's discarded one).
      assert.ok(typeof bodyA.upstream?.receiptId === "string");
      assert.equal(bodyA.upstream?.receiptId, bodyB.upstream?.receiptId, `round ${round}: receiptId`);

      // Exactly one response is the original, the other is flagged a replay.
      const replayA = resA.headers.get("x-idempotent-replay") === "true";
      const replayB = resB.headers.get("x-idempotent-replay") === "true";
      assert.equal(
        Number(replayA) + Number(replayB),
        1,
        `round ${round}: exactly one response must carry x-idempotent-replay`,
      );
      const replayed = replayA ? bodyA : bodyB;
      const original = replayA ? bodyB : bodyA;
      assert.equal(replayed.replayed, true);
      assert.equal(original.replayed, undefined);
      assert.deepEqual(replayed.decision, original.decision);
    }

    // $0.50 x 5 rounds under one agent: all distinct winners.
    assert.equal(auditIds.size, ROUNDS);

    // Upstream performed exactly one settlement per key (never two).
    assert.equal(actualCharges, ROUNDS);

    // Exactly one row per (agent_id, idempotency_key).
    const rows = await admin.query<{ idempotency_key: string; n: number }>(
      `SELECT idempotency_key, count(*)::int AS n
       FROM ${TABLE}
       WHERE agent_id = $1
       GROUP BY idempotency_key
       ORDER BY idempotency_key`,
      ["agent_race"],
    );
    assert.equal(rows.rows.length, ROUNDS);
    for (const row of rows.rows) {
      assert.equal(row.n, 1, `key ${row.idempotency_key} must have exactly one row`);
    }
  });

  test("concurrent blocked same-key payments across two servers share one 403 audit entry", async () => {
    const payment = makePayment({
      id: "req_blocked_race",
      agentId: "agent_blocked_race",
      amount: { amount: 3000, currency: "USD" },
      idempotencyKey: "blocked-race",
    });

    const [resA, resB] = await Promise.all([postPay(urlA, payment), postPay(urlB, payment)]);
    assert.equal(resA.status, 403);
    assert.equal(resB.status, 403);

    const bodyA = (await resA.json()) as PayBody;
    const bodyB = (await resB.json()) as PayBody;
    assert.equal(bodyA.decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
    assert.equal(bodyB.decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
    assert.equal(bodyA.auditId, bodyB.auditId);

    const replayA = resA.headers.get("x-idempotent-replay") === "true";
    const replayB = resB.headers.get("x-idempotent-replay") === "true";
    assert.equal(Number(replayA) + Number(replayB), 1);
    assert.equal((replayA ? bodyA : bodyB).replayed, true);
    assert.equal((replayA ? bodyA : bodyB).upstream, undefined);

    assert.equal(actualCharges, 0, "blocked payments must never reach upstream");

    const rows = await admin.query<{ n: number }>(
      `SELECT count(*)::int AS n FROM ${TABLE} WHERE agent_id = $1 AND idempotency_key = $2`,
      ["agent_blocked_race", "blocked-race"],
    );
    assert.equal(rows.rows[0]?.n, 1);
  });

  test("a 23505 race at budget admission is converted into a replay of the winning entry, not a 500", async () => {
    // Deterministic interleaving: server A completes its initial idempotency
    // lookup (no row yet); before A's admission transaction inserts the
    // reservation, "another process" (ledgerB) commits the winning row for
    // the same (agentId, idempotencyKey). A's admitBudget then hits 23505 on
    // the unique index and must replay the winner instead of failing with 500.
    const payment = makePayment({
      id: "req_loser",
      agentId: "agent_23505",
      idempotencyKey: "winner-key",
    });

    const winnerRequest: PaymentRequest = makePayment({
      id: "req_winner",
      agentId: "agent_23505",
      idempotencyKey: "winner-key",
    });
    const winnerDecision = evaluatePolicy(winnerRequest, RULES, { now: "2026-01-01T00:00:00.000Z" });
    assert.equal(winnerDecision.outcome, "allowed");
    const winnerEntry = createAuditEntry(
      winnerRequest,
      winnerDecision,
      { charged: true, receiptId: "rcpt_winner" },
      true,
    );

    // Thin proxy over ledgerA: the FIRST idempotency lookup (which returns
    // null) triggers the competing insert on ledgerB, as if another process
    // won the race in that window. Later lookups (after A's 23505) hit the
    // winner row through ledgerA.
    let armed = true;
    const racingLedger: AuditLog = {
      append: (entry) => ledgerA.append(entry),
      list: (query) => ledgerA.list(query),
      findById: (id) => ledgerA.findById(id),
      admitBudget: (input) => ledgerA.admitBudget(input),
      finalizeEntry: (id, update) => ledgerA.finalizeEntry(id, update),
      reconcileEntry: (input) => ledgerA.reconcileEntry(input),
      findByIdempotencyKey: async (agentId, key) => {
        const result = await ledgerA.findByIdempotencyKey(agentId, key);
        if (armed && result === null && agentId === "agent_23505" && key === "winner-key") {
          armed = false;
          await ledgerB.append(winnerEntry);
        }
        return result;
      },
    };

    const racingServer = createGuardServer({ rules: RULES, ledger: racingLedger, upstreamUrl });
    const racingUrl = await listen(racingServer);
    try {
      const res = await postPay(racingUrl, payment);
      assert.equal(res.status, 200, "loser must get a replay, not a 500");
      assert.equal(res.headers.get("x-idempotent-replay"), "true");

      const body = (await res.json()) as PayBody;
      assert.equal(body.replayed, true);
      assert.equal(body.auditId, winnerEntry.id);
      assert.deepEqual(body.upstream, winnerEntry.upstream);
      assert.equal(body.upstream?.receiptId, "rcpt_winner");
      assert.equal(body.decision?.requestId, "req_winner");
      assert.deepEqual(Object.keys(body).sort(), ["auditId", "decision", "replayed", "upstream"]);
      assert.equal(actualCharges, 0, "the loser must never settle upstream");

      // Only the winner's row exists — the loser's entry was never written.
      const rows = await admin.query<{ id: string }>(
        `SELECT id FROM ${TABLE} WHERE agent_id = $1 AND idempotency_key = $2`,
        ["agent_23505", "winner-key"],
      );
      assert.deepEqual(
        rows.rows.map((r) => r.id),
        [winnerEntry.id],
      );
    } finally {
      racingServer.closeAllConnections();
      await closeServer(racingServer);
    }
  });
});
