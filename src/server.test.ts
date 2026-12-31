import { after, before, describe, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type Server } from "node:http";
import type { AddressInfo } from "node:net";

import { InMemoryLedger } from "./ledger.js";
import { createMockUpstream } from "./mock-upstream.js";
import { createGuardServer } from "./server.js";
import type { AuditEntry, PaymentRequest, PolicyDecision, PolicyRule } from "./types.js";

const DEFAULT_RULES: PolicyRule[] = [
  { id: "allow-acme-cloud", type: "merchant", mode: "allowlist", merchantIds: ["acme"], categories: ["cloud"] },
  { id: "block-sketchy-shop", type: "merchant", mode: "blocklist", merchantIds: ["sketchy-shop"] },
  { id: "max-per-transaction", type: "spending_limit", maxPerTransaction: { amount: 2500, currency: "USD" } },
  { id: "max-per-day", type: "spending_limit", maxPerWindow: { limit: { amount: 5000, currency: "USD" }, window: "day" } },
];

// --- Harness ----------------------------------------------------------------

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

interface Harness {
  guardUrl: string;
  upstreamUrl: string;
  ledger: InMemoryLedger;
  close: () => Promise<void>;
}

async function startHarness(
  options: {
    rules?: PolicyRule[];
    upstreamUrl?: string;
    authToken?: string;
    payAuthToken?: string;
  } = {},
): Promise<Harness> {
  const upstream = createMockUpstream();
  const mockUrl = await listen(upstream);
  const ledger = new InMemoryLedger();
  const guard = createGuardServer({
    rules: options.rules ?? DEFAULT_RULES,
    ledger,
    upstreamUrl: options.upstreamUrl ?? mockUrl,
    authToken: options.authToken,
    payAuthToken: options.payAuthToken,
  });
  const guardUrl = await listen(guard);
  return {
    guardUrl,
    upstreamUrl: mockUrl,
    ledger,
    close: async () => {
      guard.closeAllConnections();
      upstream.closeAllConnections();
      await Promise.all([closeServer(guard), closeServer(upstream)]);
    },
  };
}

// --- Request helpers --------------------------------------------------------

interface PayBody {
  decision?: PolicyDecision;
  auditId?: string;
  upstream?: {
    charged?: boolean;
    receiptId?: string;
    amount?: { amount: number; currency: string };
    merchant?: { id: string; name: string; category?: string };
    error?: string;
  };
  replayed?: boolean;
  error?: string;
  message?: string;
  /** Machine-readable fields on unknown-settlement / conflict responses. */
  code?: string;
  budgetReserved?: boolean;
  safeToResubmitPayment?: boolean;
  nextAction?: string;
}

function postPay(url: string, body: unknown): Promise<Response> {
  return fetch(`${url}/pay`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: typeof body === "string" ? body : JSON.stringify(body),
  });
}

async function readJson<T>(res: Response): Promise<T> {
  return (await res.json()) as T;
}

function makePayment(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    id: "req_1",
    agentId: "agent_1",
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: 1000, currency: "USD" },
    createdAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

// ---------------------------------------------------------------------------
// POST /pay
// ---------------------------------------------------------------------------

describe("POST /pay", () => {
  test("allows a valid payment, charges upstream, and stores the receipt in the audit entry", async () => {
    const h = await startHarness();
    try {
      const res = await postPay(h.guardUrl, makePayment());
      assert.equal(res.status, 200);
      assert.equal(res.headers.get("x-idempotent-replay"), null);
      const body = await readJson<PayBody>(res);
      assert.equal(body.decision?.outcome, "allowed");
      assert.equal(body.decision?.code, "ALLOWED");
      assert.equal(body.decision?.ruleId, null);
      assert.equal(typeof body.auditId, "string");
      assert.equal(body.upstream?.charged, true);
      assert.match(body.upstream?.receiptId ?? "", /^rcpt_/);
      assert.equal(body.replayed, undefined);

      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      const entry = entries[0];
      assert.ok(entry !== undefined);
      assert.equal(entry.id, body.auditId);
      assert.equal(entry.outcome, "allowed");
      assert.equal(entry.upstreamOk, true);
      assert.deepEqual(entry.upstream, body.upstream);
    } finally {
      await h.close();
    }
  });

  test("blocks over the per-transaction limit with 403 and stores no upstream response", async () => {
    const h = await startHarness();
    try {
      const res = await postPay(h.guardUrl, makePayment({ amount: { amount: 3000, currency: "USD" } }));
      assert.equal(res.status, 403);
      const body = await readJson<PayBody>(res);
      assert.equal(body.decision?.outcome, "blocked");
      assert.equal(body.decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
      assert.equal(body.decision?.ruleId, "max-per-transaction");
      assert.equal(body.upstream, undefined);
      assert.equal(typeof body.auditId, "string");

      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.outcome, "blocked");
      assert.equal(entries[0]?.upstream, undefined);
      assert.equal(entries[0]?.id, body.auditId);
    } finally {
      await h.close();
    }
  });

  test("blocks a blocklisted merchant", async () => {
    const h = await startHarness();
    try {
      const res = await postPay(
        h.guardUrl,
        makePayment({ merchant: { id: "sketchy-shop", name: "Sketchy Shop" } }),
      );
      assert.equal(res.status, 403);
      const body = await readJson<PayBody>(res);
      assert.equal(body.decision?.code, "MERCHANT_BLOCKED");
      assert.equal(body.decision?.ruleId, "block-sketchy-shop");
    } finally {
      await h.close();
    }
  });

  test("blocks a merchant not on the allowlist", async () => {
    const h = await startHarness();
    try {
      const res = await postPay(
        h.guardUrl,
        makePayment({ merchant: { id: "other", name: "Other Shop" } }),
      );
      assert.equal(res.status, 403);
      assert.equal((await readJson<PayBody>(res)).decision?.code, "MERCHANT_NOT_ALLOWED");
    } finally {
      await h.close();
    }
  });

  test("returns 403 INVALID_AMOUNT for non-positive and fractional amounts", async () => {
    const h = await startHarness();
    try {
      for (const amount of [0, -50, 12.5]) {
        const res = await postPay(h.guardUrl, makePayment({ amount: { amount, currency: "USD" } }));
        assert.equal(res.status, 403, `amount ${amount}`);
        const body = await readJson<PayBody>(res);
        assert.equal(body.decision?.code, "INVALID_AMOUNT", `amount ${amount}`);
        assert.equal(body.decision?.ruleId, null);
      }
      assert.equal((await h.ledger.list()).length, 3);
    } finally {
      await h.close();
    }
  });

  test("enforces the per-transaction limit at the exact boundary", async () => {
    const h = await startHarness();
    try {
      const atLimit = await postPay(h.guardUrl, makePayment({ amount: { amount: 2500, currency: "USD" } }));
      assert.equal(atLimit.status, 200);
      const overLimit = await postPay(h.guardUrl, makePayment({ amount: { amount: 2501, currency: "USD" } }));
      assert.equal(overLimit.status, 403);
      assert.equal((await readJson<PayBody>(overLimit)).decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
    } finally {
      await h.close();
    }
  });

  test("enforces the rolling day window across multiple payments", async () => {
    const h = await startHarness();
    try {
      const pay = (id: string, amount: number) =>
        postPay(h.guardUrl, makePayment({ id, amount: { amount, currency: "USD" } }));

      assert.equal((await pay("w1", 1000)).status, 200); // 1000 spent
      assert.equal((await pay("w2", 2000)).status, 200); // 3000 spent

      const over = await pay("w3", 2100); // 5100 > 5000
      assert.equal(over.status, 403);
      const overBody = await readJson<PayBody>(over);
      assert.equal(overBody.decision?.code, "EXCEEDS_WINDOW_LIMIT");
      assert.equal(overBody.decision?.ruleId, "max-per-day");

      assert.equal((await pay("w4", 2000)).status, 200); // 5000 exactly -> allowed

      const after = await pay("w5", 1); // 5001 > 5000
      assert.equal(after.status, 403);
      assert.equal((await readJson<PayBody>(after)).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await h.close();
    }
  });

  test("does not count blocked attempts toward the window and scopes windows per agent", async () => {
    const h = await startHarness();
    try {
      const pay = (body: PaymentRequest) => postPay(h.guardUrl, body);

      // Blocked (over per-tx) — must not consume window budget.
      assert.equal((await pay(makePayment({ id: "b1", amount: { amount: 3000, currency: "USD" } }))).status, 403);

      // Two allowed 2500 payments fill the day exactly — only possible if b1 was not counted.
      assert.equal((await pay(makePayment({ id: "a1", amount: { amount: 2500, currency: "USD" } }))).status, 200);
      assert.equal((await pay(makePayment({ id: "a2", amount: { amount: 2500, currency: "USD" } }))).status, 200);

      // Different agent has its own budget.
      const otherAgent = await pay(
        makePayment({ id: "a3", agentId: "agent_2", amount: { amount: 2500, currency: "USD" } }),
      );
      assert.equal(otherAgent.status, 200);
    } finally {
      await h.close();
    }
  });

  test("replays an allowed idempotent request with 200 and the original receipt", async () => {
    const h = await startHarness();
    try {
      const payment = makePayment({ id: "req_idem", idempotencyKey: "key-1" });

      const firstRes = await postPay(h.guardUrl, payment);
      assert.equal(firstRes.status, 200);
      const first = await readJson<PayBody>(firstRes);

      const replayRes = await postPay(h.guardUrl, payment);
      assert.equal(replayRes.status, 200);
      assert.equal(replayRes.headers.get("x-idempotent-replay"), "true");
      const replay = await readJson<PayBody>(replayRes);

      assert.equal(replay.replayed, true);
      assert.equal(replay.auditId, first.auditId);
      assert.deepEqual(replay.decision, first.decision);
      assert.deepEqual(replay.upstream, first.upstream);
      assert.deepEqual(Object.keys(replay).sort(), ["auditId", "decision", "replayed", "upstream"]);

      // Only one charge happened.
      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.id, first.auditId);
    } finally {
      await h.close();
    }
  });

  test("replays a blocked idempotent request with 403 and the original decision", async () => {
    const h = await startHarness();
    try {
      const payment = makePayment({
        id: "req_blocked",
        amount: { amount: 3000, currency: "USD" },
        idempotencyKey: "key-blocked",
      });

      const firstRes = await postPay(h.guardUrl, payment);
      assert.equal(firstRes.status, 403);
      const first = await readJson<PayBody>(firstRes);

      const replayRes = await postPay(h.guardUrl, payment);
      assert.equal(replayRes.status, 403);
      assert.equal(replayRes.headers.get("x-idempotent-replay"), "true");
      const replay = await readJson<PayBody>(replayRes);

      assert.equal(replay.replayed, true);
      assert.equal(replay.auditId, first.auditId);
      assert.deepEqual(replay.decision, first.decision);
      assert.equal(replay.decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
      assert.equal(replay.upstream, undefined);
      assert.deepEqual(Object.keys(replay).sort(), ["auditId", "decision", "replayed"]);

      assert.equal((await h.ledger.list()).length, 1);
    } finally {
      await h.close();
    }
  });

  test("deduplicates concurrent in-flight requests with the same idempotency key", async () => {
    const h = await startHarness();
    try {
      const payment = makePayment({ id: "req_race", idempotencyKey: "race-key" });
      const [resA, resB] = await Promise.all([
        postPay(h.guardUrl, payment),
        postPay(h.guardUrl, payment),
      ]);

      assert.equal(resA.status, 200);
      assert.equal(resB.status, 200);
      const bodyA = await readJson<PayBody>(resA);
      const bodyB = await readJson<PayBody>(resB);

      const replayFlags = [
        resA.headers.get("x-idempotent-replay") === "true",
        resB.headers.get("x-idempotent-replay") === "true",
      ];
      assert.equal(replayFlags.filter(Boolean).length, 1, "exactly one response should be a replay");
      assert.equal(bodyA.auditId, bodyB.auditId);
      assert.equal(bodyA.upstream?.receiptId, bodyB.upstream?.receiptId);
      assert.ok(typeof bodyA.upstream?.receiptId === "string");

      // Exactly one audit entry => exactly one upstream charge.
      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.id, bodyA.auditId);
    } finally {
      await h.close();
    }
  });

  test("scopes idempotency keys per agent", async () => {
    const h = await startHarness();
    try {
      const resA = await postPay(h.guardUrl, makePayment({ id: "req_a", agentId: "agent_1", idempotencyKey: "shared" }));
      const resB = await postPay(h.guardUrl, makePayment({ id: "req_b", agentId: "agent_2", idempotencyKey: "shared" }));

      assert.equal(resA.status, 200);
      assert.equal(resB.status, 200);
      assert.equal(resA.headers.get("x-idempotent-replay"), null);
      assert.equal(resB.headers.get("x-idempotent-replay"), null);

      const bodyA = await readJson<PayBody>(resA);
      const bodyB = await readJson<PayBody>(resB);
      assert.notEqual(bodyA.auditId, bodyB.auditId);
      assert.equal((await h.ledger.list()).length, 2);
    } finally {
      await h.close();
    }
  });

  test("returns 400 INVALID_JSON for a malformed body", async () => {
    const h = await startHarness();
    try {
      const res = await postPay(h.guardUrl, "{not json");
      assert.equal(res.status, 400);
      const body = await readJson<PayBody>(res);
      assert.equal(body.error, "INVALID_JSON");
      assert.equal((await h.ledger.list()).length, 0);
    } finally {
      await h.close();
    }
  });

  test("returns 400 INVALID_REQUEST for missing or mistyped fields", async () => {
    const h = await startHarness();
    try {
      const valid = makePayment() as unknown as Record<string, unknown>;
      const cases: unknown[] = [
        { ...valid, id: undefined },
        { ...valid, agentId: 42 },
        { ...valid, merchant: undefined },
        { ...valid, merchant: { id: "acme" } },
        { ...valid, amount: { amount: "1000", currency: "USD" } },
        { ...valid, amount: { amount: 1000 } },
        [],
      ];
      for (const bad of cases) {
        const res = await postPay(h.guardUrl, bad);
        assert.equal(res.status, 400, JSON.stringify(bad).slice(0, 80));
        assert.equal((await readJson<PayBody>(res)).error, "INVALID_REQUEST");
      }
      assert.equal((await h.ledger.list()).length, 0);
    } finally {
      await h.close();
    }
  });

  test("returns 413 PAYLOAD_TOO_LARGE when the body exceeds 1 MB", async () => {
    const h = await startHarness();
    try {
      const huge = makePayment({ id: "req_big", description: "x".repeat(1_100_000) });
      const res = await postPay(h.guardUrl, huge);
      assert.equal(res.status, 413);
      assert.equal((await readJson<PayBody>(res)).error, "PAYLOAD_TOO_LARGE");
      assert.equal((await h.ledger.list()).length, 0);
    } finally {
      await h.close();
    }
  });

  test("returns 502 when upstream is unreachable and still records the allowed decision", async () => {
    // Port 1 on loopback is not listening -> connection refused.
    const h = await startHarness({ upstreamUrl: "http://127.0.0.1:1" });
    try {
      const res = await postPay(h.guardUrl, makePayment());
      assert.equal(res.status, 502);
      const body = await readJson<PayBody>(res);
      assert.equal(body.error, "UPSTREAM_ERROR");
      assert.equal(body.decision?.outcome, "allowed");
      assert.ok(typeof body.auditId === "string");
      assert.ok(typeof body.upstream?.error === "string");

      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.outcome, "allowed");
      assert.equal(entries[0]?.upstreamOk, false);
      assert.deepEqual(entries[0]?.upstream, body.upstream);
    } finally {
      await h.close();
    }
  });

  test("replays an upstream-failed allowed payment as 502 with x-idempotent-replay", async () => {
    const h = await startHarness({ upstreamUrl: "http://127.0.0.1:1" });
    try {
      const payment = makePayment({ id: "req_fail", idempotencyKey: "key-fail" });

      const firstRes = await postPay(h.guardUrl, payment);
      assert.equal(firstRes.status, 502);
      assert.equal(firstRes.headers.get("x-idempotent-replay"), null);
      const first = await readJson<PayBody>(firstRes);
      assert.equal(first.error, "UPSTREAM_ERROR");
      assert.equal(first.replayed, undefined);
      // Unreachable upstream (status 0) is ambiguous -> unknown settlement;
      // the response carries explicit machine-readable safety fields.
      assert.equal(first.code, "SETTLEMENT_UNKNOWN");
      assert.equal(first.budgetReserved, true);
      assert.equal(first.safeToResubmitPayment, false);
      assert.equal(first.nextAction, "CHECK_PAYMENT_STATUS");

      const replayRes = await postPay(h.guardUrl, payment);
      assert.equal(replayRes.status, 502);
      assert.equal(replayRes.headers.get("x-idempotent-replay"), "true");
      const replay = await readJson<PayBody>(replayRes);
      assert.equal(replay.replayed, true);
      assert.equal(replay.error, "UPSTREAM_ERROR");
      assert.equal(replay.auditId, first.auditId);
      assert.deepEqual(replay.decision, first.decision);
      assert.deepEqual(replay.upstream, first.upstream);
      assert.deepEqual(Object.keys(replay).sort(), [
        "auditId",
        "budgetReserved",
        "code",
        "decision",
        "error",
        "nextAction",
        "replayed",
        "safeToResubmitPayment",
        "upstream",
      ]);
      assert.equal(replay.code, "SETTLEMENT_UNKNOWN");
      assert.equal(replay.budgetReserved, true);
      assert.equal(replay.safeToResubmitPayment, false);
      assert.equal(replay.nextAction, "CHECK_PAYMENT_STATUS");

      // Still a single entry — no re-charge was attempted.
      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.upstreamOk, false);
    } finally {
      await h.close();
    }
  });

  test("a definitively rejected (402) upstream charge does not consume the rolling day window", async () => {
    // Upstream explicitly rejects the first /charge with 402 Payment Required
    // (definitive non-execution: no funds moved) and succeeds afterwards.
    let failNext = true;
    let chargesServed = 0;
    const flakyUpstream = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (failNext) {
          failNext = false;
          res.writeHead(402, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "PAYMENT_REQUIRED" }));
          return;
        }
        const receiptId = `rcpt_${chargesServed}`;
        chargesServed += 1;
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ charged: true, receiptId }));
      });
    });
    const flakyUrl = await listen(flakyUpstream);
    const h = await startHarness({ upstreamUrl: flakyUrl });
    try {
      const pay = (id: string, amount: number, key?: string) =>
        postPay(
          h.guardUrl,
          makePayment({
            id,
            amount: { amount, currency: "USD" },
            ...(key !== undefined ? { idempotencyKey: key } : {}),
          }),
        );

      // Allowed by policy, but upstream rejects definitively -> 502, upstreamOk: false.
      const failed = await pay("f1", 2500, "fail-key");
      assert.equal(failed.status, 502);
      const failedBody = await readJson<PayBody>(failed);
      assert.equal(failedBody.decision?.outcome, "allowed");
      assert.equal(failedBody.error, "UPSTREAM_ERROR");
      // Definitive non-execution: no unknown-settlement fields, budget released.
      assert.equal(failedBody.code, undefined);
      const failedEntry = (await h.ledger.list()).find((e) => e.requestId === "f1");
      assert.equal(failedEntry?.settlementState, "failed");

      // If the failed $25 charge had consumed budget, the next $25 would be
      // blocked (7500 > 5000). It must be allowed.
      assert.equal((await pay("s1", 2500)).status, 200);
      assert.equal((await pay("s2", 2500)).status, 200);

      // Window is now exactly full at $50; one more minor unit is blocked.
      const over = await pay("s3", 1);
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");

      const entries = await h.ledger.list();
      const byRequest = new Map(entries.map((e) => [e.requestId, e]));
      assert.equal(byRequest.get("f1")?.outcome, "allowed");
      assert.equal(byRequest.get("f1")?.upstreamOk, false);
      assert.equal(byRequest.get("s1")?.upstreamOk, true);
      assert.equal(byRequest.get("s2")?.upstreamOk, true);
      assert.equal(byRequest.get("s3")?.upstreamOk, undefined);
    } finally {
      await h.close();
      flakyUpstream.closeAllConnections();
      await closeServer(flakyUpstream);
    }
  });

  test("returns 502 when upstream responds with an error status", async () => {
    const brokenUpstream = createServer((_req, res) => {
      res.writeHead(500, { "content-type": "application/json" });
      res.end(JSON.stringify({ error: "UPSTREAM_DOWN" }));
    });
    const brokenUrl = await listen(brokenUpstream);
    const h = await startHarness({ upstreamUrl: brokenUrl });
    try {
      const res = await postPay(h.guardUrl, makePayment());
      assert.equal(res.status, 502);
      const body = await readJson<PayBody>(res);
      assert.equal(body.error, "UPSTREAM_ERROR");
      assert.equal(body.decision?.outcome, "allowed");
      assert.deepEqual(body.upstream, { error: "UPSTREAM_DOWN" });
      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.upstreamOk, false);
    } finally {
      await h.close();
      brokenUpstream.closeAllConnections();
      await closeServer(brokenUpstream);
    }
  });
});

// ---------------------------------------------------------------------------
// GET /audit
// ---------------------------------------------------------------------------

describe("GET /audit", () => {
  let h!: Harness;

  before(async () => {
    h = await startHarness();
    await postPay(h.guardUrl, makePayment({ id: "req_allowed_1", agentId: "agent_1" }));
    await postPay(
      h.guardUrl,
      makePayment({
        id: "req_blocked_1",
        agentId: "agent_1",
        merchant: { id: "sketchy-shop", name: "Sketchy Shop" },
      }),
    );
    await postPay(h.guardUrl, makePayment({ id: "req_allowed_2", agentId: "agent_2" }));
  });

  after(async () => {
    await h.close();
  });

  async function getAudit(query = ""): Promise<Response> {
    return fetch(`${h.guardUrl}/audit${query}`);
  }

  test("returns all entries newest first", async () => {
    const res = await getAudit();
    assert.equal(res.status, 200);
    const entries = await readJson<AuditEntry[]>(res);
    assert.equal(entries.length, 3);
    assert.deepEqual(
      entries.map((e) => e.requestId),
      ["req_allowed_2", "req_blocked_1", "req_allowed_1"],
    );
  });

  test("filters by agentId", async () => {
    const entries = await readJson<AuditEntry[]>(await getAudit("?agentId=agent_1"));
    assert.equal(entries.length, 2);
    assert.ok(entries.every((e) => e.agentId === "agent_1"));
    assert.deepEqual(
      entries.map((e) => e.requestId),
      ["req_blocked_1", "req_allowed_1"],
    );
  });

  test("filters by merchantId", async () => {
    const entries = await readJson<AuditEntry[]>(await getAudit("?merchantId=acme"));
    assert.equal(entries.length, 2);
    assert.ok(entries.every((e) => e.merchantId === "acme"));
  });

  test("filters by outcome", async () => {
    const entries = await readJson<AuditEntry[]>(await getAudit("?outcome=blocked"));
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.requestId, "req_blocked_1");
    assert.equal(entries[0]?.code, "MERCHANT_BLOCKED");
  });

  test("combines filters with AND", async () => {
    const entries = await readJson<AuditEntry[]>(
      await getAudit("?agentId=agent_1&outcome=allowed"),
    );
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.requestId, "req_allowed_1");
  });

  test("honors limit and returns newest first", async () => {
    const entries = await readJson<AuditEntry[]>(await getAudit("?limit=1"));
    assert.equal(entries.length, 1);
    assert.equal(entries[0]?.requestId, "req_allowed_2");
  });

  test("returns 400 for an invalid outcome", async () => {
    const res = await getAudit("?outcome=maybe");
    assert.equal(res.status, 400);
    assert.equal((await readJson<PayBody>(res)).error, "INVALID_QUERY");
  });

  test("returns 400 for an invalid limit", async () => {
    for (const bad of ["0", "-1", "abc", "1.5"]) {
      const res = await getAudit(`?limit=${bad}`);
      assert.equal(res.status, 400, `limit=${bad}`);
      assert.equal((await readJson<PayBody>(res)).error, "INVALID_QUERY");
    }
  });
});

// ---------------------------------------------------------------------------
// Three-state payment lifecycle (authState / settlementState / fulfillmentState)
// ---------------------------------------------------------------------------

describe("payment lifecycle states", () => {
  test("settled allowed payments are signed/settled/delivered; blocked ones are rejected/none/none", async () => {
    const h = await startHarness();
    try {
      assert.equal((await postPay(h.guardUrl, makePayment({ id: "req_ok" }))).status, 200);
      assert.equal(
        (await postPay(h.guardUrl, makePayment({ id: "req_big", amount: { amount: 3000, currency: "USD" } }))).status,
        403,
      );

      const byRequest = new Map((await h.ledger.list()).map((e) => [e.requestId, e]));
      const ok = byRequest.get("req_ok");
      assert.equal(ok?.authState, "signed");
      assert.equal(ok?.settlementState, "settled");
      assert.equal(ok?.fulfillmentState, "delivered");

      const blocked = byRequest.get("req_big");
      assert.equal(blocked?.authState, "rejected");
      assert.equal(blocked?.settlementState, "none");
      assert.equal(blocked?.fulfillmentState, "none");
    } finally {
      await h.close();
    }
  });

  test("a receipt-less HTTP 500 is classified unknown and keeps the budget reserved (fail-closed)", async () => {
    const upstream = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(500, { "content-type": "application/json" });
        res.end(JSON.stringify({ error: "TEMPORARY_FAILURE" }));
      });
    });
    const upstreamUrl = await listen(upstream);
    const h = await startHarness({ upstreamUrl });
    try {
      const res = await postPay(h.guardUrl, makePayment({ id: "req_500", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(res.status, 502);
      const body = await readJson<PayBody>(res);
      assert.equal(body.error, "UPSTREAM_ERROR");
      // Fresh unknown settlement: explicit machine-readable safety fields.
      assert.equal(body.code, "SETTLEMENT_UNKNOWN");
      assert.equal(body.budgetReserved, true);
      assert.equal(body.safeToResubmitPayment, false);
      assert.equal(body.nextAction, "CHECK_PAYMENT_STATUS");

      const entry = (await h.ledger.list())[0];
      assert.equal(entry?.authState, "signed");
      assert.equal(entry?.settlementState, "unknown");
      assert.equal(entry?.fulfillmentState, "none");
      assert.equal(entry?.upstreamOk, false);

      // Budget is NOT released: the $25 unknown still counts. A second $25
      // fills the $50 day exactly; one cent more is blocked by policy.
      const second = await postPay(h.guardUrl, makePayment({ id: "req_500_2", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(second.status, 502);
      assert.equal((await readJson<PayBody>(second)).decision?.code, "ALLOWED");

      const over = await postPay(h.guardUrl, makePayment({ id: "req_500_over", amount: { amount: 1, currency: "USD" } }));
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await h.close();
      upstream.closeAllConnections();
      await closeServer(upstream);
    }
  });

  test("receipt-less 502/503/504/422 are all classified unknown (ambiguous), never failed", async () => {
    for (const status of [422, 502, 503, 504]) {
      const upstream = createServer((req, res) => {
        req.resume();
        req.on("end", () => {
          res.writeHead(status, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "AMBIGUOUS_FAILURE" }));
        });
      });
      const upstreamUrl = await listen(upstream);
      const h = await startHarness({ upstreamUrl });
      try {
        const res = await postPay(h.guardUrl, makePayment({ id: `req_${status}`, amount: { amount: 1000, currency: "USD" } }));
        assert.equal(res.status, 502, `HTTP ${status} -> guard 502`);
        const body = await readJson<PayBody>(res);
        assert.equal(body.code, "SETTLEMENT_UNKNOWN", `HTTP ${status}`);
        assert.equal(body.safeToResubmitPayment, false);
        const entry = (await h.ledger.list())[0];
        assert.equal(entry?.settlementState, "unknown", `HTTP ${status}`);
        assert.equal(entry?.fulfillmentState, "none");
        assert.equal(entry?.upstreamStatus, status, "raw upstream status is persisted");
      } finally {
        await h.close();
        upstream.closeAllConnections();
        await closeServer(upstream);
      }
    }
  });

  test("a definitive client-error rejection (402) is classified failed and releases the reservation", async () => {
    let rejectNext = true;
    const upstream = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        if (rejectNext) {
          rejectNext = false;
          res.writeHead(402, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "PAYMENT_REQUIRED" }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ charged: true, receiptId: "rcpt_after_402" }));
      });
    });
    const upstreamUrl = await listen(upstream);
    const h = await startHarness({ upstreamUrl });
    try {
      const rejected = await postPay(h.guardUrl, makePayment({ id: "req_402", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(rejected.status, 502);
      const entry = (await h.ledger.list())[0];
      assert.equal(entry?.settlementState, "failed");
      assert.equal(entry?.fulfillmentState, "none");

      // Released: two full $25 payments still fit the $50 day afterwards.
      assert.equal((await postPay(h.guardUrl, makePayment({ id: "ok_1", amount: { amount: 2500, currency: "USD" } }))).status, 200);
      assert.equal((await postPay(h.guardUrl, makePayment({ id: "ok_2", amount: { amount: 2500, currency: "USD" } }))).status, 200);
      const over = await postPay(h.guardUrl, makePayment({ id: "ok_3", amount: { amount: 1, currency: "USD" } }));
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await h.close();
      upstream.closeAllConnections();
      await closeServer(upstream);
    }
  });

  test("HTTP 202 Accepted is settlementState pending (not settled/delivered) and keeps the budget reserved", async () => {
    const upstream = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(202, { "content-type": "application/json" });
        res.end(JSON.stringify({ accepted: true, message: "settlement queued" }));
      });
    });
    const upstreamUrl = await listen(upstream);
    const h = await startHarness({ upstreamUrl });
    try {
      const res = await postPay(h.guardUrl, makePayment({ id: "req_202", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(res.status, 200);
      const entry = (await h.ledger.list())[0];
      assert.equal(entry?.outcome, "allowed");
      assert.equal(entry?.authState, "signed");
      assert.equal(entry?.settlementState, "pending", "202 must not be recorded as settled");
      assert.equal(entry?.fulfillmentState, "none", "202 must not be recorded as delivered");
      assert.equal(entry?.upstreamStatus, 202);

      // Pending settlement counts toward budget: $25 + $25 fills the day; 1 cent is blocked.
      assert.equal((await postPay(h.guardUrl, makePayment({ id: "req_202_b", amount: { amount: 2500, currency: "USD" } }))).status, 200);
      const over = await postPay(h.guardUrl, makePayment({ id: "req_202_c", amount: { amount: 1, currency: "USD" } }));
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await h.close();
      upstream.closeAllConnections();
      await closeServer(upstream);
    }
  });

  test("non-2xx with a receipt is 'paid but failed' (settled + error_after_settlement) and still consumes the window", async () => {
    const upstream = createServer((req, res) => {
      const chunks: Buffer[] = [];
      req.on("data", (c: Buffer) => chunks.push(c));
      req.on("end", () => {
        const payment = JSON.parse(Buffer.concat(chunks).toString("utf8")) as { id?: string };
        if (payment.id === "req_fulfil_err") {
          // Funds settled (receipt present) but fulfillment failed.
          res.writeHead(422, { "content-type": "application/json" });
          res.end(JSON.stringify({ error: "FULFILLMENT_FAILED", receiptId: "rcpt_partial" }));
          return;
        }
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ charged: true, receiptId: `rcpt_${payment.id}` }));
      });
    });
    const upstreamUrl = await listen(upstream);
    const h = await startHarness({ upstreamUrl });
    try {
      const payment = makePayment({
        id: "req_fulfil_err",
        amount: { amount: 2500, currency: "USD" },
        idempotencyKey: "err-1",
      });
      const res = await postPay(h.guardUrl, payment);
      assert.equal(res.status, 502);
      const body = await readJson<PayBody>(res);
      assert.equal(body.error, "UPSTREAM_ERROR");
      assert.equal(body.decision?.outcome, "allowed");

      const entry = (await h.ledger.list())[0];
      assert.ok(entry !== undefined);
      assert.equal(entry.outcome, "allowed");
      assert.equal(entry.upstreamOk, false);
      assert.equal(entry.authState, "signed");
      assert.equal(entry.settlementState, "settled");
      assert.equal(entry.fulfillmentState, "error_after_settlement");
      assert.deepEqual(entry.upstream, { error: "FULFILLMENT_FAILED", receiptId: "rcpt_partial" });

      // Funds moved, so the $25 still counts toward the day window:
      // one more $25 fits exactly; one cent more is blocked.
      assert.equal(
        (await postPay(h.guardUrl, makePayment({ id: "req_next", amount: { amount: 2500, currency: "USD" } }))).status,
        200,
      );
      const over = await postPay(h.guardUrl, makePayment({ id: "req_over", amount: { amount: 1, currency: "USD" } }));
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");

      // ?fulfillmentState=error_after_settlement surfaces the discrepancy.
      const flagged = await fetch(`${h.guardUrl}/audit?fulfillmentState=error_after_settlement`);
      assert.equal(flagged.status, 200);
      const flaggedEntries = await readJson<AuditEntry[]>(flagged);
      assert.equal(flaggedEntries.length, 1);
      assert.equal(flaggedEntries[0]?.requestId, "req_fulfil_err");
      const delivered = await readJson<AuditEntry[]>(
        await fetch(`${h.guardUrl}/audit?fulfillmentState=delivered`),
      );
      assert.equal(delivered.length, 1);
      assert.equal(
        (await fetch(`${h.guardUrl}/audit?fulfillmentState=bogus`)).status,
        400,
      );

      // Replay of the paid-but-failed entry keeps 502 + replay header.
      const replay = await postPay(h.guardUrl, payment);
      assert.equal(replay.status, 502);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      assert.equal((await readJson<PayBody>(replay)).auditId, body.auditId);
    } finally {
      await h.close();
      upstream.closeAllConnections();
      await closeServer(upstream);
    }
  });

  test("a tx hash header on a 500 response also marks error_after_settlement", async () => {
    const upstream = createServer((req, res) => {
      req.resume();
      req.on("end", () => {
        res.writeHead(500, { "content-type": "application/json", "x-payment-tx": "0xdeadbeef" });
        res.end(JSON.stringify({ error: "UPSTREAM_INTERNAL" }));
      });
    });
    const upstreamUrl = await listen(upstream);
    const h = await startHarness({ upstreamUrl });
    try {
      const res = await postPay(h.guardUrl, makePayment({ id: "req_tx", amount: { amount: 1000, currency: "USD" } }));
      assert.equal(res.status, 502);
      const entry = (await h.ledger.list())[0];
      assert.equal(entry?.settlementState, "settled");
      assert.equal(entry?.fulfillmentState, "error_after_settlement");
    } finally {
      await h.close();
      upstream.closeAllConnections();
      await closeServer(upstream);
    }
  });

  test("a network failure (no response) is settlementState unknown and holds the budget fail-closed", async () => {
    const h = await startHarness({ upstreamUrl: "http://127.0.0.1:1" });
    try {
      const first = await postPay(h.guardUrl, makePayment({ id: "req_unknown_1", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(first.status, 502);
      const entry = (await h.ledger.list())[0];
      assert.equal(entry?.authState, "signed");
      assert.equal(entry?.settlementState, "unknown");
      assert.equal(entry?.fulfillmentState, "none");
      assert.equal(entry?.upstreamOk, false);

      // Unknown holds the reservation: $25 + $25 fills the day, one cent more is blocked.
      const second = await postPay(h.guardUrl, makePayment({ id: "req_unknown_2", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(second.status, 502);
      assert.equal((await readJson<PayBody>(second)).decision?.code, "ALLOWED");

      const over = await postPay(h.guardUrl, makePayment({ id: "req_unknown_3", amount: { amount: 1, currency: "USD" } }));
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await h.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Atomic budget reservation (no concurrent overspend)
// ---------------------------------------------------------------------------

describe("atomic budget reservation", () => {
  test("concurrent payments cannot both pass the remaining rolling window (InMemoryLedger)", async () => {
    const h = await startHarness();
    try {
      // Prior settled spend: $25 of the $50 day window -> $25 remaining.
      const seed = await postPay(h.guardUrl, makePayment({ id: "req_seed", amount: { amount: 2500, currency: "USD" } }));
      assert.equal(seed.status, 200);

      // Two concurrent $20 payments (different ids and keys): each fits alone
      // (2500 + 2000 <= 5000) but together they would overspend (6500). The
      // reservation inserted by the first admitBudget must block the second.
      const [resA, resB] = await Promise.all([
        postPay(
          h.guardUrl,
          makePayment({ id: "req_race_a", amount: { amount: 2000, currency: "USD" }, idempotencyKey: "budget-a" }),
        ),
        postPay(
          h.guardUrl,
          makePayment({ id: "req_race_b", amount: { amount: 2000, currency: "USD" }, idempotencyKey: "budget-b" }),
        ),
      ]);

      const statuses = [resA.status, resB.status].sort((x, y) => x - y);
      assert.deepEqual(statuses, [200, 403]);
      const loser = resA.status === 403 ? resA : resB;
      assert.equal((await readJson<PayBody>(loser)).decision?.code, "EXCEEDS_WINDOW_LIMIT");

      // Total settled spend is $45, never $65.
      const allowed = await h.ledger.list({ agentId: "agent_1", outcome: "allowed" });
      const settledTotal = allowed
        .filter((e) => e.settlementState === "settled")
        .reduce((sum, e) => sum + e.amount.amount, 0);
      assert.equal(settledTotal, 4500);
      assert.equal(
        allowed.filter((e) => e.settlementState === "pending").length,
        0,
        "no reservation may be left pending",
      );
    } finally {
      await h.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Idempotency intent fingerprint (same key, different intent -> 409)
// ---------------------------------------------------------------------------

describe("idempotency intent fingerprint", () => {
  test("same key + same intent replays; same key + different amount or destination -> 409 IDEMPOTENCY_CONFLICT", async () => {
    const h = await startHarness();
    try {
      const first = await postPay(h.guardUrl, makePayment({ id: "req_fp_1", idempotencyKey: "fp-key" }));
      assert.equal(first.status, 200);
      const firstBody = await readJson<PayBody>(first);

      // Honest retry: same intent, different request id -> replay 200.
      const retry = await postPay(
        h.guardUrl,
        makePayment({ id: "req_fp_1_retry", idempotencyKey: "fp-key" }),
      );
      assert.equal(retry.status, 200);
      assert.equal(retry.headers.get("x-idempotent-replay"), "true");
      const retryBody = await readJson<PayBody>(retry);
      assert.equal(retryBody.replayed, true);
      assert.equal(retryBody.auditId, firstBody.auditId);

      // Same key, different amount -> 409.
      const amountConflict = await postPay(
        h.guardUrl,
        makePayment({ id: "req_fp_2", idempotencyKey: "fp-key", amount: { amount: 2000, currency: "USD" } }),
      );
      assert.equal(amountConflict.status, 409);
      const amountBody = await readJson<PayBody>(amountConflict);
      assert.equal(amountBody.code, "IDEMPOTENCY_CONFLICT");
      assert.equal(amountBody.safeToResubmitPayment, false);

      // Same key, different destination merchant -> 409.
      const merchantConflict = await postPay(
        h.guardUrl,
        makePayment({
          id: "req_fp_3",
          idempotencyKey: "fp-key",
          merchant: { id: "other-shop", name: "Other Shop" },
        }),
      );
      assert.equal(merchantConflict.status, 409);
      assert.equal((await readJson<PayBody>(merchantConflict)).code, "IDEMPOTENCY_CONFLICT");

      // Same key, different description -> 409 (description is part of the intent).
      const descriptionConflict = await postPay(
        h.guardUrl,
        makePayment({ id: "req_fp_4", idempotencyKey: "fp-key", description: "something else" }),
      );
      assert.equal(descriptionConflict.status, 409);

      // No extra ledger rows; the original entry is untouched.
      const entries = await h.ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.id, firstBody.auditId);
      assert.equal(typeof entries[0]?.intentFingerprint, "string");
    } finally {
      await h.close();
    }
  });

  test("a conflicted key is refused even when the original outcome was blocked", async () => {
    const h = await startHarness();
    try {
      const blocked = await postPay(
        h.guardUrl,
        makePayment({ id: "req_c_blocked", idempotencyKey: "conflict-blocked", amount: { amount: 3000, currency: "USD" } }),
      );
      assert.equal(blocked.status, 403);

      // Same key, different (smaller, otherwise payable) amount -> 409, not a replay of the 403.
      const conflict = await postPay(
        h.guardUrl,
        makePayment({ id: "req_c_blocked2", idempotencyKey: "conflict-blocked", amount: { amount: 100, currency: "USD" } }),
      );
      assert.equal(conflict.status, 409);
      assert.equal((await readJson<PayBody>(conflict)).code, "IDEMPOTENCY_CONFLICT");

      // Same key, same intent -> replays the stored 403.
      const replay = await postPay(
        h.guardUrl,
        makePayment({ id: "req_c_blocked_retry", idempotencyKey: "conflict-blocked", amount: { amount: 3000, currency: "USD" } }),
      );
      assert.equal(replay.status, 403);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
    } finally {
      await h.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Aged unresolved exposures keep reducing available budget
// ---------------------------------------------------------------------------

describe("aged unresolved exposures", () => {
  test("an unknown payment older than the rolling-window cutoff still reduces available budget", async () => {
    const h = await startHarness(); // rules: $25 per-tx, $50 per day
    try {
      const twoMonthsAgo = new Date(Date.now() - 60 * 24 * 60 * 60 * 1000).toISOString();
      const oldAmount = { amount: 2500, currency: "USD" };
      const oldRequest = makePayment({ id: "req_old_unknown", amount: oldAmount, createdAt: twoMonthsAgo });
      const oldEntry: AuditEntry = {
        id: "aged-unknown-entry",
        requestId: oldRequest.id,
        agentId: oldRequest.agentId,
        merchantId: oldRequest.merchant.id,
        amount: oldAmount,
        outcome: "allowed",
        ruleId: null,
        code: "ALLOWED",
        request: oldRequest,
        decision: {
          outcome: "allowed",
          ruleId: null,
          code: "ALLOWED",
          reason: "aged unknown test entry",
          requestId: oldRequest.id,
          evaluatedAt: twoMonthsAgo,
        },
        upstreamOk: false,
        authState: "signed",
        settlementState: "unknown",
        fulfillmentState: "none",
        createdAt: twoMonthsAgo,
      };
      await h.ledger.append(oldEntry);

      // The 60-day-old unknown lies outside the 30-day month window, but it
      // must still count: a new $25 fits exactly alongside it (2500 + 2500 = 5000)...
      const ok = await postPay(
        h.guardUrl,
        makePayment({ id: "req_today_1", amount: { amount: 2500, currency: "USD" } }),
      );
      assert.equal(ok.status, 200);
      // ...and one cent more is blocked (5001 > 5000). If the old unknown had
      // aged out, only 2500 would be used and this would be allowed.
      const over = await postPay(
        h.guardUrl,
        makePayment({ id: "req_today_2", amount: { amount: 1, currency: "USD" } }),
      );
      assert.equal(over.status, 403);
      assert.equal((await readJson<PayBody>(over)).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      await h.close();
    }
  });
});

// ---------------------------------------------------------------------------
// GET /audit authentication (AUDIT_BEARER_TOKEN / authToken)
// ---------------------------------------------------------------------------

describe("GET /audit authentication", () => {
  const TOKEN = "test-audit-token-123";

  test("returns 401 without a valid bearer token when configured, and 200 with a valid one", async () => {
    const h = await startHarness({ authToken: TOKEN });
    try {
      // POST /pay is not gated by the audit token.
      const payRes = await postPay(h.guardUrl, makePayment({ id: "req_auth", idempotencyKey: "auth-key" }));
      assert.equal(payRes.status, 200);

      // Missing Authorization header.
      const missing = await fetch(`${h.guardUrl}/audit`);
      assert.equal(missing.status, 401);
      assert.equal(missing.headers.get("www-authenticate")?.startsWith("Bearer"), true);
      const missingBody = await readJson<PayBody>(missing);
      assert.equal(missingBody.error, "UNAUTHORIZED");
      assert.equal(JSON.stringify(missingBody).includes(TOKEN), false, "401 body must not leak the token");

      // Wrong token: 401 and the presented value is never echoed.
      const wrong = await fetch(`${h.guardUrl}/audit`, {
        headers: { authorization: "Bearer wrong-token" },
      });
      assert.equal(wrong.status, 401);
      const wrongBody = await readJson<PayBody>(wrong);
      assert.equal(wrongBody.error, "UNAUTHORIZED");
      assert.equal(JSON.stringify(wrongBody).includes("wrong-token"), false, "401 must not echo the presented token");

      // Wrong scheme ("Basic") is rejected even with the right value.
      const wrongScheme = await fetch(`${h.guardUrl}/audit`, {
        headers: { authorization: `Basic ${TOKEN}` },
      });
      assert.equal(wrongScheme.status, 401);

      // Correct bearer token: 200 with the audit entries.
      const ok = await fetch(`${h.guardUrl}/audit`, {
        headers: { authorization: `Bearer ${TOKEN}` },
      });
      assert.equal(ok.status, 200);
      const entries = await readJson<AuditEntry[]>(ok);
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.requestId, "req_auth");

      // Scheme is case-insensitive (RFC 7235) and query filters still apply.
      const lower = await fetch(`${h.guardUrl}/audit?agentId=agent_1&limit=1`, {
        headers: { authorization: `bearer ${TOKEN}` },
      });
      assert.equal(lower.status, 200);
      assert.equal((await readJson<AuditEntry[]>(lower)).length, 1);
    } finally {
      await h.close();
    }
  });

  test("/health and /pay stay unauthenticated, and auth runs before query validation", async () => {
    const h = await startHarness({ authToken: TOKEN });
    try {
      const health = await fetch(`${h.guardUrl}/health`);
      assert.equal(health.status, 200);
      assert.deepEqual(await readJson<{ ok: boolean }>(health), { ok: true });

      const pay = await postPay(h.guardUrl, makePayment({ id: "req_open_pay" }));
      assert.equal(pay.status, 200);

      // Unauthenticated requests get 401 even with a malformed query
      // (which would otherwise be 400), so nothing leaks to anonymous callers.
      const badQuery = await fetch(`${h.guardUrl}/audit?outcome=bogus`);
      assert.equal(badQuery.status, 401);
    } finally {
      await h.close();
    }
  });

  test("without authToken configured, GET /audit stays open (local dev)", async () => {
    const h = await startHarness();
    try {
      const res = await fetch(`${h.guardUrl}/audit`);
      assert.equal(res.status, 200);
    } finally {
      await h.close();
    }
  });

  test("an empty authToken is treated as unset", async () => {
    const h = await startHarness({ authToken: "" });
    try {
      const res = await fetch(`${h.guardUrl}/audit`);
      assert.equal(res.status, 200);
    } finally {
      await h.close();
    }
  });
});

// ---------------------------------------------------------------------------
// POST /pay authentication (PAY_BEARER_TOKEN / payAuthToken)
// ---------------------------------------------------------------------------

describe("POST /pay authentication", () => {
  const TOKEN = "test-pay-token-456";

  test("returns 401 without a valid bearer token when configured, and 200 with a valid one", async () => {
    const h = await startHarness({ payAuthToken: TOKEN });
    try {
      const payment = makePayment({ id: "req_pay_auth", idempotencyKey: "pay-auth-1" });

      // Missing Authorization header -> 401, nothing audited, nothing charged.
      const missing = await postPay(h.guardUrl, payment);
      assert.equal(missing.status, 401);
      assert.equal(missing.headers.get("www-authenticate")?.startsWith("Bearer"), true);
      const missingBody = await readJson<PayBody>(missing);
      assert.equal(missingBody.error, "UNAUTHORIZED");
      assert.equal(JSON.stringify(missingBody).includes(TOKEN), false, "401 body must not leak the token");
      assert.equal((await h.ledger.list()).length, 0);

      // Wrong token: 401 and the presented value is never echoed.
      const wrong = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer nope" },
        body: JSON.stringify(payment),
      });
      assert.equal(wrong.status, 401);
      const wrongBody = await readJson<PayBody>(wrong);
      assert.equal(wrongBody.error, "UNAUTHORIZED");
      assert.equal(JSON.stringify(wrongBody).includes("nope"), false, "401 must not echo the presented token");

      // Wrong scheme is rejected even with the right value.
      const wrongScheme = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Basic ${TOKEN}` },
        body: JSON.stringify(payment),
      });
      assert.equal(wrongScheme.status, 401);

      // Auth runs before body parsing: malformed JSON without a token is 401, not 400.
      const badBody = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: "{not json",
      });
      assert.equal(badBody.status, 401);

      // Still nothing recorded after all rejected attempts.
      assert.equal((await h.ledger.list()).length, 0);

      // Correct bearer token: 200 and the payment is processed & audited.
      const ok = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `Bearer ${TOKEN}` },
        body: JSON.stringify(payment),
      });
      assert.equal(ok.status, 200);
      const okBody = await readJson<PayBody>(ok);
      assert.equal(okBody.decision?.outcome, "allowed");
      assert.equal(typeof okBody.auditId, "string");
      assert.equal((await h.ledger.list()).length, 1);

      // Scheme is case-insensitive (RFC 7235); authorized blocked payments still get 403.
      const blocked = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: `bearer ${TOKEN}` },
        body: JSON.stringify(
          makePayment({ id: "req_pay_auth_big", amount: { amount: 3000, currency: "USD" } }),
        ),
      });
      assert.equal(blocked.status, 403);
      assert.equal((await readJson<PayBody>(blocked)).decision?.code, "EXCEEDS_TRANSACTION_LIMIT");
    } finally {
      await h.close();
    }
  });

  test("/health and /audit stay open when only payAuthToken is configured", async () => {
    const h = await startHarness({ payAuthToken: TOKEN });
    try {
      const health = await fetch(`${h.guardUrl}/health`);
      assert.equal(health.status, 200);
      assert.deepEqual(await readJson<{ ok: boolean }>(health), { ok: true });

      // Independent of the audit token: setting payAuthToken does not lock /audit.
      const audit = await fetch(`${h.guardUrl}/audit`);
      assert.equal(audit.status, 200);
    } finally {
      await h.close();
    }
  });

  test("pay and audit tokens are independent when both are configured", async () => {
    const h = await startHarness({ payAuthToken: "pay-token", authToken: "audit-token" });
    try {
      const payment = makePayment({ id: "req_both" });

      // The audit token is not accepted on /pay.
      const auditOnPay = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer audit-token" },
        body: JSON.stringify(payment),
      });
      assert.equal(auditOnPay.status, 401);

      // The pay token is not accepted on /audit.
      const payOnAudit = await fetch(`${h.guardUrl}/audit`, {
        headers: { authorization: "Bearer pay-token" },
      });
      assert.equal(payOnAudit.status, 401);

      // Each token works on its own route.
      const pay = await fetch(`${h.guardUrl}/pay`, {
        method: "POST",
        headers: { "content-type": "application/json", authorization: "Bearer pay-token" },
        body: JSON.stringify(payment),
      });
      assert.equal(pay.status, 200);
      const audit = await fetch(`${h.guardUrl}/audit`, {
        headers: { authorization: "Bearer audit-token" },
      });
      assert.equal(audit.status, 200);
      assert.equal((await readJson<AuditEntry[]>(audit)).length, 1);
    } finally {
      await h.close();
    }
  });

  test("without payAuthToken (or with an empty one), POST /pay stays open", async () => {
    for (const opts of [{}, { payAuthToken: "" }]) {
      const h = await startHarness(opts);
      try {
        const res = await postPay(h.guardUrl, makePayment({ id: "req_open" }));
        assert.equal(res.status, 200);
      } finally {
        await h.close();
      }
    }
  });
});

// ---------------------------------------------------------------------------
// GET /health and routing
// ---------------------------------------------------------------------------

describe("GET /health", () => {
  test("returns { ok: true }", async () => {
    const h = await startHarness();
    try {
      const res = await fetch(`${h.guardUrl}/health`);
      assert.equal(res.status, 200);
      assert.deepEqual(await readJson<{ ok: boolean }>(res), { ok: true });
    } finally {
      await h.close();
    }
  });

  test("unknown routes return 404", async () => {
    const h = await startHarness();
    try {
      const res = await fetch(`${h.guardUrl}/nope`);
      assert.equal(res.status, 404);
      assert.equal((await readJson<PayBody>(res)).error, "NOT_FOUND");
    } finally {
      await h.close();
    }
  });
});
