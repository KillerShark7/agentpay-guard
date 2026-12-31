import { describe, test } from "node:test";
import assert from "node:assert/strict";

import {
  countsTowardWindow,
  InMemoryLedger,
  ReconciliationConflictError,
  summarizeWindowSpend,
} from "./ledger.js";
import type { AuditEntry, PaymentRequest, PolicyDecision } from "./types.js";

function makeEntry(id: string, createdAt: string): AuditEntry {
  const request: PaymentRequest = {
    id: `req_${id}`,
    agentId: "agent_1",
    merchant: { id: "acme", name: "Acme" },
    amount: { amount: 1000, currency: "USD" },
    createdAt,
  };
  const decision: PolicyDecision = {
    outcome: "allowed",
    ruleId: null,
    code: "ALLOWED",
    reason: "test fixture",
    requestId: request.id,
    evaluatedAt: createdAt,
  };
  return {
    id,
    requestId: request.id,
    agentId: "agent_1",
    merchantId: "acme",
    amount: request.amount,
    outcome: "allowed",
    ruleId: null,
    code: "ALLOWED",
    request,
    decision,
    createdAt,
  };
}

describe("InMemoryLedger.list time bounds", () => {
  /**
   * Seeded chronologically with mixed ISO offsets representing UTC instants:
   *   c = 2026-01-01T11:30:00.000+02:00 = 09:30Z
   *   a = 2026-01-01T10:00:00.000Z      = 10:00Z
   *   b = 2026-01-01T12:00:00.000+02:00 = 10:00Z (same instant as a, different offset)
   *   d = 2026-01-01T10:30:00.000Z      = 10:30Z
   * list() returns newest-inserted first: [d, b, a, c].
   */
  async function seed(): Promise<InMemoryLedger> {
    const ledger = new InMemoryLedger();
    await ledger.append(makeEntry("c", "2026-01-01T11:30:00.000+02:00"));
    await ledger.append(makeEntry("a", "2026-01-01T10:00:00.000Z"));
    await ledger.append(makeEntry("b", "2026-01-01T12:00:00.000+02:00"));
    await ledger.append(makeEntry("d", "2026-01-01T10:30:00.000Z"));
    return ledger;
  }

  test("from is inclusive and compares instants, not strings", async () => {
    const ledger = await seed();
    // 12:00+02:00 == 10:00Z -> includes a and b (same instant, different offset string) and d.
    const entries = await ledger.list({ from: "2026-01-01T12:00:00.000+02:00" });
    assert.deepEqual(
      entries.map((e) => e.id),
      ["d", "b", "a"],
    );
  });

  test("to is exclusive and compares instants, not strings", async () => {
    const ledger = await seed();
    // 11:00+01:00 == 10:00Z -> strictly earlier than 10:00Z is only c (09:30Z).
    const entries = await ledger.list({ to: "2026-01-01T11:00:00.000+01:00" });
    assert.deepEqual(
      entries.map((e) => e.id),
      ["c"],
    );
  });

  test("from/to together bound [from, to) as UTC instants", async () => {
    const ledger = await seed();
    const entries = await ledger.list({
      from: "2026-01-01T12:00:00.000+02:00", // 10:00Z inclusive
      to: "2026-01-01T06:30:00.000-04:00", // 10:30Z exclusive
    });
    assert.deepEqual(
      entries.map((e) => e.id),
      ["b", "a"],
    );
  });

  test("a UTC toISOString bound behaves identically to the equivalent offset string", async () => {
    const ledger = await seed();
    const viaZulu = await ledger.list({ from: "2026-01-01T10:00:00.000Z" });
    const viaOffset = await ledger.list({ from: "2026-01-01T12:00:00.000+02:00" });
    assert.deepEqual(
      viaZulu.map((e) => e.id),
      viaOffset.map((e) => e.id),
    );
  });

  test("an unparseable bound matches nothing (fail closed)", async () => {
    const ledger = await seed();
    assert.deepEqual(await ledger.list({ from: "not-a-date" }), []);
    assert.deepEqual(await ledger.list({ to: "not-a-date" }), []);
  });
});

describe("countsTowardWindow / summarizeWindowSpend", () => {
  const NOW = "2026-06-01T12:00:00.000Z";
  const minutesAgo = (minutes: number): string =>
    new Date(Date.parse(NOW) - minutes * 60_000).toISOString();
  const stateful = (id: string, createdAt: string, patch: Partial<AuditEntry>): AuditEntry => ({
    ...makeEntry(id, createdAt),
    ...patch,
  });

  test("settled, unknown, and pending count; failed, none, and blocked do not", () => {
    const cases: Array<[Partial<AuditEntry>, boolean]> = [
      [{ settlementState: "settled" }, true],
      [{ settlementState: "unknown" }, true],
      [{ settlementState: "pending" }, true],
      [{ settlementState: "failed" }, false],
      [{ settlementState: "none" }, false],
      [{ outcome: "blocked", settlementState: "none" }, false],
      [{ outcome: "blocked", settlementState: "settled" }, false], // blocked never counts
      [{ authState: "pending", settlementState: "none" }, true], // pre-signing reservation
      [{}, true], // legacy entry without lifecycle fields: counted
      [{ upstreamOk: false }, false], // legacy failure: not counted
      [{ upstreamOk: true }, true],
    ];
    for (const [patch, expected] of cases) {
      assert.equal(
        countsTowardWindow(stateful("e", NOW, patch)),
        expected,
        JSON.stringify(patch),
      );
    }
  });

  test("sums only budget-consuming entries in the right agent, currency, and window", () => {
    const entries: AuditEntry[] = [
      stateful("settled", minutesAgo(30), { settlementState: "settled", amount: { amount: 1000, currency: "USD" } }),
      stateful("pending", minutesAgo(20), { settlementState: "pending", amount: { amount: 400, currency: "USD" } }),
      stateful("unknown", minutesAgo(10), { settlementState: "unknown", amount: { amount: 200, currency: "USD" } }),
      stateful("failed", minutesAgo(5), { settlementState: "failed", amount: { amount: 9999, currency: "USD" } }),
      stateful("eur", minutesAgo(5), { settlementState: "settled", amount: { amount: 777, currency: "EUR" } }),
      stateful("other-agent", minutesAgo(5), {
        agentId: "agent_2",
        settlementState: "settled",
        amount: { amount: 555, currency: "USD" },
      }),
      // 26 hours ago: outside day/hour, inside week/month.
      stateful("older", minutesAgo(26 * 60), { settlementState: "settled", amount: { amount: 300, currency: "USD" } }),
      // Slightly "future-dated" relative to NOW (e.g. a concurrent request's
      // reservation created milliseconds later): must still count (fail-closed).
      stateful("future", new Date(Date.parse(NOW) + 60_000).toISOString(), {
        settlementState: "settled",
        amount: { amount: 888, currency: "USD" },
      }),
    ];
    const totals = summarizeWindowSpend(entries, "agent_1", "USD", NOW);
    assert.equal(totals.hour?.amount, 2488); // 1000 + 400 + 200 + 888 (future-dated counts)
    assert.equal(totals.day?.amount, 2488); // 26h-old entry excluded from day
    assert.equal(totals.week?.amount, 2788); // + 300
    assert.equal(totals.month?.amount, 2788);
    assert.equal(totals.hour?.currency, "USD");
  });

  test("windows with no budget-consuming entries are omitted", () => {
    const entries = [stateful("failed", minutesAgo(1), { settlementState: "failed" })];
    assert.deepEqual(summarizeWindowSpend(entries, "agent_1", "USD", NOW), {});
  });

  test("unresolved exposures never age out of rolling windows; confirmed spend does", () => {
    const sixtyDaysAgo = new Date(Date.parse(NOW) - 60 * 24 * 60 * 60 * 1000).toISOString();
    const fortyFiveDaysAgo = new Date(Date.parse(NOW) - 45 * 24 * 60 * 60 * 1000).toISOString();
    const entries: AuditEntry[] = [
      // 60 days ago, unresolved (unknown): counts in EVERY window despite its age.
      stateful("old-unknown", sixtyDaysAgo, {
        settlementState: "unknown",
        amount: { amount: 2500, currency: "USD" },
      }),
      // 60 days ago, settled: ages out of every rolling window.
      stateful("old-settled", sixtyDaysAgo, {
        settlementState: "settled",
        amount: { amount: 999, currency: "USD" },
      }),
      // 45 days ago, pre-signing reservation (auth pending): never ages out either.
      stateful("old-pending-auth", fortyFiveDaysAgo, {
        authState: "pending",
        settlementState: "none",
        amount: { amount: 100, currency: "USD" },
      }),
      // Recent settled spend: counts normally inside the hour window.
      stateful("recent-settled", minutesAgo(5), {
        settlementState: "settled",
        amount: { amount: 50, currency: "USD" },
      }),
    ];
    const totals = summarizeWindowSpend(entries, "agent_1", "USD", NOW);
    // 2500 (old unknown) + 100 (old pending-auth) + 50 (recent settled) = 2650.
    // The 999 old settled entry aged out of every window.
    assert.equal(totals.hour?.amount, 2650);
    assert.equal(totals.day?.amount, 2650);
    assert.equal(totals.week?.amount, 2650);
    assert.equal(totals.month?.amount, 2650);
  });
});

describe("InMemoryLedger.finalizeEntry lifecycle guard", () => {
  test("a stale failed finalization cannot downgrade a settled row", async () => {
    const ledger = new InMemoryLedger();
    const reservation: AuditEntry = {
      ...makeEntry("r1", "2026-06-01T12:00:00.000Z"),
      authState: "pending",
      settlementState: "none",
      fulfillmentState: "none",
    };
    await ledger.append(reservation);

    const settled = await ledger.finalizeEntry("r1", {
      upstream: { charged: true, receiptId: "rcpt_ok" },
      upstreamOk: true,
      authState: "signed",
      settlementState: "settled",
      fulfillmentState: "delivered",
      paymentReceipt: "rcpt_ok",
      upstreamStatus: 200,
    });
    assert.equal(settled.settlementState, "settled");
    assert.equal(settled.paymentReceipt, "rcpt_ok");

    const stale = await ledger.finalizeEntry("r1", {
      upstream: { error: "late failure" },
      upstreamOk: false,
      authState: "signed",
      settlementState: "failed",
      fulfillmentState: "none",
      upstreamStatus: 500,
    });
    assert.equal(stale.settlementState, "settled");
    assert.equal(stale.fulfillmentState, "delivered");
    assert.deepEqual(stale.upstream, { charged: true, receiptId: "rcpt_ok" });
    assert.equal(stale.upstreamStatus, 200);
    assert.deepEqual(await ledger.findById("r1"), stale);
  });
});

describe("reconcileEntry (InMemoryLedger)", () => {
  const T = "2026-06-01T12:00:00.000Z";

  function reservation(id: string, key: string, patch: Partial<AuditEntry> = {}): AuditEntry {
    const base = makeEntry(id, T);
    return {
      ...base,
      request: { ...base.request, idempotencyKey: key },
      authState: "pending",
      settlementState: "none",
      fulfillmentState: "none",
      ...patch,
    };
  }

  test("resolving an unknown row as settled keeps the budget consumed and stamps evidence + metadata", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append({
      ...reservation("u1", "key-u1"),
      authState: "signed",
      settlementState: "unknown",
      upstreamOk: false,
    });

    // Settled requires receipt or tx-hash evidence.
    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "key-u1", resolution: "settled", reason: "checked" }),
      /requires paymentReceipt or paymentTxHash/,
    );

    const reconciled = await ledger.reconcileEntry({
      idempotencyKey: "key-u1",
      resolution: "settled",
      paymentTxHash: "0xdeadbeef",
      reason: "verified on chain",
      operator: "ops@example.com",
    });
    assert.equal(reconciled.authState, "signed");
    assert.equal(reconciled.settlementState, "settled");
    assert.equal(reconciled.fulfillmentState, "none");
    assert.equal(reconciled.paymentTxHash, "0xdeadbeef");
    assert.equal(reconciled.reconciledBy, "ops@example.com");
    assert.equal(reconciled.reconciliationReason, "verified on chain");
    assert.equal(typeof reconciled.reconciledAt, "string");

    // Budget stays consumed: the settled $10 counts inside the day window.
    const totals = summarizeWindowSpend(await ledger.list(), "agent_1", "USD", T);
    assert.equal(totals.day?.amount, 1000);
    assert.equal((await ledger.list({ unresolved: true })).length, 0);
  });

  test("settled reconciliation preserves an existing error_after_settlement fulfillment state", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append({
      ...reservation("e1", "key-e1"),
      authState: "signed",
      settlementState: "unknown",
      fulfillmentState: "error_after_settlement",
    });
    const reconciled = await ledger.reconcileEntry({
      idempotencyKey: "key-e1",
      resolution: "settled",
      paymentReceipt: "rcpt_late",
      reason: "receipt arrived late",
    });
    assert.equal(reconciled.settlementState, "settled");
    assert.equal(reconciled.fulfillmentState, "error_after_settlement");
    assert.equal(reconciled.paymentReceipt, "rcpt_late");
    assert.equal(reconciled.reconciledBy, "unknown");
  });

  test("resolving as failed requires a reason and releases the held budget", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(reservation("p1", "key-p1")); // pre-signing reservation (auth pending)
    assert.equal((await ledger.list({ unresolved: true })).length, 1);

    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "key-p1", resolution: "failed", reason: "   " }),
      /requires an explicit reason/,
    );

    const released = await ledger.reconcileEntry({
      idempotencyKey: "key-p1",
      resolution: "failed",
      reason: "facilitator confirmed no settlement",
    });
    assert.equal(released.authState, "signed");
    assert.equal(released.settlementState, "failed");
    assert.equal(released.fulfillmentState, "none");
    assert.equal(released.reconciliationReason, "facilitator confirmed no settlement");
    assert.deepEqual(summarizeWindowSpend(await ledger.list(), "agent_1", "USD", T), {});
    assert.equal((await ledger.list({ unresolved: true })).length, 0);
  });

  test("terminal rows refuse transitions with ReconciliationConflictError", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append({
      ...reservation("s1", "key-s1"),
      authState: "signed",
      settlementState: "settled",
      upstreamOk: true,
    });
    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "key-s1", resolution: "failed", reason: "nope" }),
      (err: unknown) =>
        err instanceof ReconciliationConflictError && err.code === "RECONCILIATION_CONFLICT",
    );
    assert.equal((await ledger.findById("s1"))?.settlementState, "settled");

    await ledger.append(reservation("f1", "key-f1"));
    await ledger.reconcileEntry({ idempotencyKey: "key-f1", resolution: "failed", reason: "no settlement" });
    await assert.rejects(
      ledger.reconcileEntry({
        idempotencyKey: "key-f1",
        resolution: "settled",
        paymentTxHash: "0xabc",
        reason: "late",
      }),
      ReconciliationConflictError,
    );
    assert.equal((await ledger.findById("f1"))?.settlementState, "failed");
  });

  test("unknown keys are rejected and keys shared across agents disambiguate via agentId", async () => {
    const ledger = new InMemoryLedger();
    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "missing", resolution: "failed", reason: "x" }),
      /No audit entry found/,
    );

    await ledger.append(reservation("a1", "shared-key"));
    const otherAgent = reservation("a2", "shared-key");
    await ledger.append({
      ...otherAgent,
      agentId: "agent_2",
      request: { ...otherAgent.request, agentId: "agent_2" },
    });

    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "shared-key", resolution: "failed", reason: "x" }),
      /Multiple unresolved entries/,
    );
    const resolved = await ledger.reconcileEntry({
      idempotencyKey: "shared-key",
      agentId: "agent_2",
      resolution: "failed",
      reason: "no settlement for agent_2",
    });
    assert.equal(resolved.agentId, "agent_2");
    assert.equal((await ledger.list({ unresolved: true })).length, 1);
  });
});
