import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { countsTowardWindow, InMemoryLedger, summarizeWindowSpend } from "./ledger.js";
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
