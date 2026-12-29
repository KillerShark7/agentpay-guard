import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { InMemoryLedger } from "./ledger.js";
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
