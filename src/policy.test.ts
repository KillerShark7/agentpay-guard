import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { evaluatePolicy, type PolicyContext } from "./policy.js";
import { createAuditEntry, InMemoryLedger } from "./ledger.js";
import type { PaymentRequest, PolicyRule } from "./types.js";

const NOW = "2026-01-01T00:00:00.000Z";
const CTX: PolicyContext = { now: NOW };

function makeRequest(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    id: "req_1",
    agentId: "agent_1",
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: 1000, currency: "USD" },
    createdAt: NOW,
    ...overrides,
  };
}

const allowAcme: PolicyRule = {
  id: "allow-acme",
  type: "merchant",
  mode: "allowlist",
  merchantIds: ["acme"],
};

const txLimit = (amount: number, currency = "USD"): PolicyRule => ({
  id: "tx-limit",
  type: "spending_limit",
  maxPerTransaction: { amount, currency },
});

const dayLimit = (amount: number, currency = "USD"): PolicyRule => ({
  id: "day-limit",
  type: "spending_limit",
  maxPerWindow: { limit: { amount, currency }, window: "day" },
});

// ---------------------------------------------------------------------------
// NO_ACTIVE_RULES
// ---------------------------------------------------------------------------

describe("NO_ACTIVE_RULES", () => {
  test("empty rule list fails closed", () => {
    const decision = evaluatePolicy(makeRequest(), [], CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "NO_ACTIVE_RULES");
    assert.equal(decision.ruleId, null);
    assert.equal(decision.requestId, "req_1");
    assert.equal(decision.evaluatedAt, NOW);
  });

  test("all rules disabled fails closed", () => {
    const rules: PolicyRule[] = [
      { ...allowAcme, enabled: false },
      { ...txLimit(100_000), enabled: false },
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "NO_ACTIVE_RULES");
    assert.equal(decision.ruleId, null);
  });

  test("disabled rules are ignored when at least one rule is enabled", () => {
    const rules: PolicyRule[] = [
      { id: "disabled-block", type: "merchant", mode: "blocklist", merchantIds: ["acme"], enabled: false },
      allowAcme,
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "allowed");
    assert.equal(decision.code, "ALLOWED");
  });

  test("evaluatedAt defaults to an ISO timestamp when no context.now is given", () => {
    const before = Date.now();
    const decision = evaluatePolicy(makeRequest(), [allowAcme]);
    const after = Date.now();
    const ts = Date.parse(decision.evaluatedAt);
    assert.ok(ts >= before && ts <= after, `evaluatedAt ${decision.evaluatedAt} outside [${before}, ${after}]`);
  });
});

// ---------------------------------------------------------------------------
// INVALID_AMOUNT
// ---------------------------------------------------------------------------

describe("INVALID_AMOUNT", () => {
  const rules: PolicyRule[] = [txLimit(100_000)];

  for (const bad of [
    0,
    -100,
    -1,
    12.5,
    0.01,
    Number.NaN,
    Number.POSITIVE_INFINITY,
    Number.NEGATIVE_INFINITY,
  ]) {
    test(`amount ${bad} is rejected`, () => {
      const req = makeRequest({ amount: { amount: bad, currency: "USD" } });
      const decision = evaluatePolicy(req, rules, CTX);
      assert.equal(decision.outcome, "blocked");
      assert.equal(decision.code, "INVALID_AMOUNT");
      assert.equal(decision.ruleId, null);
    });
  }

  test("Infinity is INVALID_AMOUNT even when merchant rules would allow it", () => {
    const req = makeRequest({ amount: { amount: Number.POSITIVE_INFINITY, currency: "USD" } });
    const decision = evaluatePolicy(req, [allowAcme], CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "INVALID_AMOUNT");
  });

  test("INVALID_AMOUNT beats a blocking merchant rule", () => {
    const rules: PolicyRule[] = [
      { id: "block-acme", type: "merchant", mode: "blocklist", merchantIds: ["acme"] },
    ];
    const req = makeRequest({ amount: { amount: 0, currency: "USD" } });
    const decision = evaluatePolicy(req, rules, CTX);
    assert.equal(decision.code, "INVALID_AMOUNT");
  });

  test("NO_ACTIVE_RULES still wins over INVALID_AMOUNT", () => {
    const req = makeRequest({ amount: { amount: -5, currency: "USD" } });
    const decision = evaluatePolicy(req, [], CTX);
    assert.equal(decision.code, "NO_ACTIVE_RULES");
  });
});

// ---------------------------------------------------------------------------
// Merchant rules
// ---------------------------------------------------------------------------

describe("merchant rules", () => {
  test("blocklist beats allowlist when merchant matches both", () => {
    const rules: PolicyRule[] = [
      { id: "allow-acme", type: "merchant", mode: "allowlist", merchantIds: ["acme"] },
      { id: "block-acme", type: "merchant", mode: "blocklist", merchantIds: ["acme"] },
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "MERCHANT_BLOCKED");
    assert.equal(decision.ruleId, "block-acme");
  });

  test("blocklist matches by category as well as id", () => {
    const rules: PolicyRule[] = [
      { id: "block-cloud", type: "merchant", mode: "blocklist", categories: ["cloud"] },
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "MERCHANT_BLOCKED");
    assert.equal(decision.ruleId, "block-cloud");
  });

  test("allowlist denies merchant that matches none of the allowlists", () => {
    const rules: PolicyRule[] = [
      { id: "allow-trusted", type: "merchant", mode: "allowlist", merchantIds: ["trusted"], categories: ["office"] },
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "MERCHANT_NOT_ALLOWED");
  });

  test("allowlist admits merchant matching by category", () => {
    const rules: PolicyRule[] = [
      { id: "allow-cloud", type: "merchant", mode: "allowlist", categories: ["cloud"] },
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "allowed");
    assert.equal(decision.code, "ALLOWED");
    assert.equal(decision.ruleId, null);
  });

  test("multiple allowlists pass if any one matches", () => {
    const rules: PolicyRule[] = [
      { id: "allow-trusted", type: "merchant", mode: "allowlist", merchantIds: ["trusted"] },
      { id: "allow-acme", type: "merchant", mode: "allowlist", merchantIds: ["acme"] },
    ];
    const decision = evaluatePolicy(makeRequest(), rules, CTX);
    assert.equal(decision.outcome, "allowed");
  });
});

// ---------------------------------------------------------------------------
// Per-transaction limit
// ---------------------------------------------------------------------------

describe("maxPerTransaction", () => {
  test("passes at exactly the limit", () => {
    const decision = evaluatePolicy(makeRequest({ amount: { amount: 1000, currency: "USD" } }), [txLimit(1000)], CTX);
    assert.equal(decision.outcome, "allowed");
    assert.equal(decision.code, "ALLOWED");
    assert.equal(decision.ruleId, null);
  });

  test("passes below the limit", () => {
    const decision = evaluatePolicy(makeRequest({ amount: { amount: 999, currency: "USD" } }), [txLimit(1000)], CTX);
    assert.equal(decision.outcome, "allowed");
  });

  test("fails one minor unit above the limit", () => {
    const decision = evaluatePolicy(makeRequest({ amount: { amount: 1001, currency: "USD" } }), [txLimit(1000)], CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "EXCEEDS_TRANSACTION_LIMIT");
    assert.equal(decision.ruleId, "tx-limit");
  });

  test("currency mismatch on transaction limit is blocked", () => {
    const req = makeRequest({ amount: { amount: 100, currency: "EUR" } });
    const decision = evaluatePolicy(req, [txLimit(1000, "USD")], CTX);
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "CURRENCY_MISMATCH");
    assert.equal(decision.ruleId, "tx-limit");
  });
});

// ---------------------------------------------------------------------------
// Rolling window limit
// ---------------------------------------------------------------------------

describe("maxPerWindow", () => {
  test("passes when projected spend equals the limit", () => {
    const ctx: PolicyContext = { now: NOW, spentInWindow: { day: { amount: 4000, currency: "USD" } } };
    const decision = evaluatePolicy(
      makeRequest({ amount: { amount: 1000, currency: "USD" } }),
      [dayLimit(5000)],
      ctx,
    );
    assert.equal(decision.outcome, "allowed");
    assert.equal(decision.code, "ALLOWED");
    assert.equal(decision.ruleId, null);
  });

  test("fails when projected spend exceeds the limit", () => {
    const ctx: PolicyContext = { now: NOW, spentInWindow: { day: { amount: 4001, currency: "USD" } } };
    const decision = evaluatePolicy(
      makeRequest({ amount: { amount: 1000, currency: "USD" } }),
      [dayLimit(5000)],
      ctx,
    );
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "EXCEEDS_WINDOW_LIMIT");
    assert.equal(decision.ruleId, "day-limit");
  });

  test("treats a missing window as zero spend", () => {
    const decision = evaluatePolicy(
      makeRequest({ amount: { amount: 1000, currency: "USD" } }),
      [dayLimit(1000)],
      { now: NOW, spentInWindow: { hour: { amount: 999_999, currency: "USD" } } },
    );
    assert.equal(decision.outcome, "allowed");
  });

  test("currency mismatch on window limit is blocked", () => {
    const decision = evaluatePolicy(
      makeRequest({ amount: { amount: 100, currency: "EUR" } }),
      [dayLimit(5000, "USD")],
      CTX,
    );
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "CURRENCY_MISMATCH");
    assert.equal(decision.ruleId, "day-limit");
  });

  test("currency mismatch on recorded spend is blocked", () => {
    const ctx: PolicyContext = { now: NOW, spentInWindow: { day: { amount: 100, currency: "EUR" } } };
    const decision = evaluatePolicy(
      makeRequest({ amount: { amount: 100, currency: "USD" } }),
      [dayLimit(5000, "USD")],
      ctx,
    );
    assert.equal(decision.outcome, "blocked");
    assert.equal(decision.code, "CURRENCY_MISMATCH");
    assert.equal(decision.ruleId, "day-limit");
  });
});

// ---------------------------------------------------------------------------
// Precedence across rule families
// ---------------------------------------------------------------------------

describe("precedence", () => {
  test("merchant checks run before spending checks", () => {
    const rules: PolicyRule[] = [
      txLimit(100), // would be exceeded
      { id: "block-acme", type: "merchant", mode: "blocklist", merchantIds: ["acme"] },
    ];
    const decision = evaluatePolicy(makeRequest({ amount: { amount: 1000, currency: "USD" } }), rules, CTX);
    assert.equal(decision.code, "MERCHANT_BLOCKED");
    assert.equal(decision.ruleId, "block-acme");
  });
});

// ---------------------------------------------------------------------------
// Ledger idempotency
// ---------------------------------------------------------------------------

describe("InMemoryLedger.findByIdempotencyKey", () => {
  async function seed(ledger: InMemoryLedger, id: string, agentId: string, key?: string) {
    const req = makeRequest({ id, agentId, ...(key !== undefined ? { idempotencyKey: key } : {}) });
    const decision = evaluatePolicy(req, [allowAcme], CTX);
    const entry = createAuditEntry(req, decision);
    await ledger.append(entry);
    return entry;
  }

  test("returns the entry for a matching agentId + key", async () => {
    const ledger = new InMemoryLedger();
    const entry = await seed(ledger, "req_a", "agent_1", "key-1");
    assert.equal(await ledger.findByIdempotencyKey("agent_1", "key-1"), entry);
  });

  test("misses when key is unknown or entry has no key", async () => {
    const ledger = new InMemoryLedger();
    await seed(ledger, "req_a", "agent_1", "key-1");
    await seed(ledger, "req_b", "agent_1");
    assert.equal(await ledger.findByIdempotencyKey("agent_1", "other-key"), null);
    assert.equal(await ledger.findByIdempotencyKey("agent_1", ""), null);
  });

  test("is scoped by agentId", async () => {
    const ledger = new InMemoryLedger();
    await seed(ledger, "req_a", "agent_1", "shared-key");
    assert.equal(await ledger.findByIdempotencyKey("agent_2", "shared-key"), null);
  });

  test("returns the most recent match when a key repeats", async () => {
    const ledger = new InMemoryLedger();
    const first = await seed(ledger, "req_a", "agent_1", "key-1");
    const second = await seed(ledger, "req_b", "agent_1", "key-1");
    assert.notEqual(first.id, second.id);
    assert.equal(await ledger.findByIdempotencyKey("agent_1", "key-1"), second);
  });

  test("returns null on an empty ledger", async () => {
    assert.equal(await new InMemoryLedger().findByIdempotencyKey("agent_1", "key-1"), null);
  });
});
