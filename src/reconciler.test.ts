import { describe, test } from "node:test";
import assert from "node:assert/strict";

import {
  InMemoryLedger,
  ReconciliationConflictError,
  summarizeWindowSpend,
} from "./ledger.js";
import {
  ReconciliationWorker,
  type StatusCheckResult,
  type StatusChecker,
} from "./reconciler.js";
import type { AuditEntry, SettlementState } from "./types.js";

const AGENT = "agent_1";

function agedEntry(opts: {
  id: string;
  key?: string;
  ageMs: number;
  settlementState: SettlementState;
  authState?: "pending" | "signed";
  amount?: number;
}): AuditEntry {
  const createdAt = new Date(Date.now() - opts.ageMs).toISOString();
  const amount = { amount: opts.amount ?? 1000, currency: "USD" };
  const requestId = `req_${opts.id}`;
  return {
    id: opts.id,
    requestId,
    agentId: AGENT,
    merchantId: "acme",
    amount,
    outcome: "allowed",
    ruleId: null,
    code: "ALLOWED",
    request: {
      id: requestId,
      agentId: AGENT,
      merchant: { id: "acme", name: "Acme" },
      amount,
      createdAt,
      ...(opts.key !== undefined ? { idempotencyKey: opts.key } : {}),
    },
    decision: {
      outcome: "allowed",
      ruleId: null,
      code: "ALLOWED",
      reason: "test fixture",
      requestId,
      evaluatedAt: createdAt,
    },
    ...(opts.settlementState === "unknown" ? { upstreamOk: false } : {}),
    authState: opts.authState ?? "signed",
    settlementState: opts.settlementState,
    fulfillmentState: "none",
    createdAt,
  };
}

function spend(ledger: InMemoryLedger): Promise<Partial<Record<string, { amount: number }>>> {
  return ledger
    .list()
    .then((entries) => summarizeWindowSpend(entries, AGENT, "USD", new Date().toISOString()));
}

function checkerOf(
  fn: (entry: AuditEntry) => StatusCheckResult | Promise<StatusCheckResult>,
  calls?: AuditEntry[],
): StatusChecker {
  return {
    check: async (entry) => {
      calls?.push(entry);
      return fn(entry);
    },
  };
}

function sleep(ms: number): Promise<void> {
  return new Promise((resolve) => setTimeout(resolve, ms));
}

async function waitUntil(pred: () => boolean, timeoutMs: number, what: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await sleep(10);
  }
  throw new Error(`timed out waiting for ${what}`);
}

describe("ReconciliationWorker.runOnce", () => {
  test("resolves an unknown row to settled with its tx hash and keeps the budget consumed", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(
      agedEntry({ id: "u1", key: "key-u1", ageMs: 10 * 60_000, settlementState: "unknown", amount: 2500 }),
    );
    assert.equal((await spend(ledger)).day?.amount, 2500, "precondition: unknown holds budget");

    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      checker: checkerOf(() => ({
        status: "settled",
        paymentTxHash: "0xtxworker",
        reason: "seen on chain",
      })),
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 1, settled: 1, failed: 0, skipped: 0, errors: 0 });

    const row = await ledger.findById("u1");
    assert.equal(row?.authState, "signed");
    assert.equal(row?.settlementState, "settled");
    assert.equal(row?.fulfillmentState, "none");
    assert.equal(row?.paymentTxHash, "0xtxworker");
    assert.equal(row?.reconciledBy, "reconciliation-worker");
    assert.equal(row?.reconciliationReason, "seen on chain");
    assert.equal(typeof row?.reconciledAt, "string");

    // Budget stays consumed (now as confirmed spend), and nothing is unresolved.
    assert.equal((await spend(ledger)).day?.amount, 2500);
    assert.equal((await ledger.list({ unresolved: true })).length, 0);
  });

  test("resolves a pending row to failed with its reason and releases the held budget", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(
      agedEntry({ id: "p1", key: "key-p1", ageMs: 5 * 60_000, settlementState: "pending", amount: 2500 }),
    );
    assert.equal((await spend(ledger)).day?.amount, 2500, "precondition: pending holds budget");

    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      checker: checkerOf(() => ({ status: "failed", reason: "not found on facilitator after 5m" })),
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 1, settled: 0, failed: 1, skipped: 0, errors: 0 });

    const row = await ledger.findById("p1");
    assert.equal(row?.settlementState, "failed");
    assert.equal(row?.fulfillmentState, "none");
    assert.equal(row?.reconciledBy, "reconciliation-worker");
    assert.equal(row?.reconciliationReason, "not found on facilitator after 5m");

    // Budget released: the failed row no longer counts anywhere.
    assert.deepEqual(await spend(ledger), {});
    assert.equal((await ledger.list({ unresolved: true })).length, 0);
  });

  test("leaves rows younger than minAgeMs untouched", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "old", key: "k-old", ageMs: 300_000, settlementState: "unknown" }));
    await ledger.append(agedEntry({ id: "young", key: "k-young", ageMs: 5_000, settlementState: "pending" }));

    const calls: AuditEntry[] = [];
    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      checker: checkerOf(() => ({ status: "settled", paymentTxHash: "0xtx" }), calls),
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 1, settled: 1, failed: 0, skipped: 1, errors: 0 });
    assert.deepEqual(calls.map((e) => e.id), ["old"]);

    const young = await ledger.findById("young");
    assert.equal(young?.settlementState, "pending");
    assert.equal(young?.reconciledAt, undefined);
  });

  test("leaves rows whose checker reports pending untouched", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "p-wait", key: "k-wait", ageMs: 300_000, settlementState: "unknown", amount: 2500 }));

    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      checker: checkerOf(() => ({ status: "pending" })),
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 1, settled: 0, failed: 0, skipped: 1, errors: 0 });

    const row = await ledger.findById("p-wait");
    assert.equal(row?.settlementState, "unknown");
    assert.equal(row?.reconciledAt, undefined);
    assert.equal((await ledger.list({ unresolved: true })).length, 1, "still unresolved");
    assert.equal((await spend(ledger)).day?.amount, 2500, "budget still held");
  });

  test("a checker throwing on one entry still processes the rest of the batch", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "e1", key: "k1", ageMs: 300_000, settlementState: "unknown" }));
    await ledger.append(agedEntry({ id: "e2", key: "k2", ageMs: 300_000, settlementState: "unknown" }));
    await ledger.append(agedEntry({ id: "e3", key: "k3", ageMs: 300_000, settlementState: "pending" }));

    const errors: Array<{ err: unknown; entryId: string | undefined }> = [];
    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      operator: "recon-bot",
      onError: (err, entry) => errors.push({ err, entryId: entry?.id }),
      checker: {
        check: async (entry) => {
          if (entry.id === "e1") throw new Error("facilitator timeout");
          if (entry.id === "e2") {
            return { status: "settled", paymentReceipt: "rcpt_worker_2", reason: "found via receipt" };
          }
          return { status: "failed", reason: "not settled" };
        },
      },
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 3, settled: 1, failed: 1, skipped: 0, errors: 1 });

    assert.equal(errors.length, 1);
    assert.equal(errors[0]?.entryId, "e1");
    assert.match(errors[0]?.err instanceof Error ? errors[0].err.message : "", /facilitator timeout/);

    assert.equal((await ledger.findById("e1"))?.settlementState, "unknown", "failed check left e1 untouched");
    const e2 = await ledger.findById("e2");
    assert.equal(e2?.settlementState, "settled");
    assert.equal(e2?.paymentReceipt, "rcpt_worker_2");
    assert.equal(e2?.reconciledBy, "recon-bot");
    const e3 = await ledger.findById("e3");
    assert.equal(e3?.settlementState, "failed");
    assert.equal(e3?.reconciledBy, "recon-bot");
  });

  test("handles ReconciliationConflictError gracefully when an operator already resolved the row", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "race", key: "key-race", ageMs: 300_000, settlementState: "unknown" }));

    const errors: Array<{ err: unknown; entryId: string | undefined }> = [];
    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      onError: (err, entry) => errors.push({ err, entryId: entry?.id }),
      checker: {
        check: async () => {
          // An operator resolves the row between the worker's list and its
          // reconcile attempt: the worker's own transition is then refused.
          await ledger.reconcileEntry({
            idempotencyKey: "key-race",
            resolution: "settled",
            paymentTxHash: "0xoperator",
            reason: "operator got there first",
            operator: "ops@example.com",
          });
          return { status: "failed", reason: "worker arrived late" };
        },
      },
    });

    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 1, settled: 0, failed: 0, skipped: 0, errors: 1 });

    assert.equal(errors.length, 1);
    assert.equal(errors[0]?.entryId, "race");
    assert.ok(
      errors[0]?.err instanceof ReconciliationConflictError,
      "the conflict error is surfaced to onError, not thrown",
    );

    // The operator's resolution stands; the worker did not downgrade it.
    const row = await ledger.findById("race");
    assert.equal(row?.settlementState, "settled");
    assert.equal(row?.paymentTxHash, "0xoperator");
    assert.equal(row?.reconciledBy, "ops@example.com");
  });

  test("a settled verdict without receipt or tx hash is reported as an error and leaves the row unresolved", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "noev", key: "k-noev", ageMs: 300_000, settlementState: "unknown" }));

    const errors: unknown[] = [];
    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      onError: (err) => errors.push(err),
      checker: checkerOf(() => ({ status: "settled" })), // no evidence
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 1, settled: 0, failed: 0, skipped: 0, errors: 1 });
    assert.equal(errors.length, 1);
    assert.match(errors[0] instanceof Error ? errors[0].message : "", /requires paymentReceipt or paymentTxHash/);
    assert.equal((await ledger.findById("noev"))?.settlementState, "unknown");
  });

  test("unresolved entries without an idempotency key are reported, not crashed on", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "nokey", ageMs: 300_000, settlementState: "unknown" }));

    const errors: Array<{ err: unknown; entryId: string | undefined }> = [];
    let checkCalls = 0;
    const worker = new ReconciliationWorker({
      ledger,
      minAgeMs: 60_000,
      onError: (err, entry) => errors.push({ err, entryId: entry?.id }),
      checker: {
        check: async () => {
          checkCalls += 1;
          return { status: "pending" };
        },
      },
    });
    const summary = await worker.runOnce();
    assert.deepEqual(summary, { checked: 0, settled: 0, failed: 0, skipped: 0, errors: 1 });
    assert.equal(checkCalls, 0);
    assert.equal(errors[0]?.entryId, "nokey");
    assert.match(errors[0]?.err instanceof Error ? errors[0].err.message : "", /no idempotency key/);
  });
});

describe("ReconciliationWorker start/stop", () => {
  test("start() guards against overlapping ticks and stop() halts further ticks", async () => {
    const ledger = new InMemoryLedger();
    await ledger.append(agedEntry({ id: "t1", key: "k-t1", ageMs: 300_000, settlementState: "unknown" }));

    let release!: () => void;
    const gate = new Promise<void>((resolve) => {
      release = resolve;
    });
    let checkCalls = 0;
    const worker = new ReconciliationWorker({
      ledger,
      intervalMs: 15,
      minAgeMs: 0,
      checker: {
        check: async () => {
          checkCalls += 1;
          await gate;
          return { status: "pending" };
        },
      },
    });

    worker.start();
    worker.start(); // idempotent: must not create a second timer
    try {
      await waitUntil(() => checkCalls === 1, 1_000, "the first tick to start");
      // Several intervals elapse while the first runOnce() is still parked.
      await sleep(80);
      assert.equal(checkCalls, 1, "overlap guard: no new tick while runOnce() is still running");

      worker.stop();
      release();
      await sleep(60);
      assert.equal(checkCalls, 1, "stop(): no further ticks after stop()");

      // The worker is still usable explicitly after stop().
      const summary = await worker.runOnce();
      assert.deepEqual(summary, { checked: 1, settled: 0, failed: 0, skipped: 1, errors: 0 });
      assert.equal(checkCalls, 2);
    } finally {
      worker.stop();
      release();
    }
  });
});
