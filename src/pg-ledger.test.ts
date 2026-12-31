import { after, before, beforeEach, describe, test } from "node:test";
import assert from "node:assert/strict";
import { randomUUID } from "node:crypto";
import pg from "pg";

import {
  isUniqueViolationError,
  ReconciliationConflictError,
  UniqueViolationError,
} from "./ledger.js";
import { PgLedger } from "./pg-ledger.js";
import type { AuditEntry, DecisionOutcome, PaymentRequest, PolicyDecision } from "./types.js";

const DATABASE_URL = process.env["DATABASE_URL"];
const SKIP: string | false =
  DATABASE_URL === undefined || DATABASE_URL === "" ? "DATABASE_URL is not set" : false;

/** Dedicated table so this file can run in parallel with the other PG suites. */
const TABLE = "pg_ledger_test_entries";

const T0 = "2026-01-01T10:00:00.000Z";
const T1 = "2026-01-01T10:01:00.000Z";
const T2 = "2026-01-01T10:02:00.000Z";
const T3 = "2026-01-01T10:03:00.000Z";

interface EntryOptions {
  id?: string;
  requestId?: string;
  agentId?: string;
  merchantId?: string;
  outcome?: DecisionOutcome;
  code?: string;
  ruleId?: string | null;
  createdAt?: string;
  idempotencyKey?: string;
  amount?: number;
  currency?: string;
  upstream?: unknown;
  upstreamOk?: boolean;
}

/** Builds an AuditEntry directly (no clock, no uuid unless requested). */
function makeEntry(opts: EntryOptions = {}): AuditEntry {
  const outcome: DecisionOutcome = opts.outcome ?? "allowed";
  const request: PaymentRequest = {
    id: opts.requestId ?? "req_1",
    agentId: opts.agentId ?? "agent_1",
    merchant: { id: opts.merchantId ?? "acme", name: "Acme" },
    amount: { amount: opts.amount ?? 1000, currency: opts.currency ?? "USD" },
    createdAt: T0,
  };
  if (opts.idempotencyKey !== undefined) request.idempotencyKey = opts.idempotencyKey;

  const decision: PolicyDecision = {
    outcome,
    ruleId: opts.ruleId !== undefined ? opts.ruleId : outcome === "blocked" ? "rule-1" : null,
    code: opts.code ?? (outcome === "blocked" ? "MERCHANT_BLOCKED" : "ALLOWED"),
    reason: "test fixture",
    requestId: request.id,
    evaluatedAt: opts.createdAt ?? T0,
  };

  const entry: AuditEntry = {
    id: opts.id ?? randomUUID(),
    requestId: request.id,
    agentId: request.agentId,
    merchantId: request.merchant.id,
    amount: request.amount,
    outcome,
    ruleId: decision.ruleId,
    code: decision.code,
    request,
    decision,
    createdAt: opts.createdAt ?? T0,
  };
  if (opts.upstream !== undefined) entry.upstream = opts.upstream;
  if (opts.upstreamOk !== undefined) entry.upstreamOk = opts.upstreamOk;
  return entry;
}

describe("PgLedger (PostgreSQL)", { skip: SKIP }, () => {
  let ledger!: PgLedger;
  let admin!: pg.Pool;

  before(async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    ledger = new PgLedger(DATABASE_URL, { tableName: TABLE });
    await ledger.init();
    admin = new pg.Pool({ connectionString: DATABASE_URL });
  });

  beforeEach(async () => {
    // Isolate each test against this file's dedicated table.
    await admin.query(`DELETE FROM ${TABLE}`);
  });

  after(async () => {
    await ledger.close();
    await admin.query(`DROP TABLE IF EXISTS ${TABLE}`);
    await admin.end();
  });

  test("finalizeEntry guards lifecycle transitions: stale failed finalization cannot downgrade a settled row", async () => {
    // A pre-signing reservation (authState pending, settlementState none) is finalizable.
    const reservation: AuditEntry = {
      ...makeEntry({ id: "finalize-guard", createdAt: T0 }),
      authState: "pending",
      settlementState: "none",
      fulfillmentState: "none",
    };
    await ledger.append(reservation);

    const settled = await ledger.finalizeEntry("finalize-guard", {
      upstream: { charged: true, receiptId: "rcpt_ok" },
      upstreamOk: true,
      authState: "signed",
      settlementState: "settled",
      fulfillmentState: "delivered",
      paymentReceipt: "rcpt_ok",
      paymentTxHash: "0xabc123",
      upstreamStatus: 200,
    });
    assert.equal(settled.settlementState, "settled");
    assert.equal(settled.fulfillmentState, "delivered");
    assert.equal(settled.paymentReceipt, "rcpt_ok");
    assert.equal(settled.paymentTxHash, "0xabc123");
    assert.equal(settled.upstreamStatus, 200);

    // A stale `failed` finalization is refused by the WHERE guard: the row
    // stays settled and its current state is returned unchanged.
    const stale = await ledger.finalizeEntry("finalize-guard", {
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
    assert.deepEqual(await ledger.findById("finalize-guard"), stale);

    // `unknown` rows remain finalizable once the outcome is reconciled later.
    const unknownReservation: AuditEntry = {
      ...makeEntry({ id: "reconcile-guard", createdAt: T0 }),
      authState: "pending",
      settlementState: "none",
      fulfillmentState: "none",
    };
    await ledger.append(unknownReservation);
    const unknown = await ledger.finalizeEntry("reconcile-guard", {
      upstream: { error: "socket hang up" },
      upstreamOk: false,
      authState: "signed",
      settlementState: "unknown",
      fulfillmentState: "none",
      upstreamStatus: 0,
    });
    assert.equal(unknown.settlementState, "unknown");
    const reconciled = await ledger.finalizeEntry("reconcile-guard", {
      upstream: { charged: true, receiptId: "rcpt_late" },
      upstreamOk: true,
      authState: "signed",
      settlementState: "settled",
      fulfillmentState: "delivered",
      paymentReceipt: "rcpt_late",
      upstreamStatus: 200,
    });
    assert.equal(reconciled.settlementState, "settled");
    assert.equal(reconciled.paymentReceipt, "rcpt_late");
  });

  test("reconcileEntry persists resolution, evidence, and metadata; terminal rows refuse transitions", async () => {
    // Stuck pre-signing reservation (what a SIGKILLed guard leaves behind).
    const stuck: AuditEntry = {
      ...makeEntry({ id: "reconcile-stuck", createdAt: T0, idempotencyKey: "reconcile-key-1" }),
      authState: "pending",
      settlementState: "none",
      fulfillmentState: "none",
    };
    await ledger.append(stuck);
    assert.deepEqual(
      (await ledger.list({ unresolved: true })).map((e) => e.id),
      ["reconcile-stuck"],
    );

    // settled requires evidence.
    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "reconcile-key-1", resolution: "settled", reason: "checked" }),
      /requires paymentReceipt or paymentTxHash/,
    );

    const settled = await ledger.reconcileEntry({
      idempotencyKey: "reconcile-key-1",
      resolution: "settled",
      paymentTxHash: "0xfeedface",
      reason: "verified on chain",
      operator: "ops@example.com",
    });
    assert.equal(settled.id, "reconcile-stuck");
    assert.equal(settled.authState, "signed");
    assert.equal(settled.settlementState, "settled");
    assert.equal(settled.fulfillmentState, "none");
    assert.equal(settled.paymentTxHash, "0xfeedface");
    assert.equal(settled.reconciledBy, "ops@example.com");
    assert.equal(settled.reconciliationReason, "verified on chain");
    assert.equal(typeof settled.reconciledAt, "string");
    assert.deepEqual(await ledger.findById("reconcile-stuck"), settled);

    // Terminal: settled -> failed is refused with an explicit conflict error.
    await assert.rejects(
      ledger.reconcileEntry({ idempotencyKey: "reconcile-key-1", resolution: "failed", reason: "too late" }),
      (err: unknown) =>
        err instanceof ReconciliationConflictError && err.code === "RECONCILIATION_CONFLICT",
    );
    const still = await ledger.findById("reconcile-stuck");
    assert.equal(still?.settlementState, "settled");
    assert.equal(still?.reconciledBy, "ops@example.com");
    assert.equal((await ledger.list({ unresolved: true })).length, 0);

    // Unknown row -> failed: releases, reconciles metadata, and failed -> settled is refused.
    const unknownRow: AuditEntry = {
      ...makeEntry({ id: "reconcile-failed", createdAt: T0, idempotencyKey: "reconcile-key-2" }),
      authState: "signed",
      settlementState: "unknown",
      fulfillmentState: "none",
      upstreamOk: false,
    };
    await ledger.append(unknownRow);
    const failed = await ledger.reconcileEntry({
      idempotencyKey: "reconcile-key-2",
      resolution: "failed",
      reason: "facilitator confirmed no settlement",
    });
    assert.equal(failed.settlementState, "failed");
    assert.equal(failed.fulfillmentState, "none");
    assert.equal(failed.reconciledBy, "unknown");
    assert.equal(failed.reconciliationReason, "facilitator confirmed no settlement");
    await assert.rejects(
      ledger.reconcileEntry({
        idempotencyKey: "reconcile-key-2",
        resolution: "settled",
        paymentReceipt: "rcpt_late",
        reason: "late",
      }),
      ReconciliationConflictError,
    );
    assert.equal((await ledger.list({ unresolved: true })).length, 0);
  });

  test("connects and queries with custom pool options (statement/connection timeouts)", async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    const configured = new PgLedger(DATABASE_URL, {
      tableName: TABLE,
      statementTimeoutMs: 5000,
      connectionTimeoutMs: 5000,
    });
    try {
      await configured.init();
      assert.equal(await configured.findById("missing"), null);
    } finally {
      await configured.close();
    }
  });

  test("init() is idempotent and creates this ledger's dedicated table", async () => {
    await ledger.init();
    const result = await admin.query<{ table: string | null }>(
      "SELECT to_regclass($1)::text AS table",
      [`public.${TABLE}`],
    );
    assert.equal(result.rows[0]?.table, TABLE);

    const entry = makeEntry({ id: "init-check" });
    await ledger.append(entry);
    assert.deepEqual(await ledger.findById("init-check"), entry);

    // The row landed in the dedicated table.
    const count = await admin.query<{ n: number }>(`SELECT count(*)::int AS n FROM ${TABLE}`);
    assert.equal(count.rows[0]?.n, 1);
  });

  test("init() migrates a pre-lifecycle table in place (ADD COLUMN IF NOT EXISTS) and lifecycle states round-trip", async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    const legacyTable = "pg_ledger_legacy_entries";
    await admin.query(`DROP TABLE IF EXISTS ${legacyTable}`);
    try {
      // Old schema: no auth_state / settlement_state / fulfillment_state columns.
      await admin.query(`
        CREATE TABLE ${legacyTable} (
          id TEXT PRIMARY KEY,
          created_at TIMESTAMPTZ NOT NULL,
          agent_id TEXT NOT NULL,
          merchant_id TEXT NOT NULL,
          outcome TEXT NOT NULL,
          idempotency_key TEXT,
          upstream_ok BOOLEAN,
          request JSONB NOT NULL,
          decision JSONB NOT NULL,
          upstream JSONB
        );
      `);
      // A legacy row written before the lifecycle columns existed.
      const legacy = makeEntry({ id: "legacy-row", createdAt: T0 });
      await admin.query(
        `INSERT INTO ${legacyTable} (id, created_at, agent_id, merchant_id, outcome, request, decision)
         VALUES ($1, $2, $3, $4, $5, $6, $7)`,
        [
          legacy.id,
          legacy.createdAt,
          legacy.agentId,
          legacy.merchantId,
          legacy.outcome,
          JSON.stringify(legacy.request),
          JSON.stringify(legacy.decision),
        ],
      );

      const migrated = new PgLedger(DATABASE_URL, { tableName: legacyTable });
      try {
        await migrated.init(); // ALTER TABLE ... ADD COLUMN IF NOT EXISTS inside the advisory-lock transaction

        const cols = await admin.query<{ column_name: string }>(
          `SELECT column_name FROM information_schema.columns WHERE table_name = $1`,
          [legacyTable],
        );
        const names = cols.rows.map((r) => r.column_name);
        for (const col of [
          "auth_state",
          "settlement_state",
          "fulfillment_state",
          "intent_fingerprint",
          "payment_receipt",
          "payment_tx_hash",
          "upstream_status",
          "reconciled_at",
          "reconciled_by",
          "reconciliation_reason",
        ]) {
          assert.ok(names.includes(col), `missing migrated column ${col}`);
        }

        // Legacy row still reads back without lifecycle keys (NULL columns omitted).
        const old = await migrated.findById("legacy-row");
        assert.ok(old !== null);
        assert.equal(old.authState, undefined);
        assert.equal(old.settlementState, undefined);
        assert.equal(old.fulfillmentState, undefined);

        // New rows persist and round-trip lifecycle states.
        const pending: AuditEntry = {
          ...makeEntry({ id: "new-pending", createdAt: T0 }),
          authState: "signed",
          settlementState: "pending",
          fulfillmentState: "none",
        };
        await migrated.append(pending);
        const read = await migrated.findById("new-pending");
        assert.equal(read?.authState, "signed");
        assert.equal(read?.settlementState, "pending");
        assert.equal(read?.fulfillmentState, "none");

        // finalizeEntry transitions the reservation to its final states.
        const finalized = await migrated.finalizeEntry("new-pending", {
          upstream: { charged: true, receiptId: "rcpt_1" },
          upstreamOk: true,
          authState: "signed",
          settlementState: "settled",
          fulfillmentState: "error_after_settlement",
        });
        assert.equal(finalized.settlementState, "settled");
        assert.equal(finalized.fulfillmentState, "error_after_settlement");
        assert.equal(finalized.upstreamOk, true);
        assert.deepEqual(finalized.upstream, { charged: true, receiptId: "rcpt_1" });
        assert.deepEqual(await migrated.findById("new-pending"), finalized);

        // Re-running init() on the migrated table stays idempotent.
        await migrated.init();
      } finally {
        await migrated.close();
      }
    } finally {
      await admin.query(`DROP TABLE IF EXISTS ${legacyTable}`);
    }
  });

  test("append + findById round-trips an allowed entry with upstream and upstreamOk", async () => {
    const entry = makeEntry({
      id: "entry-1",
      upstream: {
        charged: true,
        receiptId: "rcpt_1",
        amount: { amount: 1000, currency: "USD" },
        nested: { lines: [1, 2, 3], meta: { ok: true, note: null } },
      },
      upstreamOk: true,
    });
    await ledger.append(entry);

    const found = await ledger.findById("entry-1");
    assert.deepEqual(found, entry);
    assert.equal(found?.upstreamOk, true);
  });

  test("findById returns null for an unknown id", async () => {
    assert.equal(await ledger.findById("does-not-exist"), null);
  });

  test("findByIdempotencyKey matches by agentId + key, is scoped by agent, and returns null on miss", async () => {
    const e1 = makeEntry({ id: "e1", agentId: "agent_1", idempotencyKey: "key-1" });
    const e2 = makeEntry({ id: "e2", agentId: "agent_2", idempotencyKey: "key-1" });
    const noKey = makeEntry({ id: "e3", agentId: "agent_1" });
    await ledger.append(e1);
    await ledger.append(e2);
    await ledger.append(noKey);

    assert.deepEqual(await ledger.findByIdempotencyKey("agent_1", "key-1"), e1);
    assert.deepEqual(await ledger.findByIdempotencyKey("agent_2", "key-1"), e2);
    // Other agent, unknown key, and an entry without a key all miss.
    assert.equal(await ledger.findByIdempotencyKey("agent_3", "key-1"), null);
    assert.equal(await ledger.findByIdempotencyKey("agent_1", "unknown-key"), null);
  });

  test("rejects a duplicate (agent_id, idempotency_key) with SQLSTATE 23505", async () => {
    const first = makeEntry({ id: "dup-1", agentId: "agent_1", idempotencyKey: "dup-key" });
    const second = makeEntry({ id: "dup-2", agentId: "agent_1", idempotencyKey: "dup-key" });
    await ledger.append(first);

    let caught: unknown;
    try {
      await ledger.append(second);
    } catch (err) {
      caught = err;
    }
    assert.ok(caught instanceof UniqueViolationError, "expected UniqueViolationError");
    assert.equal(caught.code, "23505");
    assert.equal(caught.name, "UniqueViolationError");
    assert.equal(isUniqueViolationError(caught), true);
    // The original pg DatabaseError is preserved as `cause`.
    assert.ok(caught.cause !== undefined);
    assert.equal(isUniqueViolationError(caught.cause), true);

    // Original row is untouched and no duplicate was written.
    assert.deepEqual(await ledger.findByIdempotencyKey("agent_1", "dup-key"), first);
    assert.equal(await ledger.findById("dup-2"), null);
    assert.equal((await ledger.list({ agentId: "agent_1" })).length, 1);
  });

  test("allows the same idempotency key for different agents and multiple keyless entries", async () => {
    await ledger.append(makeEntry({ id: "a1", agentId: "agent_1", idempotencyKey: "shared" }));
    await ledger.append(makeEntry({ id: "a2", agentId: "agent_2", idempotencyKey: "shared" }));
    await ledger.append(makeEntry({ id: "n1", agentId: "agent_1" }));
    await ledger.append(makeEntry({ id: "n2", agentId: "agent_1" }));
    assert.equal((await ledger.list()).length, 4);
    assert.deepEqual(
      (await ledger.list({ agentId: "agent_1" })).map((e) => e.id).sort(),
      ["a1", "n1", "n2"],
    );
  });

  test("list returns entries newest first regardless of insert order", async () => {
    const old = makeEntry({ id: "e-old", createdAt: T0 });
    const mid = makeEntry({ id: "e-mid", createdAt: T1 });
    const fresh = makeEntry({ id: "e-new", createdAt: T2 });
    // Insert out of chronological order.
    await ledger.append(mid);
    await ledger.append(old);
    await ledger.append(fresh);

    const entries = await ledger.list();
    assert.deepEqual(
      entries.map((e) => e.id),
      ["e-new", "e-mid", "e-old"],
    );
    assert.deepEqual(entries[0], fresh);
  });

  test("list filters by agentId, merchantId, outcome, combinations, limit, from, and to", async () => {
    await ledger.append(makeEntry({ id: "s1", agentId: "agent_1", merchantId: "acme", outcome: "allowed", createdAt: T0 }));
    await ledger.append(makeEntry({ id: "s2", agentId: "agent_1", merchantId: "sketchy", outcome: "blocked", createdAt: T1 }));
    await ledger.append(makeEntry({ id: "s3", agentId: "agent_2", merchantId: "acme", outcome: "allowed", createdAt: T2 }));
    await ledger.append(makeEntry({ id: "s4", agentId: "agent_1", merchantId: "acme", outcome: "blocked", createdAt: T3 }));

    const ids = async (query: Parameters<PgLedger["list"]>[0]): Promise<string[]> =>
      (await ledger.list(query)).map((e) => e.id);

    assert.deepEqual(await ids({}), ["s4", "s3", "s2", "s1"]);
    assert.deepEqual(await ids({ agentId: "agent_1" }), ["s4", "s2", "s1"]);
    assert.deepEqual(await ids({ merchantId: "acme" }), ["s4", "s3", "s1"]);
    assert.deepEqual(await ids({ outcome: "blocked" }), ["s4", "s2"]);
    assert.deepEqual(await ids({ outcome: "allowed" }), ["s3", "s1"]);
    assert.deepEqual(await ids({ agentId: "agent_1", outcome: "allowed" }), ["s1"]);
    assert.deepEqual(await ids({ agentId: "agent_1", merchantId: "acme", outcome: "blocked" }), ["s4"]);
    assert.deepEqual(await ids({ agentId: "agent_2", outcome: "blocked" }), []);

    // limit applies after ordering (newest first).
    assert.deepEqual(await ids({ limit: 2 }), ["s4", "s3"]);
    assert.deepEqual(await ids({ agentId: "agent_1", limit: 2 }), ["s4", "s2"]);

    // from is inclusive, to is exclusive (matches InMemoryLedger).
    assert.deepEqual(await ids({ from: T1 }), ["s4", "s3", "s2"]);
    assert.deepEqual(await ids({ to: T2 }), ["s2", "s1"]);
    assert.deepEqual(await ids({ from: T1, to: T3 }), ["s3", "s2"]);

    // Non-UTC offsets are compared as instants on the timestamptz column:
    // 12:00+02:00 == T1 (10:01Z); 12:02+02:00 == T2 (10:02Z).
    assert.deepEqual(await ids({ from: "2026-01-01T12:01:00.000+02:00" }), ["s4", "s3", "s2"]);
    assert.deepEqual(await ids({ to: "2026-01-01T12:02:00.000+02:00" }), ["s2", "s1"]);
    assert.deepEqual(await ids({ from: T0 }), await ids({ from: "2026-01-01T12:00:00.000+02:00" }));
  });

  test("round-trips upstream JSONB and omits upstream/upstreamOk on blocked entries", async () => {
    const allowed = makeEntry({
      id: "e-ok",
      upstream: {
        charged: true,
        receiptId: "rcpt_9",
        amount: { amount: 500, currency: "USD" },
        merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
      },
      upstreamOk: true,
    });
    const failed = makeEntry({
      id: "e-fail",
      upstream: { error: "connect ECONNREFUSED 127.0.0.1:1" },
      upstreamOk: false,
    });
    const blocked = makeEntry({ id: "e-blocked", outcome: "blocked" });
    await ledger.append(allowed);
    await ledger.append(failed);
    await ledger.append(blocked);

    const gotAllowed = await ledger.findById("e-ok");
    assert.deepEqual(gotAllowed, allowed);
    assert.equal(gotAllowed?.upstreamOk, true);

    const gotFailed = await ledger.findById("e-fail");
    assert.deepEqual(gotFailed, failed);
    assert.equal(gotFailed?.upstreamOk, false);
    assert.equal(gotFailed?.upstream !== undefined, true);

    const gotBlocked = await ledger.findById("e-blocked");
    assert.ok(gotBlocked !== null);
    assert.deepEqual(gotBlocked, blocked);
    assert.equal(gotBlocked.upstream, undefined);
    assert.equal(gotBlocked.upstreamOk, undefined);
    assert.equal("upstream" in gotBlocked, false);
    assert.equal("upstreamOk" in gotBlocked, false);

    // The same shape comes back through list().
    const listed = await ledger.list({ outcome: "blocked" });
    assert.equal(listed.length, 1);
    assert.equal("upstream" in (listed[0] as AuditEntry), false);
  });
});

// Runs regardless of DATABASE_URL — pure error-classification logic.
describe("isUniqueViolationError", () => {
  test("detects SQLSTATE 23505 on the error itself", () => {
    assert.equal(isUniqueViolationError(Object.assign(new Error("duplicate key"), { code: "23505" })), true);
    const wrapped = new UniqueViolationError("conflict");
    assert.equal(wrapped.code, "23505");
    assert.equal(isUniqueViolationError(wrapped), true);
  });

  test("walks the cause chain for wrapped driver errors", () => {
    const driverError = Object.assign(new Error("duplicate key value violates unique constraint"), {
      code: "23505",
    });
    const outer = new Error("append failed", { cause: driverError });
    assert.equal(isUniqueViolationError(outer), true);
    // Even when an intermediate wrapper carries a different non-PG code.
    const intermediate = Object.assign(new Error("wrapper"), { code: "E_SOMETHING", cause: driverError });
    assert.equal(isUniqueViolationError(new Error("outer", { cause: intermediate })), true);
  });

  test("returns false for other errors and non-errors", () => {
    assert.equal(isUniqueViolationError(new Error("nope")), false);
    assert.equal(isUniqueViolationError({ code: "23502" }), false);
    assert.equal(isUniqueViolationError(new Error("boom", { cause: { code: "23502" } })), false);
    assert.equal(isUniqueViolationError(undefined), false);
    assert.equal(isUniqueViolationError(null), false);
    assert.equal(isUniqueViolationError("23505"), false);
  });
});

// Runs regardless of DATABASE_URL — constructing a pg.Pool does not connect.
describe("PgLedger pool hardening", () => {
  const DUMMY_URL = "postgres://user:pass@localhost:5432/db";

  function poolOf(ledger: PgLedger): pg.Pool {
    return (ledger as unknown as { pool: pg.Pool }).pool;
  }

  test("rejects unsafe or malformed tableName values before touching the pool", () => {
    const badNames = [
      "audit_entries; DROP TABLE x",
      "AuditEntries",
      "1_entries",
      "",
      "public.audit_entries",
      "audit-entries",
      "audit entries",
      "audit_entries'",
    ];
    for (const bad of badNames) {
      assert.throws(
        () => new PgLedger(DUMMY_URL, { tableName: bad }),
        /Invalid PgLedger tableName/,
        JSON.stringify(bad),
      );
    }
  });

  test("accepts a valid custom tableName", async () => {
    const ledger = new PgLedger(DUMMY_URL, { tableName: "custom_entries_1" });
    try {
      assert.ok(poolOf(ledger) instanceof pg.Pool);
    } finally {
      await ledger.close();
    }
  });

  test("maps ssl, statementTimeoutMs, and connectionTimeoutMs onto the pool", async () => {
    const ledger = new PgLedger(DUMMY_URL, {
      ssl: { rejectUnauthorized: false },
      statementTimeoutMs: 5000,
      connectionTimeoutMs: 1234,
    });
    try {
      const pool = poolOf(ledger);
      assert.deepEqual(pool.options.ssl, { rejectUnauthorized: false });
      assert.equal(pool.options.statement_timeout, 5000);
      assert.equal(pool.options.connectionTimeoutMillis, 1234);
    } finally {
      await ledger.close();
    }
  });

  test("ssl: true verifies the server certificate; ssl: false leaves TLS off", async () => {
    const verified = new PgLedger(DUMMY_URL, { ssl: true });
    const plain = new PgLedger(DUMMY_URL, { ssl: false });
    try {
      assert.deepEqual(poolOf(verified).options.ssl, { rejectUnauthorized: true });
      const plainSsl = poolOf(plain).options.ssl;
      assert.ok(plainSsl === undefined || plainSsl === false, "ssl must stay off");
    } finally {
      await Promise.all([verified.close(), plain.close()]);
    }
  });

  test("attaches a pool error listener and routes idle-client errors to onPoolError without throwing", async () => {
    const seen: Error[] = [];
    const ledger = new PgLedger(DUMMY_URL, {
      onPoolError: (err) => seen.push(err),
    });
    try {
      const pool = poolOf(ledger);
      assert.ok(pool.listenerCount("error") >= 1, "a pool error listener must be attached");
      const boom = new Error("Connection terminated unexpectedly");
      assert.doesNotThrow(() => pool.emit("error", boom));
      assert.deepEqual(seen, [boom]);
    } finally {
      await ledger.close();
    }
  });

  test("default pool error handler logs a redacted message (no connection string or password)", async () => {
    const logged: string[] = [];
    const originalError = console.error;
    console.error = (...args: unknown[]) => {
      logged.push(args.map((a) => String(a)).join(" "));
    };
    try {
      const ledger = new PgLedger("postgres://user:s3cr3t-pw@localhost:5432/db");
      poolOf(ledger).emit(
        "error",
        new Error(
          "lost connection to postgres://user:s3cr3t-pw@localhost:5432/db using password s3cr3t-pw",
        ),
      );
      await ledger.close();
    } finally {
      console.error = originalError;
    }
    const text = logged.join("\n");
    assert.ok(text.length > 0, "default handler should log");
    assert.equal(text.includes("s3cr3t-pw"), false, "password must be redacted");
    assert.equal(text.includes("postgres://user:"), false, "connection string must be redacted");
    assert.match(text, /\[redacted\]/);
  });
});
