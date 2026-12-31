import pg from "pg";
import {
  canFinalizeEntry,
  isUniqueViolationError,
  LARGEST_WINDOW_MS,
  ReconciliationConflictError,
  summarizeWindowSpend,
  UniqueViolationError,
  validateReconciliation,
  type AuditLog,
  type AuditQuery,
  type BudgetAdmission,
  type EntryFinalization,
  type EntryReconciliation,
} from "./ledger.js";
import { connectionSecrets, redactSecrets } from "./redact.js";
import type {
  AuditEntry,
  AuthState,
  DecisionOutcome,
  FulfillmentState,
  PaymentRequest,
  PolicyDecision,
  SettlementState,
} from "./types.js";

const { Pool } = pg;

const COLUMNS = `
  id,
  created_at,
  agent_id,
  merchant_id,
  outcome,
  idempotency_key,
  upstream_ok,
  request,
  decision,
  upstream,
  auth_state,
  settlement_state,
  fulfillment_state,
  intent_fingerprint,
  payment_receipt,
  payment_tx_hash,
  upstream_status,
  reconciled_at,
  reconciled_by,
  reconciliation_reason
`;

/** Minimal query surface shared by pg.Pool and pg.PoolClient. */
interface Queryable {
  query(text: string, values?: unknown[]): Promise<unknown>;
}

const DEFAULT_TABLE_NAME = "audit_entries";
/**
 * Table names are interpolated into SQL (Postgres cannot bind identifiers),
 * so they are restricted to plain lowercase snake_case identifiers. No dots,
 * quotes, semicolons, or uppercase — which also rules out schema-qualified
 * names; the table is created in the connection's default schema.
 */
const TABLE_NAME_PATTERN = /^[a-z_][a-z0-9_]*$/;

/**
 * Idempotent DDL for a validated table name; index names are scoped to the
 * table. The lifecycle state columns are part of CREATE TABLE for fresh
 * databases and added with `ALTER TABLE ... ADD COLUMN IF NOT EXISTS` so
 * tables created before the lifecycle states existed migrate in place
 * (old rows keep NULL states and are read back without those fields).
 */
function schemaSql(table: string): string {
  return `
CREATE TABLE IF NOT EXISTS ${table} (
  id TEXT PRIMARY KEY,
  created_at TIMESTAMPTZ NOT NULL,
  agent_id TEXT NOT NULL,
  merchant_id TEXT NOT NULL,
  outcome TEXT NOT NULL,
  idempotency_key TEXT,
  upstream_ok BOOLEAN,
  request JSONB NOT NULL,
  decision JSONB NOT NULL,
  upstream JSONB,
  auth_state TEXT,
  settlement_state TEXT,
  fulfillment_state TEXT,
  intent_fingerprint TEXT,
  payment_receipt TEXT,
  payment_tx_hash TEXT,
  upstream_status INTEGER,
  reconciled_at TIMESTAMPTZ,
  reconciled_by TEXT,
  reconciliation_reason TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ${table}_agent_idempotency_idx
  ON ${table} (agent_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS ${table}_agent_created_idx
  ON ${table} (agent_id, created_at DESC);
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS auth_state TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS settlement_state TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS fulfillment_state TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS intent_fingerprint TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS payment_receipt TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS payment_tx_hash TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS upstream_status INTEGER;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS reconciled_at TIMESTAMPTZ;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS reconciled_by TEXT;
ALTER TABLE ${table} ADD COLUMN IF NOT EXISTS reconciliation_reason TEXT;
`;
}

interface AuditRow {
  id: string;
  created_at: Date | string;
  agent_id: string;
  merchant_id: string;
  outcome: string;
  idempotency_key: string | null;
  upstream_ok: boolean | null;
  request: PaymentRequest;
  decision: PolicyDecision;
  upstream: unknown;
  auth_state: string | null;
  settlement_state: string | null;
  fulfillment_state: string | null;
  intent_fingerprint: string | null;
  payment_receipt: string | null;
  payment_tx_hash: string | null;
  upstream_status: number | null;
  reconciled_at: Date | string | null;
  reconciled_by: string | null;
  reconciliation_reason: string | null;
}

function rowToEntry(row: AuditRow): AuditEntry {
  const request = row.request;
  const decision = row.decision;
  const entry: AuditEntry = {
    id: row.id,
    requestId: request.id,
    agentId: row.agent_id,
    merchantId: row.merchant_id,
    amount: request.amount,
    outcome: row.outcome === "blocked" ? "blocked" : ("allowed" satisfies DecisionOutcome),
    ruleId: decision.ruleId,
    code: decision.code,
    request,
    decision,
    createdAt: new Date(row.created_at).toISOString(),
  };
  // SQL NULL means the field was omitted on the original entry
  // (blocked entries have neither upstream nor upstreamOk; legacy rows have
  // no lifecycle states).
  if (row.upstream_ok !== null) entry.upstreamOk = row.upstream_ok;
  if (row.upstream !== null) entry.upstream = row.upstream;
  if (row.auth_state !== null) entry.authState = row.auth_state as AuthState;
  if (row.settlement_state !== null) entry.settlementState = row.settlement_state as SettlementState;
  if (row.fulfillment_state !== null) {
    entry.fulfillmentState = row.fulfillment_state as FulfillmentState;
  }
  if (row.intent_fingerprint !== null) entry.intentFingerprint = row.intent_fingerprint;
  if (row.payment_receipt !== null) entry.paymentReceipt = row.payment_receipt;
  if (row.payment_tx_hash !== null) entry.paymentTxHash = row.payment_tx_hash;
  if (row.upstream_status !== null) entry.upstreamStatus = row.upstream_status;
  if (row.reconciled_at !== null) entry.reconciledAt = new Date(row.reconciled_at).toISOString();
  if (row.reconciled_by !== null) entry.reconciledBy = row.reconciled_by;
  if (row.reconciliation_reason !== null) entry.reconciliationReason = row.reconciliation_reason;
  return entry;
}

/** Extra pool configuration for hosted / managed PostgreSQL. */
export interface PgLedgerOptions {
  /**
   * TLS for the connection. `true` enables TLS and verifies the server
   * certificate (`rejectUnauthorized: true`); `false`/omitted disables TLS;
   * an object (e.g. `{ rejectUnauthorized: false }`) is passed to pg as-is.
   */
  ssl?: pg.PoolConfig["ssl"];
  /** PostgreSQL `statement_timeout` in milliseconds. Omit for server default. */
  statementTimeoutMs?: number;
  /** How long to wait for a pooled connection, in ms. Omit for pg's default. */
  connectionTimeoutMs?: number;
  /**
   * Table backing this ledger. Default `"audit_entries"`. Must match
   * `/^[a-z_][a-z0-9_]*$/` (it is interpolated into SQL as an identifier).
   * Useful to isolate test suites or multiple environments in one database;
   * index names are derived from the table name.
   */
  tableName?: string;
  /**
   * Called for idle-client pool errors (e.g. the server dropping a
   * connection). Defaults to logging a message with connection secrets
   * redacted. The handler must not throw.
   */
  onPoolError?: (err: Error) => void;
}

/**
 * PostgreSQL-backed AuditLog. Create once per process, call `init()` before
 * first use, and `close()` on shutdown.
 *
 * Unlike InMemoryLedger, a duplicate `(agent_id, idempotency_key)` pair is
 * rejected by the database. `append()` normalizes that failure into a
 * `UniqueViolationError` with `code === "23505"` and the original pg
 * `DatabaseError` as `cause`, so callers can detect it without importing pg.
 */
export class PgLedger implements AuditLog {
  private readonly pool: pg.Pool;
  private readonly table: string;

  constructor(connectionString: string, options: PgLedgerOptions = {}) {
    // Validate before touching the pool: the table name is interpolated into
    // every statement below, so anything but a plain identifier is rejected.
    const tableName = options.tableName ?? DEFAULT_TABLE_NAME;
    if (!TABLE_NAME_PATTERN.test(tableName)) {
      throw new Error(
        `Invalid PgLedger tableName ${JSON.stringify(tableName)}: must match ${TABLE_NAME_PATTERN.source}.`,
      );
    }
    this.table = tableName;

    const poolConfig: pg.PoolConfig = { connectionString };
    if (options.ssl === true) {
      poolConfig.ssl = { rejectUnauthorized: true };
    } else if (options.ssl !== undefined && options.ssl !== false) {
      poolConfig.ssl = options.ssl;
    }
    if (options.statementTimeoutMs !== undefined) {
      poolConfig.statement_timeout = options.statementTimeoutMs;
    }
    if (options.connectionTimeoutMs !== undefined) {
      poolConfig.connectionTimeoutMillis = options.connectionTimeoutMs;
    }
    this.pool = new Pool(poolConfig);

    // Without an 'error' listener, Node treats a pool error (e.g. an idle
    // client dropped by the server or a proxy) as an unhandled exception and
    // exits the process. Log a redacted line and keep serving instead.
    const secrets = connectionSecrets(connectionString);
    this.pool.on("error", (err: Error) => {
      if (options.onPoolError !== undefined) {
        options.onPoolError(err);
        return;
      }
      const code = (err as { code?: unknown }).code;
      console.error(
        "[agentpay-guard] PostgreSQL pool error:",
        redactSecrets(err.message, secrets),
        typeof code === "string" ? `(code ${code})` : "",
      );
    });
  }

  /**
   * Creates the table and its indexes if they do not already exist. Idempotent
   * and safe to call concurrently from multiple processes: `CREATE TABLE IF
   * NOT EXISTS` alone can race on a fresh database (SQLSTATE 23505 on
   * pg_type_typname_nsp_index), so all DDL runs inside a single transaction
   * on a dedicated pooled client, guarded by the transaction-scoped advisory
   * lock `pg_advisory_xact_lock(734019283)`. Concurrent callers block on the
   * lock; once the winner commits, the rest see the table already exists and
   * their `IF NOT EXISTS` statements are no-ops. The lock is released on
   * COMMIT or ROLLBACK.
   */
  async init(): Promise<void> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(734019283)");
      await client.query(schemaSql(this.table));
      await client.query("COMMIT");
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // Connection is already broken; surface the original error instead.
      }
      throw err;
    } finally {
      client.release();
    }
  }

  /** Ends the connection pool. */
  async close(): Promise<void> {
    await this.pool.end();
  }

  async append(entry: AuditEntry): Promise<void> {
    await this.insertEntry(this.pool, entry);
  }

  private async insertEntry(client: Queryable, entry: AuditEntry): Promise<void> {
    const idempotencyKey = entry.request.idempotencyKey ?? null;
    const upstreamOk = entry.upstreamOk ?? null;
    const upstream = entry.upstream === undefined ? null : JSON.stringify(entry.upstream);
    try {
      await client.query(
        `INSERT INTO ${this.table} (${COLUMNS})
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20)`,
        [
          entry.id,
          entry.createdAt,
          entry.agentId,
          entry.merchantId,
          entry.outcome,
          idempotencyKey,
          upstreamOk,
          JSON.stringify(entry.request),
          JSON.stringify(entry.decision),
          upstream,
          entry.authState ?? null,
          entry.settlementState ?? null,
          entry.fulfillmentState ?? null,
          entry.intentFingerprint ?? null,
          entry.paymentReceipt ?? null,
          entry.paymentTxHash ?? null,
          entry.upstreamStatus ?? null,
          entry.reconciledAt ?? null,
          entry.reconciledBy ?? null,
          entry.reconciliationReason ?? null,
        ],
      );
    } catch (err) {
      // Surface unique violations (23505) cleanly — whether pg set `code` on
      // the error directly or a wrapper nested it in `cause`.
      if (isUniqueViolationError(err)) {
        throw new UniqueViolationError(
          `audit entry conflicts with an existing row (id=${entry.id}, agent_id=${entry.agentId}, idempotency_key=${idempotencyKey ?? "null"})`,
          { cause: err },
        );
      }
      throw err;
    }
  }

  /**
   * Atomic budget check + reservation: one transaction holds a per-principal
   * advisory lock (`pg_advisory_xact_lock(hashtext('budget:' || agentId))`),
   * reads window spend from committed rows (which includes `pending`
   * reservations), lets `plan` decide, and inserts the entry it returns.
   * Concurrent requests for the same agent block on the lock and therefore
   * see each other's reservations before writing — no overspend. A rolling
   * "unknown" or "pending" outcome keeps counting; a definitively "failed"
   * settlement stops counting (the reservation is released).
   */
  async admitBudget(input: BudgetAdmission): Promise<AuditEntry> {
    const client = await this.pool.connect();
    try {
      await client.query("BEGIN");
      await client.query("SELECT pg_advisory_xact_lock(hashtext($1))", [
        `budget:${input.agentId}`,
      ]);

      // Fetch (a) allowed rows inside the largest rolling window, plus
      // (b) every outstanding unresolved commitment regardless of age —
      // "pending"/"unknown" settlements and pre-signing reservations must
      // never age out of the budget until resolved. summarizeWindowSpend
      // applies the same split.
      const from = new Date(Date.parse(input.now) - LARGEST_WINDOW_MS).toISOString();
      const result = await client.query<AuditRow>(
        `SELECT ${COLUMNS} FROM ${this.table}
         WHERE agent_id = $1 AND outcome = 'allowed'
           AND (
             created_at >= $2::timestamptz
             OR settlement_state IN ('pending', 'unknown')
             OR auth_state = 'pending'
           )`,
        [input.agentId, from],
      );
      const spentInWindow = summarizeWindowSpend(
        result.rows.map(rowToEntry),
        input.agentId,
        input.currency,
        input.now,
      );
      const entry = input.plan(spentInWindow);

      await this.insertEntry(client, entry);
      await client.query("COMMIT");
      return entry;
    } catch (err) {
      try {
        await client.query("ROLLBACK");
      } catch {
        // Connection is already broken; surface the original error instead.
      }
      throw err;
    } finally {
      client.release();
    }
  }

  /**
   * Finalizes a reservation with its settlement result and evidence
   * (`payment_receipt`, `payment_tx_hash`, `upstream_status`). The UPDATE is
   * guarded so only unresolved rows can transition: `pending`, `unknown`, or
   * a pre-signing reservation (`settlement_state = 'none'` AND
   * `auth_state = 'pending'`). A confirmed `settled` row can therefore never
   * silently regress (e.g. to `failed`); a stale finalization is ignored and
   * the row's current state is returned unchanged.
   */
  async finalizeEntry(id: string, update: EntryFinalization): Promise<AuditEntry> {
    const upstream = update.upstream === undefined ? null : JSON.stringify(update.upstream);
    const result = await this.pool.query<AuditRow>(
      `UPDATE ${this.table}
       SET upstream = $2,
           upstream_ok = $3,
           auth_state = $4,
           settlement_state = $5,
           fulfillment_state = $6,
           payment_receipt = $7,
           payment_tx_hash = $8,
           upstream_status = $9
       WHERE id = $1
         AND (
           settlement_state IN ('pending', 'unknown')
           OR (settlement_state = 'none' AND auth_state = 'pending')
         )
       RETURNING ${COLUMNS}`,
      [
        id,
        upstream,
        update.upstreamOk,
        update.authState,
        update.settlementState,
        update.fulfillmentState,
        update.paymentReceipt ?? null,
        update.paymentTxHash ?? null,
        update.upstreamStatus ?? null,
      ],
    );
    const row = result.rows[0];
    if (row !== undefined) return rowToEntry(row);
    // No row updated: either the entry does not exist, or it is already
    // finalized and the guard refused the stale transition.
    const existing = await this.findById(id);
    if (existing === null) throw new Error(`Audit entry ${id} not found for finalization.`);
    return existing;
  }

  /**
   * Operator reconciliation of a stuck row, keyed by idempotency key.
   * The UPDATE carries the same unresolved-only guard as `finalizeEntry`:
   * already-terminal rows (settled/failed) are never transitioned, and a
   * racing reconciliation loses with a `ReconciliationConflictError`.
   */
  async reconcileEntry(input: EntryReconciliation): Promise<AuditEntry> {
    const { reason, operator } = validateReconciliation(input);

    const candidatesResult =
      input.agentId !== undefined
        ? await this.pool.query<AuditRow>(
            `SELECT ${COLUMNS} FROM ${this.table}
             WHERE idempotency_key = $1 AND agent_id = $2
             ORDER BY created_at DESC`,
            [input.idempotencyKey, input.agentId],
          )
        : await this.pool.query<AuditRow>(
            `SELECT ${COLUMNS} FROM ${this.table}
             WHERE idempotency_key = $1
             ORDER BY created_at DESC`,
            [input.idempotencyKey],
          );
    const candidates = candidatesResult.rows.map(rowToEntry);
    if (candidates.length === 0) {
      throw new Error(`No audit entry found for idempotency key ${JSON.stringify(input.idempotencyKey)}.`);
    }

    const unresolved = candidates.filter(canFinalizeEntry);
    if (unresolved.length === 0) {
      const current = candidates[0];
      throw new ReconciliationConflictError(
        `Entry for idempotency key ${JSON.stringify(input.idempotencyKey)} is already terminal ` +
          `(settlementState=${current?.settlementState ?? "unknown"}); refusing transition to ${input.resolution}.`,
      );
    }
    if (unresolved.length > 1) {
      throw new Error(
        `Multiple unresolved entries share idempotency key ${JSON.stringify(input.idempotencyKey)}; pass agentId to disambiguate.`,
      );
    }
    const target = unresolved[0]!;

    const reconciledAt = new Date().toISOString();
    const result = await this.pool.query<AuditRow>(
      `UPDATE ${this.table}
       SET auth_state = 'signed',
           settlement_state = $2,
           fulfillment_state = CASE
             WHEN $2 = 'settled' THEN
               CASE WHEN fulfillment_state = 'error_after_settlement'
                    THEN 'error_after_settlement' ELSE 'none' END
             ELSE 'none'
           END,
           payment_receipt = COALESCE($3, payment_receipt),
           payment_tx_hash = COALESCE($4, payment_tx_hash),
           reconciled_at = $5,
           reconciled_by = $6,
           reconciliation_reason = $7
       WHERE id = $1
         AND (
           settlement_state IN ('pending', 'unknown')
           OR (settlement_state = 'none' AND auth_state = 'pending')
         )
       RETURNING ${COLUMNS}`,
      [
        target.id,
        input.resolution,
        input.paymentReceipt !== undefined && input.paymentReceipt !== "" ? input.paymentReceipt : null,
        input.paymentTxHash !== undefined && input.paymentTxHash !== "" ? input.paymentTxHash : null,
        reconciledAt,
        operator,
        reason,
      ],
    );
    const row = result.rows[0];
    if (row !== undefined) return rowToEntry(row);

    // Guard matched no row: another reconciliation (or finalization) won the race.
    const current = await this.findById(target.id);
    throw new ReconciliationConflictError(
      `Entry for idempotency key ${JSON.stringify(input.idempotencyKey)} changed concurrently ` +
        `(settlementState=${current?.settlementState ?? "missing"}); refusing transition to ${input.resolution}.`,
    );
  }

  async findById(id: string): Promise<AuditEntry | null> {
    const result = await this.pool.query<AuditRow>(
      `SELECT ${COLUMNS} FROM ${this.table} WHERE id = $1`,
      [id],
    );
    const row = result.rows[0];
    return row !== undefined ? rowToEntry(row) : null;
  }

  async findByIdempotencyKey(agentId: string, key: string): Promise<AuditEntry | null> {
    const result = await this.pool.query<AuditRow>(
      `SELECT ${COLUMNS} FROM ${this.table}
       WHERE agent_id = $1 AND idempotency_key = $2
       ORDER BY created_at DESC
       LIMIT 1`,
      [agentId, key],
    );
    const row = result.rows[0];
    return row !== undefined ? rowToEntry(row) : null;
  }

  async list(query: AuditQuery = {}): Promise<AuditEntry[]> {
    const conditions: string[] = [];
    const params: unknown[] = [];
    const add = (sql: string, value: unknown): void => {
      params.push(value);
      conditions.push(sql.replace("$?", `$${params.length}`));
    };

    if (query.agentId !== undefined) add("agent_id = $?", query.agentId);
    if (query.merchantId !== undefined) add("merchant_id = $?", query.merchantId);
    if (query.outcome !== undefined) add("outcome = $?", query.outcome);
    if (query.fulfillmentState !== undefined) {
      add("fulfillment_state = $?", query.fulfillmentState);
    }
    if (query.unresolved === true) {
      // Same predicate as `isOutstandingExposure` / `canFinalizeEntry`:
      // allowed rows with settlement pending/unknown or a pending-auth reservation.
      conditions.push(
        "outcome = 'allowed' AND (settlement_state IN ('pending', 'unknown') OR auth_state = 'pending')",
      );
    }
    if (query.from !== undefined) add("created_at >= $?::timestamptz", query.from);
    if (query.to !== undefined) add("created_at < $?::timestamptz", query.to);

    let sql = `SELECT ${COLUMNS} FROM ${this.table}`;
    if (conditions.length > 0) sql += ` WHERE ${conditions.join(" AND ")}`;
    sql += " ORDER BY created_at DESC";
    if (query.limit !== undefined) {
      params.push(query.limit);
      sql += ` LIMIT $${params.length}`;
    }

    const result = await this.pool.query<AuditRow>(sql, params);
    return result.rows.map(rowToEntry);
  }
}
