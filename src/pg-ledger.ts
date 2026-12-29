import pg from "pg";
import {
  isUniqueViolationError,
  UniqueViolationError,
  type AuditLog,
  type AuditQuery,
} from "./ledger.js";
import { connectionSecrets, redactSecrets } from "./redact.js";
import type {
  AuditEntry,
  DecisionOutcome,
  PaymentRequest,
  PolicyDecision,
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
  upstream
`;

const DEFAULT_TABLE_NAME = "audit_entries";
/**
 * Table names are interpolated into SQL (Postgres cannot bind identifiers),
 * so they are restricted to plain lowercase snake_case identifiers. No dots,
 * quotes, semicolons, or uppercase — which also rules out schema-qualified
 * names; the table is created in the connection's default schema.
 */
const TABLE_NAME_PATTERN = /^[a-z_][a-z0-9_]*$/;

/** Idempotent DDL for a validated table name; index names are scoped to the table. */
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
  upstream JSONB
);
CREATE UNIQUE INDEX IF NOT EXISTS ${table}_agent_idempotency_idx
  ON ${table} (agent_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS ${table}_agent_created_idx
  ON ${table} (agent_id, created_at DESC);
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
  // (blocked entries have neither upstream nor upstreamOk).
  if (row.upstream_ok !== null) entry.upstreamOk = row.upstream_ok;
  if (row.upstream !== null) entry.upstream = row.upstream;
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
    const idempotencyKey = entry.request.idempotencyKey ?? null;
    const upstreamOk = entry.upstreamOk ?? null;
    const upstream = entry.upstream === undefined ? null : JSON.stringify(entry.upstream);
    try {
      await this.pool.query(
        `INSERT INTO ${this.table} (${COLUMNS})
         VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10)`,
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
