import pg from "pg";
import type { AuditLog, AuditQuery } from "./ledger.js";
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

const SCHEMA_SQL = `
CREATE TABLE IF NOT EXISTS audit_entries (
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
CREATE UNIQUE INDEX IF NOT EXISTS audit_entries_agent_idempotency_idx
  ON audit_entries (agent_id, idempotency_key)
  WHERE idempotency_key IS NOT NULL;
CREATE INDEX IF NOT EXISTS audit_entries_agent_created_idx
  ON audit_entries (agent_id, created_at DESC);
`;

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

/**
 * PostgreSQL-backed AuditLog. Create once per process, call `init()` before
 * first use, and `close()` on shutdown.
 *
 * Unlike InMemoryLedger, a duplicate `(agent_id, idempotency_key)` pair is
 * rejected by the database with a unique-violation error (SQLSTATE 23505),
 * which closes the multi-process idempotency race.
 */
export class PgLedger implements AuditLog {
  private readonly pool: pg.Pool;

  constructor(connectionString: string) {
    this.pool = new Pool({ connectionString });
  }

  /** Creates the table and indexes if they do not already exist. Idempotent. */
  async init(): Promise<void> {
    await this.pool.query(SCHEMA_SQL);
  }

  /** Ends the connection pool. */
  async close(): Promise<void> {
    await this.pool.end();
  }

  async append(entry: AuditEntry): Promise<void> {
    const idempotencyKey = entry.request.idempotencyKey ?? null;
    const upstreamOk = entry.upstreamOk ?? null;
    const upstream = entry.upstream === undefined ? null : JSON.stringify(entry.upstream);
    await this.pool.query(
      `INSERT INTO audit_entries (${COLUMNS})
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
  }

  async findById(id: string): Promise<AuditEntry | null> {
    const result = await this.pool.query<AuditRow>(
      `SELECT ${COLUMNS} FROM audit_entries WHERE id = $1`,
      [id],
    );
    const row = result.rows[0];
    return row !== undefined ? rowToEntry(row) : null;
  }

  async findByIdempotencyKey(agentId: string, key: string): Promise<AuditEntry | null> {
    const result = await this.pool.query<AuditRow>(
      `SELECT ${COLUMNS} FROM audit_entries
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

    let sql = `SELECT ${COLUMNS} FROM audit_entries`;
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
