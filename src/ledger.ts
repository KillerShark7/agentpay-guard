import { randomUUID } from "node:crypto";
import type { AuditEntry, DecisionOutcome, PaymentRequest } from "./types.js";

/** Filters accepted by `AuditLog.list`. All provided fields are ANDed. */
export interface AuditQuery {
  agentId?: string;
  merchantId?: string;
  outcome?: DecisionOutcome;
  /**
   * Inclusive lower bound on `createdAt`. Any valid ISO 8601 timestamp;
   * compared as an instant (UTC epoch), not as a string, so timezone
   * offsets and TIMESTAMPTZ round-trips behave identically across ledgers.
   */
  from?: string;
  /** Exclusive upper bound on `createdAt` (ISO 8601, compared as an instant). */
  to?: string;
  limit?: number;
}

/** PostgreSQL SQLSTATE for unique_violation. */
export const UNIQUE_VIOLATION_CODE = "23505";

/**
 * Raised when an `AuditLog.append` conflicts with an existing row on a
 * unique key — in practice a duplicate `(agent_id, idempotency_key)`. The
 * PostgreSQL SQLSTATE is exposed directly as `code` ("23505") and the
 * original driver error is kept as `cause`.
 */
export class UniqueViolationError extends Error {
  readonly code = UNIQUE_VIOLATION_CODE;

  constructor(message: string, options?: { cause?: unknown }) {
    super(message, options);
    this.name = "UniqueViolationError";
  }
}

/**
 * True when `err` is a PostgreSQL unique_violation (SQLSTATE 23505), checking
 * `err.code` and walking the `cause` chain for wrapped driver errors.
 */
export function isUniqueViolationError(err: unknown): boolean {
  let current: unknown = err;
  for (let depth = 0; depth < 5; depth++) {
    if (current === null || typeof current !== "object") return false;
    if ((current as { code?: unknown }).code === UNIQUE_VIOLATION_CODE) return true;
    current = (current as { cause?: unknown }).cause;
  }
  return false;
}

/**
 * Storage contract for the audit log. `InMemoryLedger` and `PgLedger` both
 * implement it; methods are async to match a real database.
 */
export interface AuditLog {
  /**
   * Appends an entry. Entries are immutable once written. Implementations
   * enforcing a unique `(agent_id, idempotency_key)` must reject a duplicate
   * with an error carrying code "23505" (see `UniqueViolationError`).
   */
  append(entry: AuditEntry): Promise<void>;
  /** Returns matching entries, newest first. */
  list(query?: AuditQuery): Promise<AuditEntry[]>;
  /** Returns a single entry by audit id, or null. */
  findById(id: string): Promise<AuditEntry | null>;
  /**
   * Returns the most recent entry recorded for `agentId` whose request
   * carried the given caller-supplied idempotency key, or null if none.
   */
  findByIdempotencyKey(agentId: string, key: string): Promise<AuditEntry | null>;
}

/**
 * Builds an AuditEntry from a request, its decision, and (for allowed
 * payments) the raw upstream charge response and whether it succeeded.
 * `upstream` / `upstreamOk` are omitted when undefined so blocked entries
 * stay clean.
 */
export function createAuditEntry(
  request: PaymentRequest,
  decision: AuditEntry["decision"],
  upstream?: unknown,
  upstreamOk?: boolean,
): AuditEntry {
  const entry: AuditEntry = {
    id: randomUUID(),
    requestId: request.id,
    agentId: request.agentId,
    merchantId: request.merchant.id,
    amount: request.amount,
    outcome: decision.outcome,
    ruleId: decision.ruleId,
    code: decision.code,
    request,
    decision,
    createdAt: new Date().toISOString(),
  };
  if (upstream !== undefined) entry.upstream = upstream;
  if (upstreamOk !== undefined) entry.upstreamOk = upstreamOk;
  return entry;
}

/** In-memory implementation of the AuditLog. Data lives only for the process lifetime. */
export class InMemoryLedger implements AuditLog {
  private readonly entries: AuditEntry[] = [];

  async append(entry: AuditEntry): Promise<void> {
    this.entries.push(entry);
  }

  async list(query: AuditQuery = {}): Promise<AuditEntry[]> {
    // Time bounds are compared as UTC instants (parsed epoch ms), matching
    // PgLedger's TIMESTAMPTZ semantics — never as raw strings. An unparseable
    // bound or timestamp fails closed (matches nothing).
    const hasRange = query.from !== undefined || query.to !== undefined;
    const fromMs = query.from !== undefined ? Date.parse(query.from) : undefined;
    const toMs = query.to !== undefined ? Date.parse(query.to) : undefined;
    const matched = this.entries.filter((e) => {
      if (query.agentId !== undefined && e.agentId !== query.agentId) return false;
      if (query.merchantId !== undefined && e.merchantId !== query.merchantId) return false;
      if (query.outcome !== undefined && e.outcome !== query.outcome) return false;
      if (hasRange) {
        const ts = Date.parse(e.createdAt);
        if (Number.isNaN(ts)) return false;
        if (fromMs !== undefined && !(ts >= fromMs)) return false;
        if (toMs !== undefined && !(ts < toMs)) return false;
      }
      return true;
    });
    // Newest first.
    matched.reverse();
    return query.limit !== undefined ? matched.slice(0, query.limit) : matched;
  }

  async findById(id: string): Promise<AuditEntry | null> {
    return this.entries.find((e) => e.id === id) ?? null;
  }

  async findByIdempotencyKey(agentId: string, key: string): Promise<AuditEntry | null> {
    // Scan newest -> oldest so the most recent match wins.
    for (let i = this.entries.length - 1; i >= 0; i--) {
      const entry = this.entries[i];
      if (entry !== undefined && entry.agentId === agentId && entry.request.idempotencyKey === key) {
        return entry;
      }
    }
    return null;
  }
}
