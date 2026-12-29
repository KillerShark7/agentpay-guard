import { randomUUID } from "node:crypto";
import type { AuditEntry, DecisionOutcome, PaymentRequest } from "./types.js";

/** Filters accepted by `AuditLog.list`. All provided fields are ANDed. */
export interface AuditQuery {
  agentId?: string;
  merchantId?: string;
  outcome?: DecisionOutcome;
  /** Inclusive lower bound on `createdAt` (ISO 8601). */
  from?: string;
  /** Exclusive upper bound on `createdAt` (ISO 8601). */
  to?: string;
  limit?: number;
}

/**
 * Storage contract for the audit log. The in-memory ledger implements this
 * today; a PostgreSQL-backed implementation can be dropped in later without
 * touching callers. Methods are async to match a real database.
 */
export interface AuditLog {
  /** Appends an entry. Entries are immutable once written. */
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
    const matched = this.entries.filter((e) => {
      if (query.agentId !== undefined && e.agentId !== query.agentId) return false;
      if (query.merchantId !== undefined && e.merchantId !== query.merchantId) return false;
      if (query.outcome !== undefined && e.outcome !== query.outcome) return false;
      if (query.from !== undefined && e.createdAt < query.from) return false;
      if (query.to !== undefined && e.createdAt >= query.to) return false;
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
