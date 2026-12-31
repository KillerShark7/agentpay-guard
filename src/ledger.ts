import { createHash, randomUUID } from "node:crypto";
import type {
  AuditEntry,
  AuthState,
  DecisionOutcome,
  FulfillmentState,
  Money,
  PaymentRequest,
  SettlementState,
  SpendWindow,
} from "./types.js";

/** Filters accepted by `AuditLog.list`. All provided fields are ANDed. */
export interface AuditQuery {
  agentId?: string;
  merchantId?: string;
  outcome?: DecisionOutcome;
  /** Match entries in this fulfillment state (e.g. `"error_after_settlement"`). */
  fulfillmentState?: FulfillmentState;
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
 * Raised when an `AuditLog` write conflicts with an existing row on a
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

// ---------------------------------------------------------------------------
// Rolling-window spend (shared by every AuditLog.admitBudget implementation)
// ---------------------------------------------------------------------------

/** Rolling window lengths used for spending limits. */
export const WINDOW_MS: Record<SpendWindow, number> = {
  hour: 60 * 60 * 1000,
  day: 24 * 60 * 60 * 1000,
  week: 7 * 24 * 60 * 60 * 1000,
  month: 30 * 24 * 60 * 60 * 1000, // rolling 30 days
};
export const SPEND_WINDOWS = Object.keys(WINDOW_MS) as SpendWindow[];
/** Lookback of the largest window; bounds the ledger query behind budget checks. */
export const LARGEST_WINDOW_MS = WINDOW_MS.month;

/** The three lifecycle states recorded on an audit entry. */
export interface AuditLifecycle {
  authState: AuthState;
  settlementState: SettlementState;
  fulfillmentState: FulfillmentState;
}

/**
 * True when a reservation may still be finalized: in-flight / HTTP-202
 * `"pending"`, ambiguous `"unknown"`, or a pre-signing reservation
 * (`settlementState: "none"` + `authState: "pending"`). Once finalized
 * (e.g. `"settled"`) the row's lifecycle is immutable — stale finalizations
 * are refused so a confirmed settlement can never silently regress.
 * `PgLedger.finalizeEntry` enforces the same predicate in its UPDATE's WHERE.
 */
export function canFinalizeEntry(entry: AuditEntry): boolean {
  return (
    entry.settlementState === "pending" ||
    entry.settlementState === "unknown" ||
    (entry.settlementState === "none" && entry.authState === "pending")
  );
}

/**
 * True when an entry is an OUTSTANDING, UNRESOLVED commitment that must keep
 * counting toward available budget until it is resolved — regardless of how
 * old it is:
 * - allowed entries with `settlementState` `"pending"` (in-flight reservation
 *   or HTTP 202 "accepted, not confirmed") or `"unknown"` (ambiguous outcome:
 *   the payment may have executed — never release on uncertainty);
 * - pre-signing reservations with `authState: "pending"`.
 */
export function isOutstandingExposure(entry: AuditEntry): boolean {
  if (entry.outcome !== "allowed") return false;
  if (entry.settlementState === "pending" || entry.settlementState === "unknown") return true;
  if (entry.authState === "pending") return true;
  return false;
}

/**
 * True when an entry is CONFIRMED spend: `settlementState: "settled"` (which
 * includes "settled + error_after_settlement" — funds moved), or, for legacy
 * entries without lifecycle fields, `upstreamOk !== false`. Definitively
 * `"failed"` and `"none"` entries never count.
 */
function isConfirmedWindowSpend(entry: AuditEntry): boolean {
  if (entry.outcome !== "allowed") return false;
  if (entry.settlementState !== undefined) return entry.settlementState === "settled";
  return entry.upstreamOk !== false;
}

/**
 * True when an entry holds or consumes budget at all: confirmed spend (counts
 * inside its rolling window) or an outstanding unresolved exposure (counts in
 * every window until resolved).
 */
export function countsTowardWindow(entry: AuditEntry): boolean {
  return isOutstandingExposure(entry) || isConfirmedWindowSpend(entry);
}

/**
 * Sums budget-consuming entries for `agentId` in `currency` within each
 * rolling window ending at `nowIso`. Two distinct classes count:
 *
 * 1. Confirmed spend inside the rolling window (`settlementState: "settled"`,
 *    or legacy entries with `upstreamOk !== false`). Counted only while
 *    `createdAt >= now - window`; older confirmed spend ages out normally.
 * 2. Outstanding unresolved commitments (`settlementState` `"pending"` or
 *    `"unknown"`, or `authState: "pending"` before finalization). These are
 *    NEVER cut off by the rolling window: an unresolved exposure (e.g. an
 *    "unknown" payment from months ago) keeps reducing available budget in
 *    every window until it is resolved, so uncertainty can never silently
 *    age out of the limits.
 *
 * Every bound check compares UTC epoch milliseconds parsed from ISO 8601
 * timestamps — never raw strings — so offsets and TIMESTAMPTZ round-trips
 * cannot introduce timezone drift. Entries dated slightly in the future
 * still count (a concurrent request's `now` can precede another request's
 * reservation timestamp by a few milliseconds; dropping it would let both
 * pass the same limit). Windows with no matching entries are omitted.
 */
export function summarizeWindowSpend(
  entries: readonly AuditEntry[],
  agentId: string,
  currency: string,
  nowIso: string,
): Partial<Record<SpendWindow, Money>> {
  const nowMs = Date.parse(nowIso);
  const confirmed: Array<{ ts: number; amount: number }> = [];
  let outstandingAmount = 0;
  let outstandingCount = 0;

  for (const entry of entries) {
    if (entry.agentId !== agentId) continue;
    if (entry.outcome !== "allowed") continue;
    if (entry.amount.currency !== currency) continue;
    if (isOutstandingExposure(entry)) {
      outstandingAmount += entry.amount.amount;
      outstandingCount += 1;
      continue;
    }
    if (!isConfirmedWindowSpend(entry)) continue;
    const ts = Date.parse(entry.createdAt);
    if (Number.isNaN(ts)) continue;
    confirmed.push({ ts, amount: entry.amount.amount });
  }

  const totals: Partial<Record<SpendWindow, Money>> = {};
  for (const window of SPEND_WINDOWS) {
    const cutoff = nowMs - WINDOW_MS[window];
    let sum = outstandingAmount;
    let count = outstandingCount;
    for (const entry of confirmed) {
      if (entry.ts < cutoff) continue;
      sum += entry.amount;
      count += 1;
    }
    if (count > 0) totals[window] = { amount: sum, currency };
  }
  return totals;
}

/**
 * Deterministic SHA-256 fingerprint of a payment's economic intent: agent,
 * amount, currency, destination merchant (id + category), and description.
 * Cosmetic fields (request id, timestamps, the idempotency key itself, the
 * display-only merchant name) are excluded so an honest retry fingerprints
 * identically while a key reused for a different intent does not.
 */
export function computeIntentFingerprint(request: PaymentRequest): string {
  const canonical = JSON.stringify({
    agentId: request.agentId,
    amount: request.amount.amount,
    currency: request.amount.currency,
    merchantId: request.merchant.id,
    merchantCategory: request.merchant.category ?? null,
    description: request.description ?? null,
  });
  return createHash("sha256").update(canonical).digest("hex");
}

// ---------------------------------------------------------------------------
// Budget admission / finalization
// ---------------------------------------------------------------------------

/** Input to `AuditLog.admitBudget`. */
export interface BudgetAdmission {
  /** Principal whose rolling-window budget is checked and reserved. */
  agentId: string;
  /** Currency of the payment being admitted (windows are summed per currency). */
  currency: string;
  /** Evaluation time (ISO 8601); rolling-window cutoffs are computed from it. */
  now: string;
  /**
   * Pure callback run while the per-agent budget lock is held, with the
   * freshly computed window spend. Returns the entry to persist: a blocked
   * entry, or an allowed entry with `settlementState: "pending"` (the
   * reservation). Must not perform I/O.
   */
  plan: (spentInWindow: Partial<Record<SpendWindow, Money>>) => AuditEntry;
}

/** Final settlement/fulfillment outcome applied to a pending reservation. */
export interface EntryFinalization extends AuditLifecycle {
  /** Raw upstream response body (or error payload). */
  upstream: unknown;
  /** True only when upstream returned 2xx. */
  upstreamOk: boolean;
  /** Receipt extracted by the adapter (header or body), when present. */
  paymentReceipt?: string;
  /** Settlement transaction hash extracted by the adapter, when present. */
  paymentTxHash?: string;
  /** HTTP status the upstream returned for the settlement attempt (0 = none). */
  upstreamStatus?: number;
}

/**
 * Storage contract for the audit log. `InMemoryLedger` and `PgLedger` both
 * implement it; methods are async to match a real database.
 */
export interface AuditLog {
  /**
   * Appends an entry. Blocked entries are immutable once written.
   * Implementations enforcing a unique `(agent_id, idempotency_key)` must
   * reject a duplicate with an error carrying code "23505" (see
   * `UniqueViolationError`).
   */
  append(entry: AuditEntry): Promise<void>;
  /** Returns matching entries, newest first. */
  list(query?: AuditQuery): Promise<AuditEntry[]>;
  /** Returns a single entry by audit id, or null. */
  findById(id: string): Promise<AuditEntry | null>;
  /**
   * Returns the most recent entry recorded for `agentId` whose request
   * carried the given caller-supplied idempotency key, or null if none.
   * An allowed entry in `settlementState: "pending"` is an in-flight
   * reservation; callers should wait for `finalizeEntry` before replaying it.
   */
  findByIdempotencyKey(agentId: string, key: string): Promise<AuditEntry | null>;
  /**
   * Atomically evaluates and reserves budget for one payment.
   *
   * Implementations MUST serialize concurrent calls for the same `agentId`
   * (PgLedger: one transaction + per-principal advisory lock; InMemoryLedger:
   * no await between reading spend and inserting the reservation) so two
   * in-flight requests cannot both pass the same rolling-window limit before
   * either writes its reservation. Inside that critical section the ledger
   * computes window spend from committed entries (including `pending`
   * reservations), calls `plan`, and inserts the entry it returns. A unique
   * `(agent_id, idempotency_key)` conflict rejects with code "23505"
   * (`UniqueViolationError`) and nothing is written.
   */
  admitBudget(input: BudgetAdmission): Promise<AuditEntry>;
  /**
   * Finalizes a `pending` reservation with its settlement result (upstream
   * body, upstreamOk, and the three lifecycle states) and returns the updated
   * entry. Throws if the entry does not exist.
   */
  finalizeEntry(id: string, update: EntryFinalization): Promise<AuditEntry>;
}

function defaultLifecycle(outcome: DecisionOutcome, upstreamOk: boolean | undefined): AuditLifecycle {
  if (outcome === "blocked") {
    return { authState: "rejected", settlementState: "none", fulfillmentState: "none" };
  }
  if (upstreamOk === true) {
    return { authState: "signed", settlementState: "settled", fulfillmentState: "delivered" };
  }
  if (upstreamOk === false) {
    return { authState: "signed", settlementState: "failed", fulfillmentState: "none" };
  }
  return { authState: "signed", settlementState: "none", fulfillmentState: "none" };
}

/**
 * Builds an AuditEntry from a request, its decision, and (for allowed
 * payments) the raw upstream charge response and whether it succeeded.
 * `upstream` / `upstreamOk` are omitted when undefined so blocked entries
 * stay clean.
 *
 * Lifecycle states: `lifecycle` wins when given. Otherwise they are derived:
 * blocked → rejected/none/none; allowed + upstreamOk true →
 * signed/settled/delivered; allowed + upstreamOk false → signed/failed/none;
 * allowed without a settlement result → signed/none/none.
 */
export function createAuditEntry(
  request: PaymentRequest,
  decision: AuditEntry["decision"],
  upstream?: unknown,
  upstreamOk?: boolean,
  lifecycle?: AuditLifecycle,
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
  const lc = lifecycle ?? defaultLifecycle(decision.outcome, upstreamOk);
  entry.authState = lc.authState;
  entry.settlementState = lc.settlementState;
  entry.fulfillmentState = lc.fulfillmentState;
  entry.intentFingerprint = computeIntentFingerprint(request);
  return entry;
}

/** In-memory implementation of the AuditLog. Data lives only for the process lifetime. */
export class InMemoryLedger implements AuditLog {
  private readonly entries: AuditEntry[] = [];

  async append(entry: AuditEntry): Promise<void> {
    this.entries.push(entry);
  }

  /**
   * Atomic by construction: the whole check-and-insert runs synchronously
   * (no await between reading spend and pushing the reservation), so
   * concurrent requests cannot interleave on Node's single thread.
   */
  admitBudget(input: BudgetAdmission): Promise<AuditEntry> {
    const spentInWindow = summarizeWindowSpend(this.entries, input.agentId, input.currency, input.now);
    const entry = input.plan(spentInWindow);
    this.entries.push(entry);
    return Promise.resolve(entry);
  }

  async finalizeEntry(id: string, update: EntryFinalization): Promise<AuditEntry> {
    const entry = this.entries.find((e) => e.id === id);
    if (entry === undefined) throw new Error(`Audit entry ${id} not found for finalization.`);
    // Same lifecycle guard as PgLedger: only unresolved rows may be
    // finalized, so a confirmed `settled` row can never silently regress
    // (e.g. a stale `failed` finalization). Stale transitions are ignored
    // and the current entry is returned unchanged.
    if (!canFinalizeEntry(entry)) return entry;
    entry.upstream = update.upstream;
    entry.upstreamOk = update.upstreamOk;
    entry.authState = update.authState;
    entry.settlementState = update.settlementState;
    entry.fulfillmentState = update.fulfillmentState;
    if (update.paymentReceipt !== undefined) entry.paymentReceipt = update.paymentReceipt;
    if (update.paymentTxHash !== undefined) entry.paymentTxHash = update.paymentTxHash;
    if (update.upstreamStatus !== undefined) entry.upstreamStatus = update.upstreamStatus;
    return entry;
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
      if (query.fulfillmentState !== undefined && e.fulfillmentState !== query.fulfillmentState) {
        return false;
      }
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
