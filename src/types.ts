/**
 * Shared types for agentpay-guard.
 *
 * Design notes:
 * - All monetary amounts are integers in minor units (e.g. cents for USD).
 *   Never use floating-point for money.
 * - Timestamps are ISO 8601 strings so they serialize cleanly to JSON and
 *   map directly to PostgreSQL `timestamptz` later.
 */

/** ISO 4217 currency code, e.g. "USD", "EUR". */
export type CurrencyCode = string;

/** An amount of money in minor units of a single currency. */
export interface Money {
  /** Integer minor units (e.g. 1000 = $10.00 for USD). */
  amount: number;
  currency: CurrencyCode;
}

/** The counterparty an agent wants to pay. */
export interface Merchant {
  /** Stable merchant identifier used by matching rules. */
  id: string;
  name: string;
  /** Optional coarse category (e.g. "cloud", "office", "travel"). */
  category?: string;
}

// ---------------------------------------------------------------------------
// Payment request
// ---------------------------------------------------------------------------

/** A single payment an autonomous agent is asking to make. */
export interface PaymentRequest {
  /** Unique id of this request (idempotency / tracing). */
  id: string;
  /** Which agent is requesting the payment. */
  agentId: string;
  /** Who is being paid. */
  merchant: Merchant;
  /** How much, in minor units of one currency. */
  amount: Money;
  /** Optional human-readable description of what is being bought. */
  description?: string;
  /** Caller-supplied key to deduplicate retries. */
  idempotencyKey?: string;
  /** When the request was created (ISO 8601). */
  createdAt: string;
}

// ---------------------------------------------------------------------------
// Policy rules
// ---------------------------------------------------------------------------

/** Rolling window used for cumulative spending limits. */
export type SpendWindow = "hour" | "day" | "week" | "month";

/** Fields common to every rule. */
export interface RuleBase {
  /** Stable rule id, recorded on decisions and audit entries. */
  id: string;
  /** Optional human-readable explanation. */
  description?: string;
  /** Disabled rules are ignored by evaluation. Defaults to true. */
  enabled?: boolean;
}

/** Caps how much can be spent on a single payment and/or over a window. */
export interface SpendingLimitRule extends RuleBase {
  type: "spending_limit";
  /** Optional ceiling for one payment. */
  maxPerTransaction?: Money;
  /** Optional ceiling for cumulative spend within a rolling window. */
  maxPerWindow?: {
    limit: Money;
    window: SpendWindow;
  };
}

/** Allows or blocks merchants by id and/or category. */
export interface MerchantRule extends RuleBase {
  type: "merchant";
  /** "allowlist" = only listed merchants are permitted; "blocklist" = listed merchants are denied. */
  mode: "allowlist" | "blocklist";
  /** Merchant ids this rule matches. */
  merchantIds?: string[];
  /** Merchant categories this rule matches. */
  categories?: string[];
}

/** Discriminated union of all supported policy rules. */
export type PolicyRule = SpendingLimitRule | MerchantRule;

// ---------------------------------------------------------------------------
// Policy decision
// ---------------------------------------------------------------------------

export type DecisionOutcome = "allowed" | "blocked";

/** The result of evaluating a PaymentRequest against the active rules. */
export interface PolicyDecision {
  outcome: DecisionOutcome;
  /** Id of the rule that determined the outcome, or null if no rule matched. */
  ruleId: string | null;
  /** Short machine-friendly code, e.g. "ALLOWED", "EXCEEDS_TRANSACTION_LIMIT". */
  code: string;
  /** Human-readable explanation for logs and audit. */
  reason: string;
  /** Id of the PaymentRequest this decision is about. */
  requestId: string;
  /** When the decision was made (ISO 8601). */
  evaluatedAt: string;
}

// ---------------------------------------------------------------------------
// Payment lifecycle states (three-state tracking on every audit entry)
// ---------------------------------------------------------------------------

/** Authorization state: was this payment's authorization rejected, signed, or still pending? */
export type AuthState = "pending" | "signed" | "rejected";

/**
 * Settlement state: did funds move at the payment rail?
 * - `none`    — never attempted (blocked before settlement)
 * - `pending` — reserved/in-flight (counts toward the budget while held)
 * - `settled` — upstream settled the payment (receipt/tx present, or 2xx)
 * - `failed`  — definitive failure (explicit non-2xx with no settlement evidence)
 * - `unknown` — ambiguous outcome (network error/timeout after sending); treated
 *               as spent, fail-closed, until reconciled
 */
export type SettlementState = "none" | "pending" | "settled" | "failed" | "unknown";

/**
 * Fulfillment state: did the paid resource actually get delivered?
 * `error_after_settlement` flags "paid but failed" discrepancies: settlement
 * succeeded (receipt/tx present) yet the response was an error (e.g. 500/422).
 */
export type FulfillmentState = "none" | "delivered" | "error_after_settlement";

// ---------------------------------------------------------------------------
// Audit log
// ---------------------------------------------------------------------------

/**
 * One immutable record in the audit log: the full request plus the decision
 * that was made about it. Scalar fields are flat so they become columns in
 * PostgreSQL; the nested `request`/`decision` are kept as a JSONB snapshot
 * so future rule changes never rewrite history.
 */
export interface AuditEntry {
  /** Unique id of this audit record. */
  id: string;
  /** Id of the PaymentRequest. */
  requestId: string;
  /** Denormalized for filtering/indexing. */
  agentId: string;
  /** Denormalized for filtering/indexing. */
  merchantId: string;
  /** Denormalized amount in minor units. */
  amount: Money;
  /** Denormalized outcome for filtering. */
  outcome: DecisionOutcome;
  /** Rule that produced the decision, if any. */
  ruleId: string | null;
  /** Decision code, e.g. "ALLOWED", "EXCEEDS_TRANSACTION_LIMIT". */
  code: string;
  /** Full request snapshot at evaluation time. */
  request: PaymentRequest;
  /** Full decision snapshot at evaluation time. */
  decision: PolicyDecision;
  /**
   * Raw body returned by the upstream payment API for an allowed payment
   * (the charge receipt, or an error payload if forwarding failed). Absent
   * on blocked payments, which never reach upstream.
   */
  upstream?: unknown;
  /**
   * Whether the upstream charge succeeded: `true` when upstream returned
   * 2xx, `false` on a network error or non-2xx response. Absent on blocked
   * payments (which never reach upstream). Allowed entries with
   * `upstreamOk === false` do not count toward rolling spend windows.
   */
  upstreamOk?: boolean;
  /** Authorization lifecycle state (absent on legacy entries). */
  authState?: AuthState;
  /** Settlement lifecycle state; `"pending"` marks an active budget reservation. */
  settlementState?: SettlementState;
  /** Fulfillment lifecycle state; `"error_after_settlement"` marks "paid but failed". */
  fulfillmentState?: FulfillmentState;
  /**
   * SHA-256 of the normalized payment intent (agent, amount, currency,
   * merchant id/category, description). Idempotency keys are bound to it: a
   * replay with the same key but a different fingerprint is refused with
   * `409 IDEMPOTENCY_CONFLICT`. Absent on legacy rows.
   */
  intentFingerprint?: string;
  /** Settlement evidence extracted from upstream headers/body (e.g. `X-Payment-Receipt`). */
  paymentReceipt?: string;
  /** Settlement transaction hash extracted from upstream headers/body (e.g. `X-Payment-Tx`). */
  paymentTxHash?: string;
  /** HTTP status returned by upstream for the settlement attempt (0 = no response). */
  upstreamStatus?: number;
  /** When an operator explicitly reconciled this stuck row (ISO 8601). */
  reconciledAt?: string;
  /** Who reconciled it (`--by`, defaults to "cli" / "unknown"). */
  reconciledBy?: string;
  /** Why reconciliation chose its resolution. */
  reconciliationReason?: string;
  /** When the entry was written (ISO 8601). */
  createdAt: string;
}
