import type {
  MerchantRule,
  Money,
  PaymentRequest,
  PolicyDecision,
  PolicyRule,
  SpendWindow,
  SpendingLimitRule,
} from "./types.js";

/** Optional inputs to `evaluatePolicy` beyond the request and the rules. */
export interface PolicyContext {
  /** Fixed evaluation time (ISO 8601). Defaults to the current clock time. */
  now?: string;
  /**
   * Cumulative spend already recorded per rolling window (for the requesting
   * agent). Windows not present are treated as zero spend.
   */
  spentInWindow?: Partial<Record<SpendWindow, Money>>;
}

function merchantMatches(request: PaymentRequest, rule: MerchantRule): boolean {
  const { merchant } = request;
  if (rule.merchantIds?.includes(merchant.id)) return true;
  if (merchant.category !== undefined && rule.categories?.includes(merchant.category)) {
    return true;
  }
  return false;
}

/**
 * Evaluates a payment request against the supplied rules and returns a
 * decision. Pure and fail-closed: no I/O, and anything that cannot be
 * verified is blocked.
 *
 * Precedence:
 *   1. No enabled rules at all              -> blocked NO_ACTIVE_RULES
 *   2. Invalid amount (<= 0, non-integer)   -> blocked INVALID_AMOUNT
 *   3. Blocklist merchant match             -> blocked MERCHANT_BLOCKED
 *   4. Allowlist miss (when any exists)     -> blocked MERCHANT_NOT_ALLOWED
 *   5. Spending limits (per-tx, per-window) -> blocked on mismatch / exceeded
 *   6. Otherwise                            -> allowed ALLOWED
 */
export function evaluatePolicy(
  request: PaymentRequest,
  rules: PolicyRule[],
  context?: PolicyContext,
): PolicyDecision {
  const evaluatedAt = context?.now ?? new Date().toISOString();

  const decide = (
    outcome: PolicyDecision["outcome"],
    code: string,
    reason: string,
    ruleId: string | null = null,
  ): PolicyDecision => ({
    outcome,
    ruleId,
    code,
    reason,
    requestId: request.id,
    evaluatedAt,
  });

  const enabledRules = rules.filter((rule) => rule.enabled !== false);

  // Fail closed when nothing is configured.
  if (enabledRules.length === 0) {
    return decide("blocked", "NO_ACTIVE_RULES", "No enabled policy rules; failing closed.");
  }

  // --- Amount sanity ------------------------------------------------------
  // First check after rule presence so NaN / Infinity / negative / float
  // amounts always report INVALID_AMOUNT, never a limit or merchant verdict.
  const amount = request.amount;
  if (!Number.isInteger(amount.amount) || amount.amount <= 0) {
    return decide(
      "blocked",
      "INVALID_AMOUNT",
      `Amount must be a positive integer in minor units; got ${amount.amount}.`,
    );
  }

  // --- Merchant rules -----------------------------------------------------
  const merchantRules = enabledRules.filter(
    (rule): rule is MerchantRule => rule.type === "merchant",
  );

  // (a) Blocklist always wins.
  for (const rule of merchantRules) {
    if (rule.mode === "blocklist" && merchantMatches(request, rule)) {
      return decide(
        "blocked",
        "MERCHANT_BLOCKED",
        `Merchant "${request.merchant.id}" is blocked by rule "${rule.id}".`,
        rule.id,
      );
    }
  }

  // (b) If any allowlist is active, the merchant must match at least one.
  const allowlists = merchantRules.filter((rule) => rule.mode === "allowlist");
  if (allowlists.length > 0 && !allowlists.some((rule) => merchantMatches(request, rule))) {
    return decide(
      "blocked",
      "MERCHANT_NOT_ALLOWED",
      `Merchant "${request.merchant.id}" does not match any active allowlist.`,
      allowlists[0]?.id ?? null,
    );
  }

  // --- Spending limit rules ----------------------------------------------
  const spendingRules = enabledRules.filter(
    (rule): rule is SpendingLimitRule => rule.type === "spending_limit",
  );

  for (const rule of spendingRules) {
    const maxTx = rule.maxPerTransaction;
    if (maxTx !== undefined) {
      if (maxTx.currency !== amount.currency) {
        return decide(
          "blocked",
          "CURRENCY_MISMATCH",
          `Transaction limit is in ${maxTx.currency} but payment is in ${amount.currency}.`,
          rule.id,
        );
      }
      if (amount.amount > maxTx.amount) {
        return decide(
          "blocked",
          "EXCEEDS_TRANSACTION_LIMIT",
          `Amount ${amount.amount} ${amount.currency} exceeds per-transaction limit ${maxTx.amount} ${maxTx.currency}.`,
          rule.id,
        );
      }
    }

    const maxWin = rule.maxPerWindow;
    if (maxWin !== undefined) {
      if (maxWin.limit.currency !== amount.currency) {
        return decide(
          "blocked",
          "CURRENCY_MISMATCH",
          `Window limit is in ${maxWin.limit.currency} but payment is in ${amount.currency}.`,
          rule.id,
        );
      }
      const spent = context?.spentInWindow?.[maxWin.window];
      if (spent !== undefined && spent.currency !== amount.currency) {
        return decide(
          "blocked",
          "CURRENCY_MISMATCH",
          `Recorded ${maxWin.window} spend is in ${spent.currency} but payment is in ${amount.currency}.`,
          rule.id,
        );
      }
      const projected = (spent?.amount ?? 0) + amount.amount;
      if (projected > maxWin.limit.amount) {
        return decide(
          "blocked",
          "EXCEEDS_WINDOW_LIMIT",
          `Projected ${maxWin.window} spend ${projected} ${amount.currency} exceeds window limit ${maxWin.limit.amount} ${maxWin.limit.currency}.`,
          rule.id,
        );
      }
    }
  }

  return decide("allowed", "ALLOWED", "All active policy checks passed.");
}
