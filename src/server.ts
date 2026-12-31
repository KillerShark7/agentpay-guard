import { createHash, timingSafeEqual } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import {
  checkPaymentChallenge,
  HttpChargeAdapter,
  type AdapterChargeResult,
  type PaymentAdapter,
  type PaymentChallenge,
} from "./adapter.js";
import { evaluatePolicy } from "./policy.js";
import {
  computeIntentFingerprint,
  createAuditEntry,
  isUniqueViolationError,
  type AuditLifecycle,
  type AuditLog,
  type AuditQuery,
} from "./ledger.js";
import { redactSecrets } from "./redact.js";
import {
  computeChallengeHashV2,
  getX402Header,
  parsePaymentRequiredV2,
  type PaymentRequiredV2,
} from "./x402-v2.js";
import type {
  AuditEntry,
  DecisionOutcome,
  Merchant,
  Money,
  PaymentRequest,
  PolicyDecision,
  PolicyRule,
} from "./types.js";

export interface GuardServerOptions {
  /** Active policy rules evaluated on every payment. */
  rules: PolicyRule[];
  /** Audit log / idempotency store. */
  ledger: AuditLog;
  /** Base URL of the paid upstream API (we POST to `${upstreamUrl}/charge`). */
  upstreamUrl: string;
  /**
   * Payment rail used to settle allowed payments. Defaults to
   * `new HttpChargeAdapter(upstreamUrl)` (generic `POST /charge`).
   */
  adapter?: PaymentAdapter;
  /**
   * When true, an `X-Payment-Required` challenge sent on `POST /pay` must
   * match the request amount exactly (CHALLENGE_AMOUNT_MISMATCH otherwise).
   * Default false here; `src/index.ts` (`npm start`) defaults it to true.
   * When true AND the x402 adapter is active, the challenge header itself
   * becomes required (CHALLENGE_REQUIRED).
   */
  strictChallengeAmount?: boolean;
  /**
   * Optional allowlist of x402 destination addresses. When configured, an
   * `X-Payment-Required` challenge MUST be present (CHALLENGE_REQUIRED if
   * the header is missing) and MUST pin a `payTo` in this list (exact
   * match) or the payment is blocked with `CHALLENGE_PAY_TO_NOT_ALLOWED`;
   * a challenge without `payTo` also fails closed.
   */
  allowedPayTo?: readonly string[];
  /**
   * Audit bearer token (`AUDIT_BEARER_TOKEN`). When set to a non-empty
   * string, `GET /audit` requires `Authorization: Bearer <token>` and
   * answers 401 otherwise. `POST /pay`, `GET /health`, and unknown routes
   * are unaffected. Leave unset (the default) for frictionless local dev.
   */
  authToken?: string;
  /**
   * Pay bearer token (`PAY_BEARER_TOKEN`). When set to a non-empty string,
   * `POST /pay` requires `Authorization: Bearer <token>` and answers 401
   * otherwise (checked before the body is read or any ledger/adapter work
   * happens). `GET /audit`, `GET /health`, and unknown routes are
   * unaffected; independent of `authToken`. Unset/empty keeps `/pay` open.
   */
  payAuthToken?: string;
}

/** Static 401 used by both bearer-protected routes — never echoes the header or token. */
function sendUnauthorized(res: ServerResponse, route: string): void {
  sendJson(
    res,
    401,
    { error: "UNAUTHORIZED", message: `${route} requires a valid Authorization: Bearer token.` },
    { "www-authenticate": 'Bearer realm="agentpay-guard"' },
  );
}

/**
 * Constant-time comparison of an `Authorization: Bearer <token>` header
 * against the expected token. Hashing both sides first keeps the comparison
 * length-independent. Never logs or echoes the presented value.
 */
function isAuthorized(req: IncomingMessage, expectedToken: string): boolean {
  const header = req.headers["authorization"];
  if (typeof header !== "string") return false;
  const match = /^Bearer\s+(.+)$/i.exec(header.trim());
  if (match === null) return false;
  const presented = createHash("sha256").update(match[1] ?? "").digest();
  const expected = createHash("sha256").update(expectedToken).digest();
  return timingSafeEqual(presented, expected);
}

const MAX_BODY_BYTES = 1_000_000;
/** How long a duplicate request waits for an in-flight reservation to finalize. */
const PENDING_POLL_INTERVAL_MS = 25;
const PENDING_WAIT_TIMEOUT_MS = 5_000;

/**
 * HTTP statuses that definitively prove the upstream rejected the request
 * WITHOUT executing it (no settlement occurred) — the only statuses that may
 * release budget. 408, 422, and every 5xx are deliberately absent: those (and
 * socket errors/timeouts) are AMBIGUOUS — the payment may have executed
 * before the error — and map to `unknown`, which keeps the budget reserved.
 */
const DEFINITIVE_NON_EXECUTION_STATUSES: ReadonlySet<number> = new Set([
  400, 401, 402, 403, 404, 405, 413, 415, 429,
]);

/** Machine-readable fields attached to any `unknown` settlement response/replay. */
const UNKNOWN_SETTLEMENT_FIELDS = {
  code: "SETTLEMENT_UNKNOWN",
  budgetReserved: true,
  safeToResubmitPayment: false,
  nextAction: "CHECK_PAYMENT_STATUS",
} as const;

/**
 * Maps an adapter settlement result to the three lifecycle states:
 * - 2xx → settled + delivered, EXCEPT HTTP 202 (accepted, not confirmed) →
 *   `settlementState: "pending"`, `fulfillmentState: "none"` — budget stays
 *   reserved;
 * - non-2xx WITH settlement evidence (receipt or tx hash in the response) →
 *   settled + `error_after_settlement` ("paid but failed" — the budget stays
 *   consumed because funds moved);
 * - definitively proven non-execution — adapter `nonSettlementProof`, or an
 *   explicit client-error rejection such as 402/403/404/429 → `failed`
 *   (the reservation is released);
 * - EVERYTHING ELSE — receipt-less 422, 408, 500/502/503/504, network
 *   errors and socket timeouts (status 0) — is ambiguous → `unknown`
 *   (never release budget on uncertainty: the payment may have executed).
 *
 * When the upstream sent an x402 v2 `PAYMENT-RESPONSE` (SettlementResponse),
 * it takes precedence over status-based inference:
 * - `errorReason: "settlement_pending"` → settlement `pending` (budget held);
 * - `success: false` WITH a `transaction` hash → `unknown` (budget held);
 * - `success: true` on a 2xx → settled + delivered;
 * - `success: true` on a non-2xx (e.g. 500/422) → settled +
 *   `error_after_settlement` (funds moved; budget stays consumed);
 * - `success: false` without a transaction falls through to the status rules.
 */
function lifecycleForSettlement(settlement: AdapterChargeResult): AuditLifecycle {
  const sr = settlement.settlementResponse;
  if (sr !== undefined) {
    if (sr.errorReason === "settlement_pending") {
      return { authState: "signed", settlementState: "pending", fulfillmentState: "none" };
    }
    if (sr.success === true) {
      if (settlement.ok) {
        return { authState: "signed", settlementState: "settled", fulfillmentState: "delivered" };
      }
      return {
        authState: "signed",
        settlementState: "settled",
        fulfillmentState: "error_after_settlement",
      };
    }
    if (sr.success === false && sr.transaction !== undefined && sr.transaction !== "") {
      return { authState: "signed", settlementState: "unknown", fulfillmentState: "none" };
    }
  }
  if (settlement.ok) {
    if (settlement.status === 202) {
      return { authState: "signed", settlementState: "pending", fulfillmentState: "none" };
    }
    return { authState: "signed", settlementState: "settled", fulfillmentState: "delivered" };
  }
  if (settlement.paymentReceipt !== undefined || settlement.paymentTxHash !== undefined) {
    return {
      authState: "signed",
      settlementState: "settled",
      fulfillmentState: "error_after_settlement",
    };
  }
  if (
    settlement.nonSettlementProof === true ||
    DEFINITIVE_NON_EXECUTION_STATUSES.has(settlement.status)
  ) {
    return { authState: "signed", settlementState: "failed", fulfillmentState: "none" };
  }
  return { authState: "signed", settlementState: "unknown", fulfillmentState: "none" };
}

class HttpError extends Error {
  constructor(
    readonly status: number,
    readonly code: string,
    message: string,
  ) {
    super(message);
  }
}

// --- HTTP helpers -----------------------------------------------------------

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json; charset=utf-8",
    "content-length": Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

function readBody(req: IncomingMessage): Promise<string> {
  return new Promise((resolve, reject) => {
    const chunks: Buffer[] = [];
    let size = 0;
    let settled = false;
    req.on("data", (chunk: Buffer) => {
      if (settled) return;
      size += chunk.length;
      if (size > MAX_BODY_BYTES) {
        settled = true;
        reject(new HttpError(413, "PAYLOAD_TOO_LARGE", "Request body exceeds 1 MB."));
        return;
      }
      chunks.push(chunk);
    });
    req.on("end", () => {
      if (!settled) resolve(Buffer.concat(chunks).toString("utf8"));
    });
    req.on("error", (err) => {
      if (!settled) {
        settled = true;
        reject(err);
      }
    });
  });
}

async function readJson(req: IncomingMessage): Promise<unknown> {
  const text = await readBody(req);
  if (text.trim() === "") {
    throw new HttpError(400, "INVALID_JSON", "Request body must be JSON.");
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new HttpError(400, "INVALID_JSON", "Request body is not valid JSON.");
  }
}

// --- Request parsing --------------------------------------------------------

function requireString(value: unknown, field: string): string {
  if (typeof value !== "string" || value.length === 0) {
    throw new HttpError(400, "INVALID_REQUEST", `${field} must be a non-empty string.`);
  }
  return value;
}

function optionalString(value: unknown, field: string): string | undefined {
  if (value === undefined || value === null) return undefined;
  if (typeof value !== "string") {
    throw new HttpError(400, "INVALID_REQUEST", `${field} must be a string.`);
  }
  return value;
}

/**
 * Structurally validates the JSON body as a PaymentRequest. Amount *value*
 * sanity (positive integer, etc.) is left to the policy engine so that it
 * surfaces as a 403 INVALID_AMOUNT decision rather than a 400.
 */
function parsePaymentRequest(raw: unknown): PaymentRequest {
  if (typeof raw !== "object" || raw === null || Array.isArray(raw)) {
    throw new HttpError(400, "INVALID_REQUEST", "Request body must be a JSON object.");
  }
  const r = raw as Record<string, unknown>;

  const id = requireString(r["id"], "id");
  const agentId = requireString(r["agentId"], "agentId");

  const merchantRaw = r["merchant"];
  if (typeof merchantRaw !== "object" || merchantRaw === null || Array.isArray(merchantRaw)) {
    throw new HttpError(400, "INVALID_REQUEST", "merchant must be an object.");
  }
  const m = merchantRaw as Record<string, unknown>;
  const merchant: Merchant = {
    id: requireString(m["id"], "merchant.id"),
    name: requireString(m["name"], "merchant.name"),
  };
  const category = optionalString(m["category"], "merchant.category");
  if (category !== undefined) merchant.category = category;

  const amountRaw = r["amount"];
  if (typeof amountRaw !== "object" || amountRaw === null || Array.isArray(amountRaw)) {
    throw new HttpError(400, "INVALID_REQUEST", "amount must be an object.");
  }
  const a = amountRaw as Record<string, unknown>;
  const amountValue = a["amount"];
  if (typeof amountValue !== "number") {
    throw new HttpError(400, "INVALID_REQUEST", "amount.amount must be a number.");
  }
  const amount: Money = {
    amount: amountValue,
    currency: requireString(a["currency"], "amount.currency"),
  };

  const description = optionalString(r["description"], "description");
  const idempotencyKey = optionalString(r["idempotencyKey"], "idempotencyKey");
  const createdAt = optionalString(r["createdAt"], "createdAt") ?? new Date().toISOString();

  const request: PaymentRequest = { id, agentId, merchant, amount, createdAt };
  if (description !== undefined) request.description = description;
  if (idempotencyKey !== undefined && idempotencyKey.length > 0) {
    request.idempotencyKey = idempotencyKey;
  }
  return request;
}

// --- Server factory ---------------------------------------------------------

export function createGuardServer(options: GuardServerOptions): Server {
  const { rules, ledger, upstreamUrl } = options;
  const adapter: PaymentAdapter = options.adapter ?? new HttpChargeAdapter(upstreamUrl);
  const strictChallengeAmount = options.strictChallengeAmount ?? false;
  const allowedPayTo = options.allowedPayTo;
  const auditAuthToken =
    options.authToken !== undefined && options.authToken !== "" ? options.authToken : undefined;
  const payAuthToken =
    options.payAuthToken !== undefined && options.payAuthToken !== "" ? options.payAuthToken : undefined;

  /**
   * Tracks in-flight payments by `${agentId}\0${idempotencyKey}` so two
   * concurrent requests with the same key cannot both pass the lookup and
   * charge upstream twice. Later arrivals wait, then replay the result.
   * This only covers requests handled by THIS process; across processes the
   * ledger's unique (agent_id, idempotency_key) index arbitrates instead —
   * see `appendOrFindWinner`.
   */
  const inFlight = new Map<string, Promise<void>>();

  /**
   * Replays a cached audit entry. The HTTP status mirrors the original
   * result: 403 for blocked, 502 when the payment was allowed but the
   * upstream charge failed, 200 for a successful charge. The body always
   * carries the original decision, audit id, stored upstream response, and
   * `replayed`.
   */
  function sendReplay(res: ServerResponse, entry: AuditEntry): void {
    if (
      entry.decision.outcome === "allowed" &&
      (entry.upstreamOk === false || entry.settlementState === "unknown")
    ) {
      // Unknown-outcome replays carry explicit machine-readable safety fields
      // so callers know the budget is still reserved and must not resubmit.
      // (An `unknown` settlement is replayed as 502 even when the original
      // upstream HTTP status was 2xx.)
      const unknownFields =
        entry.settlementState === "unknown" ? UNKNOWN_SETTLEMENT_FIELDS : {};
      sendJson(
        res,
        502,
        {
          decision: entry.decision,
          auditId: entry.id,
          error: "UPSTREAM_ERROR",
          upstream: entry.upstream,
          ...unknownFields,
          replayed: true,
        },
        { "x-idempotent-replay": "true" },
      );
      return;
    }

    const status = entry.outcome === "blocked" ? 403 : 200;
    sendJson(
      res,
      status,
      {
        decision: entry.decision,
        auditId: entry.id,
        upstream: entry.upstream,
        replayed: true,
      },
      { "x-idempotent-replay": "true" },
    );
  }

  /**
   * Appends the entry, or — when another process already recorded the same
   * (agentId, idempotencyKey) and the ledger rejects with a unique violation
   * (SQLSTATE 23505) — returns the winning entry so the caller can replay it
   * instead of failing with a 500. Returns null when our entry was written.
   * Any other error, or a 23505 with no visible winner, is rethrown.
   */
  async function appendOrFindWinner(
    request: PaymentRequest,
    entry: AuditEntry,
  ): Promise<AuditEntry | null> {
    try {
      await ledger.append(entry);
      return null;
    } catch (err) {
      const key = request.idempotencyKey;
      if (key !== undefined && isUniqueViolationError(err)) {
        const winner = await ledger.findByIdempotencyKey(request.agentId, key);
        if (winner !== null) return winner;
      }
      throw err;
    }
  }

  /**
   * Legacy rows written before fingerprints were persisted cannot be
   * verified against an intent; they replay as before. Every new entry
   * carries `intentFingerprint`, so a key reused with a different intent is
   * refused.
   */
  function fingerprintsMatch(entry: AuditEntry, expected: string): boolean {
    return entry.intentFingerprint === undefined || entry.intentFingerprint === expected;
  }

  function sendIdempotencyConflict(res: ServerResponse): void {
    sendJson(res, 409, {
      code: "IDEMPOTENCY_CONFLICT",
      safeToResubmitPayment: false,
      message:
        "This idempotency key was already used with a different payment intent (amount, destination, or description).",
    });
  }

  /**
   * Replays a cached entry. First verifies the idempotency key belongs to the
   * same payment intent (`expectedFingerprint`) — same key + different intent
   * answers 409 IDEMPOTENCY_CONFLICT. If the entry is still an in-flight
   * pre-signing reservation (`authState: "pending"` — another request,
   * possibly in another process, is mid-settlement), polls the ledger until
   * it finalizes, re-verifies the fingerprint, then replays the final entry.
   * Answers 409 PAYMENT_IN_PROGRESS if it does not finalize in time.
   */
  async function replayWhenFinal(
    res: ServerResponse,
    initial: AuditEntry,
    expectedFingerprint: string,
  ): Promise<void> {
    if (!fingerprintsMatch(initial, expectedFingerprint)) {
      sendIdempotencyConflict(res);
      return;
    }
    let entry: AuditEntry | null = initial;
    if (initial.authState === "pending") {
      const key = initial.request.idempotencyKey;
      const deadline = Date.now() + PENDING_WAIT_TIMEOUT_MS;
      entry = null;
      if (key !== undefined) {
        for (;;) {
          const fresh = await ledger.findByIdempotencyKey(initial.agentId, key);
          if (fresh === null || fresh.authState !== "pending") {
            entry = fresh;
            break;
          }
          if (Date.now() >= deadline) break;
          await new Promise<void>((resolve) => setTimeout(resolve, PENDING_POLL_INTERVAL_MS));
        }
      }
      if (entry === null) {
        sendJson(res, 409, {
          code: "PAYMENT_IN_PROGRESS",
          error: "PAYMENT_IN_PROGRESS",
          safeToResubmitPayment: false,
          nextAction: "CHECK_PAYMENT_STATUS",
          message:
            "An identical payment is still in progress or unresolved; check its status or wait for reconciliation before resubmitting.",
        });
        return;
      }
      if (!fingerprintsMatch(entry, expectedFingerprint)) {
        sendIdempotencyConflict(res);
        return;
      }
    }
    sendReplay(res, entry);
  }

  /**
   * Records a blocked decision in the audit ledger and responds 403 (or
   * replays the winner's entry when another process recorded this
   * idempotency key first). Blocked entries never consume window budget.
   * Used for challenge rejections, which are decided before budget admission.
   */
  async function recordBlockedAndRespond(
    request: PaymentRequest,
    decision: PolicyDecision,
    res: ServerResponse,
  ): Promise<void> {
    const entry = createAuditEntry(request, decision);
    const winner = await appendOrFindWinner(request, entry);
    if (winner !== null) {
      // Another request recorded this idempotency key first; replay its
      // decision (unless the key was reused for a different intent).
      await replayWhenFinal(res, winner, computeIntentFingerprint(request));
      return;
    }
    sendJson(res, 403, { decision, auditId: entry.id });
  }

  async function processPayment(
    request: PaymentRequest,
    res: ServerResponse,
    challengeHeader?: string,
    paymentRequiredV2Header?: string,
  ): Promise<void> {
    const now = new Date().toISOString();
    const intentFingerprint = computeIntentFingerprint(request);

    const blockChallenge = async (code: string, reason: string): Promise<void> => {
      const challengeDecision: PolicyDecision = {
        outcome: "blocked",
        ruleId: null,
        code,
        reason,
        requestId: request.id,
        evaluatedAt: now,
      };
      await recordBlockedAndRespond(request, challengeDecision, res);
    };

    // 0. Challenge verification (quote check): when the caller forwarded the
    // upstream's challenge from a 402 — the legacy X-Payment-Required header
    // or the official x402 v2 PAYMENT-REQUIRED Base64 JSON header — verify it
    // against the amount the agent is asking to pay, pin `payTo` when an
    // allowlist is configured, and capture the deterministic challengeHash.
    // Anything ambiguous fails closed BEFORE policy evaluation, budget
    // reservation, or signing. X402Adapter re-verifies the hash immediately
    // before signing.
    //
    // Fail closed when a challenge header is REQUIRED but missing:
    //  - allowedPayTo is configured (omitting the header would otherwise
    //    bypass the destination allowlist entirely), or
    //  - the x402 adapter is used in strict mode (strictChallengeAmount).
    const challengeRequired =
      allowedPayTo !== undefined || (adapter.name === "x402" && strictChallengeAmount);
    let paymentChallenge: PaymentChallenge | undefined;

    if (paymentRequiredV2Header !== undefined) {
      // x402 v2 flow takes precedence when PAYMENT-REQUIRED is present.
      let parsed: PaymentRequiredV2;
      try {
        parsed = parsePaymentRequiredV2(paymentRequiredV2Header);
      } catch (err) {
        await blockChallenge(
          "CHALLENGE_MALFORMED",
          `Invalid PAYMENT-REQUIRED header: ${err instanceof Error ? err.message : String(err)}`,
        );
        return;
      }
      // The amount being signed must exactly match one of the accepted
      // requirements (atomic units).
      const amountMatches = parsed.accepts.filter(
        (entry) => entry.amount === String(request.amount.amount),
      );
      if (amountMatches.length === 0) {
        await blockChallenge(
          "CHALLENGE_AMOUNT_MISMATCH",
          `Payment amount ${request.amount.amount} does not match any accepted requirement (${parsed.accepts
            .map((entry) => entry.amount)
            .join(", ")}).`,
        );
        return;
      }
      // Fail-closed destination pinning: when allowedPayTo is configured,
      // only accepted entries paying an allowlisted address may be selected.
      const candidates =
        allowedPayTo !== undefined
          ? amountMatches.filter((entry) => allowedPayTo.includes(entry.payTo))
          : amountMatches;
      if (candidates.length === 0) {
        await blockChallenge(
          "CHALLENGE_PAY_TO_NOT_ALLOWED",
          `PAYMENT-REQUIRED payTo address(es) ${amountMatches
            .map((entry) => entry.payTo)
            .join(", ")} are not in the allowedPayTo list.`,
        );
        return;
      }
      const selected = candidates[0]!;
      paymentChallenge = {
        header: paymentRequiredV2Header,
        amount: { amount: request.amount.amount, currency: request.amount.currency },
        payTo: selected.payTo,
        chain: selected.network,
        token: selected.asset,
        challengeHash: computeChallengeHashV2(selected, parsed.resource.url),
        v2: { requirement: selected, resourceUrl: parsed.resource.url },
      };
    } else if (challengeHeader === undefined && challengeRequired) {
      await blockChallenge(
        "CHALLENGE_REQUIRED",
        allowedPayTo !== undefined
          ? "X-Payment-Required (or PAYMENT-REQUIRED) challenge header is required when allowedPayTo is configured."
          : "X-Payment-Required (or PAYMENT-REQUIRED) challenge header is required for x402 settlement in strict mode.",
      );
      return;
    } else if (challengeHeader !== undefined) {
      const checked = checkPaymentChallenge(challengeHeader, request.amount, {
        strictAmount: strictChallengeAmount,
        allowedPayTo,
      });
      if (!checked.ok) {
        await blockChallenge(checked.code, checked.message);
        return;
      }
      paymentChallenge = { ...checked.challenge, challengeHash: checked.challengeHash };
    }

    // 1. Atomically evaluate policy against fresh spend AND reserve budget.
    // The ledger serializes this per agent (PgLedger: transaction +
    // advisory lock), so two concurrent payments cannot both pass the same
    // rolling-window limit. `plan` returns a blocked entry (403) or an
    // allowed PRE-SIGNING RESERVATION: `authState: "pending"`,
    // `settlementState: "none"` — nothing has been signed or sent yet. It
    // counts against the budget (pending-auth reservations are outstanding
    // exposures) until `finalizeEntry` records the settlement outcome.
    let decision: PolicyDecision | undefined;
    let admitted: AuditEntry;
    try {
      admitted = await ledger.admitBudget({
        agentId: request.agentId,
        currency: request.amount.currency,
        now,
        plan: (spentInWindow) => {
          const d = evaluatePolicy(request, rules, { now, spentInWindow });
          decision = d;
          if (d.outcome === "blocked") return createAuditEntry(request, d);
          return createAuditEntry(request, d, undefined, undefined, {
            authState: "pending",
            settlementState: "none",
            fulfillmentState: "none",
          });
        },
      });
    } catch (err) {
      // Lost an idempotency race inside the reservation transaction: replay
      // the winner's entry (409 if the key was reused for a different intent).
      const key = request.idempotencyKey;
      if (key !== undefined && isUniqueViolationError(err)) {
        const winner = await ledger.findByIdempotencyKey(request.agentId, key);
        if (winner !== null) {
          await replayWhenFinal(res, winner, intentFingerprint);
          return;
        }
      }
      throw err;
    }
    if (decision === undefined) throw new Error("admitBudget did not invoke plan.");

    if (admitted.outcome === "blocked") {
      sendJson(res, 403, { decision, auditId: admitted.id });
      return;
    }

    // 2. Settle through the payment adapter. The amount is already reserved
    // in the ledger; blocked payments never reach the adapter, so `upstream`
    // is absent on them. A failed settlement leaves the policy decision
    // untouched: entry outcome stays "allowed" with upstreamOk: false, and
    // the lifecycle states record whether money actually moved.
    const settlement = await adapter.charge({
      request,
      idempotencyKey: request.idempotencyKey,
      ...(paymentChallenge !== undefined ? { paymentChallenge } : {}),
    });

    // 3. Finalize the reservation with its lifecycle states and evidence
    // (receipt / tx hash / upstream HTTP status). Ambiguous outcomes stay
    // `unknown` and keep the budget reserved.
    const finalized = await ledger.finalizeEntry(admitted.id, {
      upstream: settlement.body,
      upstreamOk: settlement.ok,
      paymentReceipt: settlement.paymentReceipt,
      paymentTxHash: settlement.paymentTxHash,
      upstreamStatus: settlement.status,
      ...lifecycleForSettlement(settlement),
    });

    if (!settlement.ok || finalized.settlementState === "unknown") {
      // Any failed OR unknown settlement is answered 502; unknown outcomes
      // carry the machine-readable SETTLEMENT_UNKNOWN fields (an `unknown`
      // settlement is answered 502 even when the upstream HTTP status was 2xx,
      // e.g. PAYMENT-RESPONSE `success: false` with a transaction hash).
      const unknownFields =
        finalized.settlementState === "unknown" ? UNKNOWN_SETTLEMENT_FIELDS : {};
      sendJson(res, 502, {
        decision,
        auditId: finalized.id,
        error: "UPSTREAM_ERROR",
        upstream: settlement.body,
        ...unknownFields,
      });
      return;
    }
    sendJson(res, 200, { decision, auditId: finalized.id, upstream: settlement.body });
  }

  async function handlePay(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const request = parsePaymentRequest(await readJson(req));
    const key = request.idempotencyKey;
    const flightKey = key !== undefined ? `${request.agentId}\u0000${key}` : null;

    // Optional 402 challenge headers forwarded by the agent: the legacy
    // X-Payment-Required header and/or the official x402 v2 PAYMENT-REQUIRED
    // Base64 JSON header. Lookup is case-insensitive; repeated headers are
    // joined so strict parsing rejects them as malformed (fail closed).
    const challengeHeader = getX402Header(req.headers, "X-Payment-Required");
    const paymentRequiredV2Header = getX402Header(req.headers, "PAYMENT-REQUIRED");

    // 1. Idempotent replay: return the cached audit entry, never re-charge.
    // The key is bound to the payment intent fingerprint: replaying with a
    // different intent answers 409 IDEMPOTENCY_CONFLICT. A pending
    // reservation is waited on until it finalizes (see replayWhenFinal).
    if (key !== undefined && flightKey !== null) {
      const intentFingerprint = computeIntentFingerprint(request);
      const existing = await ledger.findByIdempotencyKey(request.agentId, key);
      if (existing !== null) {
        await replayWhenFinal(res, existing, intentFingerprint);
        return;
      }
      // Another identical request is mid-flight: wait for it, then replay.
      const pending = inFlight.get(flightKey);
      if (pending !== undefined) {
        await pending;
        const settled = await ledger.findByIdempotencyKey(request.agentId, key);
        if (settled !== null) {
          await replayWhenFinal(res, settled, intentFingerprint);
          return;
        }
        // The in-flight request never produced an entry (unexpected); fall
        // through and process this one normally.
      }
    }

    let release: (() => void) | undefined;
    if (flightKey !== null) {
      const gate = new Promise<void>((resolve) => {
        release = resolve;
      });
      inFlight.set(flightKey, gate);
    }

    try {
      await processPayment(request, res, challengeHeader, paymentRequiredV2Header);
    } finally {
      if (flightKey !== null) {
        inFlight.delete(flightKey);
      }
      release?.();
    }
  }

  async function handleAudit(url: URL, res: ServerResponse): Promise<void> {
    const query: AuditQuery = {};

    const agentId = url.searchParams.get("agentId");
    if (agentId !== null && agentId !== "") query.agentId = agentId;

    const merchantId = url.searchParams.get("merchantId");
    if (merchantId !== null && merchantId !== "") query.merchantId = merchantId;

    const outcome = url.searchParams.get("outcome");
    if (outcome !== null && outcome !== "") {
      if (outcome !== "allowed" && outcome !== "blocked") {
        throw new HttpError(400, "INVALID_QUERY", "outcome must be 'allowed' or 'blocked'.");
      }
      query.outcome = outcome satisfies DecisionOutcome;
    }

    // Operators use ?fulfillmentState=error_after_settlement to spot
    // "paid but failed" discrepancies.
    const fulfillmentState = url.searchParams.get("fulfillmentState");
    if (fulfillmentState !== null && fulfillmentState !== "") {
      if (
        fulfillmentState !== "none" &&
        fulfillmentState !== "delivered" &&
        fulfillmentState !== "error_after_settlement"
      ) {
        throw new HttpError(
          400,
          "INVALID_QUERY",
          "fulfillmentState must be 'none', 'delivered', or 'error_after_settlement'.",
        );
      }
      query.fulfillmentState = fulfillmentState;
    }

    const limitRaw = url.searchParams.get("limit");
    if (limitRaw !== null && limitRaw !== "") {
      const limit = Number(limitRaw);
      if (!Number.isInteger(limit) || limit <= 0) {
        throw new HttpError(400, "INVALID_QUERY", "limit must be a positive integer.");
      }
      query.limit = limit;
    }

    const entries = await ledger.list(query);
    sendJson(res, 200, entries);
  }

  async function handleRequest(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const url = new URL(req.url ?? "/", "http://agentpay-guard.local");
    const method = req.method ?? "GET";

    if (method === "POST" && url.pathname === "/pay") {
      // Checked before the body is read or anything is evaluated/audited, so
      // unauthenticated callers cannot probe validation or policy behavior.
      if (payAuthToken !== undefined && !isAuthorized(req, payAuthToken)) {
        sendUnauthorized(res, "POST /pay");
        return;
      }
      await handlePay(req, res);
      return;
    }
    if (method === "GET" && url.pathname === "/audit") {
      if (auditAuthToken !== undefined && !isAuthorized(req, auditAuthToken)) {
        sendUnauthorized(res, "GET /audit");
        return;
      }
      await handleAudit(url, res);
      return;
    }
    // /health stays unauthenticated so probes keep working.
    if (method === "GET" && url.pathname === "/health") {
      sendJson(res, 200, { ok: true });
      return;
    }
    sendJson(res, 404, { error: "NOT_FOUND", message: `No route for ${method} ${url.pathname}.` });
  }

  return createServer((req, res) => {
    handleRequest(req, res).catch((err: unknown) => {
      if (err instanceof HttpError) {
        if (!res.headersSent) {
          sendJson(res, err.status, { error: err.code, message: err.message });
        }
        return;
      }
      // Log only the error name/message, with any configured token redacted
      // (never the raw error object, headers, or request contents).
      const summary = err instanceof Error ? `${err.name}: ${err.message}` : "non-error thrown";
      console.error("[agentpay-guard] unhandled error:", redactSecrets(summary, [auditAuthToken, payAuthToken]));
      if (!res.headersSent) {
        sendJson(res, 500, { error: "INTERNAL_ERROR", message: "Unexpected server error." });
      } else {
        res.end();
      }
    });
  });
}
