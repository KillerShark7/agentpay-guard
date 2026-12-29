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
  type PaymentAdapter,
  type PaymentChallenge,
} from "./adapter.js";
import { evaluatePolicy } from "./policy.js";
import {
  createAuditEntry,
  isUniqueViolationError,
  type AuditLog,
  type AuditQuery,
} from "./ledger.js";
import { redactSecrets } from "./redact.js";
import type {
  AuditEntry,
  DecisionOutcome,
  Merchant,
  Money,
  PaymentRequest,
  PolicyDecision,
  PolicyRule,
  SpendWindow,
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
   * Default false: only the challenge currency is enforced.
   */
  strictChallengeAmount?: boolean;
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

const WINDOW_MS: Record<SpendWindow, number> = {
  hour: 60 * 60 * 1000,
  day: 24 * 60 * 60 * 1000,
  week: 7 * 24 * 60 * 60 * 1000,
  month: 30 * 24 * 60 * 60 * 1000, // rolling 30 days
};
const SPEND_WINDOWS = Object.keys(WINDOW_MS) as SpendWindow[];
/** Lookback of the largest window; bounds the ledger query in computeSpentInWindow. */
const LARGEST_WINDOW_MS = WINDOW_MS.month;

const MAX_BODY_BYTES = 1_000_000;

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

// --- Rolling window spend ---------------------------------------------------

/**
 * Sums prior settled spend for `agentId` in `currency` within each rolling
 * window ending at `nowIso`.
 *
 * - Only `outcome === "allowed"` entries whose upstream charge succeeded
 *   (`upstreamOk !== false`) count. Blocked attempts, challenge rejections,
 *   and allowed-but-failed settlements never consume budget.
 * - The ledger query is bounded with `from` to the largest window (month),
 *   so history older than a month is never loaded and cost stays flat as an
 *   agent's history grows.
 * - Every bound check compares UTC epoch milliseconds parsed from ISO 8601
 *   timestamps — never raw strings — so offsets (e.g. `+02:00`) and
 *   PostgreSQL TIMESTAMPTZ round-trips cannot introduce timezone drift.
 *   Entries dated in the future are ignored.
 * - Windows with no matching entries are omitted (policy treats them as 0).
 */
async function computeSpentInWindow(
  ledger: AuditLog,
  agentId: string,
  currency: string,
  nowIso: string,
): Promise<Partial<Record<SpendWindow, Money>>> {
  const nowMs = Date.parse(nowIso);
  const from = new Date(nowMs - LARGEST_WINDOW_MS).toISOString();
  const allowed = await ledger.list({ agentId, outcome: "allowed", from });

  // Pre-filter once: settled, same currency, valid timestamp not in the future.
  const settled: Array<{ ts: number; amount: number }> = [];
  for (const entry of allowed) {
    if (entry.upstreamOk === false) continue;
    if (entry.amount.currency !== currency) continue;
    const ts = Date.parse(entry.createdAt);
    if (Number.isNaN(ts) || ts > nowMs) continue;
    settled.push({ ts, amount: entry.amount.amount });
  }

  const totals: Partial<Record<SpendWindow, Money>> = {};
  for (const window of SPEND_WINDOWS) {
    const cutoff = nowMs - WINDOW_MS[window];
    let sum = 0;
    let count = 0;
    for (const entry of settled) {
      if (entry.ts < cutoff) continue;
      sum += entry.amount;
      count += 1;
    }
    if (count > 0) totals[window] = { amount: sum, currency };
  }
  return totals;
}

// --- Server factory ---------------------------------------------------------

export function createGuardServer(options: GuardServerOptions): Server {
  const { rules, ledger, upstreamUrl } = options;
  const adapter: PaymentAdapter = options.adapter ?? new HttpChargeAdapter(upstreamUrl);
  const strictChallengeAmount = options.strictChallengeAmount ?? false;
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
    if (entry.decision.outcome === "allowed" && entry.upstreamOk === false) {
      sendJson(
        res,
        502,
        {
          decision: entry.decision,
          auditId: entry.id,
          error: "UPSTREAM_ERROR",
          upstream: entry.upstream,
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
   * Records a blocked decision in the audit ledger and responds 403 (or
   * replays the winner's entry when another process recorded this
   * idempotency key first). Blocked entries never consume window budget.
   */
  async function recordBlockedAndRespond(
    request: PaymentRequest,
    decision: PolicyDecision,
    res: ServerResponse,
  ): Promise<void> {
    const entry = createAuditEntry(request, decision);
    const winner = await appendOrFindWinner(request, entry);
    if (winner !== null) {
      // Another process recorded this idempotency key first; replay its
      // (blocked) decision instead of writing a duplicate.
      sendReplay(res, winner);
      return;
    }
    sendJson(res, 403, { decision, auditId: entry.id });
  }

  async function processPayment(
    request: PaymentRequest,
    res: ServerResponse,
    challengeHeader?: string,
  ): Promise<void> {
    const now = new Date().toISOString();

    // 0. Challenge verification: when the caller forwarded the upstream's
    // X-Payment-Required header from a 402, verify it against the amount the
    // agent is asking to pay. Anything ambiguous fails closed BEFORE the
    // policy engine or the adapter runs — nothing is signed or settled.
    let paymentChallenge: PaymentChallenge | undefined;
    if (challengeHeader !== undefined) {
      const checked = checkPaymentChallenge(challengeHeader, request.amount, {
        strictAmount: strictChallengeAmount,
      });
      if (!checked.ok) {
        const challengeDecision: PolicyDecision = {
          outcome: "blocked",
          ruleId: null,
          code: checked.code,
          reason: checked.message,
          requestId: request.id,
          evaluatedAt: now,
        };
        await recordBlockedAndRespond(request, challengeDecision, res);
        return;
      }
      paymentChallenge = checked.challenge;
    }

    const spentInWindow = await computeSpentInWindow(ledger, request.agentId, request.amount.currency, now);
    const decision = evaluatePolicy(request, rules, { now, spentInWindow });

    if (decision.outcome === "blocked") {
      await recordBlockedAndRespond(request, decision, res);
      return;
    }

    // Settle through the payment adapter first so the audit entry captures
    // the upstream receipt (or the error payload if settlement failed).
    // Blocked payments never reach the adapter, so `upstream` is absent.
    // A failed settlement leaves the policy decision untouched: entry
    // outcome stays "allowed" with upstreamOk: false.
    const settlement = await adapter.charge({
      request,
      idempotencyKey: request.idempotencyKey,
      ...(paymentChallenge !== undefined ? { paymentChallenge } : {}),
    });
    const entry = createAuditEntry(request, decision, settlement.body, settlement.ok);
    const winner = await appendOrFindWinner(request, entry);
    if (winner !== null) {
      // Lost a cross-process race: another instance inserted this
      // (agentId, idempotencyKey) while we were settling. Discard our own
      // result and replay the winner's stored response. (Adapters forward
      // Idempotency-Key, so a dedupe-aware upstream charges only once.)
      sendReplay(res, winner);
      return;
    }

    if (!settlement.ok) {
      sendJson(res, 502, {
        decision,
        auditId: entry.id,
        error: "UPSTREAM_ERROR",
        upstream: settlement.body,
      });
      return;
    }
    sendJson(res, 200, { decision, auditId: entry.id, upstream: settlement.body });
  }

  async function handlePay(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const request = parsePaymentRequest(await readJson(req));
    const key = request.idempotencyKey;
    const flightKey = key !== undefined ? `${request.agentId}\u0000${key}` : null;

    // Optional 402 challenge forwarded by the agent (the exact header value
    // it received from the paid resource). Repeated headers are joined, so
    // the strict parser rejects them as malformed (fail closed).
    const rawChallenge = req.headers["x-payment-required"];
    const challengeHeader =
      rawChallenge === undefined
        ? undefined
        : Array.isArray(rawChallenge)
          ? rawChallenge.join(", ")
          : rawChallenge;

    // 1. Idempotent replay: return the cached audit entry, never re-charge.
    if (key !== undefined && flightKey !== null) {
      const existing = await ledger.findByIdempotencyKey(request.agentId, key);
      if (existing !== null) {
        sendReplay(res, existing);
        return;
      }
      // Another identical request is mid-flight: wait for it, then replay.
      const pending = inFlight.get(flightKey);
      if (pending !== undefined) {
        await pending;
        const settled = await ledger.findByIdempotencyKey(request.agentId, key);
        if (settled !== null) {
          sendReplay(res, settled);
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
      await processPayment(request, res, challengeHeader);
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
