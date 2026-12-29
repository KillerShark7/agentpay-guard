import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { evaluatePolicy } from "./policy.js";
import { createAuditEntry, type AuditLog, type AuditQuery } from "./ledger.js";
import type {
  AuditEntry,
  DecisionOutcome,
  Merchant,
  Money,
  PaymentRequest,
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
}

const WINDOW_MS: Record<SpendWindow, number> = {
  hour: 60 * 60 * 1000,
  day: 24 * 60 * 60 * 1000,
  week: 7 * 24 * 60 * 60 * 1000,
  month: 30 * 24 * 60 * 60 * 1000, // rolling 30 days
};

const MAX_BODY_BYTES = 1_000_000;
const UPSTREAM_TIMEOUT_MS = 10_000;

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
 * Sums prior "allowed" audit entries for `agentId` in `currency` within each
 * rolling window ending at `nowIso`. Entries whose upstream charge failed
 * (`upstreamOk === false`) are skipped so a failed charge never burns the
 * agent's budget. Windows with no matching entries are omitted (the policy
 * engine treats them as zero spend).
 */
async function computeSpentInWindow(
  ledger: AuditLog,
  agentId: string,
  currency: string,
  nowIso: string,
): Promise<Partial<Record<SpendWindow, Money>>> {
  const nowMs = Date.parse(nowIso);
  const allowed = await ledger.list({ agentId, outcome: "allowed" });
  const totals: Partial<Record<SpendWindow, Money>> = {};

  for (const window of Object.keys(WINDOW_MS) as SpendWindow[]) {
    const cutoff = nowMs - WINDOW_MS[window]!;
    let sum = 0;
    let count = 0;
    for (const entry of allowed) {
      if (entry.upstreamOk === false) continue;
      if (entry.amount.currency !== currency) continue;
      const ts = Date.parse(entry.createdAt);
      if (Number.isNaN(ts) || ts < cutoff || ts > nowMs) continue;
      sum += entry.amount.amount;
      count += 1;
    }
    if (count > 0) totals[window] = { amount: sum, currency };
  }
  return totals;
}

// --- Upstream forwarding ----------------------------------------------------

interface UpstreamResult {
  ok: boolean;
  body: unknown;
}

async function chargeUpstream(
  upstreamUrl: string,
  request: PaymentRequest,
): Promise<UpstreamResult> {
  const url = `${upstreamUrl.replace(/\/+$/, "")}/charge`;
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json" },
      body: JSON.stringify(request),
      signal: AbortSignal.timeout(UPSTREAM_TIMEOUT_MS),
    });
    const text = await response.text();
    let body: unknown;
    try {
      body = text.length > 0 ? (JSON.parse(text) as unknown) : null;
    } catch {
      body = text;
    }
    return { ok: response.ok, body };
  } catch (err) {
    return { ok: false, body: { error: err instanceof Error ? err.message : String(err) } };
  }
}

// --- Server factory ---------------------------------------------------------

export function createGuardServer(options: GuardServerOptions): Server {
  const { rules, ledger, upstreamUrl } = options;

  /**
   * Tracks in-flight payments by `${agentId}\0${idempotencyKey}` so two
   * concurrent requests with the same key cannot both pass the lookup and
   * charge upstream twice. Later arrivals wait, then replay the result.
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

  async function processPayment(request: PaymentRequest, res: ServerResponse): Promise<void> {
    const now = new Date().toISOString();
    const spentInWindow = await computeSpentInWindow(ledger, request.agentId, request.amount.currency, now);
    const decision = evaluatePolicy(request, rules, { now, spentInWindow });

    if (decision.outcome === "blocked") {
      const entry = createAuditEntry(request, decision);
      await ledger.append(entry);
      sendJson(res, 403, { decision, auditId: entry.id });
      return;
    }

    // Forward first so the audit entry captures the upstream receipt (or
    // the error payload if forwarding failed). Blocked payments never reach
    // upstream, so `upstream` is absent on them.
    const upstream = await chargeUpstream(upstreamUrl, request);
    const entry = createAuditEntry(request, decision, upstream.body, upstream.ok);
    await ledger.append(entry);

    if (!upstream.ok) {
      sendJson(res, 502, {
        decision,
        auditId: entry.id,
        error: "UPSTREAM_ERROR",
        upstream: upstream.body,
      });
      return;
    }
    sendJson(res, 200, { decision, auditId: entry.id, upstream: upstream.body });
  }

  async function handlePay(req: IncomingMessage, res: ServerResponse): Promise<void> {
    const request = parsePaymentRequest(await readJson(req));
    const key = request.idempotencyKey;
    const flightKey = key !== undefined ? `${request.agentId}\u0000${key}` : null;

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
      await processPayment(request, res);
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
      await handlePay(req, res);
      return;
    }
    if (method === "GET" && url.pathname === "/audit") {
      await handleAudit(url, res);
      return;
    }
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
      console.error("[agentpay-guard] unhandled error:", err);
      if (!res.headersSent) {
        sendJson(res, 500, { error: "INTERNAL_ERROR", message: "Unexpected server error." });
      } else {
        res.end();
      }
    });
  });
}
