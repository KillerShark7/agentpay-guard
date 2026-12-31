/**
 * Seller-side middleware for paid (x402) API endpoints.
 *
 *   const server = createServer(createSellerGuard({
 *     validateInput: (req, body) => …,   // runs BEFORE settlement
 *     settle:        (req, paymentHeader) => …,  // settlement logic (facilitator)
 *     fulfill:       (req, body, settlement) => …,  // the real handler
 *   }));
 *
 * Request flow:
 *   1. Derive a retry key: `Idempotency-Key` header, else `payment-identifier`
 *      header, else SHA-256 of the payment credential (`PAYMENT-SIGNATURE` /
 *      `X-Payment`). No key at all -> 402 PAYMENT_REQUIRED.
 *   2. Completed receipt stored for that key -> replay the stored response
 *      (with `X-Idempotent-Replay: true` and the original `PAYMENT-RESPONSE`)
 *      WITHOUT calling settle or fulfill again.
 *   3. Same key currently in flight -> 409 PAYMENT_IN_PROGRESS (never double-settle).
 *   4. validateInput runs FIRST; a rejection (e.g. 400/422) is returned
 *      immediately with zero settlement calls.
 *   5. Only after validation passes is settle called. A failed settlement is
 *      returned without calling fulfill.
 *   6. fulfill runs and its response is persisted in the receipt store. If
 *      fulfill throws AFTER settlement succeeded, a 500 record carrying the
 *      `PAYMENT-RESPONSE` / tx hash is persisted, so retries can inspect the
 *      receipt instead of re-settling.
 *
 * Zero dependencies: Node built-ins only.
 */
import { createHash } from "node:crypto";
import type { IncomingHttpHeaders, IncomingMessage, ServerResponse } from "node:http";

import { getX402Header } from "../x402-v2.js";

const MAX_BODY_BYTES = 1_000_000;

// --- Public types -----------------------------------------------------------

export interface SellerValidationFailure {
  ok: false;
  /** HTTP status to return (e.g. 400 / 422). */
  status: number;
  body: unknown;
  headers?: Record<string, string>;
}

export type SellerValidationResult = { ok: true } | SellerValidationFailure;

export interface SellerSettlement {
  /** True only when the payment settled (funds moved). */
  ok: boolean;
  paymentTxHash?: string;
  paymentReceipt?: string;
  /** Raw `PAYMENT-RESPONSE` header value (e.g. Base64 x402 v2 SettlementResponse). */
  paymentResponseHeader?: string;
  /** Settlement error detail when `ok` is false. */
  error?: unknown;
}

export interface SellerFulfillmentResponse {
  status: number;
  headers?: Record<string, string>;
  body: unknown;
}

/** Persisted record of a completed (or post-settlement-failed) response. */
export interface StoredSellerReceipt {
  key: string;
  status: number;
  headers: Record<string, string>;
  body: unknown;
  /** Original `PAYMENT-RESPONSE` header value, replayed on retries. */
  paymentResponseHeader?: string;
  paymentTxHash?: string;
  paymentReceipt?: string;
  storedAt: string;
}

/** Pluggable receipt store (swap in PostgreSQL / Redis for multi-process sellers). */
export interface SellerReceiptStore {
  get(key: string): Promise<StoredSellerReceipt | undefined>;
  set(key: string, receipt: StoredSellerReceipt): Promise<void>;
}

/** Default in-memory receipt store. Data lives only for the process lifetime. */
export class InMemorySellerReceiptStore implements SellerReceiptStore {
  private readonly receipts = new Map<string, StoredSellerReceipt>();

  async get(key: string): Promise<StoredSellerReceipt | undefined> {
    return this.receipts.get(key);
  }

  async set(key: string, receipt: StoredSellerReceipt): Promise<void> {
    this.receipts.set(key, receipt);
  }

  get size(): number {
    return this.receipts.size;
  }

  clear(): void {
    this.receipts.clear();
  }
}

export interface SellerGuardOptions {
  /**
   * Runs BEFORE settlement. Returns `{ ok: true }` or a failure
   * `{ ok: false, status, body }` (e.g. 400/422) so invalid requests never
   * trigger settlement.
   */
  validateInput(
    req: IncomingMessage,
    body: unknown,
  ): SellerValidationResult | Promise<SellerValidationResult>;
  /**
   * Invokes the seller's settlement logic. Called at most once per retry key.
   * `paymentHeader` is the `PAYMENT-SIGNATURE` header (or legacy `X-Payment`).
   */
  settle(
    req: IncomingMessage,
    paymentHeader: string | undefined,
  ): SellerSettlement | Promise<SellerSettlement>;
  /** Executes the actual handler after settlement succeeded. */
  fulfill(
    req: IncomingMessage,
    body: unknown,
    settlement: SellerSettlement,
  ): SellerFulfillmentResponse | Promise<SellerFulfillmentResponse>;
  /** Receipt store; defaults to a fresh `InMemorySellerReceiptStore`. */
  store?: SellerReceiptStore;
}

export interface DerivedRetryKey {
  /** Store key, namespaced by its source: `idem:…`, `pid:…`, or `pay:…`. */
  key: string;
  source: "idempotency-key" | "payment-identifier" | "payment-hash";
  /** Payment credential (`PAYMENT-SIGNATURE` or legacy `X-Payment`), when present. */
  paymentHeader?: string;
}

/**
 * Derives the retry key for a request (case-insensitive header lookup):
 * `Idempotency-Key` wins, then `payment-identifier`, then the SHA-256 of the
 * payment credential (`PAYMENT-SIGNATURE` preferred, else `X-Payment`).
 * Returns null when none of them is present.
 */
export function deriveRetryKey(
  headers: Record<string, string | string[] | undefined> | IncomingHttpHeaders,
): DerivedRetryKey | null {
  const record = headers as Record<string, string | string[] | undefined>;
  const idempotencyKey = getX402Header(record, "Idempotency-Key");
  const paymentIdentifier = getX402Header(record, "payment-identifier");
  const paymentHeader =
    getX402Header(record, "PAYMENT-SIGNATURE") ?? getX402Header(record, "X-Payment");
  const paymentPart =
    paymentHeader !== undefined && paymentHeader !== "" ? { paymentHeader } : {};

  if (idempotencyKey !== undefined && idempotencyKey !== "") {
    return { key: `idem:${idempotencyKey}`, source: "idempotency-key", ...paymentPart };
  }
  if (paymentIdentifier !== undefined && paymentIdentifier !== "") {
    return { key: `pid:${paymentIdentifier}`, source: "payment-identifier", ...paymentPart };
  }
  if (paymentHeader !== undefined && paymentHeader !== "") {
    const hash = createHash("sha256").update(paymentHeader).digest("hex");
    return { key: `pay:${hash}`, source: "payment-hash", paymentHeader };
  }
  return null;
}

// --- HTTP helpers -----------------------------------------------------------

function errorMessage(err: unknown): string {
  return err instanceof Error ? err.message : String(err);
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
        reject(new Error(`request body exceeds ${MAX_BODY_BYTES} bytes`));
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

/** JSON body when parseable, otherwise the raw string; undefined for empty bodies. */
function parseBody(raw: string): unknown {
  if (raw.trim() === "") return undefined;
  try {
    return JSON.parse(raw) as unknown;
  } catch {
    return raw;
  }
}

function writeResponse(
  res: ServerResponse,
  status: number,
  headers: Record<string, string>,
  body: unknown,
): void {
  if (res.headersSent) {
    res.end();
    return;
  }
  const isString = typeof body === "string";
  const payload = body === undefined ? "" : isString ? body : JSON.stringify(body);
  const finalHeaders: Record<string, string> = { ...headers };
  const hasContentType = Object.keys(finalHeaders).some(
    (name) => name.toLowerCase() === "content-type",
  );
  if (!hasContentType && body !== undefined) {
    finalHeaders["content-type"] = isString
      ? "text/plain; charset=utf-8"
      : "application/json; charset=utf-8";
  }
  finalHeaders["content-length"] = String(Buffer.byteLength(payload));
  res.writeHead(status, finalHeaders);
  res.end(payload);
}

function writeStoredResponse(
  res: ServerResponse,
  record: StoredSellerReceipt,
  replayed = false,
): void {
  const headers: Record<string, string> = { ...record.headers };
  if (record.paymentResponseHeader !== undefined) {
    headers["PAYMENT-RESPONSE"] = record.paymentResponseHeader;
  }
  if (replayed) headers["X-Idempotent-Replay"] = "true";
  writeResponse(res, record.status, headers, record.body);
}

// --- Middleware factory -----------------------------------------------------

/**
 * Returns a `node:http` request listener that validates input before
 * settling, replays stored responses on retries, and never double-settles a
 * retry key.
 */
export function createSellerGuard(
  options: SellerGuardOptions,
): (req: IncomingMessage, res: ServerResponse) => void {
  const store = options.store ?? new InMemorySellerReceiptStore();
  /** Retry keys currently being validated/settled/fulfilled by this process. */
  const inFlight = new Set<string>();

  async function handle(req: IncomingMessage, res: ServerResponse): Promise<void> {
    // Writes to a socket the client already dropped must not crash the process.
    res.on("error", () => {});

    // 1. Retry key. Without a payment credential or idempotency key there is
    //    nothing safe to settle on: fail closed.
    const derived = deriveRetryKey(req.headers);
    if (derived === null) {
      writeResponse(res, 402, {}, {
        error: "PAYMENT_REQUIRED",
        message:
          "Missing payment credential (PAYMENT-SIGNATURE / X-Payment), Idempotency-Key, or payment-identifier.",
      });
      return;
    }
    const { key, paymentHeader } = derived;

    // 2. Completed earlier (even if the client never saw the response):
    //    replay the stored response and PAYMENT-RESPONSE. Never settle or
    //    fulfill again.
    const existing = await store.get(key);
    if (existing !== undefined) {
      writeStoredResponse(res, existing, true);
      return;
    }

    // 3. Same key in flight: refuse rather than double-settle.
    if (inFlight.has(key)) {
      writeResponse(res, 409, {}, {
        code: "PAYMENT_IN_PROGRESS",
        error: "PAYMENT_IN_PROGRESS",
        safeToResubmitPayment: false,
        message: "An identical payment is already in progress; retry shortly.",
      });
      return;
    }
    inFlight.add(key);

    try {
      let raw: string;
      try {
        raw = await readBody(req);
      } catch (err) {
        writeResponse(res, 413, {}, { error: "PAYLOAD_TOO_LARGE", message: errorMessage(err) });
        return;
      }
      const body = parseBody(raw);

      // 4. Validate BEFORE settling: invalid input never triggers settlement.
      let validation: SellerValidationResult;
      try {
        validation = await options.validateInput(req, body);
      } catch (err) {
        writeResponse(res, 500, {}, { error: "VALIDATION_ERROR", message: errorMessage(err) });
        return;
      }
      if (!validation.ok) {
        writeResponse(res, validation.status, validation.headers ?? {}, validation.body);
        return;
      }

      // 5. Settle. On failure: no fulfillment, nothing cached.
      let settlement: SellerSettlement;
      try {
        settlement = await options.settle(req, paymentHeader);
      } catch (err) {
        writeResponse(res, 502, {}, { error: "SETTLEMENT_ERROR", message: errorMessage(err) });
        return;
      }
      if (settlement.ok !== true) {
        const headers: Record<string, string> =
          settlement.paymentResponseHeader !== undefined
            ? { "PAYMENT-RESPONSE": settlement.paymentResponseHeader }
            : {};
        writeResponse(res, 402, headers, {
          error: "SETTLEMENT_FAILED",
          detail: settlement.error ?? null,
        });
        return;
      }

      const evidence = {
        ...(settlement.paymentResponseHeader !== undefined
          ? { paymentResponseHeader: settlement.paymentResponseHeader }
          : {}),
        ...(settlement.paymentTxHash !== undefined
          ? { paymentTxHash: settlement.paymentTxHash }
          : {}),
        ...(settlement.paymentReceipt !== undefined
          ? { paymentReceipt: settlement.paymentReceipt }
          : {}),
      };

      // 6. Fulfill. If the handler throws AFTER settlement succeeded, persist
      //    a 500 record carrying the receipt / tx hash so retries can inspect
      //    the receipt instead of re-settling.
      let fulfillment: SellerFulfillmentResponse;
      try {
        fulfillment = await options.fulfill(req, body, settlement);
      } catch (err) {
        const record: StoredSellerReceipt = {
          key,
          status: 500,
          headers: {},
          body: {
            error: "FULFILLMENT_FAILED_AFTER_SETTLEMENT",
            message: errorMessage(err),
            ...(settlement.paymentTxHash !== undefined
              ? { paymentTxHash: settlement.paymentTxHash }
              : {}),
            ...(settlement.paymentReceipt !== undefined
              ? { paymentReceipt: settlement.paymentReceipt }
              : {}),
          },
          ...evidence,
          storedAt: new Date().toISOString(),
        };
        await store.set(key, record);
        writeStoredResponse(res, record);
        return;
      }

      const record: StoredSellerReceipt = {
        key,
        status: fulfillment.status,
        headers: fulfillment.headers ?? {},
        body: fulfillment.body,
        ...evidence,
        storedAt: new Date().toISOString(),
      };
      await store.set(key, record);
      writeStoredResponse(res, record);
    } finally {
      inFlight.delete(key);
    }
  }

  return (req, res) => {
    handle(req, res).catch((err: unknown) => {
      if (!res.headersSent) {
        writeResponse(res, 500, {}, { error: "INTERNAL_ERROR", message: errorMessage(err) });
      } else {
        res.end();
      }
    });
  };
}
