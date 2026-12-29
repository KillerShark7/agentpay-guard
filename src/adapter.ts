import { createHash } from "node:crypto";
import type { Money, PaymentRequest } from "./types.js";

/**
 * Payment adapters turn an allowed PaymentRequest into an upstream charge.
 * They never touch policy decisions — the guard decides, the adapter settles.
 * Any non-2xx response or network failure is reported as `ok: false` so the
 * audit entry keeps `upstreamOk: false` and replays stay 502.
 */

/** Parsed metadata from an upstream HTTP 402 response (X-Payment-Required). */
export interface PaymentChallenge {
  /** Raw header value, e.g. "500 USD". */
  header: string;
  /** Parsed amount in minor units when the header matches "<integer> <CURRENCY>". */
  amount?: Money;
}

/** A successfully parsed challenge: the amount is always present and positive. */
export interface ParsedPaymentChallenge extends PaymentChallenge {
  amount: Money;
}

/** Why a challenge header was rejected. All of these fail closed (403). */
export type ChallengeErrorCode =
  | "CHALLENGE_MALFORMED"
  | "CHALLENGE_INVALID_AMOUNT"
  | "CHALLENGE_CURRENCY_MISMATCH"
  | "CHALLENGE_AMOUNT_MISMATCH";

export type PaymentChallengeParseResult =
  | { ok: true; challenge: ParsedPaymentChallenge }
  | {
      ok: false;
      code: "CHALLENGE_MALFORMED" | "CHALLENGE_INVALID_AMOUNT";
      message: string;
    };

const CHALLENGE_PATTERN = /^(-?\d+)\s+([A-Z]{3})$/;

/**
 * Strictly parses an X-Payment-Required header ("<minor units> <CURRENCY>").
 * Unlike `parsePaymentChallenge`, it never silently drops an unparseable
 * amount: malformed headers (`CHALLENGE_MALFORMED`) and non-positive /
 * unsafe amounts (`CHALLENGE_INVALID_AMOUNT`) are distinguished by code.
 */
export function parsePaymentChallengeStrict(header: string): PaymentChallengeParseResult {
  const match = CHALLENGE_PATTERN.exec(header.trim());
  if (match === null) {
    return {
      ok: false,
      code: "CHALLENGE_MALFORMED",
      message: `X-Payment-Required must look like "<positive integer minor units> <ISO 4217 currency>", e.g. "500 USD"; got ${JSON.stringify(header)}.`,
    };
  }
  const amount = Number(match[1]);
  const currency = match[2] ?? "";
  if (!Number.isSafeInteger(amount) || amount <= 0) {
    return {
      ok: false,
      code: "CHALLENGE_INVALID_AMOUNT",
      message: `X-Payment-Required amount must be a positive integer in minor units; got ${JSON.stringify(header)}.`,
    };
  }
  return { ok: true, challenge: { header, amount: { amount, currency } } };
}

/**
 * Lenient parser kept for callers that only want best-effort metadata: sets
 * `amount` only when the header parses strictly; otherwise returns just the
 * raw header. Use `parsePaymentChallengeStrict` / `checkPaymentChallenge`
 * whenever the challenge gates a payment.
 */
export function parsePaymentChallenge(header: string): PaymentChallenge {
  const parsed = parsePaymentChallengeStrict(header);
  return parsed.ok ? parsed.challenge : { header };
}

export interface ChallengeCheckOptions {
  /**
   * When true, the challenge amount must equal the request amount exactly.
   * When false (default), any positive challenge amount in the same currency
   * is accepted; only the currency is enforced.
   */
  strictAmount?: boolean;
}

export type ChallengeCheckResult =
  | { ok: true; challenge: ParsedPaymentChallenge }
  | { ok: false; code: ChallengeErrorCode; message: string };

/**
 * Verifies an X-Payment-Required header against the amount the agent is
 * asking to pay. Fails closed on malformed / non-positive values (always),
 * on currency mismatch (always), and on amount mismatch (strict mode only).
 */
export function checkPaymentChallenge(
  header: string,
  requestAmount: Money,
  options: ChallengeCheckOptions = {},
): ChallengeCheckResult {
  const parsed = parsePaymentChallengeStrict(header);
  if (!parsed.ok) return parsed;

  const challenge = parsed.challenge;
  if (challenge.amount.currency !== requestAmount.currency) {
    return {
      ok: false,
      code: "CHALLENGE_CURRENCY_MISMATCH",
      message: `Payment challenge is for ${challenge.amount.amount} ${challenge.amount.currency} but the payment is in ${requestAmount.currency}.`,
    };
  }
  if (options.strictAmount === true && challenge.amount.amount !== requestAmount.amount) {
    return {
      ok: false,
      code: "CHALLENGE_AMOUNT_MISMATCH",
      message: `Payment challenge amount ${challenge.amount.amount} does not match payment amount ${requestAmount.amount} ${requestAmount.currency}.`,
    };
  }
  return { ok: true, challenge };
}

/** Everything an adapter needs to settle one allowed payment. */
export interface AdapterChargeInput {
  /** The payment the policy engine allowed. */
  request: PaymentRequest;
  /** Caller idempotency key, forwarded to upstream when present. */
  idempotencyKey?: string;
  /** Optional parsed 402 metadata from a prior negotiation step. */
  paymentChallenge?: PaymentChallenge;
}

/** Result of one settlement attempt. `status` is 0 when no HTTP response arrived. */
export interface AdapterChargeResult {
  /** True only when upstream returned a 2xx response. */
  ok: boolean;
  /** HTTP status from upstream, or 0 on network error / timeout. */
  status: number;
  /** Parsed JSON body (or raw text if not JSON); `{ error }` on network failure. */
  body: unknown;
  /** Upstream receipt id, from the X-Payment-Receipt header or the body. */
  paymentReceipt?: string;
}

/** A payment rail the guard can settle through. */
export interface PaymentAdapter {
  /** Short identifier used in logs, e.g. "http" or "x402". */
  readonly name: string;
  charge(input: AdapterChargeInput): Promise<AdapterChargeResult>;
}

const DEFAULT_TIMEOUT_MS = 10_000;

function extractReceipt(response: Response, body: unknown): string | undefined {
  const headerReceipt = response.headers.get("x-payment-receipt") ?? response.headers.get("payment-receipt");
  if (headerReceipt !== null && headerReceipt !== "") return headerReceipt;
  if (typeof body === "object" && body !== null) {
    const record = body as Record<string, unknown>;
    if (typeof record["receiptId"] === "string") return record["receiptId"];
    if (typeof record["receipt"] === "string") return record["receipt"];
  }
  return undefined;
}

/** POSTs the PaymentRequest as JSON and normalizes the outcome. Never throws. */
async function postRequest(
  url: string,
  request: PaymentRequest,
  headers: Record<string, string>,
  timeoutMs: number,
): Promise<AdapterChargeResult> {
  try {
    const response = await fetch(url, {
      method: "POST",
      headers: { "content-type": "application/json", ...headers },
      body: JSON.stringify(request),
      signal: AbortSignal.timeout(timeoutMs),
    });
    const text = await response.text();
    let body: unknown;
    try {
      body = text.length > 0 ? (JSON.parse(text) as unknown) : null;
    } catch {
      body = text;
    }
    const result: AdapterChargeResult = { ok: response.ok, status: response.status, body };
    const receipt = extractReceipt(response, body);
    if (receipt !== undefined) result.paymentReceipt = receipt;
    return result;
  } catch (err) {
    return {
      ok: false,
      status: 0,
      body: { error: err instanceof Error ? err.message : String(err) },
    };
  }
}

function joinUrl(base: string, path: string): string {
  return `${base.replace(/\/+$/, "")}/${path.replace(/^\/+/, "")}`;
}

// ---------------------------------------------------------------------------
// HttpChargeAdapter — generic JSON charge (default)
// ---------------------------------------------------------------------------

export interface HttpChargeAdapterOptions {
  /** Path appended to upstreamUrl for charges. Default "/charge". */
  chargePath?: string;
  /** Per-request timeout in ms. Default 10s. */
  timeoutMs?: number;
}

/**
 * Generic adapter: POSTs `{ ...PaymentRequest }` as JSON to
 * `${upstreamUrl}${chargePath}` (default `/charge`) and expects a 2xx with a
 * receipt body. This is the default rail.
 */
export class HttpChargeAdapter implements PaymentAdapter {
  readonly name = "http";
  private readonly chargeUrl: string;
  private readonly timeoutMs: number;

  constructor(upstreamUrl: string, options: HttpChargeAdapterOptions = {}) {
    this.chargeUrl = joinUrl(upstreamUrl, options.chargePath ?? "/charge");
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async charge(input: AdapterChargeInput): Promise<AdapterChargeResult> {
    const headers: Record<string, string> = {};
    if (input.idempotencyKey !== undefined) headers["Idempotency-Key"] = input.idempotencyKey;
    return postRequest(this.chargeUrl, input.request, headers, this.timeoutMs);
  }
}

// ---------------------------------------------------------------------------
// X402Adapter — HTTP 402 payment negotiation & settlement
// ---------------------------------------------------------------------------

/** Payment authorization produced by an X402Signer. */
export interface X402PaymentAuthorization {
  /** Value sent in the payment header (default `X-Payment`). */
  payment: string;
  /** Optional value sent in the signature header (default `X-Payment-Signature`). */
  signature?: string;
}

/** Signs a payment authorization. May be sync or async. */
export type X402Signer = (
  input: AdapterChargeInput,
) => X402PaymentAuthorization | Promise<X402PaymentAuthorization>;

export interface X402AdapterOptions {
  /** Base URL of the paid resource / settlement endpoint. */
  upstreamUrl: string;
  /** Path POSTed for settlement. Default "/charge". */
  settlementPath?: string;
  /** Header carrying the payment authorization. Default "X-Payment". */
  paymentHeaderName?: string;
  /** Header carrying the authorization signature. Default "X-Payment-Signature". */
  signatureHeaderName?: string;
  /**
   * Signer used to build the payment authorization. Defaults to a local,
   * deterministic demo signer (no wallet SDKs, no network, NOT real
   * cryptography) — pass a wallet-backed signer in production.
   */
  signer?: X402Signer;
  /** Per-request timeout in ms. Default 10s. */
  timeoutMs?: number;
}

/**
 * Local demo signer: deterministic, offline, and NOT secure. It only exists
 * so the x402 flow can be exercised without a wallet SDK or real funds.
 */
const demoSigner: X402Signer = (input) => {
  const payload = JSON.stringify({
    agentId: input.request.agentId,
    requestId: input.request.id,
    amount: input.request.amount,
    challenge: input.paymentChallenge?.header ?? null,
  });
  return {
    payment: `x402-demo ${Buffer.from(payload, "utf8").toString("base64url")}`,
    signature: createHash("sha256").update(payload).digest("hex").slice(0, 32),
  };
};

/**
 * x402-style adapter: settles a payment by POSTing to
 * `${upstreamUrl}${settlementPath}` with the signed payment authorization.
 *
 * Headers sent:
 *   <paymentHeaderName>    authorization.payment
 *   <signatureHeaderName>  authorization.signature (when present)
 *   X-Payment-Required     the 402 challenge header, when a challenge was given
 *   Idempotency-Key        the caller's idempotency key, when present
 *
 * A 402 (or any non-2xx) from upstream is returned as `ok: false`, so the
 * guard records `upstreamOk: false`, replays as 502, and does not consume
 * the agent's spend window.
 */
export class X402Adapter implements PaymentAdapter {
  readonly name = "x402";
  private readonly settlementUrl: string;
  private readonly paymentHeaderName: string;
  private readonly signatureHeaderName: string;
  private readonly signer: X402Signer;
  private readonly timeoutMs: number;

  constructor(options: X402AdapterOptions) {
    this.settlementUrl = joinUrl(options.upstreamUrl, options.settlementPath ?? "/charge");
    this.paymentHeaderName = options.paymentHeaderName ?? "X-Payment";
    this.signatureHeaderName = options.signatureHeaderName ?? "X-Payment-Signature";
    this.signer = options.signer ?? demoSigner;
    this.timeoutMs = options.timeoutMs ?? DEFAULT_TIMEOUT_MS;
  }

  async charge(input: AdapterChargeInput): Promise<AdapterChargeResult> {
    const authorization = await this.signer(input);
    const headers: Record<string, string> = {
      [this.paymentHeaderName]: authorization.payment,
    };
    if (authorization.signature !== undefined) {
      headers[this.signatureHeaderName] = authorization.signature;
    }
    if (input.paymentChallenge !== undefined) {
      headers["X-Payment-Required"] = input.paymentChallenge.header;
    }
    if (input.idempotencyKey !== undefined) {
      headers["Idempotency-Key"] = input.idempotencyKey;
    }
    return postRequest(this.settlementUrl, input.request, headers, this.timeoutMs);
  }
}
