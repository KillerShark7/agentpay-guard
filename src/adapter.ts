import { createHash } from "node:crypto";
import type { Money, PaymentRequest } from "./types.js";
import {
  computeChallengeHashV2,
  encodeX402Header,
  parsePaymentResponseV2,
  type PaymentRequirementV2,
  type SettlementResponseV2,
} from "./x402-v2.js";

/**
 * Payment adapters turn an allowed PaymentRequest into an upstream charge.
 * They never touch policy decisions — the guard decides, the adapter settles.
 * Any non-2xx response or network failure is reported as `ok: false` so the
 * audit entry keeps `upstreamOk: false` and replays stay 502.
 */

/**
 * Parsed metadata from an upstream HTTP 402 response (X-Payment-Required).
 *
 * Header grammar:
 *   "<amount> <CURRENCY>[; payTo=<address>][; chain=<id>][; token=<asset>]"
 * with `network` accepted as an alias of `chain` and `asset` as an alias of
 * `token`. The optional pinning parameters are only set when present.
 */
export interface PaymentChallenge {
  /** Raw header value, e.g. "500 USD; payTo=0xabc; chain=base". */
  header: string;
  /** Parsed amount in minor units when the header matches "<integer> <CURRENCY>". */
  amount?: Money;
  /** Destination address pinned by the challenge, when present. */
  payTo?: string;
  /** Chain / network identifier (e.g. "base", "eip155:8453"), when present. */
  chain?: string;
  /** Token / asset contract address, when present. */
  token?: string;
  /**
   * SHA-256 of the canonicalized challenge fields (amount, currency, payTo,
   * chain, token), or — when `v2` is present — `computeChallengeHashV2` over
   * the x402 v2 requirement. Set by the server at quote-time verification
   * and re-verified by `X402Adapter` immediately before signing.
   */
  challengeHash?: string;
  /**
   * Present when the challenge came from an x402 v2 `PAYMENT-REQUIRED`
   * (Base64 JSON) header: the selected `accepts` requirement plus the
   * resource URL it applies to. When set, `X402Adapter` hashes with
   * `computeChallengeHashV2` and attaches a `PAYMENT-SIGNATURE` header.
   */
  v2?: {
    requirement: PaymentRequirementV2;
    resourceUrl: string;
  };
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
  | "CHALLENGE_AMOUNT_MISMATCH"
  | "CHALLENGE_PAY_TO_NOT_ALLOWED";

export type PaymentChallengeParseResult =
  | { ok: true; challenge: ParsedPaymentChallenge }
  | {
      ok: false;
      code: "CHALLENGE_MALFORMED" | "CHALLENGE_INVALID_AMOUNT";
      message: string;
    };

// 3–6 uppercase letters: ISO 4217 fiat codes (USD, EUR) and token tickers (USDC, USDT, WBTC).
const CHALLENGE_PATTERN = /^(-?\d+)\s+([A-Z]{3,6})$/;
const CHALLENGE_PARAM_PATTERN = /^([A-Za-z][A-Za-z0-9]*)=([A-Za-z0-9_.:-]+)$/;

/** Parameter keys (lowercased for matching) mapped to canonical challenge fields. */
const CHALLENGE_PARAM_KEYS: Record<string, "payTo" | "chain" | "token"> = {
  payto: "payTo",
  chain: "chain",
  network: "chain",
  token: "token",
  asset: "token",
};

/**
 * Strictly parses an X-Payment-Required header
 * ("<minor units> <CURRENCY>[; payTo=…][; chain=…][; token=…]").
 * Unlike `parsePaymentChallenge`, it never silently drops an unparseable
 * amount or a malformed pinning parameter: malformed headers
 * (`CHALLENGE_MALFORMED`) and non-positive / unsafe amounts
 * (`CHALLENGE_INVALID_AMOUNT`) are distinguished by code. Unknown keys,
 * duplicate keys (including alias collisions such as chain + network), and
 * values with unexpected characters are all `CHALLENGE_MALFORMED`.
 */
export function parsePaymentChallengeStrict(header: string): PaymentChallengeParseResult {
  const segments = header.split(";");
  const amountPart = (segments[0] ?? "").trim();
  const match = CHALLENGE_PATTERN.exec(amountPart);
  if (match === null) {
    return {
      ok: false,
      code: "CHALLENGE_MALFORMED",
      message: `X-Payment-Required must look like "<positive integer minor units> <CURRENCY>[; payTo=…][; chain=…][; token=…]", e.g. "500 USD" or "100000 USDC"; got ${JSON.stringify(header)}.`,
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

  const challenge: ParsedPaymentChallenge = { header, amount: { amount, currency } };
  const seen = new Set<string>();
  for (const rawSegment of segments.slice(1)) {
    const param = CHALLENGE_PARAM_PATTERN.exec(rawSegment.trim());
    if (param === null) {
      return {
        ok: false,
        code: "CHALLENGE_MALFORMED",
        message: `Malformed X-Payment-Required parameter ${JSON.stringify(rawSegment.trim())} in ${JSON.stringify(header)}.`,
      };
    }
    const key = CHALLENGE_PARAM_KEYS[(param[1] ?? "").toLowerCase()];
    if (key === undefined) {
      return {
        ok: false,
        code: "CHALLENGE_MALFORMED",
        message: `Unknown X-Payment-Required parameter "${param[1] ?? ""}" in ${JSON.stringify(header)}.`,
      };
    }
    if (seen.has(key)) {
      return {
        ok: false,
        code: "CHALLENGE_MALFORMED",
        message: `Duplicate X-Payment-Required parameter for "${key}" in ${JSON.stringify(header)}.`,
      };
    }
    seen.add(key);
    const value = param[2] ?? "";
    if (key === "payTo") challenge.payTo = value;
    else if (key === "chain") challenge.chain = value;
    else challenge.token = value;
  }
  return { ok: true, challenge };
}

/**
 * Canonicalizes an address for hashing: EVM-style `0x` hex addresses are
 * case-insensitive, so they are lowercased. Other address formats (e.g.
 * case-sensitive base58) are left untouched.
 */
function normalizeAddress(value: string): string {
  return /^0x[0-9a-fA-F]+$/.test(value) ? value.toLowerCase() : value;
}

/**
 * Deterministic hash of the challenge's economic terms: amount, currency,
 * payTo, chain, and token (canonical JSON, SHA-256 hex). Normalization:
 * - the raw header string is NOT hashed, so whitespace differences do not
 *   change the hash;
 * - `network` is parsed as `chain` and `asset` as `token` (aliases produce
 *   the identical canonical field);
 * - EVM-style `0x` addresses in `payTo` and `token` are lowercased, so
 *   checksum-cased retries never trigger a false CHALLENGE_DRIFT.
 * Used to pin a verified quote and detect drift before signing.
 */
export function computeChallengeHash(challenge: PaymentChallenge): string {
  const amount = challenge.amount;
  const canonical = JSON.stringify({
    amount: amount?.amount ?? null,
    currency: amount?.currency ?? null,
    payTo: challenge.payTo !== undefined ? normalizeAddress(challenge.payTo) : null,
    chain: challenge.chain ?? null,
    token: challenge.token !== undefined ? normalizeAddress(challenge.token) : null,
  });
  return createHash("sha256").update(canonical).digest("hex");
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
  /**
   * Optional allowlist of destination addresses (exact string match). When
   * configured, the challenge MUST pin a `payTo` in this list — a missing or
   * mismatched `payTo` fails closed with `CHALLENGE_PAY_TO_NOT_ALLOWED`.
   */
  allowedPayTo?: readonly string[];
}

export type ChallengeCheckResult =
  | { ok: true; challenge: ParsedPaymentChallenge; challengeHash: string }
  | { ok: false; code: ChallengeErrorCode; message: string };

/**
 * Verifies an X-Payment-Required header against the amount the agent is
 * asking to pay. Fails closed on malformed / non-positive values (always),
 * on currency mismatch (always), on amount mismatch (strict mode only), and
 * on `payTo` missing/mismatched when `allowedPayTo` is configured. On
 * success returns the verified challenge plus its deterministic
 * `challengeHash`, which should be pinned and re-verified before signing.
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
  if (options.allowedPayTo !== undefined) {
    const payTo = challenge.payTo;
    if (payTo === undefined) {
      return {
        ok: false,
        code: "CHALLENGE_PAY_TO_NOT_ALLOWED",
        message:
          "Payment challenge does not pin a payTo destination, but an allowedPayTo list is configured; refusing to sign.",
      };
    }
    if (!options.allowedPayTo.includes(payTo)) {
      return {
        ok: false,
        code: "CHALLENGE_PAY_TO_NOT_ALLOWED",
        message: `Payment challenge payTo ${payTo} is not in the allowedPayTo list.`,
      };
    }
  }
  return { ok: true, challenge, challengeHash: computeChallengeHash(challenge) };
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
  /** Settlement transaction hash, from the X-Payment-Tx header or the body. */
  paymentTxHash?: string;
  /**
   * Parsed x402 v2 `PAYMENT-RESPONSE` header (SettlementResponse), when the
   * upstream sent one (header lookup is case-insensitive). When present,
   * `transaction` is also used as `paymentTxHash` if no other evidence was
   * found. Malformed PAYMENT-RESPONSE headers are ignored.
   */
  settlementResponse?: SettlementResponseV2;
  /**
   * True ONLY when the adapter can prove the payment was not executed
   * (e.g. it refused to sign before contacting upstream). Ambiguous failures
   * — receipt-less 5xx/422 responses, network errors, timeouts — must leave
   * this unset so the guard records `settlementState: "unknown"` and keeps
   * the budget reserved. Without this flag, a non-2xx status is only treated
   * as a definitive non-execution when it is an explicit client-error
   * rejection (400/401/402/403/404/405/413/415/429).
   */
  nonSettlementProof?: boolean;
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

function extractTxHash(response: Response, body: unknown): string | undefined {
  const headerTx = response.headers.get("x-payment-tx") ?? response.headers.get("x-transaction-hash");
  if (headerTx !== null && headerTx !== "") return headerTx;
  if (typeof body === "object" && body !== null) {
    const record = body as Record<string, unknown>;
    if (typeof record["txHash"] === "string") return record["txHash"];
    if (typeof record["transactionHash"] === "string") return record["transactionHash"];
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
    const txHash = extractTxHash(response, body);
    if (txHash !== undefined) result.paymentTxHash = txHash;

    // x402 v2 SettlementResponse header (Headers.get is case-insensitive).
    const rawPaymentResponse = response.headers.get("payment-response");
    if (rawPaymentResponse !== null && rawPaymentResponse !== "") {
      try {
        const settlementResponse = parsePaymentResponseV2(rawPaymentResponse);
        result.settlementResponse = settlementResponse;
        if (
          settlementResponse.transaction !== undefined &&
          settlementResponse.transaction !== "" &&
          result.paymentTxHash === undefined
        ) {
          result.paymentTxHash = settlementResponse.transaction;
        }
      } catch {
        // Malformed PAYMENT-RESPONSE: ignore and fall back to status/evidence rules.
      }
    }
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
    challengeHash: input.paymentChallenge?.challengeHash ?? null,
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
    // Pin the challenge before signing: recompute the canonical hash and
    // compare it with the hash captured when the quote was verified. A
    // mismatch means the challenge drifted between quote and settlement —
    // refuse to sign anything and never contact upstream.
    let challenge = input.paymentChallenge;
    if (challenge !== undefined) {
      const computed =
        challenge.v2 !== undefined
          ? computeChallengeHashV2(challenge.v2.requirement, challenge.v2.resourceUrl)
          : computeChallengeHash(challenge);
      if (challenge.challengeHash !== undefined && challenge.challengeHash !== computed) {
        return {
          ok: false,
          status: 0,
          nonSettlementProof: true, // refused before signing: nothing was sent upstream
          body: {
            error: "CHALLENGE_DRIFT",
            message:
              "Payment challenge changed between validation (quote) and settlement; refusing to sign.",
          },
        };
      }
      challenge = { ...challenge, challengeHash: computed };
    }
    const signerInput: AdapterChargeInput =
      challenge === undefined || challenge === input.paymentChallenge
        ? input
        : { ...input, paymentChallenge: challenge };

    const authorization = await this.signer(signerInput);
    const headers: Record<string, string> = {
      [this.paymentHeaderName]: authorization.payment,
    };
    if (authorization.signature !== undefined) {
      headers[this.signatureHeaderName] = authorization.signature;
    }
    if (challenge !== undefined) {
      headers["X-Payment-Required"] = challenge.header;
      if (challenge.v2 !== undefined) {
        // x402 v2 flow: echo the PAYMENT-REQUIRED header and attach the
        // Base64 JSON PAYMENT-SIGNATURE payload binding the signed
        // authorization to the selected requirement and its pinned hash.
        headers["PAYMENT-REQUIRED"] = challenge.header;
        headers["PAYMENT-SIGNATURE"] = encodeX402Header({
          x402Version: 2,
          scheme: challenge.v2.requirement.scheme,
          network: challenge.v2.requirement.network,
          accepted: challenge.v2.requirement,
          payload: {
            payment: authorization.payment,
            ...(authorization.signature !== undefined
              ? { signature: authorization.signature }
              : {}),
            challengeHash: challenge.challengeHash ?? null,
            requestId: input.request.id,
          },
        });
      }
    }
    if (input.idempotencyKey !== undefined) {
      headers["Idempotency-Key"] = input.idempotencyKey;
    }
    return postRequest(this.settlementUrl, input.request, headers, this.timeoutMs);
  }
}
