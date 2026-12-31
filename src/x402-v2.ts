/**
 * x402 v2 Base64 HTTP transport headers: codec + strict schema validation.
 *
 * x402 v2 carries JSON payloads Base64-encoded in three headers:
 *   PAYMENT-REQUIRED   → PaymentRequired   (server → client, 402 response)
 *   PAYMENT-SIGNATURE  → PaymentPayload    (client → server, 402 retry)
 *   PAYMENT-RESPONSE   → SettlementResponse (server → client, after settlement)
 *
 * Zero dependencies: Node's built-in Buffer + crypto only.
 */
import { createHash } from "node:crypto";

export const X402_HEADERS = {
  paymentRequired: "PAYMENT-REQUIRED",
  paymentSignature: "PAYMENT-SIGNATURE",
  paymentResponse: "PAYMENT-RESPONSE",
} as const;

/** Maximum accepted header value length (characters) before decoding. */
export const MAX_X402_HEADER_CHARS = 131_072;

export type X402ErrorCode =
  | "X402_HEADER_TOO_LARGE"
  | "X402_HEADER_ENCODING"
  | "X402_HEADER_JSON"
  | "X402_INVALID_PAYMENT_REQUIRED"
  | "X402_INVALID_PAYMENT_RESPONSE";

/** Typed error thrown by every codec / validation helper in this module. */
export class X402Error extends Error {
  constructor(
    message: string,
    readonly code: X402ErrorCode,
  ) {
    super(message);
    this.name = "X402Error";
  }
}

/**
 * Case-insensitive header lookup over a plain header object (e.g. Node's
 * `req.headers`, or any record keyed with arbitrary casing). Array values
 * (repeated headers) are joined with ", " so a duplicated header fails
 * downstream validation instead of silently picking one.
 */
export function getX402Header(
  headers: Record<string, string | string[] | undefined>,
  name: string,
): string | undefined {
  const target = name.toLowerCase();
  for (const [key, value] of Object.entries(headers)) {
    if (key.toLowerCase() !== target || value === undefined) continue;
    return Array.isArray(value) ? value.join(", ") : value;
  }
  return undefined;
}

// --- Base64 codec -----------------------------------------------------------

const BASE64_STD = /^[A-Za-z0-9+/]+={0,2}$/;
const BASE64_URL = /^[A-Za-z0-9_-]+={0,2}$/;

/**
 * Decodes an x402 v2 header value: accepts standard Base64 (padded) and
 * Base64URL (padding optional), enforces the 131,072-char size limit,
 * validates UTF-8, and parses JSON. Throws `X402Error` on any malformed input.
 */
export function decodeX402Header(raw: string): unknown {
  if (raw.length > MAX_X402_HEADER_CHARS) {
    throw new X402Error(
      `X402 header value is ${raw.length} chars; the limit is ${MAX_X402_HEADER_CHARS}.`,
      "X402_HEADER_TOO_LARGE",
    );
  }
  const trimmed = raw.trim();
  if (trimmed === "") {
    throw new X402Error("X402 header value is empty.", "X402_HEADER_ENCODING");
  }

  let normalized: string;
  if (BASE64_STD.test(trimmed) && trimmed.length % 4 === 0) {
    normalized = trimmed;
  } else if (BASE64_URL.test(trimmed)) {
    const unpadded = trimmed.replace(/-/g, "+").replace(/_/g, "/").replace(/=+$/, "");
    if (unpadded.length % 4 === 1) {
      throw new X402Error("X402 header has an invalid Base64URL length.", "X402_HEADER_ENCODING");
    }
    normalized = unpadded + "=".repeat((4 - (unpadded.length % 4)) % 4);
  } else {
    throw new X402Error(
      "X402 header is not valid padded Base64 or Base64URL.",
      "X402_HEADER_ENCODING",
    );
  }

  const buffer = Buffer.from(normalized, "base64");
  const text = buffer.toString("utf8");
  if (!Buffer.from(text, "utf8").equals(buffer)) {
    throw new X402Error("X402 header does not decode to valid UTF-8.", "X402_HEADER_ENCODING");
  }
  try {
    return JSON.parse(text) as unknown;
  } catch {
    throw new X402Error("X402 header does not contain valid JSON.", "X402_HEADER_JSON");
  }
}

/** Serializes `obj` to JSON and returns a standard (padded) Base64 string. */
export function encodeX402Header(obj: unknown): string {
  const json = JSON.stringify(obj);
  if (json === undefined) {
    throw new X402Error("Cannot encode undefined as an X402 header.", "X402_HEADER_JSON");
  }
  return Buffer.from(json, "utf8").toString("base64");
}

// --- Schema types -----------------------------------------------------------

export interface ResourceInfoV2 {
  url: string;
  description?: string;
  mimeType?: string;
}

export interface PaymentRequirementV2 {
  scheme: string;
  /** CAIP-2 network identifier, e.g. "eip155:8453". */
  network: string;
  /** Positive integer atomic-unit amount as a decimal string. */
  amount: string;
  asset: string;
  payTo: string;
  maxTimeoutSeconds: number;
  extra?: Record<string, unknown>;
}

export interface PaymentRequiredV2 {
  x402Version: 2;
  error?: string;
  resource: ResourceInfoV2;
  accepts: PaymentRequirementV2[];
}

/** x402 v2 SettlementResponse carried in the PAYMENT-RESPONSE header. */
export interface SettlementResponseV2 {
  success: boolean;
  transaction?: string;
  network?: string;
  payer?: string;
  errorReason?: string;
}

// --- Validation -------------------------------------------------------------

const CAIP2_PATTERN = /^[-a-z0-9]{3,8}:[-a-zA-Z0-9]{1,32}$/;
const ATOMIC_AMOUNT_PATTERN = /^[1-9][0-9]*$/;
const EVM_ADDRESS_PATTERN = /^0x[0-9a-fA-F]{40}$/;

function isRecord(value: unknown): value is Record<string, unknown> {
  return typeof value === "object" && value !== null && !Array.isArray(value);
}

function invalidRequired(message: string): never {
  throw new X402Error(`Invalid PAYMENT-REQUIRED: ${message}`, "X402_INVALID_PAYMENT_REQUIRED");
}

function invalidResponse(message: string): never {
  throw new X402Error(`Invalid PAYMENT-RESPONSE: ${message}`, "X402_INVALID_PAYMENT_RESPONSE");
}

function assertAbsoluteHttpUrl(value: string): void {
  let parsed: URL;
  try {
    parsed = new URL(value);
  } catch {
    invalidRequired(`resource.url is not an absolute URL: ${JSON.stringify(value)}.`);
  }
  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    invalidRequired(`resource.url must use http or https; got ${JSON.stringify(value)}.`);
  }
}

/**
 * Parses and strictly validates an x402 v2 `PAYMENT-REQUIRED` header value
 * (Base64 JSON). Enforces `x402Version === 2`, an absolute http(s)
 * `resource.url`, a non-empty `accepts` array, and for every accepts entry:
 * non-empty `scheme`, CAIP-2 `network`, positive-integer-string `amount`,
 * non-empty `asset` / `payTo` (20-byte `0x` hex when `network` starts with
 * `eip155:`), and a positive integer `maxTimeoutSeconds`.
 */
export function parsePaymentRequiredV2(headerValue: string): PaymentRequiredV2 {
  const raw = decodeX402Header(headerValue);
  if (!isRecord(raw)) invalidRequired("payload must be a JSON object.");
  if (raw["x402Version"] !== 2) {
    invalidRequired(`x402Version must be 2; got ${JSON.stringify(raw["x402Version"])}.`);
  }

  const resourceRaw = raw["resource"];
  if (!isRecord(resourceRaw)) invalidRequired("resource must be an object.");
  const urlRaw = resourceRaw["url"];
  if (typeof urlRaw !== "string" || urlRaw === "") {
    invalidRequired("resource.url must be a non-empty string.");
  }
  assertAbsoluteHttpUrl(urlRaw);
  const description = resourceRaw["description"];
  if (description !== undefined && typeof description !== "string") {
    invalidRequired("resource.description must be a string when present.");
  }
  const mimeType = resourceRaw["mimeType"];
  if (mimeType !== undefined && typeof mimeType !== "string") {
    invalidRequired("resource.mimeType must be a string when present.");
  }

  const acceptsRaw = raw["accepts"];
  if (!Array.isArray(acceptsRaw) || acceptsRaw.length === 0) {
    invalidRequired("accepts must be a non-empty array.");
  }

  const accepts: PaymentRequirementV2[] = [];
  acceptsRaw.forEach((entry, index) => {
    const where = `accepts[${index}]`;
    if (!isRecord(entry)) invalidRequired(`${where} must be an object.`);

    const scheme = entry["scheme"];
    if (typeof scheme !== "string" || scheme === "") {
      invalidRequired(`${where}.scheme must be a non-empty string.`);
    }

    const network = entry["network"];
    if (typeof network !== "string" || !CAIP2_PATTERN.test(network)) {
      invalidRequired(
        `${where}.network must be a CAIP-2 identifier such as "eip155:8453"; got ${JSON.stringify(network)}.`,
      );
    }

    const amount = entry["amount"];
    if (typeof amount !== "string" || !ATOMIC_AMOUNT_PATTERN.test(amount)) {
      invalidRequired(
        `${where}.amount must be a positive integer string in atomic units; got ${JSON.stringify(amount)}.`,
      );
    }

    const asset = entry["asset"];
    if (typeof asset !== "string" || asset === "") {
      invalidRequired(`${where}.asset must be a non-empty string.`);
    }

    const payTo = entry["payTo"];
    if (typeof payTo !== "string" || payTo === "") {
      invalidRequired(`${where}.payTo must be a non-empty string.`);
    }

    const maxTimeoutSeconds = entry["maxTimeoutSeconds"];
    if (
      typeof maxTimeoutSeconds !== "number" ||
      !Number.isInteger(maxTimeoutSeconds) ||
      maxTimeoutSeconds <= 0
    ) {
      invalidRequired(`${where}.maxTimeoutSeconds must be a positive integer.`);
    }

    if (network.startsWith("eip155:")) {
      if (!EVM_ADDRESS_PATTERN.test(payTo)) {
        invalidRequired(
          `${where}.payTo must be a 20-byte 0x hex address on eip155 networks; got ${JSON.stringify(payTo)}.`,
        );
      }
      if (!EVM_ADDRESS_PATTERN.test(asset)) {
        invalidRequired(
          `${where}.asset must be a 20-byte 0x hex address on eip155 networks; got ${JSON.stringify(asset)}.`,
        );
      }
    }

    const requirement: PaymentRequirementV2 = {
      scheme,
      network,
      amount,
      asset,
      payTo,
      maxTimeoutSeconds,
    };
    if (isRecord(entry["extra"])) requirement.extra = entry["extra"];
    accepts.push(requirement);
  });

  const error = raw["error"];
  if (error !== undefined && typeof error !== "string") {
    invalidRequired("error must be a string when present.");
  }

  const resource: ResourceInfoV2 = { url: urlRaw };
  if (typeof description === "string") resource.description = description;
  if (typeof mimeType === "string") resource.mimeType = mimeType;

  const result: PaymentRequiredV2 = { x402Version: 2, resource, accepts };
  if (typeof error === "string") result.error = error;
  return result;
}

/**
 * Parses and validates an x402 v2 `PAYMENT-RESPONSE` header value
 * (SettlementResponse): `success` must be a boolean; `transaction`,
 * `network`, `payer`, and `errorReason` are optional strings.
 */
export function parsePaymentResponseV2(headerValue: string): SettlementResponseV2 {
  const raw = decodeX402Header(headerValue);
  if (!isRecord(raw)) invalidResponse("payload must be a JSON object.");
  if (typeof raw["success"] !== "boolean") {
    invalidResponse(`success must be a boolean; got ${JSON.stringify(raw["success"])}.`);
  }
  const result: SettlementResponseV2 = { success: raw["success"] };
  for (const field of ["transaction", "network", "payer", "errorReason"] as const) {
    const value = raw[field];
    if (value === undefined) continue;
    if (typeof value !== "string") {
      invalidResponse(`${field} must be a string when present.`);
    }
    result[field] = value;
  }
  return result;
}

/**
 * Canonicalization helper: EVM-style `0x` hex addresses are case-insensitive
 * and lowercased; all other address formats are left untouched.
 */
function normalizeEvmHex(value: string): string {
  return /^0x[0-9a-fA-F]+$/.test(value) ? value.toLowerCase() : value;
}

/**
 * Deterministic SHA-256 over the canonicalized x402 v2 requirement:
 * `{ x402Version: 2, scheme, network, amount, asset, payTo, resourceUrl }`,
 * with `payTo` and `asset` lowercased when they are `0x` hex addresses.
 * `resourceUrl` is `resource.url` from the enclosing PaymentRequired (or null).
 */
export function computeChallengeHashV2(
  requirement: PaymentRequirementV2,
  resourceUrl?: string,
): string {
  const canonical = JSON.stringify({
    x402Version: 2,
    scheme: requirement.scheme,
    network: requirement.network,
    amount: requirement.amount,
    asset: normalizeEvmHex(requirement.asset),
    payTo: normalizeEvmHex(requirement.payTo),
    resourceUrl: resourceUrl ?? null,
  });
  return createHash("sha256").update(canonical).digest("hex");
}
