import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

import {
  computeChallengeHashV2,
  decodeX402Header,
  encodeX402Header,
  getX402Header,
  parsePaymentRequiredV2,
  parsePaymentResponseV2,
  X402Error,
  type PaymentRequiredV2,
  type PaymentRequirementV2,
} from "./x402-v2.js";
import { X402Adapter, type AdapterChargeInput } from "./adapter.js";
import { InMemoryLedger } from "./ledger.js";
import { createGuardServer } from "./server.js";
import type { AuditEntry, PaymentRequest, PolicyRule } from "./types.js";

// --- Fixtures ---------------------------------------------------------------

/** Checksummed (mixed-case) 20-byte EVM addresses. */
const PAY_TO = "0x7a3F9c2e5B1d4A6f8E0c2B4d6F8a0c2E4b6D8f0A";
const ASSET = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913";
const RESOURCE_URL = "https://seller.example/resource.txt";

function makeRequirement(overrides: Partial<PaymentRequirementV2> = {}): PaymentRequirementV2 {
  return {
    scheme: "exact",
    network: "eip155:8453",
    amount: "500",
    asset: ASSET,
    payTo: PAY_TO,
    maxTimeoutSeconds: 60,
    ...overrides,
  };
}

function makePaymentRequired(overrides: Partial<PaymentRequiredV2> = {}): PaymentRequiredV2 {
  return {
    x402Version: 2,
    resource: { url: RESOURCE_URL, description: "v2 resource", mimeType: "text/plain" },
    accepts: [makeRequirement()],
    ...overrides,
  };
}

function hasCode(code: string): (err: unknown) => boolean {
  return (err: unknown) => err instanceof X402Error && err.code === code;
}

// ---------------------------------------------------------------------------
// Base64 codec
// ---------------------------------------------------------------------------

describe("x402 v2 Base64 codec", () => {
  test("encode/decode round-trips JSON as standard padded Base64", () => {
    const payload = makePaymentRequired();
    const encoded = encodeX402Header(payload);
    assert.match(encoded, /^[A-Za-z0-9+/]+={0,2}$/);
    assert.equal(encoded.length % 4, 0, "standard Base64 is padded");
    assert.deepEqual(decodeX402Header(encoded), payload);
  });

  test("decode accepts Base64URL with or without padding", () => {
    const payload = { message: ">>>???", nested: [1, 2, 3] };
    const json = JSON.stringify(payload);
    const urlEncoded = Buffer.from(json, "utf8").toString("base64url");
    assert.deepEqual(decodeX402Header(urlEncoded), payload);

    const padded = urlEncoded + "=".repeat((4 - (urlEncoded.length % 4)) % 4);
    assert.deepEqual(decodeX402Header(padded), payload);

    // Leading/trailing whitespace is tolerated.
    assert.deepEqual(decodeX402Header(`  ${urlEncoded}\n`), payload);
  });

  test("rejects values over 131,072 chars with X402_HEADER_TOO_LARGE", () => {
    assert.throws(() => decodeX402Header("A".repeat(131_073)), hasCode("X402_HEADER_TOO_LARGE"));
  });

  test("accepts the exact size limit (131,072 chars is decoded, not size-rejected)", () => {
    // 131072 "A"s is valid padded Base64 decoding to NUL bytes -> valid UTF-8,
    // invalid JSON: rejected as JSON, NOT as too large.
    assert.throws(() => decodeX402Header("A".repeat(131_072)), hasCode("X402_HEADER_JSON"));
  });

  test("rejects malformed encodings and non-JSON cleanly", () => {
    assert.throws(() => decodeX402Header(""), hasCode("X402_HEADER_ENCODING"));
    assert.throws(() => decodeX402Header("not base64!!"), hasCode("X402_HEADER_ENCODING"));
    assert.throws(() => decodeX402Header("A"), hasCode("X402_HEADER_ENCODING")); // base64url len % 4 === 1
    // Valid Base64 of bytes that are not valid UTF-8.
    const badUtf8 = Buffer.from([0xff, 0xfe, 0xfd, 0xfc]).toString("base64");
    assert.throws(() => decodeX402Header(badUtf8), hasCode("X402_HEADER_ENCODING"));
    // Valid Base64, valid UTF-8, but not JSON.
    const notJson = Buffer.from("hello world", "utf8").toString("base64");
    assert.throws(() => decodeX402Header(notJson), hasCode("X402_HEADER_JSON"));
  });

  test("getX402Header looks up headers case-insensitively and joins repeats", () => {
    assert.equal(getX402Header({ "Payment-Required": "abc" }, "PAYMENT-REQUIRED"), "abc");
    assert.equal(getX402Header({ "PAYMENT-RESPONSE": "x" }, "payment-response"), "x");
    assert.equal(getX402Header({ "pAyMeNt-SiGnAtUrE": "sig" }, "PAYMENT-SIGNATURE"), "sig");
    assert.equal(getX402Header({ "PAYMENT-REQUIRED": ["a", "b"] }, "payment-required"), "a, b");
    assert.equal(getX402Header({ other: "x" }, "PAYMENT-REQUIRED"), undefined);
  });
});

// ---------------------------------------------------------------------------
// PAYMENT-REQUIRED validation
// ---------------------------------------------------------------------------

describe("parsePaymentRequiredV2", () => {
  test("parses a valid v2 PaymentRequired payload (including multiple accepts)", () => {
    const payload = makePaymentRequired({
      accepts: [
        makeRequirement(),
        makeRequirement({
          network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
          payTo: "So11111111111111111111111111111111111111112",
          asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
          amount: "2500",
        }),
      ],
    });
    const parsed = parsePaymentRequiredV2(encodeX402Header(payload));
    assert.deepEqual(parsed, payload);
  });

  test("non-eip155 networks do not require 0x hex payTo/asset", () => {
    const payload = makePaymentRequired({
      accepts: [
        makeRequirement({
          network: "solana:5eykt4UsFv8P8NJdTREpY1vzqKqZKvdp",
          payTo: "So11111111111111111111111111111111111111112",
          asset: "EPjFWdd5AufqSSqeM2qN1xzybapC8G4wEGGkZwyTDt1v",
        }),
      ],
    });
    assert.equal(parsePaymentRequiredV2(encodeX402Header(payload)).accepts[0]?.payTo !== undefined, true);
  });

  test("rejects every schema violation with X402_INVALID_PAYMENT_REQUIRED", () => {
    const base = makePaymentRequired();
    const req = makeRequirement();
    const cases: Array<[string, unknown]> = [
      ["x402Version 1", { ...base, x402Version: 1 }],
      ["missing x402Version", { resource: base.resource, accepts: base.accepts }],
      ["missing resource", { x402Version: 2, accepts: base.accepts }],
      ["resource not an object", { ...base, resource: "https://seller.example" }],
      ["non-http(s) url", { ...base, resource: { url: "ftp://seller.example/x" } }],
      ["relative url", { ...base, resource: { url: "/resource" } }],
      ["empty url", { ...base, resource: { url: "" } }],
      ["empty accepts", { ...base, accepts: [] }],
      ["accepts not an array", { ...base, accepts: req }],
      ["entry not an object", { ...base, accepts: ["nope"] }],
      ["empty scheme", { ...base, accepts: [{ ...req, scheme: "" }] }],
      ["network not CAIP-2", { ...base, accepts: [{ ...req, network: "base" }] }],
      ["network uppercase namespace", { ...base, accepts: [{ ...req, network: "EIP155:8453" }] }],
      ["amount zero", { ...base, accepts: [{ ...req, amount: "0" }] }],
      ["amount negative", { ...base, accepts: [{ ...req, amount: "-5" }] }],
      ["amount decimal", { ...base, accepts: [{ ...req, amount: "1.5" }] }],
      ["amount not a string", { ...base, accepts: [{ ...req, amount: 500 }] }],
      ["amount leading zero", { ...base, accepts: [{ ...req, amount: "0500" }] }],
      ["amount non-numeric", { ...base, accepts: [{ ...req, amount: "abc" }] }],
      ["empty asset", { ...base, accepts: [{ ...req, asset: "" }] }],
      ["empty payTo", { ...base, accepts: [{ ...req, payTo: "" }] }],
      ["eip155 payTo not 20-byte hex", { ...base, accepts: [{ ...req, payTo: "0x1234" }] }],
      ["eip155 asset not 20-byte hex", { ...base, accepts: [{ ...req, asset: "USDC" }] }],
      ["maxTimeoutSeconds zero", { ...base, accepts: [{ ...req, maxTimeoutSeconds: 0 }] }],
      ["maxTimeoutSeconds negative", { ...base, accepts: [{ ...req, maxTimeoutSeconds: -1 }] }],
      ["maxTimeoutSeconds fractional", { ...base, accepts: [{ ...req, maxTimeoutSeconds: 1.5 }] }],
      ["maxTimeoutSeconds string", { ...base, accepts: [{ ...req, maxTimeoutSeconds: "60" }] }],
    ];
    for (const [label, payload] of cases) {
      assert.throws(
        () => parsePaymentRequiredV2(encodeX402Header(payload)),
        hasCode("X402_INVALID_PAYMENT_REQUIRED"),
        label,
      );
    }
  });

  test("propagates codec errors (bad Base64, non-JSON, wrong JSON shape)", () => {
    assert.throws(() => parsePaymentRequiredV2("not base64!!"), hasCode("X402_HEADER_ENCODING"));
    assert.throws(
      () => parsePaymentRequiredV2(Buffer.from("hello", "utf8").toString("base64")),
      hasCode("X402_HEADER_JSON"),
    );
    assert.throws(
      () => parsePaymentRequiredV2(encodeX402Header([1, 2, 3])),
      hasCode("X402_INVALID_PAYMENT_REQUIRED"),
    );
  });
});

// ---------------------------------------------------------------------------
// PAYMENT-RESPONSE validation
// ---------------------------------------------------------------------------

describe("parsePaymentResponseV2", () => {
  test("parses a minimal and a full SettlementResponse", () => {
    assert.deepEqual(parsePaymentResponseV2(encodeX402Header({ success: true })), {
      success: true,
    });
    const full = {
      success: false,
      errorReason: "settlement_pending",
      transaction: "0xabc123",
      network: "eip155:8453",
      payer: PAY_TO,
    };
    assert.deepEqual(parsePaymentResponseV2(encodeX402Header(full)), full);
  });

  test("rejects invalid SettlementResponse payloads", () => {
    for (const bad of [
      { success: "true" },
      {},
      { success: true, transaction: 123 },
      { success: true, errorReason: { nested: true } },
      { success: true, network: 5 },
      [true],
    ]) {
      assert.throws(
        () => parsePaymentResponseV2(encodeX402Header(bad)),
        hasCode("X402_INVALID_PAYMENT_RESPONSE"),
        JSON.stringify(bad),
      );
    }
  });
});

// ---------------------------------------------------------------------------
// computeChallengeHashV2
// ---------------------------------------------------------------------------

describe("computeChallengeHashV2", () => {
  test("is deterministic and lowercases EVM 0x addresses for payTo and asset", () => {
    const checksummed = makeRequirement();
    const lower = makeRequirement({
      payTo: PAY_TO.toLowerCase(),
      asset: ASSET.toLowerCase(),
    });
    const h1 = computeChallengeHashV2(checksummed, RESOURCE_URL);
    const h2 = computeChallengeHashV2(lower, RESOURCE_URL);
    assert.match(h1, /^[0-9a-f]{64}$/);
    assert.equal(h1, h2, "checksum case must not change the v2 challenge hash");

    // Non-0x addresses (e.g. case-sensitive base58) are not case-folded.
    const solUpper = makeRequirement({ payTo: "So11111111111111111111111111111111111111112" });
    const solLower = makeRequirement({ payTo: "so11111111111111111111111111111111111111112" });
    assert.notEqual(computeChallengeHashV2(solUpper, RESOURCE_URL), computeChallengeHashV2(solLower, RESOURCE_URL));
  });

  test("changes when any canonical field changes", () => {
    const base = makeRequirement();
    const h = computeChallengeHashV2(base, RESOURCE_URL);
    assert.notEqual(h, computeChallengeHashV2(makeRequirement({ scheme: "upto" }), RESOURCE_URL));
    assert.notEqual(h, computeChallengeHashV2(makeRequirement({ network: "eip155:1" }), RESOURCE_URL));
    assert.notEqual(h, computeChallengeHashV2(makeRequirement({ amount: "501" }), RESOURCE_URL));
    assert.notEqual(h, computeChallengeHashV2(makeRequirement({ asset: "0x" + "11".repeat(20) }), RESOURCE_URL));
    assert.notEqual(h, computeChallengeHashV2(makeRequirement({ payTo: "0x" + "22".repeat(20) }), RESOURCE_URL));
    assert.notEqual(h, computeChallengeHashV2(base, "https://other.example/resource.txt"));
    assert.notEqual(h, computeChallengeHashV2(base));
    // Extra fields are NOT part of the hash.
    assert.equal(h, computeChallengeHashV2(makeRequirement({ extra: { name: "USDC", version: "2" } }), RESOURCE_URL));
  });
});

// ---------------------------------------------------------------------------
// Guard + X402Adapter integration with v2 headers
// ---------------------------------------------------------------------------

function listen(server: Server): Promise<string> {
  return new Promise((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      server.off("error", reject);
      const address = server.address() as AddressInfo;
      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
}

function closeServer(server: Server): Promise<void> {
  return new Promise((resolve, reject) => {
    server.close((err) => (err ? reject(err) : resolve()));
  });
}

function sendJson(
  res: ServerResponse,
  status: number,
  body: unknown,
  headers: Record<string, string> = {},
): void {
  const payload = JSON.stringify(body);
  res.writeHead(status, {
    "content-type": "application/json",
    "content-length": Buffer.byteLength(payload),
    ...headers,
  });
  res.end(payload);
}

interface CapturedRequest {
  method: string;
  url: string;
  headers: IncomingMessage["headers"];
  body: string;
}

interface CaptureServer {
  url: string;
  requests: CapturedRequest[];
  close: () => Promise<void>;
}

async function startCapture(
  handler: (req: CapturedRequest, res: ServerResponse) => void,
): Promise<CaptureServer> {
  const requests: CapturedRequest[] = [];
  const server = createServer((req, res) => {
    const chunks: Buffer[] = [];
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => {
      const captured: CapturedRequest = {
        method: req.method ?? "",
        url: req.url ?? "",
        headers: req.headers,
        body: Buffer.concat(chunks).toString("utf8"),
      };
      requests.push(captured);
      handler(captured, res);
    });
  });
  const url = await listen(server);
  return {
    url,
    requests,
    close: async () => {
      server.closeAllConnections();
      await closeServer(server);
    },
  };
}

function headerValue(req: CapturedRequest, name: string): string | undefined {
  const value = req.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

const GUARD_RULES: PolicyRule[] = [
  { id: "allow-acme-cloud", type: "merchant", mode: "allowlist", merchantIds: ["acme"], categories: ["cloud"] },
  { id: "max-per-transaction", type: "spending_limit", maxPerTransaction: { amount: 2500, currency: "USD" } },
  { id: "max-per-day", type: "spending_limit", maxPerWindow: { limit: { amount: 5000, currency: "USD" }, window: "day" } },
];

function makePayment(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    id: "req_1",
    agentId: "agent_1",
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: 500, currency: "USD" },
    createdAt: "2027-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function postPayWithHeaders(
  guardUrl: string,
  payment: PaymentRequest,
  headers: Record<string, string>,
): Promise<Response> {
  return fetch(`${guardUrl}/pay`, {
    method: "POST",
    headers: { "content-type": "application/json", ...headers },
    body: JSON.stringify(payment),
  });
}

interface PayBody {
  decision?: { outcome: string; code: string; ruleId?: string | null };
  auditId?: string;
  error?: string;
  code?: string;
  budgetReserved?: boolean;
  safeToResubmitPayment?: boolean;
  nextAction?: string;
  replayed?: boolean;
  upstream?: unknown;
}

describe("guard + X402Adapter with official x402 v2 headers", () => {
  test("accepts a PAYMENT-REQUIRED header, pins the requirement, attaches PAYMENT-SIGNATURE, and reads PAYMENT-RESPONSE", async () => {
    const paymentRequiredHeader = encodeX402Header(makePaymentRequired());
    const upstream = await startCapture((_req, res) => {
      sendJson(res, 200, { charged: true }, {
        "payment-response": encodeX402Header({
          success: true,
          transaction: "0xabc123",
          network: "eip155:8453",
          payer: PAY_TO,
        }),
      });
    });
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
      allowedPayTo: [PAY_TO],
    });
    const guardUrl = await listen(guard);
    try {
      // Lowercase header name exercises case-insensitive lookup.
      const res = await postPayWithHeaders(guardUrl, makePayment({ id: "req_v2_ok" }), {
        "payment-required": paymentRequiredHeader,
      });
      assert.equal(res.status, 200);
      const body = (await res.json()) as PayBody;
      assert.equal(body.decision?.outcome, "allowed");

      // Settlement request carries the Base64 JSON PAYMENT-SIGNATURE bound to
      // the selected requirement and the pinned challengeHash.
      assert.equal(upstream.requests.length, 1);
      const settle = upstream.requests[0];
      assert.ok(settle !== undefined);
      assert.equal(headerValue(settle, "payment-required"), paymentRequiredHeader);
      const signatureRaw = headerValue(settle, "payment-signature");
      assert.ok(signatureRaw !== undefined, "PAYMENT-SIGNATURE header must be sent");
      const signature = decodeX402Header(signatureRaw) as {
        x402Version: number;
        scheme: string;
        network: string;
        accepted: PaymentRequirementV2;
        payload: { payment: string; signature?: string; challengeHash: string; requestId: string };
      };
      assert.equal(signature.x402Version, 2);
      assert.equal(signature.scheme, "exact");
      assert.equal(signature.network, "eip155:8453");
      assert.deepEqual(signature.accepted, makeRequirement());
      assert.equal(signature.payload.requestId, "req_v2_ok");
      assert.equal(
        signature.payload.challengeHash,
        computeChallengeHashV2(makeRequirement(), RESOURCE_URL),
      );
      assert.match(signature.payload.payment, /^x402-demo /);

      // PAYMENT-RESPONSE success:true on 2xx -> signed/settled/delivered,
      // transaction extracted as paymentTxHash.
      const entry = (await ledger.list())[0];
      assert.equal(entry?.outcome, "allowed");
      assert.equal(entry?.authState, "signed");
      assert.equal(entry?.settlementState, "settled");
      assert.equal(entry?.fulfillmentState, "delivered");
      assert.equal(entry?.paymentTxHash, "0xabc123");
      assert.equal(entry?.upstreamStatus, 200);
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("allowedPayTo mismatch on a v2 PAYMENT-REQUIRED is rejected before signing or contacting upstream", async () => {
    const paymentRequiredHeader = encodeX402Header(makePaymentRequired());
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
      allowedPayTo: ["0x00000000000000000000000000000000000000aa"],
    });
    const guardUrl = await listen(guard);
    try {
      const res = await postPayWithHeaders(guardUrl, makePayment({ id: "req_v2_bad_payto" }), {
        "PAYMENT-REQUIRED": paymentRequiredHeader,
      });
      assert.equal(res.status, 403);
      const body = (await res.json()) as PayBody;
      assert.equal(body.decision?.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");
      assert.equal(body.decision?.ruleId, null);
      assert.equal(upstream.requests.length, 0, "must never contact upstream");

      const entry = (await ledger.list())[0];
      assert.equal(entry?.outcome, "blocked");
      assert.equal(entry?.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");
      assert.equal(entry?.authState, "rejected");
      assert.equal(entry?.settlementState, "none");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("v2 challenge validation fails closed: malformed header, amount not accepted, missing header under allowedPayTo", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
      allowedPayTo: [PAY_TO],
    });
    const guardUrl = await listen(guard);
    try {
      // Malformed Base64 / invalid schema.
      const malformed = await postPayWithHeaders(guardUrl, makePayment({ id: "req_m1" }), {
        "PAYMENT-REQUIRED": "not base64!!",
      });
      assert.equal(malformed.status, 403);
      assert.equal(((await malformed.json()) as PayBody).decision?.code, "CHALLENGE_MALFORMED");

      const wrongVersion = await postPayWithHeaders(guardUrl, makePayment({ id: "req_m2" }), {
        "PAYMENT-REQUIRED": encodeX402Header({ ...makePaymentRequired(), x402Version: 1 }),
      });
      assert.equal(wrongVersion.status, 403);
      assert.equal(((await wrongVersion.json()) as PayBody).decision?.code, "CHALLENGE_MALFORMED");

      // Request amount (999) matches no accepts entry (500).
      const amountMismatch = await postPayWithHeaders(
        guardUrl,
        makePayment({ id: "req_m3", amount: { amount: 999, currency: "USD" } }),
        { "PAYMENT-REQUIRED": encodeX402Header(makePaymentRequired()) },
      );
      assert.equal(amountMismatch.status, 403);
      assert.equal(((await amountMismatch.json()) as PayBody).decision?.code, "CHALLENGE_AMOUNT_MISMATCH");

      // allowedPayTo configured but no challenge header at all.
      const missing = await postPayWithHeaders(guardUrl, makePayment({ id: "req_m4" }), {});
      assert.equal(missing.status, 403);
      assert.equal(((await missing.json()) as PayBody).decision?.code, "CHALLENGE_REQUIRED");

      assert.equal(upstream.requests.length, 0);
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("challengeHash EVM lowercase normalization: lowercase requirement pins to the same hash as the checksummed form", async () => {
    const lower = makeRequirement({ payTo: PAY_TO.toLowerCase(), asset: ASSET.toLowerCase() });
    const paymentRequiredHeader = encodeX402Header(makePaymentRequired({ accepts: [lower] }));
    const upstream = await startCapture((_req, res) => {
      sendJson(res, 200, { charged: true }, {
        "PAYMENT-RESPONSE": encodeX402Header({ success: true, transaction: "0xnorm" }),
      });
    });
    const signerInputs: AdapterChargeInput[] = [];
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({
        upstreamUrl: upstream.url,
        signer: (input) => {
          signerInputs.push(input);
          return { payment: "pinned", signature: "sig" };
        },
      }),
      allowedPayTo: [PAY_TO.toLowerCase()],
    });
    const guardUrl = await listen(guard);
    try {
      const res = await postPayWithHeaders(guardUrl, makePayment({ id: "req_norm" }), {
        "PAYMENT-REQUIRED": paymentRequiredHeader,
      });
      assert.equal(res.status, 200);
      assert.equal(signerInputs.length, 1);
      const challenge = signerInputs[0]?.paymentChallenge;
      assert.equal(challenge?.v2?.requirement.payTo, PAY_TO.toLowerCase());
      // Same hash as the checksummed requirement for the same economic terms.
      assert.equal(
        challenge?.challengeHash,
        computeChallengeHashV2(makeRequirement(), RESOURCE_URL),
      );
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("PAYMENT-RESPONSE success:true on a 500 maps to settled + error_after_settlement and keeps the budget consumed", async () => {
    const paymentRequiredHeader = encodeX402Header(
      makePaymentRequired({ accepts: [makeRequirement({ amount: "2500" })] }),
    );
    const upstream = await startCapture((_req, res) => {
      sendJson(
        res,
        500,
        { error: "FULFILLMENT_FAILED" },
        { "PAYMENT-RESPONSE": encodeX402Header({ success: true, transaction: "0xpaid_but_failed" }) },
      );
    });
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
    });
    const guardUrl = await listen(guard);
    try {
      const res = await postPayWithHeaders(
        guardUrl,
        makePayment({ id: "req_v2_500", amount: { amount: 2500, currency: "USD" } }),
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
      );
      assert.equal(res.status, 502);
      const entry = (await ledger.list())[0];
      assert.equal(entry?.authState, "signed");
      assert.equal(entry?.settlementState, "settled");
      assert.equal(entry?.fulfillmentState, "error_after_settlement");
      assert.equal(entry?.paymentTxHash, "0xpaid_but_failed");
      assert.equal(entry?.upstreamStatus, 500);

      // Budget remains consumed: one more $25 fits (5000 total), 1 cent is blocked.
      const second = await postPayWithHeaders(
        guardUrl,
        makePayment({ id: "req_v2_500_b", amount: { amount: 2500, currency: "USD" } }),
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
      );
      assert.equal(((await second.json()) as PayBody).decision?.outcome, "allowed");
      const over = await postPayWithHeaders(
        guardUrl,
        // No challenge header here: this probe is only about the budget check.
        makePayment({ id: "req_v2_500_c", amount: { amount: 1, currency: "USD" } }),
        {},
      );
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as PayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("PAYMENT-RESPONSE success:false with a transaction hash maps to unknown, holds budget, and replays as SETTLEMENT_UNKNOWN", async () => {
    const paymentRequiredHeader = encodeX402Header(
      makePaymentRequired({ accepts: [makeRequirement({ amount: "2500" })] }),
    );
    const upstream = await startCapture((_req, res) => {
      // HTTP 200, but the settlement response says failure WITH a transaction hash.
      sendJson(
        res,
        200,
        { accepted: true },
        {
          "payment-response": encodeX402Header({
            success: false,
            transaction: "0xfeedface",
            errorReason: "settlement_failed",
          }),
        },
      );
    });
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
    });
    const guardUrl = await listen(guard);
    try {
      const payment = makePayment({
        id: "req_v2_unknown",
        amount: { amount: 2500, currency: "USD" },
        idempotencyKey: "v2-unknown-key",
      });
      const res = await postPayWithHeaders(guardUrl, payment, {
        "PAYMENT-REQUIRED": paymentRequiredHeader,
      });
      assert.equal(res.status, 502, "unknown settlement is answered 502 even on upstream 200");
      const body = (await res.json()) as PayBody;
      assert.equal(body.code, "SETTLEMENT_UNKNOWN");
      assert.equal(body.budgetReserved, true);
      assert.equal(body.safeToResubmitPayment, false);
      assert.equal(body.nextAction, "CHECK_PAYMENT_STATUS");

      const entry = (await ledger.list())[0];
      assert.equal(entry?.settlementState, "unknown");
      assert.equal(entry?.fulfillmentState, "none");
      assert.equal(entry?.paymentTxHash, "0xfeedface");
      assert.equal(entry?.upstreamOk, true); // HTTP 200 was ok; the response header made it unknown

      // Replay of the same idempotency key stays 502 + unknown fields.
      const replay = await postPayWithHeaders(guardUrl, payment, {
        "PAYMENT-REQUIRED": paymentRequiredHeader,
      });
      assert.equal(replay.status, 502);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      const replayBody = (await replay.json()) as PayBody;
      assert.equal(replayBody.replayed, true);
      assert.equal(replayBody.code, "SETTLEMENT_UNKNOWN");
      assert.equal(replayBody.safeToResubmitPayment, false);

      // Budget is held: a second $25 is allowed (5000 total), 1 cent is blocked.
      const second = await postPayWithHeaders(
        guardUrl,
        makePayment({ id: "req_v2_unknown_b", amount: { amount: 2500, currency: "USD" } }),
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
      );
      assert.equal(((await second.json()) as PayBody).decision?.outcome, "allowed");
      const over = await postPayWithHeaders(
        guardUrl,
        // No challenge header here: this probe is only about the budget check.
        makePayment({ id: "req_v2_unknown_c", amount: { amount: 1, currency: "USD" } }),
        {},
      );
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as PayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("PAYMENT-RESPONSE errorReason settlement_pending maps to settlementState pending and holds budget", async () => {
    const paymentRequiredHeader = encodeX402Header(
      makePaymentRequired({ accepts: [makeRequirement({ amount: "2500" })] }),
    );
    const upstream = await startCapture((_req, res) => {
      sendJson(
        res,
        200,
        { accepted: true },
        {
          "PAYMENT-RESPONSE": encodeX402Header({
            success: false,
            errorReason: "settlement_pending",
          }),
        },
      );
    });
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
    });
    const guardUrl = await listen(guard);
    try {
      const res = await postPayWithHeaders(
        guardUrl,
        makePayment({ id: "req_v2_pending", amount: { amount: 2500, currency: "USD" } }),
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
      );
      assert.equal(res.status, 200);
      const entry = (await ledger.list())[0];
      assert.equal(entry?.authState, "signed");
      assert.equal(entry?.settlementState, "pending");
      assert.equal(entry?.fulfillmentState, "none");

      // Pending holds budget: $25 + $25 fills the day, 1 cent is blocked.
      const second = await postPayWithHeaders(
        guardUrl,
        makePayment({ id: "req_v2_pending_b", amount: { amount: 2500, currency: "USD" } }),
        { "PAYMENT-REQUIRED": paymentRequiredHeader },
      );
      assert.equal(second.status, 200);
      const over = await postPayWithHeaders(
        guardUrl,
        // No challenge header here: this probe is only about the budget check.
        makePayment({ id: "req_v2_pending_c", amount: { amount: 1, currency: "USD" } }),
        {},
      );
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as PayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("X402Adapter refuses a drifted v2 challenge before signing (CHALLENGE_DRIFT, no signer/upstream call)", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const signerCalls: AdapterChargeInput[] = [];
      const adapter = new X402Adapter({
        upstreamUrl: upstream.url,
        signer: (input) => {
          signerCalls.push(input);
          return { payment: "never" };
        },
      });
      const verified = parsePaymentRequiredV2(encodeX402Header(makePaymentRequired()));
      const requirement = verified.accepts[0]!;
      const pinnedHash = computeChallengeHashV2(requirement, verified.resource.url);
      // Drift: the payTo changes after the quote was verified.
      const drifted = { ...requirement, payTo: "0x" + "33".repeat(20) };
      const result = await adapter.charge({
        request: makePayment(),
        paymentChallenge: {
          header: "drift",
          challengeHash: pinnedHash,
          v2: { requirement: drifted, resourceUrl: verified.resource.url },
        },
      });
      assert.equal(result.ok, false);
      assert.equal(result.nonSettlementProof, true);
      assert.equal((result.body as { error?: string }).error, "CHALLENGE_DRIFT");
      assert.equal(signerCalls.length, 0);
      assert.equal(upstream.requests.length, 0);
    } finally {
      await upstream.close();
    }
  });

  test("legacy X-Payment-Required flow is unchanged when PAYMENT-REQUIRED is absent", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_legacy" }),
    );
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
      strictChallengeAmount: true,
    });
    const guardUrl = await listen(guard);
    try {
      const res = await postPayWithHeaders(guardUrl, makePayment({ id: "req_legacy" }), {
        "X-Payment-Required": "500 USD; payTo=0xgood; chain=base",
      });
      assert.equal(res.status, 200);
      const settle = upstream.requests[0];
      assert.ok(settle !== undefined);
      assert.equal(headerValue(settle, "x-payment-required"), "500 USD; payTo=0xgood; chain=base");
      assert.equal(headerValue(settle, "payment-signature"), undefined, "legacy flow must not send v2 headers");
      const entry: AuditEntry | undefined = (await ledger.list())[0];
      assert.equal(entry?.settlementState, "settled");
      assert.equal(entry?.fulfillmentState, "delivered");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });
});
