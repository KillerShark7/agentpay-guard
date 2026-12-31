import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { createServer, type IncomingMessage, type Server, type ServerResponse } from "node:http";
import type { AddressInfo } from "node:net";

import {
  checkPaymentChallenge,
  computeChallengeHash,
  HttpChargeAdapter,
  parsePaymentChallenge,
  parsePaymentChallengeStrict,
  X402Adapter,
  type AdapterChargeInput,
} from "./adapter.js";
import { InMemoryLedger } from "./ledger.js";
import { createMockUpstream } from "./mock-upstream.js";
import { createGuardServer } from "./server.js";
import type { PaymentRequest, PolicyRule } from "./types.js";

// --- Helpers ----------------------------------------------------------------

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

/** Ephemeral HTTP server that records every request before delegating. */
async function startCapture(
  handler: (req: CapturedRequest, res: ServerResponse, index: number) => void,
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
      const index = requests.length;
      requests.push(captured);
      handler(captured, res, index);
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

function makePayment(overrides: Partial<PaymentRequest> = {}): PaymentRequest {
  return {
    id: "req_1",
    agentId: "agent_1",
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: 1000, currency: "USD" },
    createdAt: "2026-01-01T00:00:00.000Z",
    ...overrides,
  };
}

function headerValue(req: CapturedRequest, name: string): string | undefined {
  const value = req.headers[name];
  return Array.isArray(value) ? value[0] : value;
}

// ---------------------------------------------------------------------------
// HttpChargeAdapter
// ---------------------------------------------------------------------------

describe("HttpChargeAdapter", () => {
  test("POSTs the PaymentRequest to /charge, returns 200 body and extracts the receipt", async () => {
    const upstream = await startCapture((req, res) => {
      const parsed = JSON.parse(req.body) as PaymentRequest;
      sendJson(res, 200, {
        charged: true,
        receiptId: "rcpt_abc",
        amount: parsed.amount,
        merchant: parsed.merchant,
      });
    });
    try {
      const adapter = new HttpChargeAdapter(upstream.url);
      assert.equal(adapter.name, "http");

      const request = makePayment({ idempotencyKey: "idem-1" });
      const result = await adapter.charge({ request, idempotencyKey: "idem-1" });

      assert.equal(result.ok, true);
      assert.equal(result.status, 200);
      assert.equal(result.paymentReceipt, "rcpt_abc");
      assert.deepEqual(result.body, {
        charged: true,
        receiptId: "rcpt_abc",
        amount: request.amount,
        merchant: request.merchant,
      });

      assert.equal(upstream.requests.length, 1);
      const seen = upstream.requests[0];
      assert.ok(seen !== undefined);
      assert.equal(seen.method, "POST");
      assert.equal(seen.url, "/charge");
      assert.equal(headerValue(seen, "content-type"), "application/json");
      assert.equal(headerValue(seen, "idempotency-key"), "idem-1");
      assert.deepEqual(JSON.parse(seen.body), request);
    } finally {
      await upstream.close();
    }
  });

  test("honors a custom chargePath and a trailing slash on upstreamUrl", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const adapter = new HttpChargeAdapter(`${upstream.url}/`, { chargePath: "v2/charge" });
      const result = await adapter.charge({ request: makePayment() });
      assert.equal(result.ok, true);
      assert.equal(upstream.requests[0]?.url, "/v2/charge");
    } finally {
      await upstream.close();
    }
  });

  test("returns ok: false with the parsed body on a 500", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 500, { error: "boom" }));
    try {
      const adapter = new HttpChargeAdapter(upstream.url);
      const result = await adapter.charge({ request: makePayment() });
      assert.equal(result.ok, false);
      assert.equal(result.status, 500);
      assert.deepEqual(result.body, { error: "boom" });
      assert.equal(result.paymentReceipt, undefined);
    } finally {
      await upstream.close();
    }
  });

  test("returns ok: false on 402 Payment Required", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 402, { error: "PAYMENT_REQUIRED", price: "500 USD" }),
    );
    try {
      const adapter = new HttpChargeAdapter(upstream.url);
      const result = await adapter.charge({ request: makePayment() });
      assert.equal(result.ok, false);
      assert.equal(result.status, 402);
      assert.equal(result.paymentReceipt, undefined);
    } finally {
      await upstream.close();
    }
  });

  test("returns ok: false, status 0 when the connection is refused", async () => {
    const adapter = new HttpChargeAdapter("http://127.0.0.1:1");
    const result = await adapter.charge({ request: makePayment() });
    assert.equal(result.ok, false);
    assert.equal(result.status, 0);
    assert.ok(typeof (result.body as { error?: unknown }).error === "string");
  });

  test("extracts paymentReceipt from the X-Payment-Receipt header, falling back to body", async () => {
    const upstream = await startCapture((_req, res, index) => {
      if (index === 0) {
        sendJson(res, 200, { charged: true, receiptId: "rcpt_body" }, { "x-payment-receipt": "rcpt_header" });
      } else {
        sendJson(res, 200, { charged: true, receipt: "rcpt_body_only" });
      }
    });
    try {
      const adapter = new HttpChargeAdapter(upstream.url);
      const first = await adapter.charge({ request: makePayment() });
      assert.equal(first.paymentReceipt, "rcpt_header");
      const second = await adapter.charge({ request: makePayment() });
      assert.equal(second.paymentReceipt, "rcpt_body_only");
    } finally {
      await upstream.close();
    }
  });
});

// ---------------------------------------------------------------------------
// X402Adapter
// ---------------------------------------------------------------------------

describe("X402Adapter", () => {
  test("sends default payment/signature headers plus challenge and idempotency context", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_x402" }),
    );
    try {
      const adapter = new X402Adapter({ upstreamUrl: upstream.url });
      assert.equal(adapter.name, "x402");

      const challenge = parsePaymentChallenge("500 USD");
      assert.deepEqual(challenge, { header: "500 USD", amount: { amount: 500, currency: "USD" } });

      const request = makePayment();
      const result = await adapter.charge({
        request,
        idempotencyKey: "idem-9",
        paymentChallenge: challenge,
      });

      assert.equal(result.ok, true);
      assert.equal(result.status, 200);
      assert.equal(result.paymentReceipt, "rcpt_x402");

      const seen = upstream.requests[0];
      assert.ok(seen !== undefined);
      assert.equal(seen.method, "POST");
      assert.equal(seen.url, "/charge");
      assert.equal(headerValue(seen, "content-type"), "application/json");
      assert.equal(headerValue(seen, "x-payment-required"), "500 USD");
      assert.equal(headerValue(seen, "idempotency-key"), "idem-9");
      assert.match(headerValue(seen, "x-payment") ?? "", /^x402-demo /);
      assert.match(headerValue(seen, "x-payment-signature") ?? "", /^[0-9a-f]{32}$/);
      assert.deepEqual(JSON.parse(seen.body), request);

      // Without a challenge, X-Payment-Required is not sent.
      await adapter.charge({ request });
      assert.equal(headerValue(upstream.requests[1] as CapturedRequest, "x-payment-required"), undefined);
    } finally {
      await upstream.close();
    }
  });

  test("uses custom payment and signature header names", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const adapter = new X402Adapter({
        upstreamUrl: upstream.url,
        paymentHeaderName: "X-AgentPay-Token",
        signatureHeaderName: "X-AgentPay-Sig",
        signer: () => ({ payment: "pay-token", signature: "sig-token" }),
      });
      const result = await adapter.charge({ request: makePayment() });
      assert.equal(result.ok, true);

      const seen = upstream.requests[0];
      assert.ok(seen !== undefined);
      assert.equal(headerValue(seen, "x-agentpay-token"), "pay-token");
      assert.equal(headerValue(seen, "x-agentpay-sig"), "sig-token");
      assert.equal(headerValue(seen, "x-payment"), undefined);
      assert.equal(headerValue(seen, "x-payment-signature"), undefined);
    } finally {
      await upstream.close();
    }
  });

  test("calls a custom (async) signer with the full charge input and omits an absent signature", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const calls: AdapterChargeInput[] = [];
      const adapter = new X402Adapter({
        upstreamUrl: upstream.url,
        signer: async (input) => {
          calls.push(input);
          return { payment: "signed-token" };
        },
      });

      const challenge = parsePaymentChallenge("500 USD");
      const request = makePayment({ idempotencyKey: "idem-s" });
      const result = await adapter.charge({
        request,
        idempotencyKey: "idem-s",
        paymentChallenge: challenge,
      });

      assert.equal(result.ok, true);
      assert.equal(calls.length, 1);
      const call = calls[0];
      assert.ok(call !== undefined);
      assert.deepEqual(call.request, request);
      assert.equal(call.idempotencyKey, "idem-s");
      // The adapter pins the challenge before signing by attaching the
      // deterministic challengeHash (same canonical fields as `challenge`).
      assert.deepEqual(call.paymentChallenge, {
        ...challenge,
        challengeHash: computeChallengeHash(challenge),
      });

      const seen = upstream.requests[0];
      assert.ok(seen !== undefined);
      assert.equal(headerValue(seen, "x-payment"), "signed-token");
      assert.equal(headerValue(seen, "x-payment-signature"), undefined);
    } finally {
      await upstream.close();
    }
  });

  test("honors a custom settlementPath", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const adapter = new X402Adapter({ upstreamUrl: upstream.url, settlementPath: "/x402/settle" });
      const result = await adapter.charge({ request: makePayment() });
      assert.equal(result.ok, true);
      assert.equal(upstream.requests[0]?.url, "/x402/settle");
    } finally {
      await upstream.close();
    }
  });

  test("returns ok: false when upstream answers 402 or 500", async () => {
    const upstream = await startCapture((_req, res, index) => {
      if (index === 0) {
        sendJson(res, 402, { error: "PAYMENT_REQUIRED", price: "500 USD" });
      } else {
        sendJson(res, 500, { error: "SETTLEMENT_FAILED" });
      }
    });
    try {
      const adapter = new X402Adapter({ upstreamUrl: upstream.url });

      const rejected = await adapter.charge({ request: makePayment() });
      assert.equal(rejected.ok, false);
      assert.equal(rejected.status, 402);
      assert.deepEqual(rejected.body, { error: "PAYMENT_REQUIRED", price: "500 USD" });
      assert.equal(rejected.paymentReceipt, undefined);

      const serverError = await adapter.charge({ request: makePayment() });
      assert.equal(serverError.ok, false);
      assert.equal(serverError.status, 500);
      assert.deepEqual(serverError.body, { error: "SETTLEMENT_FAILED" });
    } finally {
      await upstream.close();
    }
  });

  test("returns ok: false, status 0 when the connection is refused", async () => {
    const adapter = new X402Adapter({ upstreamUrl: "http://127.0.0.1:1" });
    const result = await adapter.charge({ request: makePayment() });
    assert.equal(result.ok, false);
    assert.equal(result.status, 0);
  });

  test("refuses to sign when the challenge drifted (challengeHash mismatch): no signer call, no upstream request", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const calls: AdapterChargeInput[] = [];
      const adapter = new X402Adapter({
        upstreamUrl: upstream.url,
        signer: (input) => {
          calls.push(input);
          return { payment: "should-not-happen" };
        },
      });

      const verified = parsePaymentChallenge("500 USD; payTo=0xgood; chain=base");
      const pinned = { ...verified, challengeHash: computeChallengeHash(verified) };
      // Simulate drift: the destination is swapped after the quote was verified.
      const drifted = { ...pinned, payTo: "0xattacker" };

      const result = await adapter.charge({ request: makePayment(), paymentChallenge: drifted });
      assert.equal(result.ok, false);
      assert.equal(result.status, 0);
      assert.equal((result.body as { error?: string }).error, "CHALLENGE_DRIFT");
      assert.equal(calls.length, 0, "signer must not run on drift");
      assert.equal(upstream.requests.length, 0, "upstream must not be contacted on drift");

      // The untouched, correctly pinned challenge signs and settles.
      const ok = await adapter.charge({ request: makePayment(), paymentChallenge: pinned });
      assert.equal(ok.ok, true);
      assert.equal(calls.length, 1);
      assert.equal(calls[0]?.paymentChallenge?.challengeHash, pinned.challengeHash);
      assert.equal(upstream.requests.length, 1);
      assert.equal(headerValue(upstream.requests[0] as CapturedRequest, "x-payment-required"), pinned.header);
    } finally {
      await upstream.close();
    }
  });

  test("checksummed vs lowercase 0x addresses and chain/network, token/asset aliases do not trigger false CHALLENGE_DRIFT", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    try {
      const adapter = new X402Adapter({ upstreamUrl: upstream.url });
      // Quote verified with checksummed addresses and canonical aliases.
      const verified = parsePaymentChallenge("500 USD; payTo=0xAbCd; chain=base; token=0xAaBb");
      const pinned = { ...verified, challengeHash: computeChallengeHash(verified) };
      // The retry arrives lowercased, using network/asset aliases.
      const retried = parsePaymentChallenge("500 USD; payTo=0xabcd; network=base; asset=0xaabb");
      const result = await adapter.charge({
        request: makePayment(),
        paymentChallenge: { ...retried, challengeHash: pinned.challengeHash },
      });
      assert.equal(result.ok, true, "legitimate retry must not be flagged as drift");
      assert.equal(upstream.requests.length, 1);
    } finally {
      await upstream.close();
    }
  });

  test("a throwing signer rejects the charge call (never reports ok)", async () => {
    const adapter = new X402Adapter({
      upstreamUrl: "http://127.0.0.1:1",
      signer: () => {
        throw new Error("wallet locked");
      },
    });
    await assert.rejects(adapter.charge({ request: makePayment() }), /wallet locked/);
  });
});

describe("parsePaymentChallenge", () => {
  test("parses '<amount> <CURRENCY>' into minor units", () => {
    assert.deepEqual(parsePaymentChallenge("500 USD"), {
      header: "500 USD",
      amount: { amount: 500, currency: "USD" },
    });
    assert.deepEqual(parsePaymentChallenge(" 2500 EUR "), {
      header: " 2500 EUR ",
      amount: { amount: 2500, currency: "EUR" },
    });
  });

  test("keeps the raw header and omits amount when unparseable", () => {
    assert.deepEqual(parsePaymentChallenge("pay up"), { header: "pay up" });
    assert.deepEqual(parsePaymentChallenge("12.50 USD"), { header: "12.50 USD" });
  });
});

// ---------------------------------------------------------------------------
// Guard + X402Adapter integration
// ---------------------------------------------------------------------------

const GUARD_RULES: PolicyRule[] = [
  { id: "allow-acme-cloud", type: "merchant", mode: "allowlist", merchantIds: ["acme"], categories: ["cloud"] },
  { id: "max-per-transaction", type: "spending_limit", maxPerTransaction: { amount: 2500, currency: "USD" } },
  { id: "max-per-day", type: "spending_limit", maxPerWindow: { limit: { amount: 5000, currency: "USD" }, window: "day" } },
];

function postPay(url: string, body: unknown): Promise<Response> {
  return fetch(`${url}/pay`, {
    method: "POST",
    headers: { "content-type": "application/json" },
    body: JSON.stringify(body),
  });
}

describe("guard with X402Adapter", () => {
  test("settles an allowed payment through the x402 adapter and audits the receipt", async () => {
    const mock = createMockUpstream();
    const mockUrl = await listen(mock);
    const ledger = new InMemoryLedger();
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: mockUrl,
      adapter: new X402Adapter({ upstreamUrl: mockUrl }),
    });
    const guardUrl = await listen(guard);
    try {
      const res = await postPay(guardUrl, makePayment());
      assert.equal(res.status, 200);
      const body = (await res.json()) as {
        decision: { outcome: string };
        auditId: string;
        upstream: { charged?: boolean; receiptId?: string };
      };
      assert.equal(body.decision.outcome, "allowed");
      assert.equal(body.upstream.charged, true);
      assert.match(body.upstream.receiptId ?? "", /^rcpt_/);

      const entries = await ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.id, body.auditId);
      assert.equal(entries[0]?.upstreamOk, true);
      assert.deepEqual(entries[0]?.upstream, body.upstream);
    } finally {
      guard.closeAllConnections();
      mock.closeAllConnections();
      await Promise.all([closeServer(guard), closeServer(mock)]);
    }
  });

  test("failed x402 settlement sets upstreamOk: false and does not consume the rolling window", async () => {
    // Settlement fails once with 402, then succeeds.
    let failNext = true;
    let receipts = 0;
    const upstream = await startCapture((req, res) => {
      if (failNext) {
        failNext = false;
        sendJson(res, 402, { error: "PAYMENT_REQUIRED", price: "2500 USD" });
        return;
      }
      const receiptId = `rcpt_x402_${receipts}`;
      receipts += 1;
      sendJson(res, 200, { charged: true, receiptId });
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
      const pay = (id: string, amount: number, key?: string) =>
        postPay(guardUrl, {
          ...makePayment({ id, amount: { amount, currency: "USD" } }),
          ...(key !== undefined ? { idempotencyKey: key } : {}),
        });

      // First settlement fails at upstream -> 502, policy decision untouched.
      const failed = await pay("f1", 2500, "fail-key");
      assert.equal(failed.status, 502);
      const failedBody = (await failed.json()) as {
        decision: { outcome: string; code: string };
        error?: string;
      };
      assert.equal(failedBody.decision.outcome, "allowed");
      assert.equal(failedBody.decision.code, "ALLOWED");
      assert.equal(failedBody.error, "UPSTREAM_ERROR");

      // Replay of the failed entry stays 502 with the replay header.
      const replay = await pay("f1", 2500, "fail-key");
      assert.equal(replay.status, 502);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");

      // If the failed $25 charge had consumed budget, this second $25 would
      // be blocked (7500 > 5000). It must be allowed.
      assert.equal((await pay("s1", 2500)).status, 200);
      assert.equal((await pay("s2", 2500)).status, 200);

      // Window is exactly full at $50; one more cent is blocked without
      // reaching the adapter.
      const over = await pay("s3", 1);
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as { decision: { code: string } }).decision.code, "EXCEEDS_WINDOW_LIMIT");

      // Audit entries: failed settlement recorded as allowed + upstreamOk false;
      // successful settlements as upstreamOk true; blocked has neither.
      const entries = await ledger.list();
      const byRequest = new Map(entries.map((e) => [e.requestId, e]));
      assert.equal(byRequest.get("f1")?.outcome, "allowed");
      assert.equal(byRequest.get("f1")?.upstreamOk, false);
      assert.equal(byRequest.get("s1")?.upstreamOk, true);
      assert.equal(byRequest.get("s2")?.upstreamOk, true);
      assert.equal(byRequest.get("s3")?.upstreamOk, undefined);

      // Every settlement attempt carried the x402 payment authorization header;
      // the blocked request never reached upstream (3 attempts total).
      assert.equal(upstream.requests.length, 3);
      for (const req of upstream.requests) {
        assert.match(headerValue(req, "x-payment") ?? "", /^x402-demo /);
        assert.match(headerValue(req, "x-payment-signature") ?? "", /^[0-9a-f]{32}$/);
      }
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });
});

// ---------------------------------------------------------------------------
// Strict challenge parsing & validation
// ---------------------------------------------------------------------------

describe("challenge validation helpers", () => {
  test("parsePaymentChallengeStrict accepts '<positive integer> <CURRENCY>'", () => {
    const parsed = parsePaymentChallengeStrict("500 USD");
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.deepEqual(parsed.challenge, {
        header: "500 USD",
        amount: { amount: 500, currency: "USD" },
      });
    }
    const padded = parsePaymentChallengeStrict(" 2500 EUR ");
    assert.equal(padded.ok, true);
    if (padded.ok) {
      assert.deepEqual(padded.challenge.amount, { amount: 2500, currency: "EUR" });
      assert.equal(padded.challenge.header, " 2500 EUR ");
    }
    // Token tickers like USDC (4 letters) are valid currency codes too.
    const usdc = parsePaymentChallengeStrict(
      "100000 USDC; payTo=0xabc; chain=base; token=0xUSDC0001",
    );
    assert.equal(usdc.ok, true);
    if (usdc.ok) {
      assert.deepEqual(usdc.challenge.amount, { amount: 100000, currency: "USDC" });
    }
  });

  test("rejects malformed headers with CHALLENGE_MALFORMED", () => {
    for (const bad of ["pay up", "12.50 USD", "500", "USD", "500 USD extra", "500 usd", "", "500 U", "500 TOOLONGCUR"]) {
      const parsed = parsePaymentChallengeStrict(bad);
      assert.equal(parsed.ok, false, JSON.stringify(bad));
      if (!parsed.ok) {
        assert.equal(parsed.code, "CHALLENGE_MALFORMED", JSON.stringify(bad));
        assert.ok(parsed.message.length > 0);
      }
    }
  });

  test("rejects zero and negative amounts with CHALLENGE_INVALID_AMOUNT", () => {
    for (const bad of ["0 USD", "-500 USD", "-0 USD"]) {
      const parsed = parsePaymentChallengeStrict(bad);
      assert.equal(parsed.ok, false, bad);
      if (!parsed.ok) {
        assert.equal(parsed.code, "CHALLENGE_INVALID_AMOUNT", bad);
        assert.ok(parsed.message.length > 0);
      }
    }
  });

  test("lenient parsePaymentChallenge stays backwards compatible and never exposes invalid amounts", () => {
    assert.deepEqual(parsePaymentChallenge("500 USD"), {
      header: "500 USD",
      amount: { amount: 500, currency: "USD" },
    });
    assert.deepEqual(parsePaymentChallenge("pay up"), { header: "pay up" });
    assert.deepEqual(parsePaymentChallenge("0 USD"), { header: "0 USD" });
    assert.deepEqual(parsePaymentChallenge("-5 USD"), { header: "-5 USD" });
  });

  test("checkPaymentChallenge: currency mismatch always fails; amount mismatch only in strict mode", () => {
    const usd500 = { amount: 500, currency: "USD" };

    const currency = checkPaymentChallenge("500 EUR", usd500);
    assert.equal(currency.ok, false);
    if (!currency.ok) assert.equal(currency.code, "CHALLENGE_CURRENCY_MISMATCH");

    const lenient = checkPaymentChallenge("500 USD", { amount: 600, currency: "USD" });
    assert.equal(lenient.ok, true);

    const strict = checkPaymentChallenge("500 USD", { amount: 600, currency: "USD" }, { strictAmount: true });
    assert.equal(strict.ok, false);
    if (!strict.ok) assert.equal(strict.code, "CHALLENGE_AMOUNT_MISMATCH");

    const strictOk = checkPaymentChallenge("500 USD", usd500, { strictAmount: true });
    assert.equal(strictOk.ok, true);
    if (strictOk.ok) {
      assert.deepEqual(strictOk.challenge, { header: "500 USD", amount: usd500 });
    }
  });

  test("parses optional payTo, chain/network, and token/asset pinning parameters", () => {
    const parsed = parsePaymentChallengeStrict(
      "500 USD; payTo=0xAbC123; chain=base; token=0xUSDC0001",
    );
    assert.equal(parsed.ok, true);
    if (parsed.ok) {
      assert.deepEqual(parsed.challenge, {
        header: "500 USD; payTo=0xAbC123; chain=base; token=0xUSDC0001",
        amount: { amount: 500, currency: "USD" },
        payTo: "0xAbC123",
        chain: "base",
        token: "0xUSDC0001",
      });
    }

    // `network` is an alias of `chain`; `asset` is an alias of `token`.
    const aliases = parsePaymentChallengeStrict(
      "500 USD; payTo=addr1; network=eip155:8453; asset=USDC",
    );
    assert.equal(aliases.ok, true);
    if (aliases.ok) {
      assert.equal(aliases.challenge.payTo, "addr1");
      assert.equal(aliases.challenge.chain, "eip155:8453");
      assert.equal(aliases.challenge.token, "USDC");
    }

    // Parameters are optional and absent keys are not added to the challenge.
    const bare = parsePaymentChallengeStrict("500 USD");
    assert.equal(bare.ok, true);
    if (bare.ok) {
      assert.deepEqual(Object.keys(bare.challenge).sort(), ["amount", "header"]);
    }
  });

  test("rejects malformed, unknown, or duplicate pinning parameters with CHALLENGE_MALFORMED", () => {
    for (const bad of [
      "500 USD; foo=bar", // unknown parameter
      "500 USD; payTo", // missing '='
      "500 USD; payTo=", // empty value
      "500 USD; payTo=0x abc", // space inside value
      "500 USD; payTo=0xabc;", // trailing empty segment
      "500 USD; payTo=a; payTo=b", // duplicate key
      "500 USD; chain=base; network=base", // alias collision
      "500 USD; token=usdc; asset=usdc", // alias collision
    ]) {
      const parsed = parsePaymentChallengeStrict(bad);
      assert.equal(parsed.ok, false, JSON.stringify(bad));
      if (!parsed.ok) assert.equal(parsed.code, "CHALLENGE_MALFORMED", JSON.stringify(bad));
    }
  });

  test("checkPaymentChallenge enforces allowedPayTo: missing or mismatched payTo fails closed", () => {
    const amount = { amount: 500, currency: "USD" };

    const good = checkPaymentChallenge("500 USD; payTo=0xgood; chain=base", amount, {
      allowedPayTo: ["0xgood", "0xother"],
    });
    assert.equal(good.ok, true);
    if (good.ok) {
      assert.equal(good.challenge.payTo, "0xgood");
      assert.equal(good.challenge.chain, "base");
      assert.match(good.challengeHash, /^[0-9a-f]{64}$/);
      assert.equal(good.challengeHash, computeChallengeHash(good.challenge));
    }

    const mismatch = checkPaymentChallenge("500 USD; payTo=0xbad; chain=base", amount, {
      allowedPayTo: ["0xgood"],
    });
    assert.equal(mismatch.ok, false);
    if (!mismatch.ok) assert.equal(mismatch.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");

    // Configured allowlist + challenge with no payTo at all -> fail closed.
    const missing = checkPaymentChallenge("500 USD; chain=base", amount, {
      allowedPayTo: ["0xgood"],
    });
    assert.equal(missing.ok, false);
    if (!missing.ok) assert.equal(missing.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");

    // No allowlist configured -> any (or no) payTo is accepted.
    assert.equal(checkPaymentChallenge("500 USD; payTo=0xanything", amount).ok, true);
    assert.equal(checkPaymentChallenge("500 USD", amount).ok, true);
  });

  test("computeChallengeHash is deterministic over canonical fields and ignores header spelling", () => {
    const a = parsePaymentChallengeStrict("500 USD; payTo=0xgood; chain=base");
    const b = parsePaymentChallengeStrict(" 500 USD ;  payTo=0xgood ; network=base ");
    assert.ok(a.ok && b.ok);
    if (!a.ok || !b.ok) return;

    const h1 = computeChallengeHash(a.challenge);
    const h2 = computeChallengeHash(b.challenge);
    assert.equal(h1, h2, "same economic terms => same hash regardless of header text");
    assert.match(h1, /^[0-9a-f]{64}$/);

    // Any change to amount, currency, payTo, chain, or token changes the hash.
    assert.notEqual(h1, computeChallengeHash({ ...a.challenge, payTo: "0xevil" }));
    assert.notEqual(h1, computeChallengeHash({ ...a.challenge, chain: "ethereum" }));
    assert.notEqual(h1, computeChallengeHash({ ...a.challenge, token: "0xUSDC" }));
    assert.notEqual(h1, computeChallengeHash({ ...a.challenge, amount: { amount: 501, currency: "USD" } }));
    assert.notEqual(h1, computeChallengeHash({ ...a.challenge, amount: { amount: 500, currency: "EUR" } }));
  });

  test("computeChallengeHash normalizes EVM 0x addresses to lowercase and treats aliases identically", () => {
    const checksummed = parsePaymentChallengeStrict(
      "500 USD; payTo=0xAbCdEf0123456789aBcDeF0123456789AbCdEf01; chain=base; token=0xAaBbCc00112233445566778899aAbBcCdDeEfF00",
    );
    const lowerAliased = parsePaymentChallengeStrict(
      "500 USD; payTo=0xabcdef0123456789abcdef0123456789abcdef01; network=base; asset=0xaabbcc00112233445566778899aabbccddeeff00",
    );
    assert.ok(checksummed.ok && lowerAliased.ok);
    if (!checksummed.ok || !lowerAliased.ok) return;
    assert.equal(
      computeChallengeHash(checksummed.challenge),
      computeChallengeHash(lowerAliased.challenge),
      "checksum case and chain/network + token/asset aliases must hash identically",
    );

    // checkPaymentChallenge on both spellings yields the same pinned hash.
    const amount = { amount: 500, currency: "USD" };
    const a = checkPaymentChallenge("500 USD; payTo=0xAbCd; chain=base", amount);
    const b = checkPaymentChallenge("500 USD; payTo=0xabcd; network=base", amount);
    assert.ok(a.ok && b.ok);
    if (a.ok && b.ok) assert.equal(a.challengeHash, b.challengeHash);

    // Non-EVM addresses (case-sensitive base58) are NOT case-folded.
    const solUpper = parsePaymentChallengeStrict(
      "500 USD; payTo=So11111111111111111111111111111111111111112",
    );
    const solLower = parsePaymentChallengeStrict(
      "500 USD; payTo=so11111111111111111111111111111111111111112",
    );
    assert.ok(solUpper.ok && solLower.ok);
    if (solUpper.ok && solLower.ok) {
      assert.notEqual(
        computeChallengeHash(solUpper.challenge),
        computeChallengeHash(solLower.challenge),
      );
    }
  });
});

// ---------------------------------------------------------------------------
// Guard challenge negotiation on POST /pay
// ---------------------------------------------------------------------------

function postPayWithChallenge(
  url: string,
  body: unknown,
  challengeHeader?: string,
): Promise<Response> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (challengeHeader !== undefined) headers["x-payment-required"] = challengeHeader;
  return fetch(`${url}/pay`, {
    method: "POST",
    headers,
    body: JSON.stringify(body),
  });
}

interface ChallengePayBody {
  decision?: { outcome: string; code: string; ruleId?: string | null; requestId?: string };
  auditId?: string;
  upstream?: { charged?: boolean; receiptId?: string } | null;
  replayed?: boolean;
}

describe("guard challenge negotiation", () => {
  test("currency-mismatched challenge is blocked fail-closed: no settlement, no window use, replayed as 403", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_should_not_happen" }),
    );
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
        id: "req_bad_currency",
        amount: { amount: 500, currency: "USD" },
        idempotencyKey: "bad-challenge",
      });

      const bad = await postPayWithChallenge(guardUrl, payment, "500 EUR");
      assert.equal(bad.status, 403);
      const badBody = (await bad.json()) as ChallengePayBody;
      assert.equal(badBody.decision?.outcome, "blocked");
      assert.equal(badBody.decision?.code, "CHALLENGE_CURRENCY_MISMATCH");
      assert.equal(badBody.decision?.ruleId, null);
      assert.equal(typeof badBody.auditId, "string");
      assert.equal(upstream.requests.length, 0, "must not sign or settle a mismatched challenge");

      // Idempotent replay preserves the 403.
      const replay = await postPayWithChallenge(guardUrl, payment, "500 EUR");
      assert.equal(replay.status, 403);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      const replayBody = (await replay.json()) as ChallengePayBody;
      assert.equal(replayBody.replayed, true);
      assert.equal(replayBody.auditId, badBody.auditId);

      // Audited as blocked, without an upstream result.
      const entries = await ledger.list();
      assert.equal(entries.length, 1);
      assert.equal(entries[0]?.outcome, "blocked");
      assert.equal(entries[0]?.code, "CHALLENGE_CURRENCY_MISMATCH");
      assert.equal(entries[0]?.upstreamOk, undefined);

      // Window untouched: two $25 payments fill the $50 day exactly. If the
      // rejected $5 had counted, the second would be blocked (5500 > 5000).
      assert.equal(
        (await postPay(guardUrl, makePayment({ id: "after_1", amount: { amount: 2500, currency: "USD" } }))).status,
        200,
      );
      assert.equal(
        (await postPay(guardUrl, makePayment({ id: "after_2", amount: { amount: 2500, currency: "USD" } }))).status,
        200,
      );
      const over = await postPay(guardUrl, makePayment({ id: "after_3", amount: { amount: 1, currency: "USD" } }));
      assert.equal(over.status, 403);
      assert.equal(((await over.json()) as ChallengePayBody).decision?.code, "EXCEEDS_WINDOW_LIMIT");
      assert.equal(upstream.requests.length, 2, "only the two allowed payments were settled");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("amount mismatch is rejected only when strictChallengeAmount is enabled", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_amt" }),
    );
    const ledger = new InMemoryLedger();
    const strictGuard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
      strictChallengeAmount: true,
    });
    const strictUrl = await listen(strictGuard);
    const lenientGuard = createGuardServer({
      rules: GUARD_RULES,
      ledger: new InMemoryLedger(),
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
    });
    const lenientUrl = await listen(lenientGuard);
    try {
      // Strict: $6.00 payment against a "500 USD" challenge -> blocked.
      const mismatch = await postPayWithChallenge(
        strictUrl,
        makePayment({ id: "req_600", amount: { amount: 600, currency: "USD" } }),
        "500 USD",
      );
      assert.equal(mismatch.status, 403);
      assert.equal(((await mismatch.json()) as ChallengePayBody).decision?.code, "CHALLENGE_AMOUNT_MISMATCH");
      assert.equal(upstream.requests.length, 0, "strict mismatch must not settle");

      // Strict: exact match passes, and the challenge is forwarded to settlement.
      const matched = await postPayWithChallenge(
        strictUrl,
        makePayment({ id: "req_500", amount: { amount: 500, currency: "USD" } }),
        "500 USD",
      );
      assert.equal(matched.status, 200);
      assert.equal(upstream.requests.length, 1);
      assert.equal(headerValue(upstream.requests[0] as CapturedRequest, "x-payment-required"), "500 USD");

      // Default (non-strict): the same mismatch is allowed and settles.
      const lenient = await postPayWithChallenge(
        lenientUrl,
        makePayment({ id: "req_600_lenient", amount: { amount: 600, currency: "USD" } }),
        "500 USD",
      );
      assert.equal(lenient.status, 200);
      assert.equal(upstream.requests.length, 2);
    } finally {
      strictGuard.closeAllConnections();
      lenientGuard.closeAllConnections();
      await Promise.all([closeServer(strictGuard), closeServer(lenientGuard), upstream.close()]);
    }
  });

  test("malformed and non-positive challenges are blocked fail-closed before settlement", async () => {
    const upstream = await startCapture((_req, res) => sendJson(res, 200, { charged: true }));
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger: new InMemoryLedger(),
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({ upstreamUrl: upstream.url }),
    });
    const guardUrl = await listen(guard);
    try {
      const cases: Array<[string, string]> = [
        ["pay up", "CHALLENGE_MALFORMED"],
        ["12.50 USD", "CHALLENGE_MALFORMED"],
        ["", "CHALLENGE_MALFORMED"],
        ["0 USD", "CHALLENGE_INVALID_AMOUNT"],
        ["-500 USD", "CHALLENGE_INVALID_AMOUNT"],
      ];
      for (const [header, expectedCode] of cases) {
        const res = await postPayWithChallenge(guardUrl, makePayment({ id: "req_bad" }), header);
        assert.equal(res.status, 403, `header ${JSON.stringify(header)}`);
        const body = (await res.json()) as ChallengePayBody;
        assert.equal(body.decision?.code, expectedCode, `header ${JSON.stringify(header)}`);
        assert.equal(body.decision?.outcome, "blocked");
      }
      assert.equal(upstream.requests.length, 0, "no settlement for any rejected challenge");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("402 challenge -> parsed -> verified -> settled via X402Adapter -> audited -> replayed", async () => {
    const PAYMENT_REQUIRED = "500 USD";
    const upstream = await startCapture((req, res) => {
      if (req.method === "GET" && req.url === "/data") {
        sendJson(res, 402, { error: "PAYMENT_REQUIRED" }, { "x-payment-required": PAYMENT_REQUIRED });
        return;
      }
      if (req.method === "POST" && req.url === "/charge") {
        sendJson(res, 200, { charged: true, receiptId: "rcpt_negotiated" });
        return;
      }
      sendJson(res, 404, { error: "NOT_FOUND" });
    });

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
      // 1. Agent hits the paid resource and reads the 402 challenge.
      const challengeRes = await fetch(`${upstream.url}/data`);
      assert.equal(challengeRes.status, 402);
      const challengeHeader = challengeRes.headers.get("x-payment-required");
      assert.equal(challengeHeader, PAYMENT_REQUIRED);

      // 2. Strict parser turns the header into a verified amount.
      const parsed = parsePaymentChallengeStrict(challengeHeader ?? "");
      assert.equal(parsed.ok, true);
      if (!parsed.ok) return;
      assert.deepEqual(parsed.challenge.amount, { amount: 500, currency: "USD" });

      // 3. Agent asks the guard to pay exactly the challenged amount and
      //    forwards the raw challenge header.
      const payment: PaymentRequest = makePayment({
        id: "req_x402",
        amount: parsed.challenge.amount,
        idempotencyKey: "x402-order-1",
      });
      const res = await postPayWithChallenge(guardUrl, payment, challengeHeader ?? "");
      assert.equal(res.status, 200);
      const body = (await res.json()) as ChallengePayBody;
      assert.equal(body.decision?.outcome, "allowed");
      assert.equal(body.decision?.code, "ALLOWED");
      assert.equal(body.decision?.ruleId, null);
      assert.equal(body.upstream?.receiptId, "rcpt_negotiated");

      // 4. Settlement carried the x402 authorization AND the challenge context.
      const settlements = upstream.requests.filter((r) => r.method === "POST");
      assert.equal(settlements.length, 1);
      const settle = settlements[0];
      assert.ok(settle !== undefined);
      assert.equal(settle.url, "/charge");
      assert.equal(headerValue(settle, "x-payment-required"), PAYMENT_REQUIRED);
      assert.match(headerValue(settle, "x-payment") ?? "", /^x402-demo /);
      assert.match(headerValue(settle, "x-payment-signature") ?? "", /^[0-9a-f]{32}$/);
      assert.equal(headerValue(settle, "idempotency-key"), "x402-order-1");
      assert.deepEqual(JSON.parse(settle.body), payment);

      // 5. Audit entry preserves the policy decision (adapter never mutates
      //    it) and stores the receipt with upstreamOk: true.
      const entries = await ledger.list();
      assert.equal(entries.length, 1);
      const entry = entries[0];
      assert.ok(entry !== undefined);
      assert.equal(entry.id, body.auditId);
      assert.equal(entry.outcome, "allowed");
      assert.equal(entry.code, "ALLOWED");
      assert.deepEqual(entry.decision, body.decision);
      assert.equal(entry.upstreamOk, true);
      assert.deepEqual(entry.upstream, { charged: true, receiptId: "rcpt_negotiated" });

      // 6. Idempotent replay: 200 + replay header, no second settlement.
      const replay = await postPayWithChallenge(guardUrl, payment, challengeHeader ?? "");
      assert.equal(replay.status, 200);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      const replayBody = (await replay.json()) as ChallengePayBody;
      assert.equal(replayBody.replayed, true);
      assert.equal(replayBody.auditId, body.auditId);
      assert.equal(upstream.requests.filter((r) => r.method === "POST").length, 1);
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("allowedPayTo pins the destination: mismatched or missing payTo is rejected before signing", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_pinned" }),
    );
    const ledger = new InMemoryLedger();
    const signerCalls: AdapterChargeInput[] = [];
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({
        upstreamUrl: upstream.url,
        signer: (input) => {
          signerCalls.push(input);
          return { payment: "pinned-pay", signature: "pinned-sig" };
        },
      }),
      allowedPayTo: ["0xgood"],
    });
    const guardUrl = await listen(guard);
    try {
      // Destination not on the allowlist -> blocked fail-closed.
      const bad = await postPayWithChallenge(
        guardUrl,
        makePayment({ id: "req_bad_payto", amount: { amount: 500, currency: "USD" } }),
        "500 USD; payTo=0xbad; chain=base",
      );
      assert.equal(bad.status, 403);
      const badBody = (await bad.json()) as ChallengePayBody;
      assert.equal(badBody.decision?.code, "CHALLENGE_PAY_TO_NOT_ALLOWED");
      assert.equal(badBody.decision?.ruleId, null);

      // Challenge without payTo -> blocked fail-closed (destination unverifiable).
      const missing = await postPayWithChallenge(
        guardUrl,
        makePayment({ id: "req_missing_payto", amount: { amount: 500, currency: "USD" } }),
        "500 USD; chain=base",
      );
      assert.equal(missing.status, 403);
      assert.equal(
        ((await missing.json()) as ChallengePayBody).decision?.code,
        "CHALLENGE_PAY_TO_NOT_ALLOWED",
      );

      // Neither blocked attempt reached the signer or upstream.
      assert.equal(upstream.requests.length, 0);
      assert.equal(signerCalls.length, 0);

      // Pinned payTo -> verified, signed with the challengeHash, settled.
      const header = "500 USD; payTo=0xgood; chain=base";
      const good = await postPayWithChallenge(
        guardUrl,
        makePayment({ id: "req_good_payto", amount: { amount: 500, currency: "USD" } }),
        header,
      );
      assert.equal(good.status, 200);
      assert.equal(upstream.requests.length, 1);
      assert.equal(headerValue(upstream.requests[0] as CapturedRequest, "x-payment-required"), header);
      assert.equal(signerCalls.length, 1);
      const signedChallenge = signerCalls[0]?.paymentChallenge;
      assert.equal(signedChallenge?.payTo, "0xgood");
      assert.equal(signedChallenge?.chain, "base");
      const parsedHeader = parsePaymentChallengeStrict(header);
      assert.ok(parsedHeader.ok);
      if (parsedHeader.ok) {
        assert.equal(signedChallenge?.challengeHash, computeChallengeHash(parsedHeader.challenge));
      }

      // Ledger: blocked rows are rejected/none/none; the good one is settled/delivered.
      const byRequest = new Map((await ledger.list()).map((e) => [e.requestId, e]));
      for (const id of ["req_bad_payto", "req_missing_payto"]) {
        assert.equal(byRequest.get(id)?.outcome, "blocked");
        assert.equal(byRequest.get(id)?.authState, "rejected");
        assert.equal(byRequest.get(id)?.settlementState, "none");
        assert.equal(byRequest.get(id)?.fulfillmentState, "none");
      }
      assert.equal(byRequest.get("req_good_payto")?.authState, "signed");
      assert.equal(byRequest.get("req_good_payto")?.settlementState, "settled");
      assert.equal(byRequest.get("req_good_payto")?.fulfillmentState, "delivered");
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("allowedPayTo requires the X-Payment-Required header: a request without it is rejected before signing", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_should_not_happen" }),
    );
    const ledger = new InMemoryLedger();
    const signerCalls: AdapterChargeInput[] = [];
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({
        upstreamUrl: upstream.url,
        signer: (input) => {
          signerCalls.push(input);
          return { payment: "never", signature: "never" };
        },
      }),
      allowedPayTo: ["0xgood"],
    });
    const guardUrl = await listen(guard);
    try {
      // No X-Payment-Required header at all: would otherwise bypass the allowlist.
      const res = await postPay(
        guardUrl,
        makePayment({ id: "req_no_challenge", amount: { amount: 500, currency: "USD" } }),
      );
      assert.equal(res.status, 403);
      const body = (await res.json()) as ChallengePayBody;
      assert.equal(body.decision?.code, "CHALLENGE_REQUIRED");
      assert.equal(body.decision?.ruleId, null);
      assert.equal(upstream.requests.length, 0, "must not contact upstream");
      assert.equal(signerCalls.length, 0, "must not sign");

      const entry = (await ledger.list())[0];
      assert.equal(entry?.outcome, "blocked");
      assert.equal(entry?.code, "CHALLENGE_REQUIRED");
      assert.equal(entry?.authState, "rejected");
      assert.equal(entry?.settlementState, "none");

      // With the header present (pinned payTo), the same payment succeeds.
      const ok = await postPayWithChallenge(
        guardUrl,
        makePayment({ id: "req_with_challenge", amount: { amount: 500, currency: "USD" } }),
        "500 USD; payTo=0xgood; chain=base",
      );
      assert.equal(ok.status, 200);
      assert.equal(signerCalls.length, 1);
      assert.equal(upstream.requests.length, 1);
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });

  test("x402 adapter in strict mode (strictChallengeAmount) also requires the challenge header", async () => {
    const upstream = await startCapture((_req, res) =>
      sendJson(res, 200, { charged: true, receiptId: "rcpt_strict" }),
    );
    const ledger = new InMemoryLedger();
    const signerCalls: AdapterChargeInput[] = [];
    const guard = createGuardServer({
      rules: GUARD_RULES,
      ledger,
      upstreamUrl: upstream.url,
      adapter: new X402Adapter({
        upstreamUrl: upstream.url,
        signer: (input) => {
          signerCalls.push(input);
          return { payment: "strict-pay", signature: "strict-sig" };
        },
      }),
      strictChallengeAmount: true,
    });
    const guardUrl = await listen(guard);
    try {
      const missing = await postPay(
        guardUrl,
        makePayment({ id: "req_strict_missing", amount: { amount: 500, currency: "USD" } }),
      );
      assert.equal(missing.status, 403);
      const body = (await missing.json()) as ChallengePayBody;
      assert.equal(body.decision?.code, "CHALLENGE_REQUIRED");
      assert.equal(upstream.requests.length, 0);
      assert.equal(signerCalls.length, 0);

      const ok = await postPayWithChallenge(
        guardUrl,
        makePayment({ id: "req_strict_ok", amount: { amount: 500, currency: "USD" } }),
        "500 USD",
      );
      assert.equal(ok.status, 200);
      assert.equal(upstream.requests.length, 1);
    } finally {
      guard.closeAllConnections();
      await closeServer(guard);
      await upstream.close();
    }
  });
});
