import { describe, test } from "node:test";
import assert from "node:assert/strict";
import { createHash } from "node:crypto";
import {
  createServer,
  request as httpRequest,
  type IncomingMessage,
  type ServerResponse,
} from "node:http";
import type { AddressInfo } from "node:net";

import { decodeX402Header, encodeX402Header } from "../x402-v2.js";
import {
  createSellerGuard,
  deriveRetryKey,
  InMemorySellerReceiptStore,
  type SellerFulfillmentResponse,
  type SellerSettlement,
  type SellerValidationResult,
} from "./seller.js";

const PAYMENT_SIG = "sig-payment-credential-1";

function defaultSettlement(): SellerSettlement {
  return {
    ok: true,
    paymentTxHash: "0xsettledtx",
    paymentReceipt: "rcpt_seller_1",
    paymentResponseHeader: encodeX402Header({
      success: true,
      transaction: "0xsettledtx",
      network: "eip155:8453",
    }),
  };
}

interface Harness {
  url: string;
  counters: { validate: number; settle: number; fulfill: number };
  order: string[];
  store: InMemorySellerReceiptStore;
  close: () => Promise<void>;
}

async function startSeller(
  behavior: {
    settle?: (
      req: IncomingMessage,
      paymentHeader: string | undefined,
    ) => SellerSettlement | Promise<SellerSettlement>;
    fulfill?: (
      req: IncomingMessage,
      body: unknown,
      settlement: SellerSettlement,
    ) => SellerFulfillmentResponse | Promise<SellerFulfillmentResponse>;
  } = {},
): Promise<Harness> {
  const counters = { validate: 0, settle: 0, fulfill: 0 };
  const order: string[] = [];
  const store = new InMemorySellerReceiptStore();
  const guard = createSellerGuard({
    validateInput: (_req, body): SellerValidationResult => {
      counters.validate += 1;
      order.push("validate");
      const record =
        typeof body === "object" && body !== null ? (body as Record<string, unknown>) : {};
      if (record["invalid"] === true) {
        return { ok: false, status: 422, body: { error: "INVALID_INPUT", field: "prompt" } };
      }
      return { ok: true };
    },
    settle: (req, paymentHeader) => {
      counters.settle += 1;
      order.push("settle");
      return behavior.settle !== undefined
        ? behavior.settle(req, paymentHeader)
        : defaultSettlement();
    },
    fulfill: (req, body, settlement) => {
      counters.fulfill += 1;
      order.push("fulfill");
      if (behavior.fulfill !== undefined) return behavior.fulfill(req, body, settlement);
      return {
        status: 200,
        headers: { "content-type": "application/json", "x-handler": "seller" },
        body: { data: "fulfilled", tx: settlement.paymentTxHash ?? null },
      };
    },
    store,
  });
  const server = createServer(guard);
  const url = await new Promise<string>((resolve, reject) => {
    server.once("error", reject);
    server.listen(0, "127.0.0.1", () => {
      const address = server.address() as AddressInfo;
      resolve(`http://127.0.0.1:${address.port}`);
    });
  });
  return {
    url,
    counters,
    order,
    store,
    close: async () => {
      server.closeAllConnections();
      await new Promise<void>((resolve, reject) => {
        server.close((err) => (err ? reject(err) : resolve()));
      });
    },
  };
}

function post(url: string, body: unknown, headers: Record<string, string>): Promise<Response> {
  return fetch(url, {
    method: "POST",
    headers: { "content-type": "application/json", "PAYMENT-SIGNATURE": PAYMENT_SIG, ...headers },
    body: JSON.stringify(body),
  });
}

async function waitUntil(pred: () => boolean, timeoutMs: number, what: string): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (pred()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`timed out waiting for ${what}`);
}

async function waitUntilAsync(
  pred: () => Promise<boolean>,
  timeoutMs: number,
  what: string,
): Promise<void> {
  const deadline = Date.now() + timeoutMs;
  while (Date.now() < deadline) {
    if (await pred()) return;
    await new Promise((resolve) => setTimeout(resolve, 10));
  }
  throw new Error(`timed out waiting for ${what}`);
}

// ---------------------------------------------------------------------------
// Retry-key derivation
// ---------------------------------------------------------------------------

describe("deriveRetryKey", () => {
  test("prefers Idempotency-Key, then payment-identifier, then the SHA-256 of the payment credential", () => {
    const withIdem = deriveRetryKey({
      "Idempotency-Key": "idem-1",
      "payment-identifier": "pid-1",
      "PAYMENT-SIGNATURE": "sig",
    });
    assert.deepEqual(withIdem, { key: "idem:idem-1", source: "idempotency-key", paymentHeader: "sig" });

    const withPid = deriveRetryKey({ "payment-identifier": "pid-1", "PAYMENT-SIGNATURE": "sig" });
    assert.deepEqual(withPid, { key: "pid:pid-1", source: "payment-identifier", paymentHeader: "sig" });

    const hash = createHash("sha256").update("sig").digest("hex");
    const byHash = deriveRetryKey({ "payment-signature": "sig" });
    assert.deepEqual(byHash, { key: `pay:${hash}`, source: "payment-hash", paymentHeader: "sig" });

    // The legacy X-Payment credential works as a fallback too.
    const legacy = deriveRetryKey({ "X-Payment": "legacy-token" });
    assert.equal(legacy?.source, "payment-hash");
    assert.equal(legacy?.paymentHeader, "legacy-token");
    assert.equal(
      legacy?.key,
      `pay:${createHash("sha256").update("legacy-token").digest("hex")}`,
    );

    // Nothing to key on.
    assert.equal(deriveRetryKey({}), null);
    assert.equal(deriveRetryKey({ "Idempotency-Key": "" }), null);
  });
});

// ---------------------------------------------------------------------------
// Middleware flow
// ---------------------------------------------------------------------------

describe("createSellerGuard", () => {
  test("invalid input (422) is rejected before settlement: settleCalls === 0 and fulfillCalls === 0", async () => {
    const h = await startSeller();
    try {
      const res = await post(h.url, { invalid: true, prompt: "" }, { "Idempotency-Key": "invalid-1" });
      assert.equal(res.status, 422);
      assert.deepEqual(await res.json(), { error: "INVALID_INPUT", field: "prompt" });
      assert.equal(h.counters.validate, 1);
      assert.equal(h.counters.settle, 0, "invalid input must never trigger settlement");
      assert.equal(h.counters.fulfill, 0);
      assert.equal(h.store.size, 0, "rejections are not cached");

      // Same key, now valid: the earlier rejection was not cached; it proceeds normally.
      const retry = await post(h.url, { prompt: "valid" }, { "Idempotency-Key": "invalid-1" });
      assert.equal(retry.status, 200);
      assert.deepEqual(h.counters, { validate: 2, settle: 1, fulfill: 1 });
    } finally {
      await h.close();
    }
  });

  test("happy path runs validateInput -> settle -> fulfill in order and sets PAYMENT-RESPONSE", async () => {
    let seenPaymentHeader: string | undefined;
    const h = await startSeller({
      settle: (_req, paymentHeader) => {
        seenPaymentHeader = paymentHeader;
        return defaultSettlement();
      },
    });
    try {
      const res = await post(
        h.url,
        { prompt: "hello" },
        { "Idempotency-Key": "order-1", "PAYMENT-SIGNATURE": "sig-payload-1" },
      );
      assert.equal(res.status, 200);
      assert.deepEqual(await res.json(), { data: "fulfilled", tx: "0xsettledtx" });
      assert.deepEqual(h.order, ["validate", "settle", "fulfill"]);
      assert.deepEqual(h.counters, { validate: 1, settle: 1, fulfill: 1 });
      assert.equal(seenPaymentHeader, "sig-payload-1", "settle receives the payment credential");
      assert.equal(res.headers.get("x-handler"), "seller");
      const paymentResponse = res.headers.get("payment-response");
      assert.ok(paymentResponse !== null, "PAYMENT-RESPONSE header must be set");
      assert.deepEqual(decodeX402Header(paymentResponse), {
        success: true,
        transaction: "0xsettledtx",
        network: "eip155:8453",
      });

      // The receipt is stored under the derived retry key.
      const key = deriveRetryKey({
        "idempotency-key": "order-1",
        "payment-signature": "sig-payload-1",
      })?.key;
      assert.equal(key, "idem:order-1");
      const stored = await h.store.get(key);
      assert.equal(stored?.status, 200);
      assert.equal(stored?.paymentTxHash, "0xsettledtx");
      assert.equal(stored?.paymentReceipt, "rcpt_seller_1");
      assert.equal(stored?.paymentResponseHeader, paymentResponse);
    } finally {
      await h.close();
    }
  });

  test("retry after a dropped response replays the cached body + PAYMENT-RESPONSE with X-Idempotent-Replay: true and settleCalls === 1", async () => {
    let releaseFulfill!: () => void;
    const gate = new Promise<void>((resolve) => {
      releaseFulfill = resolve;
    });
    const h = await startSeller({
      fulfill: async () => {
        await gate; // parked until the client has dropped the connection
        return {
          status: 200,
          headers: { "content-type": "application/json", "x-handler": "seller" },
          body: { data: "fulfilled", tx: "0xsettledtx" },
        };
      },
    });
    try {
      const key = "drop-key-1";
      const payload = JSON.stringify({ prompt: "dropped response" });

      // Raw client request; we will destroy the socket before the response is written.
      const clientReq = httpRequest(h.url, {
        method: "POST",
        headers: {
          "content-type": "application/json",
          "PAYMENT-SIGNATURE": PAYMENT_SIG,
          "Idempotency-Key": key,
        },
      });
      clientReq.on("error", () => {}); // expected once we destroy it
      clientReq.end(payload);

      // Wait until settlement happened and fulfill is parked at the gate.
      await waitUntil(() => h.counters.fulfill >= 1, 5_000, "fulfill to start");
      assert.equal(h.counters.settle, 1);

      // Simulate the dropped response: the client socket dies before any response.
      clientReq.destroy();
      // Let the seller finish fulfilling and persist the receipt despite the dead socket.
      releaseFulfill();
      await waitUntilAsync(
        async () => (await h.store.get("idem:drop-key-1")) !== undefined,
        5_000,
        "receipt to be stored",
      );

      // Retry the exact same request.
      const retry = await post(h.url, { prompt: "dropped response" }, { "Idempotency-Key": key });
      assert.equal(retry.status, 200);
      assert.equal(retry.headers.get("x-idempotent-replay"), "true");
      assert.deepEqual(await retry.json(), { data: "fulfilled", tx: "0xsettledtx" });
      assert.equal(retry.headers.get("x-handler"), "seller");
      assert.deepEqual(decodeX402Header(retry.headers.get("payment-response") ?? ""), {
        success: true,
        transaction: "0xsettledtx",
        network: "eip155:8453",
      });
      assert.equal(h.counters.settle, 1, "the retry must not settle again");
      assert.equal(h.counters.fulfill, 1, "the retry must not fulfill again");
    } finally {
      await h.close();
    }
  });

  test("fulfill throwing after settlement returns 500 with the receipt/tx hash and does NOT re-settle on retry", async () => {
    const h = await startSeller({
      fulfill: () => {
        throw new Error("handler exploded after settlement");
      },
    });
    try {
      const first = await post(h.url, { prompt: "x" }, { "Idempotency-Key": "throw-key" });
      assert.equal(first.status, 500);
      const firstBody = (await first.json()) as {
        error?: string;
        message?: string;
        paymentTxHash?: string;
        paymentReceipt?: string;
      };
      assert.equal(firstBody.error, "FULFILLMENT_FAILED_AFTER_SETTLEMENT");
      assert.match(firstBody.message ?? "", /handler exploded after settlement/);
      assert.equal(firstBody.paymentTxHash, "0xsettledtx");
      assert.equal(firstBody.paymentReceipt, "rcpt_seller_1");
      assert.equal(first.headers.get("x-idempotent-replay"), null);
      assert.deepEqual(decodeX402Header(first.headers.get("payment-response") ?? ""), {
        success: true,
        transaction: "0xsettledtx",
        network: "eip155:8453",
      });
      assert.deepEqual(h.counters, { validate: 1, settle: 1, fulfill: 1 });

      // Retry: replays the stored 500 record — receipt/tx inspectable, NO re-settle, NO re-fulfill.
      const retry = await post(h.url, { prompt: "x" }, { "Idempotency-Key": "throw-key" });
      assert.equal(retry.status, 500);
      assert.equal(retry.headers.get("x-idempotent-replay"), "true");
      assert.deepEqual(await retry.json(), firstBody);
      assert.deepEqual(decodeX402Header(retry.headers.get("payment-response") ?? ""), {
        success: true,
        transaction: "0xsettledtx",
        network: "eip155:8453",
      });
      assert.equal(h.counters.settle, 1, "must not re-settle");
      assert.equal(h.counters.fulfill, 1, "must not re-run fulfill");
    } finally {
      await h.close();
    }
  });

  test("concurrent duplicate requests with the same key settle at most once", async () => {
    const h = await startSeller({
      settle: async () => {
        await new Promise((resolve) => setTimeout(resolve, 100));
        return defaultSettlement();
      },
    });
    try {
      const headers = { "Idempotency-Key": "concurrent-key", "PAYMENT-SIGNATURE": PAYMENT_SIG };
      const [a, b] = await Promise.all([
        post(h.url, { prompt: "same" }, headers),
        post(h.url, { prompt: "same" }, headers),
      ]);
      const statuses = [a.status, b.status].sort((x, y) => x - y);
      assert.deepEqual(statuses, [200, 409]);

      const loser = a.status === 409 ? a : b;
      const loserBody = (await loser.json()) as {
        error?: string;
        code?: string;
        safeToResubmitPayment?: boolean;
      };
      assert.equal(loserBody.error, "PAYMENT_IN_PROGRESS");
      assert.equal(loserBody.code, "PAYMENT_IN_PROGRESS");
      assert.equal(loserBody.safeToResubmitPayment, false);
      assert.equal(h.counters.settle, 1, "settled at most once");
      assert.equal(h.counters.fulfill, 1);

      // After completion, the same request replays the stored response.
      const replay = await post(h.url, { prompt: "same" }, headers);
      assert.equal(replay.status, 200);
      assert.equal(replay.headers.get("x-idempotent-replay"), "true");
      assert.equal(h.counters.settle, 1);
    } finally {
      await h.close();
    }
  });

  test("a failed settlement returns 402 without calling fulfill and is not cached", async () => {
    let attempts = 0;
    const h = await startSeller({
      settle: () => {
        attempts += 1;
        return attempts === 1 ? { ok: false, error: "insufficient_funds" } : defaultSettlement();
      },
    });
    try {
      const first = await post(h.url, { prompt: "x" }, { "Idempotency-Key": "fail-settle" });
      assert.equal(first.status, 402);
      const firstBody = (await first.json()) as { error?: string; detail?: unknown };
      assert.equal(firstBody.error, "SETTLEMENT_FAILED");
      assert.equal(firstBody.detail, "insufficient_funds");
      assert.deepEqual(h.counters, { validate: 1, settle: 1, fulfill: 0 });
      assert.equal(h.store.size, 0);

      // Not cached: a retry settles again and can succeed.
      const second = await post(h.url, { prompt: "x" }, { "Idempotency-Key": "fail-settle" });
      assert.equal(second.status, 200);
      assert.deepEqual(h.counters, { validate: 2, settle: 2, fulfill: 1 });
    } finally {
      await h.close();
    }
  });

  test("a request with no payment credential and no idempotency key is rejected with 402 before validate/settle", async () => {
    const h = await startSeller();
    try {
      const res = await fetch(h.url, {
        method: "POST",
        headers: { "content-type": "application/json" },
        body: JSON.stringify({ prompt: "x" }),
      });
      assert.equal(res.status, 402);
      assert.equal(((await res.json()) as { error?: string }).error, "PAYMENT_REQUIRED");
      assert.deepEqual(h.counters, { validate: 0, settle: 0, fulfill: 0 });
    } finally {
      await h.close();
    }
  });
});
