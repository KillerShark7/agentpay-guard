import { randomUUID } from "node:crypto";
import {
  createServer,
  type IncomingMessage,
  type Server,
  type ServerResponse,
} from "node:http";
import { pathToFileURL } from "node:url";

/**
 * Tiny mock of a paid upstream API (think Stripe or an x402-protected
 * resource). No dependencies, no real money.
 *
 *   POST /charge -> 200 { charged, receiptId, amount, merchant }
 *   GET  /data   -> 402 Payment Required, X-Payment-Required: 500 USD ($5.00)
 */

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
    req.on("data", (chunk: Buffer) => chunks.push(chunk));
    req.on("end", () => resolve(Buffer.concat(chunks).toString("utf8")));
    req.on("error", reject);
  });
}

async function handleCharge(req: IncomingMessage, res: ServerResponse): Promise<void> {
  const text = await readBody(req);
  let parsed: Record<string, unknown> = {};
  try {
    const candidate = JSON.parse(text) as unknown;
    if (typeof candidate === "object" && candidate !== null && !Array.isArray(candidate)) {
      parsed = candidate as Record<string, unknown>;
    }
  } catch {
    // Tolerate non-JSON bodies on the mock: echo nulls back.
  }

  sendJson(res, 200, {
    charged: true,
    receiptId: `rcpt_${randomUUID()}`,
    amount: parsed["amount"] ?? null,
    merchant: parsed["merchant"] ?? null,
  });
}

export function createMockUpstream(): Server {
  return createServer((req, res) => {
    const url = new URL(req.url ?? "/", "http://mock-upstream.local");
    const method = req.method ?? "GET";

    const run = async (): Promise<void> => {
      if (method === "POST" && url.pathname === "/charge") {
        await handleCharge(req, res);
        return;
      }
      if (method === "GET" && url.pathname === "/data") {
        sendJson(
          res,
          402,
          {
            error: "PAYMENT_REQUIRED",
            message: "This resource costs 500 USD (minor units).",
            price: "500 USD",
          },
          { "x-payment-required": "500 USD" },
        );
        return;
      }
      sendJson(res, 404, { error: "NOT_FOUND" });
    };

    run().catch((err: unknown) => {
      console.error("[mock-upstream] error:", err);
      if (!res.headersSent) sendJson(res, 500, { error: "INTERNAL_ERROR" });
    });
  });
}

// Allow running standalone: `npx tsx src/mock-upstream.ts`
const entry = process.argv[1];
if (entry !== undefined && import.meta.url === pathToFileURL(entry).href) {
  const port = Number(process.env["PORT"] ?? 4021);
  createMockUpstream().listen(port, () => {
    console.log(`mock upstream listening on http://localhost:${port}`);
  });
}
