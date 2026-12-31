/**
 * Simulated autonomous agent (run with `npm start` already up):
 *
 *   npx tsx src/demo-agent.ts
 *
 * 1. Hits the x402-style paid resource (GET :4021/data), reads the 402 and
 *    its X-Payment-Required header, and parses amount + currency.
 * 2. Sends three payments through the guard (:4020/pay): one allowed (with
 *    the 402 challenge forwarded as `X-Payment-Required` so the guard can
 *    verify it against the requested amount and the x402 adapter can pass it
 *    to settlement), an exact idempotent retry, and one oversized payment
 *    that should be blocked by the spending limit.
 * 3. Prints the guard's audit log (:4020/audit?limit=10) as a table.
 *
 * Works unchanged with `PAYMENT_ADAPTER=http` (default) and
 * `PAYMENT_ADAPTER=x402`.
 *
 * Env overrides: GUARD_URL, UPSTREAM_URL, PAY_BEARER_TOKEN (sent as the
 * bearer credential on POST /pay), AUDIT_BEARER_TOKEN (sent as the bearer
 * credential on GET /audit) — set them to the same values the guard uses.
 */
import type { AuditEntry, DecisionOutcome, Money, PaymentRequest, PolicyDecision } from "./types.js";

const UPSTREAM_URL = process.env["UPSTREAM_URL"] ?? "http://localhost:4021";
const GUARD_URL = process.env["GUARD_URL"] ?? "http://localhost:4020";
const PAY_BEARER_TOKEN = process.env["PAY_BEARER_TOKEN"] ?? "";
const AGENT_ID = "demo-agent";

interface PayResult {
  status: number;
  replayed: boolean;
  body: {
    decision: PolicyDecision;
    auditId?: string;
    upstream?: { charged?: boolean; receiptId?: string } | null;
    replayed?: boolean;
    error?: string;
  };
}

// --- Formatting helpers -----------------------------------------------------

function formatMoney(money: Money): string {
  if (money.currency === "USD") {
    return `$${(money.amount / 100).toFixed(2)}`;
  }
  return `${money.amount} ${money.currency}`;
}

function pad(value: string, width: number): string {
  return value.length >= width ? value : value + " ".repeat(width - value.length);
}

function printTable(headers: string[], rows: string[][]): void {
  const widths = headers.map((h, i) => Math.max(h.length, ...rows.map((r) => (r[i] ?? "").length)));
  const line = (cells: string[]): string =>
    cells.map((c, i) => pad(c, widths[i] ?? c.length)).join("  ").trimEnd();
  console.log(line(headers));
  console.log(widths.map((w) => "-".repeat(w)).join("  "));
  for (const row of rows) console.log(line(row));
}

// --- HTTP helpers -----------------------------------------------------------

async function postPay(payment: PaymentRequest, challengeHeader?: string): Promise<PayResult> {
  const headers: Record<string, string> = { "content-type": "application/json" };
  if (challengeHeader !== undefined) {
    headers["x-payment-required"] = challengeHeader;
  }
  if (PAY_BEARER_TOKEN !== "") {
    headers["authorization"] = `Bearer ${PAY_BEARER_TOKEN}`;
  }
  const res = await fetch(`${GUARD_URL}/pay`, {
    method: "POST",
    headers,
    body: JSON.stringify(payment),
  });
  if (res.status === 401) {
    throw new Error(
      "POST /pay returned 401 Unauthorized — set PAY_BEARER_TOKEN to the token the guard expects.",
    );
  }
  const body = (await res.json()) as PayResult["body"];
  return {
    status: res.status,
    replayed: res.headers.get("x-idempotent-replay") === "true",
    body,
  };
}

function parsePaymentRequired(header: string): Money {
  // Expected format: "<minor units> <CURRENCY>", e.g. "500 USD" or "100000 USDC".
  const match = /^(\d+)\s+([A-Z]{3,6})$/.exec(header.trim());
  if (match === null) {
    throw new Error(`Unparseable X-Payment-Required header: ${JSON.stringify(header)}`);
  }
  return { amount: Number(match[1]), currency: match[2] ?? "" };
}

function printAttempt(label: string, result: PayResult): void {
  const d = result.body.decision;
  const outcome = d.outcome.toUpperCase() as Uppercase<DecisionOutcome>;
  const parts = [
    `status=${result.status}`,
    `outcome=${outcome}`,
    `code=${d.code}`,
    `auditId=${result.body.auditId ?? "-"}`,
    `replayed=${result.replayed}`,
  ];
  console.log(`  ${pad(label, 46)} ${parts.join("  ")}`);
}

// --- Main -------------------------------------------------------------------

async function main(): Promise<void> {
  console.log("agentpay-guard demo agent");
  console.log(`  guard=${GUARD_URL}  upstream=${UPSTREAM_URL}  agentId=${AGENT_ID}\n`);

  // Step 1: discover the price from the x402 paywall.
  console.log(`1. GET ${UPSTREAM_URL}/data`);
  const dataRes = await fetch(`${UPSTREAM_URL}/data`);
  const requiredHeader = dataRes.headers.get("x-payment-required");
  if (requiredHeader === null) {
    throw new Error(`Expected X-Payment-Required header, got HTTP ${dataRes.status}.`);
  }
  const price = parsePaymentRequired(requiredHeader);
  console.log(
    `   -> HTTP ${dataRes.status} Payment Required, X-Payment-Required: ${requiredHeader} (parsed ${price.amount} ${price.currency} minor units = ${formatMoney(price)})\n`,
  );

  // Step 2: three payment attempts through the guard. Attempts 1 and 2
  // forward the 402 challenge header so the guard verifies the amount and
  // the x402 adapter can attach it to settlement.
  console.log(`2. POST ${GUARD_URL}/pay  (challenge header: X-Payment-Required: ${requiredHeader})`);
  const payment: PaymentRequest = {
    id: "demo-req-1",
    agentId: AGENT_ID,
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: price,
    description: "Paid dataset from x402 resource",
    idempotencyKey: "demo-1",
    createdAt: new Date().toISOString(),
  };

  const first = await postPay(payment, requiredHeader);
  printAttempt(`attempt 1: allowed payment (key=demo-1, ${formatMoney(price)})`, first);

  // Exact retry: same id, same idempotency key, same body, same challenge.
  const retry = await postPay(payment, requiredHeader);
  printAttempt(`attempt 2: exact retry (key=demo-1)`, retry);

  const oversized: PaymentRequest = {
    id: "demo-req-3",
    agentId: AGENT_ID,
    merchant: { id: "acme", name: "Acme Cloud", category: "cloud" },
    amount: { amount: 6000, currency: price.currency },
    description: "Oversized payment to trigger a spending limit",
    idempotencyKey: "demo-3",
    createdAt: new Date().toISOString(),
  };
  const blocked = await postPay(oversized);
  printAttempt(`attempt 3: oversized ${formatMoney(oversized.amount)} (key=demo-3)`, blocked);

  console.log("");

  // Step 3: audit log summary. If the guard has AUDIT_BEARER_TOKEN set,
  // send the same token as a bearer credential (never logged or printed).
  console.log(`3. GET ${GUARD_URL}/audit?limit=10`);
  const auditToken = process.env["AUDIT_BEARER_TOKEN"];
  const auditRes = await fetch(
    `${GUARD_URL}/audit?limit=10`,
    auditToken !== undefined && auditToken !== ""
      ? { headers: { authorization: `Bearer ${auditToken}` } }
      : undefined,
  );
  if (auditRes.status === 401) {
    throw new Error(
      "GET /audit returned 401 Unauthorized — set AUDIT_BEARER_TOKEN to the token the guard expects.",
    );
  }
  const entries = (await auditRes.json()) as AuditEntry[];
  console.log(`   -> ${entries.length} entr${entries.length === 1 ? "y" : "ies"} (newest first)\n`);

  printTable(
    ["CREATED", "REQUEST", "AGENT", "MERCHANT", "AMOUNT", "OUTCOME", "CODE", "REPLAY", "AUDIT ID"],
    entries.map((e) => [
      e.createdAt.slice(11, 19),
      e.requestId,
      e.agentId,
      e.merchantId,
      formatMoney(e.amount),
      e.outcome,
      e.code,
      e.id === first.body.auditId || e.id === retry.body.auditId ? "hit" : "",
      e.id,
    ]),
  );
  console.log("");

  // Step 4: sanity assertions on the demo flow.
  const checks: Array<[string, boolean]> = [
    ["attempt 1 allowed (200)", first.status === 200 && first.body.decision.outcome === "allowed"],
    ["attempt 2 replayed (200 + x-idempotent-replay)", retry.status === 200 && retry.replayed],
    ["attempt 2 returned same auditId", retry.body.auditId === first.body.auditId],
    [
      "attempt 2 did not re-charge (same receiptId)",
      retry.body.upstream?.receiptId !== undefined &&
        retry.body.upstream.receiptId === first.body.upstream?.receiptId,
    ],
    ["attempt 3 blocked (403)", blocked.status === 403 && blocked.body.decision.outcome === "blocked"],
  ];
  for (const [label, ok] of checks) {
    console.log(`  [${ok ? "PASS" : "FAIL"}] ${label}`);
  }
  if (checks.some(([, ok]) => !ok)) process.exitCode = 1;
}

main().catch((err: unknown) => {
  console.error("\ndemo-agent failed:", err instanceof Error ? err.message : err);
  console.error("Is the stack running? Start it with `npm start` in another terminal.");
  process.exitCode = 1;
});
