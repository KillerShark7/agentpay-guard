/**
 * Headless guard runner: PgLedger + createGuardServer only (no mock upstream,
 * no curl banner). Used by crash-recovery-sigkill.test.ts to spawn a real
 * child process that can be SIGKILL'd mid-payment; also usable to run the
 * guard against an external upstream.
 *
 * Required env:
 *   DATABASE_URL   PostgreSQL connection string
 *   UPSTREAM_URL   base URL of the paid upstream API
 *   GUARD_RULES    JSON array of PolicyRule
 * Optional env:
 *   PORT                 listen port (default 0 = ephemeral)
 *   AUDIT_TABLE          ledger table name (default "audit_entries")
 *   PAYMENT_ADAPTER      "http" (default) or "x402"
 *
 * Prints one line `READY http://127.0.0.1:<port>` once listening.
 */
import type { AddressInfo } from "node:net";

import { HttpChargeAdapter, X402Adapter, type PaymentAdapter } from "../adapter.js";
import { PgLedger } from "../pg-ledger.js";
import { createGuardServer } from "../server.js";
import type { PolicyRule } from "../types.js";

async function main(): Promise<void> {
  const databaseUrl = process.env["DATABASE_URL"];
  const upstreamUrl = process.env["UPSTREAM_URL"];
  const rulesJson = process.env["GUARD_RULES"];
  if (databaseUrl === undefined || databaseUrl === "" || upstreamUrl === undefined || upstreamUrl === "" || rulesJson === undefined || rulesJson === "") {
    console.error("guard-process requires DATABASE_URL, UPSTREAM_URL, and GUARD_RULES (JSON PolicyRule[]).");
    process.exitCode = 1;
    return;
  }
  const rules = JSON.parse(rulesJson) as PolicyRule[];
  const tableName = process.env["AUDIT_TABLE"] ?? "audit_entries";
  const port = Number(process.env["PORT"] ?? "0");
  const adapterName = (process.env["PAYMENT_ADAPTER"] ?? "http").trim().toLowerCase();

  const ledger = new PgLedger(databaseUrl, { tableName });
  await ledger.init();
  const adapter: PaymentAdapter =
    adapterName === "x402"
      ? new X402Adapter({ upstreamUrl })
      : new HttpChargeAdapter(upstreamUrl);
  const server = createGuardServer({ rules, ledger, upstreamUrl, adapter });

  await new Promise<void>((resolve, reject) => {
    server.once("error", reject);
    server.listen(port, "127.0.0.1", () => resolve());
  });
  const address = server.address() as AddressInfo;
  console.log(`READY http://127.0.0.1:${address.port}`);
}

main().catch((err: unknown) => {
  console.error("guard-process failed:", err instanceof Error ? err.message : String(err));
  process.exit(1);
});
