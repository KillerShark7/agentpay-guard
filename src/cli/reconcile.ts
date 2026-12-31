/**
 * Reconciliation CLI for stuck agentpay-guard payments.
 *
 *   npm run reconcile -- --list
 *   npm run reconcile -- --key <idempotencyKey> --status <settled|failed> \
 *       [--tx <hash>] [--receipt <id>] [--agent <agentId>] \
 *       --reason <text> [--by <operator>]
 *
 * Runs against DATABASE_URL (required) and the audit table named by
 * AUDIT_TABLE (default "audit_entries"). Unresolved exposures (`pending` /
 * `unknown` settlements and pre-signing `authState: "pending"` reservations)
 * never age out of the rolling spend window; this CLI is the explicit exit
 * hatch an operator uses after checking the upstream / chain.
 *
 * - `--status settled` requires `--tx <hash>` or `--receipt <id>`; budget
 *   stays consumed.
 * - `--status failed` requires `--reason`; the held budget is released.
 */
import { pathToFileURL } from "node:url";

import { PgLedger } from "../pg-ledger.js";
import { ReconciliationConflictError, type ReconciliationResolution } from "../ledger.js";
import type { AuditEntry } from "../types.js";

export type ReconcileCommand =
  | { mode: "list" }
  | {
      mode: "resolve";
      idempotencyKey: string;
      resolution: ReconciliationResolution;
      paymentReceipt?: string;
      paymentTxHash?: string;
      agentId?: string;
      reason: string;
      operator: string;
    };

export const RECONCILE_USAGE = `Usage:
  npm run reconcile -- --list
  npm run reconcile -- --key <idempotencyKey> --status <settled|failed> [--tx <hash>] [--receipt <id>] [--agent <agentId>] --reason <text> [--by <operator>]`;

const VALUE_FLAGS = new Set(["key", "status", "tx", "receipt", "agent", "reason", "by"]);

/** Parses CLI arguments (without the leading node/script argv). Throws with usage on bad input. */
export function parseReconcileArgs(argv: string[]): ReconcileCommand {
  const flags = new Map<string, string>();
  for (let i = 0; i < argv.length; i++) {
    const arg = argv[i] ?? "";
    if (!arg.startsWith("--")) {
      throw new Error(`Unexpected argument ${JSON.stringify(arg)}.\n${RECONCILE_USAGE}`);
    }
    const name = arg.slice(2);
    if (name === "list") {
      flags.set("list", "");
      continue;
    }
    if (!VALUE_FLAGS.has(name)) {
      throw new Error(`Unknown option --${name}.\n${RECONCILE_USAGE}`);
    }
    const value = argv[i + 1];
    if (value === undefined || value.startsWith("--")) {
      throw new Error(`Missing value for --${name}.\n${RECONCILE_USAGE}`);
    }
    flags.set(name, value);
    i += 1;
  }

  if (flags.has("list")) {
    const extra = [...flags.keys()].filter((name) => name !== "list");
    if (extra.length > 0) {
      throw new Error(`--list cannot be combined with --${extra[0]}.\n${RECONCILE_USAGE}`);
    }
    return { mode: "list" };
  }

  const key = flags.get("key");
  if (key === undefined || key === "") {
    throw new Error(`--key is required.\n${RECONCILE_USAGE}`);
  }
  const status = flags.get("status");
  if (status !== "settled" && status !== "failed") {
    throw new Error(`--status must be "settled" or "failed".\n${RECONCILE_USAGE}`);
  }
  const reason = flags.get("reason");
  if (reason === undefined || reason.trim() === "") {
    throw new Error(`--reason is required.\n${RECONCILE_USAGE}`);
  }

  const tx = flags.get("tx");
  const receipt = flags.get("receipt");
  const agent = flags.get("agent");
  return {
    mode: "resolve",
    idempotencyKey: key,
    resolution: status,
    reason,
    operator: flags.get("by") ?? "cli",
    ...(tx !== undefined ? { paymentTxHash: tx } : {}),
    ...(receipt !== undefined ? { paymentReceipt: receipt } : {}),
    ...(agent !== undefined ? { agentId: agent } : {}),
  };
}

function pad(value: string, width: number): string {
  return value.length >= width ? value : value + " ".repeat(width - value.length);
}

function ageSeconds(createdAt: string): number {
  const ms = Date.parse(createdAt);
  if (Number.isNaN(ms)) return -1;
  return Math.max(0, Math.floor((Date.now() - ms) / 1000));
}

function formatList(entries: AuditEntry[]): string {
  if (entries.length === 0) return "No unresolved payments.";
  const headers = ["KEY", "AGENT", "REQUEST", "AMOUNT", "AUTH", "SETTLEMENT", "AGE(s)", "AUDIT ID"];
  const rows = entries.map((e) => [
    e.request.idempotencyKey ?? "(none)",
    e.agentId,
    e.requestId,
    `${e.amount.amount} ${e.amount.currency}`,
    e.authState ?? "(legacy)",
    e.settlementState ?? "(legacy)",
    String(ageSeconds(e.createdAt)),
    e.id,
  ]);
  const widths = headers.map((h, i) =>
    Math.max(h.length, ...rows.map((row) => (row[i] ?? "").length)),
  );
  const line = (cells: string[]): string =>
    cells
      .map((cell, i) => pad(cell, widths[i] ?? cell.length))
      .join("  ")
      .trimEnd();
  return [`Unresolved payments (${entries.length}):`, line(headers), ...rows.map(line)].join("\n");
}

/**
 * Runs the CLI and resolves to a process exit code (0 ok, 1 operation/DB
 * error, 2 usage error). Exported so tests can drive it without spawning.
 */
export async function runReconcileCli(
  argv: string[],
  env: NodeJS.ProcessEnv = process.env,
): Promise<number> {
  let command: ReconcileCommand;
  try {
    command = parseReconcileArgs(argv);
  } catch (err) {
    console.error(err instanceof Error ? err.message : String(err));
    return 2;
  }

  const databaseUrl = env["DATABASE_URL"];
  if (databaseUrl === undefined || databaseUrl === "") {
    console.error(
      "DATABASE_URL is not set. Export e.g. DATABASE_URL=postgres://localhost:5432/agentpay_guard and retry.",
    );
    return 1;
  }
  const tableName = env["AUDIT_TABLE"] ?? "audit_entries";

  let ledger: PgLedger | undefined;
  try {
    ledger = new PgLedger(databaseUrl, { tableName });
    await ledger.init();
    if (command.mode === "list") {
      console.log(formatList(await ledger.list({ unresolved: true })));
      return 0;
    }
    const entry = await ledger.reconcileEntry({
      idempotencyKey: command.idempotencyKey,
      resolution: command.resolution,
      reason: command.reason,
      operator: command.operator,
      ...(command.agentId !== undefined ? { agentId: command.agentId } : {}),
      ...(command.paymentReceipt !== undefined ? { paymentReceipt: command.paymentReceipt } : {}),
      ...(command.paymentTxHash !== undefined ? { paymentTxHash: command.paymentTxHash } : {}),
    });
    console.log(
      `Reconciled ${JSON.stringify(command.idempotencyKey)} as ${command.resolution}: ` +
        `authState=${entry.authState} settlementState=${entry.settlementState} fulfillmentState=${entry.fulfillmentState}` +
        `${entry.paymentTxHash !== undefined ? ` paymentTxHash=${entry.paymentTxHash}` : ""}` +
        `${entry.paymentReceipt !== undefined ? ` paymentReceipt=${entry.paymentReceipt}` : ""}` +
        ` reconciledBy=${entry.reconciledBy ?? "(unknown)"} auditId=${entry.id}`,
    );
    return 0;
  } catch (err) {
    const prefix = err instanceof ReconciliationConflictError ? `${err.code}: ` : "";
    console.error(`Reconcile failed: ${prefix}${err instanceof Error ? err.message : String(err)}`);
    return 1;
  } finally {
    await ledger?.close().catch(() => {});
  }
}

const entryPath = process.argv[1];
if (entryPath !== undefined && import.meta.url === pathToFileURL(entryPath).href) {
  void runReconcileCli(process.argv.slice(2)).then((code) => {
    process.exitCode = code;
  });
}
