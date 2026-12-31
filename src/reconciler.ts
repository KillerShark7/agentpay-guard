/**
 * Background reconciliation worker for unresolved payments.
 *
 * Unresolved exposures (`settlementState` `pending`/`unknown`, or a
 * pre-signing `authState: "pending"` reservation) never age out of the
 * rolling spend window. This worker periodically lists them and asks a
 * pluggable `StatusChecker` for the true outcome, then resolves them through
 * the existing guarded `ledger.reconcileEntry()` — so every rule there still
 * applies (settled requires receipt/tx evidence, failed requires a reason,
 * terminal rows reject conflicts, metadata is stamped with the operator).
 *
 * Zero dependencies: Node built-ins only.
 */
import type { AuditLog } from "./ledger.js";
import type { AuditEntry } from "./types.js";

/** Verdict returned by a `StatusChecker` for one unresolved entry. */
export type StatusCheckResult =
  | {
      status: "settled";
      paymentTxHash?: string;
      paymentReceipt?: string;
      reason?: string;
    }
  | { status: "failed"; reason: string }
  | { status: "pending" };

/** Pluggable upstream/chain status oracle used by the worker. */
export interface StatusChecker {
  /** Determines the true settlement outcome of an unresolved audit entry. */
  check(entry: AuditEntry): Promise<StatusCheckResult>;
}

export interface ReconciliationWorkerOptions {
  ledger: AuditLog;
  checker: StatusChecker;
  /** Interval between ticks for start()/stop(). Default 30,000 ms. */
  intervalMs?: number;
  /** Only entries older than this are checked. Default 60,000 ms. */
  minAgeMs?: number;
  /** Max entries listed per tick. Default 50. */
  batchSize?: number;
  /** Recorded as `reconciledBy` on every resolution. Default "reconciliation-worker". */
  operator?: string;
  /** Called for per-entry errors instead of throwing (default: logs to stderr). */
  onError?: (err: unknown, entry?: AuditEntry) => void;
}

/** Counts returned by `ReconciliationWorker.runOnce()`. */
export interface ReconciliationRunSummary {
  /** Entries old enough that were handed to `checker.check()` (including ones that threw). */
  checked: number;
  /** Resolved as `settled` via `ledger.reconcileEntry()`. */
  settled: number;
  /** Resolved as `failed` via `ledger.reconcileEntry()`. */
  failed: number;
  /** Left untouched: entries younger than `minAgeMs` plus checks that returned `pending`. */
  skipped: number;
  /** Per-entry failures: checker throw, reconcile error/conflict, missing key or evidence. */
  errors: number;
}

export class ReconciliationWorker {
  readonly intervalMs: number;
  readonly minAgeMs: number;
  readonly batchSize: number;
  readonly operator: string;

  private readonly ledger: AuditLog;
  private readonly checker: StatusChecker;
  private readonly onError: ((err: unknown, entry?: AuditEntry) => void) | undefined;
  private timer: NodeJS.Timeout | undefined;
  /** True while a timer-driven runOnce() is still executing (overlap guard). */
  private tickRunning = false;

  constructor(options: ReconciliationWorkerOptions) {
    this.ledger = options.ledger;
    this.checker = options.checker;
    this.intervalMs = options.intervalMs ?? 30_000;
    this.minAgeMs = options.minAgeMs ?? 60_000;
    this.batchSize = options.batchSize ?? 50;
    this.operator = options.operator ?? "reconciliation-worker";
    this.onError = options.onError;
  }

  private reportError(err: unknown, entry?: AuditEntry): void {
    if (this.onError !== undefined) {
      this.onError(err, entry);
      return;
    }
    const message = err instanceof Error ? `${err.name}: ${err.message}` : String(err);
    console.error(
      `[agentpay-guard] reconciler error${entry !== undefined ? ` (audit ${entry.id})` : ""}: ${message}`,
    );
  }

  /**
   * One reconciliation pass: list unresolved entries (up to `batchSize`),
   * skip rows younger than `minAgeMs`, ask the checker for each remaining
   * row's true status, and resolve `settled`/`failed` verdicts through
   * `ledger.reconcileEntry()`. `pending` verdicts are left untouched.
   * Per-entry errors (including `ReconciliationConflictError` when an
   * operator resolved the row concurrently) go to `onError` and never abort
   * the rest of the batch.
   */
  async runOnce(): Promise<ReconciliationRunSummary> {
    const summary: ReconciliationRunSummary = {
      checked: 0,
      settled: 0,
      failed: 0,
      skipped: 0,
      errors: 0,
    };

    let batch: AuditEntry[];
    try {
      batch = await this.ledger.list({ unresolved: true, limit: this.batchSize });
    } catch (err) {
      summary.errors += 1;
      this.reportError(err);
      return summary;
    }

    const now = Date.now();
    for (const entry of batch) {
      // Too young: give the in-flight/fulfillment path time to finish first.
      const createdMs = Date.parse(entry.createdAt);
      if (now - createdMs < this.minAgeMs) {
        summary.skipped += 1;
        continue;
      }

      const idempotencyKey = entry.request.idempotencyKey;
      if (idempotencyKey === undefined || idempotencyKey === "") {
        summary.errors += 1;
        this.reportError(
          new Error(
            `unresolved entry ${entry.id} has no idempotency key; cannot reconcile by key`,
          ),
          entry,
        );
        continue;
      }

      summary.checked += 1;
      let result: StatusCheckResult;
      try {
        result = await this.checker.check(entry);
      } catch (err) {
        summary.errors += 1;
        this.reportError(err, entry);
        continue;
      }

      if (result.status === "pending") {
        summary.skipped += 1;
        continue;
      }

      try {
        if (result.status === "settled") {
          await this.ledger.reconcileEntry({
            idempotencyKey,
            agentId: entry.agentId,
            resolution: "settled",
            ...(result.paymentTxHash !== undefined ? { paymentTxHash: result.paymentTxHash } : {}),
            ...(result.paymentReceipt !== undefined
              ? { paymentReceipt: result.paymentReceipt }
              : {}),
            reason: result.reason ?? "status checker reported settled",
            operator: this.operator,
          });
          summary.settled += 1;
        } else {
          await this.ledger.reconcileEntry({
            idempotencyKey,
            agentId: entry.agentId,
            resolution: "failed",
            reason: result.reason,
            operator: this.operator,
          });
          summary.failed += 1;
        }
      } catch (err) {
        // Includes ReconciliationConflictError when an operator (or another
        // worker) already resolved the row concurrently: log and keep going.
        summary.errors += 1;
        this.reportError(err, entry);
      }
    }
    return summary;
  }

  private async tick(): Promise<void> {
    if (this.tickRunning) return; // overlap protection: previous pass still running
    this.tickRunning = true;
    try {
      await this.runOnce();
    } catch (err) {
      // runOnce already catches per-entry failures; last-resort guard only.
      this.reportError(err);
    } finally {
      this.tickRunning = false;
    }
  }

  /**
   * Starts the periodic loop. Idempotent (calling twice keeps one timer).
   * The timer is `unref()`'d so it never keeps the Node process alive.
   */
  start(): void {
    if (this.timer !== undefined) return;
    this.timer = setInterval(() => {
      void this.tick();
    }, this.intervalMs);
    this.timer.unref();
  }

  /** Stops the periodic loop. A pass already in progress finishes normally. */
  stop(): void {
    if (this.timer !== undefined) {
      clearInterval(this.timer);
      this.timer = undefined;
    }
  }
}
