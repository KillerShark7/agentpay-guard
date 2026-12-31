import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { parseReconcileArgs, runReconcileCli } from "./reconcile.js";

describe("reconcile CLI", () => {
  test("parses --list", () => {
    assert.deepEqual(parseReconcileArgs(["--list"]), { mode: "list" });
  });

  test("parses a settled resolution with tx evidence, reason, and operator", () => {
    const cmd = parseReconcileArgs([
      "--key",
      "order-1",
      "--status",
      "settled",
      "--tx",
      "0xabc123",
      "--reason",
      "verified on chain",
      "--by",
      "ops@example.com",
    ]);
    assert.deepEqual(cmd, {
      mode: "resolve",
      idempotencyKey: "order-1",
      resolution: "settled",
      paymentTxHash: "0xabc123",
      reason: "verified on chain",
      operator: "ops@example.com",
    });
  });

  test("parses a failed resolution with receipt + agent and defaults operator to cli", () => {
    const cmd = parseReconcileArgs([
      "--key",
      "order-2",
      "--status",
      "failed",
      "--receipt",
      "rcpt_1",
      "--agent",
      "agent_9",
      "--reason",
      "facilitator confirmed no settlement",
    ]);
    assert.deepEqual(cmd, {
      mode: "resolve",
      idempotencyKey: "order-2",
      resolution: "failed",
      paymentReceipt: "rcpt_1",
      agentId: "agent_9",
      reason: "facilitator confirmed no settlement",
      operator: "cli",
    });
  });

  test("rejects missing, unknown, or conflicting options", () => {
    assert.throws(() => parseReconcileArgs([]), /--key is required/);
    assert.throws(() => parseReconcileArgs(["--key", "k"]), /--status must be/);
    assert.throws(() => parseReconcileArgs(["--key", "k", "--status", "bogus"]), /--status must be/);
    assert.throws(() => parseReconcileArgs(["--key", "k", "--status", "settled"]), /--reason is required/);
    assert.throws(() => parseReconcileArgs(["--key"]), /Missing value for --key/);
    assert.throws(() => parseReconcileArgs(["--bogus", "1"]), /Unknown option --bogus/);
    assert.throws(() => parseReconcileArgs(["positional"]), /Unexpected argument/);
    assert.throws(() => parseReconcileArgs(["--list", "--key", "k"]), /cannot be combined/);
  });

  test("usage errors return exit code 2 and a missing DATABASE_URL returns exit code 1 (no DB needed)", async () => {
    assert.equal(await runReconcileCli(["--bogus"], {}), 2);
    assert.equal(await runReconcileCli(["--list"], {}), 1);
  });
});
