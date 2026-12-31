import { describe, test } from "node:test";
import assert from "node:assert/strict";

import { runCrashRecoveryDemo } from "./demo/crash-recovery.js";

const DATABASE_URL = process.env["DATABASE_URL"];
const SKIP: string | false =
  DATABASE_URL === undefined || DATABASE_URL === "" ? "DATABASE_URL is not set" : false;

describe("crash-recovery demo (PostgreSQL)", { skip: SKIP }, () => {
  test("seller settle-then-disconnect + guard restart never double-charges the retry", async () => {
    assert.ok(DATABASE_URL !== undefined && DATABASE_URL !== "", "DATABASE_URL must be set");
    const result = await runCrashRecoveryDemo({ databaseUrl: DATABASE_URL, silent: true });

    assert.equal(result.ok, true, "demo verdict");
    // The two core safety assertions.
    assert.equal(result.settlementCount, 1, "seller must settle exactly once");
    assert.equal(result.extraChargedMinor, 0, "retry must not charge again");

    // Supporting evidence.
    assert.equal(result.chargedMinor, 100_000, "total charged is exactly 0.10 USDC in minor units");
    assert.equal(result.chargeRequests, 1, "the retry replays from the ledger and never reaches the seller");
    assert.equal(result.droppedConnections, 1);
    assert.equal(result.firstResponseStatus, 502);
    assert.equal(result.retryResponseStatus, 502);
    assert.equal(result.retryReplayed, true);
    assert.equal(result.sameAuditId, true);
    assert.equal(result.ledgerRowCount, 1);
    assert.deepEqual(result.finalStates, {
      authState: "signed",
      settlementState: "unknown",
      fulfillmentState: "none",
    });
  });
});
