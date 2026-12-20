import test from "node:test";
import assert from "node:assert/strict";
import { diffScans } from "../lib/verify.mjs";

const f = (id, sev, file, line, fn = null) => ({ id, sev, title: id, file, line, fn });

test("reports what a fix removed, and calls it improved", () => {
  const before = [f("SAFE-0006", "critical", "A.sol", 10, "mint"), f("SAFE-0138", "low", "A.sol", 1)];
  const after = [f("SAFE-0138", "low", "A.sol", 1)];
  const d = diffScans(before, after);
  assert.equal(d.verdict, "improved");
  assert.equal(d.fixed.length, 1);
  assert.equal(d.fixed[0].id, "SAFE-0006");
  assert.equal(d.added.length, 0);
  assert.equal(d.counts.before.critical, 1);
  assert.equal(d.counts.after.critical, 0);
});

test("a fix that shifts lines does not read as fixed-then-reintroduced", () => {
  /* The real failure mode: adding a modifier moves every line below it. If
     matching used line numbers, this edit would look like five fixes and five
     new findings. */
  const before = [f("SAFE-0001", "critical", "A.sol", 30, "withdraw"), f("SAFE-0007", "high", "A.sol", 31, "withdraw")];
  const after = [f("SAFE-0001", "critical", "A.sol", 44, "withdraw"), f("SAFE-0007", "high", "A.sol", 45, "withdraw")];
  const d = diffScans(before, after);
  assert.equal(d.fixed.length, 0);
  assert.equal(d.added.length, 0);
  assert.equal(d.remaining.length, 2);
  assert.equal(d.verdict, "unchanged");
});

test("a new finding with nothing fixed is worse", () => {
  const d = diffScans([f("SAFE-0138", "low", "A.sol", 1)], [f("SAFE-0138", "low", "A.sol", 1), f("SAFE-0001", "critical", "A.sol", 9, "x")]);
  assert.equal(d.verdict, "worse");
  assert.equal(d.added.length, 1);
});

test("a fix that introduces a worse finding says so, even when the total drops", () => {
  const before = [f("SAFE-0018", "high", "A.sol", 1), f("SAFE-0018", "high", "A.sol", 2)];
  const after = [f("SAFE-0022", "critical", "A.sol", 30, "price")];
  const d = diffScans(before, after);
  assert.equal(d.verdict, "mixed");
  assert.equal(d.netWorse, true);
  assert.match(d.reason, /high to critical/);
  assert.equal(d.added[0].sev, "critical");
});

test("fixed plus new, with the worst severity unchanged, is mixed but not net worse", () => {
  const before = [f("SAFE-0006", "critical", "A.sol", 10, "mint")];
  const after = [f("SAFE-0022", "critical", "A.sol", 30, "price"), f("SAFE-0001", "high", "A.sol", 31, "withdraw")];
  const d = diffScans(before, after);
  assert.equal(d.verdict, "mixed");
  assert.equal(d.netWorse, false);
  assert.equal(d.fixed.length, 1);
  assert.equal(d.added.length, 2);
});

test("same detector in two functions is two findings, not one moved", () => {
  const before = [f("SAFE-0006", "critical", "A.sol", 10, "setOwner"), f("SAFE-0006", "critical", "A.sol", 20, "setFee")];
  const after = [f("SAFE-0006", "critical", "A.sol", 10, "setOwner")];
  const d = diffScans(before, after);
  assert.equal(d.fixed.length, 1);
  assert.equal(d.remaining.length, 1);
  assert.equal(d.fixed[0].fn, "setFee");
});

test("two identical scans are unchanged, not empty", () => {
  const d = diffScans([f("SAFE-0001", "critical", "A.sol", 3, "w")], [f("SAFE-0001", "critical", "A.sol", 3, "w")]);
  assert.equal(d.verdict, "unchanged");
  assert.equal(d.remaining.length, 1);
});
