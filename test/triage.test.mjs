import test from "node:test";
import assert from "node:assert/strict";
import { triage, planText, WEIGHT } from "../lib/triage.mjs";

const f = (id, sev, file, line, fn = null, title = id) => ({ id, sev, title, file, line, fn, detail: `${title} fired.`, description: `${title} fix.` });

test("groups one detector across many sites into one step", () => {
  const findings = [
    f("SAFE-0006", "critical", "A.sol", 10, "setOwner"),
    f("SAFE-0006", "critical", "A.sol", 20, "setFee"),
    f("SAFE-0006", "critical", "B.sol", 5, "sweep"),
    f("SAFE-0138", "low", "A.sol", 1),
  ];
  const t = triage(findings);
  assert.equal(t.groupCount, 2);
  assert.equal(t.findingCount, 4);
  const first = t.plan[0];
  assert.equal(first.detector, "SAFE-0006");
  assert.equal(first.occurrences, 3);
  assert.equal(first.score, WEIGHT.critical * 3);
  assert.deepEqual(first.where.map((w) => w.file), ["A.sol", "A.sol", "B.sol"]);
});

test("ranks by risk removed, so a repeated critical outranks a single one", () => {
  const findings = [
    f("SAFE-0001", "critical", "A.sol", 10, "withdraw"),
    f("SAFE-0006", "critical", "A.sol", 20, "setOwner"),
    f("SAFE-0006", "critical", "A.sol", 21, "setFee"),
  ];
  const t = triage(findings);
  assert.equal(t.plan[0].detector, "SAFE-0006");
  assert.equal(t.plan[1].detector, "SAFE-0001");
  assert.ok(t.plan[0].score > t.plan[1].score);
});

test("severity wins when the count ties", () => {
  const t = triage([f("SAFE-0100", "low", "A.sol", 1), f("SAFE-0002", "critical", "A.sol", 2)]);
  assert.equal(t.plan[0].detector, "SAFE-0002");
});

test("top limits the plan but not the totals", () => {
  const findings = ["A", "B", "C", "D"].map((id, i) => f(`SAFE-000${i}`, "high", "A.sol", i + 1));
  const t = triage(findings, { top: 2 });
  assert.equal(t.plan.length, 2);
  assert.equal(t.groupCount, 4);
  assert.equal(t.findingCount, 4);
});

test("an empty scan produces an empty plan and says so in text", () => {
  const t = triage([]);
  assert.equal(t.groupCount, 0);
  assert.equal(planText(t.plan), "Nothing to fix: the scan reported no findings.");
});

test("locations per group are capped but the count is not", () => {
  const findings = Array.from({ length: 9 }, (_, i) => f("SAFE-0006", "critical", "A.sol", i + 1, `f${i}`));
  const t = triage(findings, { locationsPerGroup: 3 });
  assert.equal(t.plan[0].where.length, 3);
  assert.equal(t.plan[0].occurrences, 9);
  assert.match(planText(t.plan), /\+6 more/);
});
