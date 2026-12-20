import test from "node:test";
import assert from "node:assert/strict";
import { renderBrief, AUDIT_URL } from "../lib/brief.mjs";

const entry = {
  kind: "path",
  target: "/repo/contracts",
  label: null,
  result: {
    files: 2,
    skipped: 0,
    score: 8,
    failOn: "high",
    counts: { critical: 3, high: 2, medium: 1, low: 3, info: 0 },
    gate: { verdict: "fail", reason: "3 critical, 2 high — the gate is set at high and above." },
    engine: { version: "2026.12.17", detectors: 201, vulnClasses: 203 },
    perFile: [{ file: "A.sol", loc: 40 }, { file: "B.sol", loc: 60 }],
    findings: [
      { id: "SAFE-0006", sev: "critical", title: "Missing Access Control", file: "A.sol", line: 21 },
      { id: "SAFE-0006", sev: "critical", title: "Missing Access Control", file: "A.sol", line: 26 },
      { id: "SAFE-0138", sev: "low", title: "Floating Pragma", file: "A.sol", line: 1 },
    ],
  },
};

test("states the scope, the counts and the engine it ran", () => {
  const md = renderBrief(entry, { project: "GameToken" });
  assert.match(md, /^# Security review brief — GameToken/m);
  assert.match(md, /Solidity files analysed: 2/);
  assert.match(md, /Lines of Solidity read: 100/);
  assert.match(md, /engine 2026\.12\.17/);
  assert.match(md, /3 critical · 2 high · 1 medium · 3 low/);
  assert.match(md, /\*\*FAIL\*\*/);
});

test("groups by class instead of repeating the same defect", () => {
  const md = renderBrief(entry);
  const row = md.split("\n").find((l) => l.includes("SAFE-0006"));
  assert.match(row, /\| 2 \| 1 \|$/);
});

test("says what it cannot cover, and links the paid human review", () => {
  const md = renderBrief(entry);
  assert.match(md, /## What this scan does not cover/);
  assert.match(md, /Business logic/);
  assert.match(md, /Economic and oracle design/);
  assert.match(md, /False positives/);
  assert.ok(md.includes(AUDIT_URL));
  assert.match(md, /It is not an audit/);
});

test("carries the team's notes when given", () => {
  const md = renderBrief(entry, { notes: "Upgrade key is a 2-of-3 on Safe." });
  assert.match(md, /## Notes from the team/);
  assert.match(md, /2-of-3/);
});

test("a clean scan still refuses to read as a clean bill of health", () => {
  const clean = { ...entry, result: { ...entry.result, counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 }, findings: [] } };
  const md = renderBrief(clean);
  assert.match(md, /The detectors reported nothing/);
  assert.match(md, /before treating that as a clean bill of health/);
});
