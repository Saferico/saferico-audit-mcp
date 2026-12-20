import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { parseInline, applySuppressions, loadIgnoreFile, pathMatches, effectiveGate, countOf } from "../lib/suppress.mjs";

const f = (id, file, line, fn = null, sev = "high") => ({ id, sev, title: id, file, line, fn });

test("next-line skips blank and comment lines, so stacked directives all apply", () => {
  const src = [
    "contract A {",
    "  // saferico-disable-next-line SAFE-0001 -- reviewed",
    "  /// @notice docs",
    "",
    "  function x() external {}",
    "}",
  ].join("\n");
  const d = parseInline(src);
  assert.equal(d.length, 1);
  assert.equal(d[0].line, 5);
  assert.deepEqual(d[0].ids, ["SAFE-0001"]);
  assert.equal(d[0].reason, "reviewed");
});

test("a directive inside a string literal is not a directive", () => {
  const d = parseInline('string s = "saferico-disable-file";');
  assert.equal(d.length, 0);
});

test("disable-line, disable-file and no-id directives", () => {
  const src = "a(); // saferico-disable-line SAFE-1, SAFE-2\n/* saferico-disable-file -- generated code */";
  const d = parseInline(src);
  assert.equal(d[0].scope, "line");
  assert.deepEqual(d[0].ids, ["SAFE-1", "SAFE-2"]);
  assert.equal(d[1].scope, "file");
  assert.deepEqual(d[1].ids, []);
  assert.equal(d[1].reason, "generated code");
});

test("applySuppressions matches by id and line, and keeps the reason", () => {
  const sources = { "A.sol": "x\n// saferico-disable-next-line SAFE-1 -- ok\nfunction a() {}\n" };
  const { active, suppressed } = applySuppressions(
    [f("SAFE-1", "A.sol", 3), f("SAFE-2", "A.sol", 3), f("SAFE-1", "A.sol", 9)],
    { sources }
  );
  assert.equal(suppressed.length, 1);
  assert.equal(suppressed[0].suppressed.reason, "ok");
  assert.equal(active.length, 2);
});

test("ignore-file rules match detector, file glob and function", () => {
  const rules = [{ detector: "SAFE-1", file: "src/**", function: "a", reason: "r" }];
  const { suppressed } = applySuppressions(
    [f("SAFE-1", "src/x/A.sol", 1, "a"), f("SAFE-1", "src/x/A.sol", 1, "b"), f("SAFE-1", "other/A.sol", 1, "a")],
    { rules }
  );
  assert.equal(suppressed.length, 1);
  assert.equal(suppressed[0].fn, "a");
  assert.ok(pathMatches("src/x/A.sol", "src/**"));
  assert.ok(pathMatches("contracts/Fee.sol", "Fee.sol"));
  assert.ok(!pathMatches("contracts/Fee.sol", "src/**"));
});

test("the ignore file is found up the tree and stops at the repository root", () => {
  const top = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-ign-"));
  const repo = path.join(top, "repo");
  fs.mkdirSync(path.join(repo, ".git"), { recursive: true });
  fs.mkdirSync(path.join(repo, "src", "deep"), { recursive: true });
  fs.writeFileSync(path.join(top, ".saferico-ignore.json"), JSON.stringify({ ignore: [{ detector: "OUTSIDE", reason: "must not apply" }] }));
  assert.equal(loadIgnoreFile(path.join(repo, "src", "deep")).rules.length, 0, "a file above the repo root is someone else's");
  fs.writeFileSync(path.join(repo, ".saferico-ignore.json"), JSON.stringify([{ detector: "SAFE-1", reason: "fine" }]));
  const got = loadIgnoreFile(path.join(repo, "src", "deep"));
  assert.equal(got.rules.length, 1);
  fs.writeFileSync(path.join(repo, ".saferico-ignore.json"), "{ not json");
  assert.match(loadIgnoreFile(repo).warnings[0], /not valid JSON/);
});

test("the gate is recomputed over active findings, Slither-only findings still count", () => {
  const result = {
    failOn: "high",
    counts: { critical: 1, high: 0, medium: 0, low: 0, info: 0 },
    slither: { ran: true, gate: "add", counts: { critical: 1, high: 1, medium: 0, low: 0, info: 0 } },
  };
  const g = effectiveGate(result, countOf([]));
  assert.equal(g.counts.high, 1);
  assert.equal(g.gate.verdict, "fail");
  const clean = effectiveGate({ ...result, slither: undefined }, countOf([]));
  assert.equal(clean.gate.verdict, "pass");
});
