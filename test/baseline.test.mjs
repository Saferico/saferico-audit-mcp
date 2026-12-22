/**
 * The baseline, and the diff scan doing what a full scan does. Each test here
 * is a bug or a gap that was real on main: a diff scan that ignored inline
 * suppressions, a diff scan run from a subfolder that read nothing, a
 * verify_fix that could not take a diff scan as its baseline.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { execFileSync } from "node:child_process";
import { fileURLToPath } from "node:url";
import { callTool, resetSession } from "../lib/tools.mjs";
import { reset } from "../lib/store.mjs";
import { runCli } from "../lib/cli.mjs";
import { buildBaseline, loadBaseline, BASELINE_FILE } from "../lib/baseline.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const TOKEN = fs.readFileSync(path.join(root, "examples", "token", "GameToken.sol"), "utf8");
const ctx = { engine: fakeEngine() };
const fresh = () => { reset(); resetSession(); };
const sink = () => { let s = ""; return { write: (x) => { s += x; }, get text() { return s; } }; };

function repo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-base-"));
  const git = (...a) => execFileSync("git", ["-C", dir, ...a], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  git("init", "-q"); git("config", "user.email", "t@example.com"); git("config", "user.name", "t"); git("config", "commit.gpgsign", "false");
  fs.mkdirSync(path.join(dir, "contracts"));
  fs.writeFileSync(path.join(dir, "README.md"), "x\n");
  git("add", "-A"); git("commit", "-qm", "init");
  return { dir, git };
}

test("a baseline is a multiset keyed by detector, file and function", () => {
  const f = (id, fn) => ({ id, sev: "high", file: "A.sol", fn, line: 3 });
  const b = buildBaseline([f("S1", "a"), f("S1", "a"), f("S2", null)], { now: new Date("2026-12-22") });
  assert.equal(b.created, "2026-12-22");
  assert.deepEqual(b.entries.map((e) => [e.detector, e.function || null, e.count]), [["S1", "a", 2], ["S2", null, 1]]);
});

test("with a baseline only new findings fail the gate, and old ones stay listed", async () => {
  fresh();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-legacy-"));
  fs.writeFileSync(path.join(dir, "T.sol"), TOKEN);
  const first = await callTool("saferico_scan", { path: dir }, ctx);
  assert.equal(first.gate.verdict, "fail");

  const exp = await callTool("saferico_export", { scan_id: first.scan_id, format: "baseline" }, ctx);
  assert.equal(exp.written_to, path.join(dir, BASELINE_FILE));
  assert.equal(loadBaseline(dir).entries.length, 3);

  const second = await callTool("saferico_scan", { path: dir }, ctx);
  assert.equal(second.gate.verdict, "pass");
  assert.equal(second.total_findings, 0);
  assert.equal(second.suppressed_findings, 3);
  assert.ok(second.suppressed.every((s) => s.by === "baseline"));
  assert.ok(second.warnings.some((w) => /baseline/.test(w)));

  // A new unguarded setter is new, so it fails the gate on its own.
  fs.writeFileSync(path.join(dir, "T.sol"), TOKEN.replace("    function transfer(", "    function setOwner(address o) external { owner = o; }\n\n    function transfer("));
  const third = await callTool("saferico_scan", { path: dir }, ctx);
  assert.equal(third.gate.verdict, "fail");
  assert.equal(third.total_findings, 1);
  assert.equal(third.findings[0].function, "setOwner");

  const off = await callTool("saferico_scan", { path: dir, useBaseline: false }, ctx);
  assert.equal(off.total_findings, 4);

  const brief = await callTool("saferico_audit_brief", { scan_id: third.scan_id }, ctx);
  assert.match(brief.markdown, /pre-existing/);
});

test("the CLI writes a baseline and exits 0, then gates on what is new", async () => {
  fresh();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-cli-base-"));
  fs.writeFileSync(path.join(dir, "T.sol"), TOKEN);
  const out = sink();
  assert.equal(await runCli("scan", [dir, "--write-baseline"], { out, err: sink(), ctx }), 0);
  assert.match(out.text, /3 open finding\(s\) recorded as pre-existing/);
  assert.equal(await runCli("scan", [dir, "--quiet"], { out: sink(), err: sink(), ctx }), 0);
  assert.equal(await runCli("scan", [dir, "--quiet", "--no-baseline"], { out: sink(), err: sink(), ctx }), 1);
  await assert.rejects(() => runCli("scan", ["0x1111111111111111111111111111111111111111", "--write-baseline"], { out: sink(), err: sink(), ctx }), /not a deployed address/);
});

test("a diff scan honours inline suppressions, the ignore file and the snapshot", async () => {
  fresh();
  const { dir } = repo();
  fs.writeFileSync(path.join(dir, "contracts", "T.sol"), TOKEN.replace(
    "    function mint(",
    "    // saferico-disable-next-line SAFE-0006 -- mint is behind a timelock in production\n    function mint("
  ));
  fs.writeFileSync(path.join(dir, ".saferico-ignore.json"), JSON.stringify({ ignore: [{ detector: "SAFE-0138", reason: "pragma pinned in foundry.toml" }] }));
  const full = await callTool("saferico_scan", { path: path.join(dir, "contracts") }, ctx);
  const diff = await callTool("saferico_scan_diff", { path: dir }, ctx);
  assert.deepEqual(diff.counts, full.counts, "a changed file gets the same answer from both scans");
  assert.equal(diff.suppressed_findings, 2);

  // The snapshot is a map of sources, so a finding reads the scanned code.
  fs.writeFileSync(path.join(dir, "contracts", "T.sol"), "\n\n\n" + fs.readFileSync(path.join(dir, "contracts", "T.sol"), "utf8"));
  const f = await callTool("saferico_finding", { scan_id: diff.scan_id, finding: "F1", context: 0 }, ctx);
  assert.equal(f.code.from, "scan snapshot");
  assert.ok(f.stale);
});

test("a diff scan from a subfolder with a base finds the changed files", async () => {
  fresh();
  const { dir, git } = repo();
  fs.writeFileSync(path.join(dir, "contracts", "T.sol"), TOKEN);
  git("add", "-A"); git("commit", "-qm", "token");
  const d = await callTool("saferico_scan_diff", { path: path.join(dir, "contracts"), base: "HEAD~1" }, ctx);
  assert.deepEqual(d.scope.files, ["T.sol"]);
  assert.equal(d.counts.critical, 2);
  await assert.rejects(() => callTool("saferico_scan_diff", { path: dir, base: "--output=x" }, ctx), /not a git ref/);
  await assert.rejects(() => callTool("saferico_scan_diff", { path: dir, files: ["../../etc/passwd"] }, ctx), /None of the given files/);
});

test("verify_fix takes a diff scan as its baseline and re-scans the same files", async () => {
  fresh();
  const { dir } = repo();
  const file = path.join(dir, "contracts", "T.sol");
  fs.writeFileSync(file, TOKEN);
  const base = await callTool("saferico_scan_diff", { path: dir }, ctx);
  fs.copyFileSync(path.join(root, "examples", "token-fixed", "GameToken.sol"), file);
  const v = await callTool("saferico_verify_fix", { baseline_scan_id: base.scan_id }, ctx);
  assert.equal(v.verdict, "improved");
  assert.equal(v.gate.after.verdict, "pass");
  await assert.rejects(() => callTool("saferico_verify_fix", { baseline_scan_id: base.scan_id, source: "contract A {}" }, ctx), /path scan/);
});
