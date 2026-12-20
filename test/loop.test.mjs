/**
 * The whole tool loop, end to end, against a stand-in engine so it runs
 * offline and deterministically. Every bug this file guards against was real:
 * a finding that showed the edited file instead of the scanned one, a verify
 * that compared two engine versions, offset 0 refused, a suppression comment
 * reported as a fix.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { callTool, resetSession } from "../lib/tools.mjs";
import { reset } from "../lib/store.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ctx = { engine: fakeEngine(), version: "test" };

function workdir(from = "token") {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-loop-"));
  fs.cpSync(path.join(root, "examples", from), dir, { recursive: true });
  return dir;
}

/* Each test starts from an empty store; done by hand because top-level
   beforeEach hooks do not run on every Node version CI covers. */
const fresh = () => { reset(); resetSession(); };

test("scan, triage and open a finding", async () => {
  fresh();
  const dir = workdir();
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  assert.equal(scan.files_analysed, 1);
  assert.equal(scan.counts.critical, 2);
  assert.equal(scan.gate.verdict, "fail");
  assert.equal(scan.suppressed_findings, 0);

  const plan = await callTool("saferico_triage", { scan_id: scan.scan_id, minSeverity: "high" }, ctx);
  assert.equal(plan.plan.length, 1);
  assert.equal(plan.plan[0].detector, "SAFE-0006");
  assert.equal(plan.plan[0].occurrences, 2);

  const f = await callTool("saferico_finding", { scan_id: scan.scan_id, finding: "SAFE-0006", context: 0 }, ctx);
  assert.match(f.code.text, /function mint/);
  assert.equal(f.enclosing_function.function, "mint");
  assert.equal(f.enclosing_function.access, "anyone");
  assert.match(f.if_false_positive.inline, /saferico-disable-next-line SAFE-0006/);
});

test("a finding shows the scanned code, not the file as edited since", async () => {
  fresh();
  const dir = workdir();
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  const file = path.join(dir, "GameToken.sol");
  // An edit that pushes every line down by five.
  fs.writeFileSync(file, "\n\n\n\n\n" + fs.readFileSync(file, "utf8"));
  const f = await callTool("saferico_finding", { scan_id: scan.scan_id, finding: "F1", context: 0 }, ctx);
  assert.match(f.code.text, /function mint/);
  assert.equal(f.code.from, "scan snapshot");
  assert.match(f.stale, /changed on disk/);
});

test("verify_fix: a real fix is improved", async () => {
  fresh();
  const dir = workdir();
  const base = await callTool("saferico_scan", { path: dir }, ctx);
  fs.copyFileSync(path.join(root, "examples", "token-fixed", "GameToken.sol"), path.join(dir, "GameToken.sol"));
  const v = await callTool("saferico_verify_fix", { baseline_scan_id: base.scan_id }, ctx);
  assert.equal(v.verdict, "improved");
  assert.equal(v.introduced_total, 0);
  assert.ok(v.fixed_total >= 3);
  assert.equal(v.gate.after.verdict, "pass");
  assert.equal(v.engine_version, "test-1");
});

test("verify_fix: a suppression comment is not a fix", async () => {
  fresh();
  const dir = workdir();
  const base = await callTool("saferico_scan", { path: dir }, ctx);
  const file = path.join(dir, "GameToken.sol");
  const src = fs.readFileSync(file, "utf8").replace(
    "    function mint(",
    "    // saferico-disable-next-line SAFE-0006 -- testing that this is reported honestly\n    function mint("
  );
  fs.writeFileSync(file, src);
  const v = await callTool("saferico_verify_fix", { baseline_scan_id: base.scan_id, path: dir }, ctx);
  assert.equal(v.fixed_total, 0, "nothing was fixed in the code");
  assert.equal(v.verdict, "unchanged");
  assert.equal(v.newly_suppressed_total, 1);
  assert.match(v.guidance, /suppressed, not fixed/);
  assert.equal(v.counts.after.critical, 1);
});

test("verify_fix refuses to compare a string with a directory", async () => {
  fresh();
  const dir = workdir();
  const base = await callTool("saferico_scan", { path: dir }, ctx);
  await assert.rejects(() => callTool("saferico_verify_fix", { baseline_scan_id: base.scan_id, source: "contract A {}" }, ctx), /path scan/);
  const s = await callTool("saferico_scan_source", { source: "pragma solidity ^0.8.0; contract A { function setX() external {} }" }, ctx);
  await assert.rejects(() => callTool("saferico_verify_fix", { baseline_scan_id: s.scan_id, path: dir }, ctx), /source string/);
});

test("inline suppression and the ignore file leave the gate but stay on the record", async () => {
  fresh();
  const dir = workdir();
  fs.writeFileSync(path.join(dir, ".saferico-ignore.json"), JSON.stringify({
    ignore: [
      { detector: "SAFE-0138", reason: "pragma is pinned by foundry.toml" },
      { reason: "no target at all" },
      { detector: "SAFE-0006", function: "burnFrom" },
    ],
  }));
  const file = path.join(dir, "GameToken.sol");
  fs.writeFileSync(file, fs.readFileSync(file, "utf8").replace(
    "    function mint(",
    "    // saferico-disable-next-line SAFE-0006 -- mint is behind a timelock proxy in production\n    function mint("
  ));
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  assert.equal(scan.suppressed_findings, 2);
  assert.equal(scan.counts.low, 0);
  assert.equal(scan.counts.critical, 1, "burnFrom's rule had no reason and was refused");
  assert.ok(scan.warnings.some((w) => /would hide everything/.test(w)));
  assert.ok(scan.warnings.some((w) => /has no reason/.test(w)));
  const by = scan.suppressed.map((s) => s.by).sort();
  assert.deepEqual(by, ["ignore-file", "inline"]);

  const brief = await callTool("saferico_audit_brief", { scan_id: scan.scan_id }, ctx);
  assert.match(brief.markdown, /## Suppressed by the team/);
  assert.match(brief.markdown, /timelock proxy/);

  const page = await callTool("saferico_findings", { scan_id: scan.scan_id, include_suppressed: true, offset: 0 }, ctx);
  assert.equal(page.total_matching, 3);
  assert.ok(page.rows.some((r) => r.suppressed));
});

test("dismiss records a reason, updates the gate, and carries to the next scan", async () => {
  fresh();
  const dir = workdir();
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  await assert.rejects(() => callTool("saferico_dismiss", { scan_id: scan.scan_id, findings: ["F1"], reason: "nah" }, ctx), /real reason/);
  await assert.rejects(() => callTool("saferico_dismiss", { scan_id: scan.scan_id, findings: ["F99"], reason: "a long enough reason" }, ctx), /Nothing was dismissed/);
  const d = await callTool("saferico_dismiss", { scan_id: scan.scan_id, findings: ["SAFE-0006"], reason: "both are owner-only through the proxy admin" }, ctx);
  assert.equal(d.dismissed.length, 2);
  assert.equal(d.counts.critical, 0);
  assert.match(d.warning, /critical or high/);
  assert.equal(d.persist.add_to_ignore_list[0].detector, "SAFE-0006");
  assert.ok(d.persist.add_to_ignore_list[0].reason);

  const again = await callTool("saferico_scan", { path: dir }, ctx);
  assert.equal(again.counts.critical, 0);
  assert.equal(again.suppressed_findings, 2);
});

test("export: SARIF keeps suppressed results with a justification, and writes safely", async () => {
  fresh();
  const dir = workdir();
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  await callTool("saferico_dismiss", { scan_id: scan.scan_id, findings: ["SAFE-0138"], reason: "the pragma is pinned in foundry.toml" }, ctx);
  const out = path.join(dir, "out", "saferico.sarif");
  const e = await callTool("saferico_export", { scan_id: scan.scan_id, format: "sarif", output_path: out }, ctx);
  assert.equal(e.written_to, out);
  const sarif = JSON.parse(fs.readFileSync(out, "utf8"));
  assert.equal(sarif.version, "2.1.0");
  const results = sarif.runs[0].results;
  assert.equal(results.length, 3);
  const sup = results.filter((r) => r.suppressions);
  assert.equal(sup.length, 1);
  assert.equal(sup[0].suppressions[0].justification, "the pragma is pinned in foundry.toml");
  assert.ok(results.every((r) => r.partialFingerprints["saferico/v1"]));

  await assert.rejects(() => callTool("saferico_export", { scan_id: scan.scan_id, format: "sarif", output_path: out }, ctx), /already exists/);
  await assert.rejects(() => callTool("saferico_export", { scan_id: scan.scan_id, format: "markdown", output_path: path.join(dir, "x.sh") }, ctx), /must end in/);

  const md = await callTool("saferico_export", { scan_id: scan.scan_id, format: "markdown", project: "Game" }, ctx);
  assert.match(md.content, /# SaferICO findings report — Game/);
  assert.match(md.content, /```solidity/);
  assert.match(md.content, /## Suppressed findings/);

  const js = JSON.parse((await callTool("saferico_export", { scan_id: scan.scan_id, format: "json" }, ctx)).content);
  assert.equal(js.findings.length, 2);
  assert.equal(js.suppressed.length, 1);
});

test("a scan that hits maxFiles says so instead of looking complete", async () => {
  fresh();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-many-"));
  for (let i = 0; i < 3; i++) fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, `T${i}.sol`));
  const scan = await callTool("saferico_scan", { path: dir, maxFiles: 2 }, ctx);
  assert.equal(scan.files_analysed, 2);
  assert.ok(scan.warnings.some((w) => /maxFiles=2/.test(w)));
});

test("exclude skips paths by glob", async () => {
  fresh();
  const dir = workdir("vault");
  fs.mkdirSync(path.join(dir, "test"));
  fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "test", "Token.sol"));
  const all = await callTool("saferico_scan", { path: dir }, ctx);
  const some = await callTool("saferico_scan", { path: dir, exclude: ["test/**"] }, ctx);
  assert.equal(all.files_analysed, 3);
  assert.equal(some.files_analysed, 2);
});

test("outline reads a stored scan and returns one function whole", async () => {
  fresh();
  const dir = workdir("vault");
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  const o = await callTool("saferico_outline", { scan_id: scan.scan_id }, ctx);
  assert.equal(o.stats.contracts, 2);
  assert.equal(o.look_first[0].function, "sweep");
  const fn = await callTool("saferico_outline", { path: dir, function: "sweep" }, ctx);
  assert.equal(fn.matches.length, 1);
  assert.match(fn.matches[0].source, /tx\.origin == owner/);
  assert.match(fn.matches[0].source, /^\s*47 \| +function sweep/);
  await assert.rejects(() => callTool("saferico_outline", { path: dir, source: "x" }, ctx), /exactly one/);
  await assert.rejects(() => callTool("saferico_outline", { path: dir, function: "nope" }, ctx), /No function "nope"/);
});

test("offset 0 and context 0 are valid, negative values are not", async () => {
  fresh();
  const s = await callTool("saferico_scan_source", { source: "pragma solidity ^0.8.0; contract A { function setX() external {} }" }, ctx);
  const p = await callTool("saferico_findings", { scan_id: s.scan_id, offset: 0 }, ctx);
  assert.equal(p.offset, 0);
  await assert.rejects(() => callTool("saferico_findings", { scan_id: s.scan_id, offset: -1 }, ctx), /at least 0/);
  const f = await callTool("saferico_finding", { scan_id: s.scan_id, finding: "F1", context: 0 }, ctx);
  assert.equal(f.code.startLine, f.code.endLine);
});
