/**
 * A real scan, through the real tools, against the real engine.
 *
 * This is the test that would have caught every integration mistake the unit
 * tests cannot see: the engine download, the scan_id handoff, the finding ref,
 * and the diff between the vulnerable example and its fixed copy.
 *
 * It needs network access once, to fetch the engine from saferico.com. When
 * there is none, it skips with a message rather than failing, because a security tool
 * that goes red because a laptop is on a train is a security tool people turn
 * off.
 */
import test from "node:test";
import assert from "node:assert/strict";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { loadEngine } from "saferico";
import { callTool } from "../lib/tools.mjs";
import { reset } from "../lib/store.mjs";
import { resetSession } from "../lib/tools.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const before = path.join(root, "examples", "token");
const after = path.join(root, "examples", "token-fixed");

let engineReady = false;
let why = "";
try {
  await loadEngine({ onLog: () => {} });
  engineReady = true;
} catch (e) {
  why = (e && e.message) || String(e);
}

test("scan, triage, open a finding, verify the fix, write the brief", { skip: engineReady ? false : `engine unavailable: ${why}` }, async () => {
  reset();
  resetSession();

  const scan = await callTool("saferico_scan", { path: before, failOn: "high" });
  assert.equal(scan.files_analysed, 1);
  assert.ok(scan.scan_id);
  assert.equal(scan.counts.critical, 3);
  assert.equal(scan.gate.verdict, "fail");
  assert.equal(scan.engine.detectors, 201);
  assert.match(scan.limits, /not business-logic/);
  assert.equal(scan.human_audit, "https://saferico.com");

  const plan = await callTool("saferico_triage", { scan_id: scan.scan_id, top: 3 });
  assert.equal(plan.plan[0].detector, "SAFE-0006");
  assert.match(plan.plan_text, /fix:/);

  const finding = await callTool("saferico_finding", { scan_id: scan.scan_id, finding: "F1", context: 2 });
  assert.match(finding.code.text, /function mint/);
  assert.equal(finding.severity, "critical");

  const page = await callTool("saferico_findings", { scan_id: scan.scan_id, severity: "critical", limit: 2 });
  assert.equal(page.total_matching, 3);
  assert.equal(page.rows.length, 2);

  const diff = await callTool("saferico_verify_fix", { baseline_scan_id: scan.scan_id, path: after });
  assert.equal(diff.verdict, "improved");
  assert.equal(diff.introduced_total, 0);
  assert.ok(diff.fixed_total >= 5, `expected the fix to remove findings, removed ${diff.fixed_total}`);
  assert.ok(diff.score.after > diff.score.before);

  const sarif = JSON.parse((await callTool("saferico_export", { scan_id: scan.scan_id, format: "sarif" })).content);
  assert.equal(sarif.runs[0].results.length, scan.total_findings);

  const outline = await callTool("saferico_outline", { scan_id: scan.scan_id });
  assert.ok(outline.look_first.some((s) => s.function === "mint"));

  const dismissed = await callTool("saferico_dismiss", { scan_id: scan.scan_id, findings: ["F1"], reason: "integration test: dismissal is recorded" });
  assert.ok(dismissed.suppressed_findings >= 1);
  resetSession();

  const brief = await callTool("saferico_audit_brief", { scan_id: scan.scan_id, project: "GameToken" });
  assert.match(brief.markdown, /# Security review brief: GameToken/);
  assert.match(brief.markdown, /It is not an audit/);
  assert.match(brief.markdown, /https:\/\/saferico\.com/);
});

test("scanning a path with no Solidity is an error, not a clean report", { skip: engineReady ? false : `engine unavailable: ${why}` }, async () => {
  await assert.rejects(() => callTool("saferico_scan", { path: path.join(root, "docs") }), /No Solidity files were read/);
});

test("scanning a path that does not exist is an error", async () => {
  await assert.rejects(() => callTool("saferico_scan", { path: "/nope/not/here" }), /No such path/);
});

test("the precision pass does not eat the planted flaws", { skip: engineReady ? false : `engine unavailable: ${why}` }, async () => {
  /* The whole risk of a filter is recall. These four are labelled in bench/,
     written before the filter existed: an unprotected mint, a missing
     access-control check, a weak-randomness lottery, and a delegatecall. */
  const cases = [
    ["06-unprotected-mint.sol", "SAFE-0006"],
    ["05-weak-random.sol", "SAFE-0065"],
    ["04-delegatecall.sol", "SAFE-0028"],
    ["02-txorigin.sol", "SAFE-0004"],
  ];
  for (const [file, detector] of cases) {
    const target = path.join(root, "bench", "contracts", file);
    const scan = await callTool("saferico_scan", { path: target, failOn: "none" });
    const kept = scan.findings.map((f) => f.detector);
    const raw = await callTool("saferico_scan", { path: target, failOn: "none", raw: true });
    const rawHas = raw.findings.some((f) => f.detector === detector);
    if (!rawHas) continue; // the engine never fired it; not the filter's business
    assert.ok(kept.includes(detector), `${file}: the filter dropped ${detector}, which is the planted flaw`);
  }
});

test("the precision pass reports what it removed, and raw turns it off", { skip: engineReady ? false : `engine unavailable: ${why}` }, async () => {
  const normal = await callTool("saferico_scan", { path: before, failOn: "none" });
  const raw = await callTool("saferico_scan", { path: before, failOn: "none", raw: true });
  assert.ok(raw.total_findings >= normal.total_findings, "raw must never report fewer findings than the filtered scan");
  if (normal.precision) {
    assert.equal(normal.precision.findings_before, raw.total_findings);
    assert.equal(normal.precision.findings_after, normal.total_findings);
    assert.equal(normal.precision.dropped, normal.precision.findings_before - normal.precision.findings_after);
    for (const d of normal.precision.dropped_detail) assert.ok(d.reason && d.file, "every drop carries a reason and a file");
  }
  assert.equal(raw.precision, undefined);
});
