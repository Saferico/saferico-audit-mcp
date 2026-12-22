/**
 * The 0.5.0 additions: a Foundry exploit test per finding, a self-contained
 * HTML report, scans that survive a restart, and the pull-request comment.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { callTool, resetSession } from "../lib/tools.mjs";
import { reset, historyDir } from "../lib/store.mjs";
import { runCli } from "../lib/cli.mjs";
import { params, placeholder } from "../lib/poc.mjs";
import { commentBody, MARKER } from "../lib/prcomment.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const ctx = { engine: fakeEngine() };
const fresh = () => { reset(); resetSession(); };
const sink = () => { let s = ""; return { write: (x) => { s += x; }, get text() { return s; } }; };
const project = () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-poc-"));
  fs.mkdirSync(path.join(dir, "src"));
  fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "src", "GameToken.sol"));
  return dir;
};

test("parameters and placeholders", () => {
  assert.deepEqual(params("address to, uint256 amount, bytes calldata data, uint[] memory ids"),
    [{ type: "address", name: "to" }, { type: "uint256", name: "amount" }, { type: "bytes", name: "data" }, { type: "uint[]", name: "ids" }]);
  assert.equal(placeholder("address", "to"), "attacker");
  assert.equal(placeholder("address", "token"), "address(0xBEEF)");
  assert.equal(placeholder("uint16", "feeBps"), "10_000");
  assert.equal(placeholder("uint[]", "ids"), "new uint[](0)");
});

test("an unguarded mint gets a test that asserts the theft itself", async () => {
  fresh();
  const dir = project();
  const scan = await callTool("saferico_scan", { path: dir }, ctx);
  const out = path.join(dir, "test", "Mint.t.sol");
  const p = await callTool("saferico_poc", { scan_id: scan.scan_id, finding: "SAFE-0006", output_path: out }, ctx);
  assert.equal(p.attack, "access-control");
  assert.equal(p.function, "mint");
  assert.equal(p.asserts_effect, true);
  const src = fs.readFileSync(out, "utf8");
  assert.match(src, /import "\.\.\/src\/GameToken\.sol";/);
  assert.match(src, /pragma solidity \^0\.8\.20;/);
  assert.match(src, /vm\.prank\(attacker\);\n\s+target\.mint\(attacker, 1e18\);/);
  assert.match(src, /assertGt\(target\.balanceOf\(attacker\), 0/);
  assert.match(src, /new GameToken\(1e18\)/);
  await assert.rejects(() => callTool("saferico_poc", { scan_id: scan.scan_id, finding: "F1", output_path: out }, ctx), /already exists/);
  await assert.rejects(() => callTool("saferico_poc", { scan_id: scan.scan_id, finding: "F1", output_path: path.join(dir, "x.sol") }, ctx), /\.t\.sol/);
});

test("tx.origin and reentrancy get their own attack contracts", async () => {
  fresh();
  const vault = await callTool("saferico_scan", { path: path.join(root, "examples", "vault") }, ctx);
  const tx = await callTool("saferico_poc", { scan_id: vault.scan_id, finding: "SAFE-0007" }, ctx);
  assert.equal(tx.attack, "tx-origin");
  assert.match(tx.source, /contract Phish/);
  assert.match(tx.source, /vm\.prank\(owner, owner\)/);
  assert.match(tx.source, /target\.sweep\(address\(this\)\)/, "the phishing contract is the beneficiary, not an undeclared name");

  const src = `pragma solidity 0.8.24;
contract Bank {
  mapping(address => uint) public bal;
  function deposit() external payable { bal[msg.sender] += msg.value; }
  function withdraw() external { (bool ok,) = msg.sender.call{value: bal[msg.sender]}(""); require(ok); bal[msg.sender] = 0; }
}`;
  const s = await callTool("saferico_scan_source", { source: src, label: "Bank.sol" }, ctx);
  const engine = { ...fakeEngine(), engine: { analyze: () => ({ findings: [{ id: "SAFE-0001", sev: "critical", title: "Reentrancy", fn: "withdraw", detail: "state written after the call" }], contractName: "Bank", score: 40 }) } };
  const r = await callTool("saferico_scan_source", { source: src, label: "Bank.sol" }, { engine });
  const re = await callTool("saferico_poc", { scan_id: r.scan_id, finding: "F1" }, { engine });
  assert.equal(re.attack, "reentrancy");
  assert.match(re.source, /contract Reenter/);
  assert.match(re.source, /receive\(\) external payable/);
  assert.ok(s.scan_id);
});

test("the HTML report is one page with every value escaped", async () => {
  fresh();
  const src = 'pragma solidity ^0.8.0;\ncontract X { function set_X() external {} }\n';
  const engine = { ...fakeEngine(), engine: { analyze: () => ({ findings: [{ id: "SAFE-0006", sev: "critical", title: "<script>alert(1)</script>", fn: "set_X", detail: "a & b" }], contractName: "X", score: 10 }) } };
  const s = await callTool("saferico_scan_source", { source: src, label: "X.sol" }, { engine });
  const h = await callTool("saferico_export", { scan_id: s.scan_id, format: "html" }, { engine });
  assert.match(h.content, /^<!DOCTYPE html>/);
  assert.ok(!h.content.includes("<script>"), "no script, from the scan or from us");
  assert.match(h.content, /&lt;script&gt;alert\(1\)&lt;\/script&gt;/);
  assert.match(h.content, /a &amp; b/);
  assert.ok(!/<link|src=|@import|https?:\/\/(?!saferico\.com)/.test(h.content.replace(/href="https:\/\/saferico\.com"/, "")), "no outside request when opened");
  await assert.rejects(() => callTool("saferico_export", { scan_id: s.scan_id, format: "html", output_path: path.join(os.tmpdir(), "r.md") }, { engine }), /\.html/);
});

test("scans are saved and come back by history id after a restart", async () => {
  fresh();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-hist-"));
  process.env.SAFERICO_HISTORY_DIR = dir;
  try {
    assert.equal(historyDir(), dir);
    const proj = project();
    const scan = await callTool("saferico_scan", { path: proj }, ctx);
    assert.match(scan.history_id, /^h-\d{8}-\d{6}-[0-9a-f]{6}$/);
    const mode = fs.statSync(path.join(dir, `${scan.history_id}.json`)).mode & 0o777;
    if (process.platform !== "win32") assert.equal(mode, 0o600);

    reset(); resetSession(); // the server restarted: every in-memory id is gone
    await assert.rejects(() => callTool("saferico_triage", { scan_id: scan.scan_id }, ctx), /Unknown scan_id/);
    const h = await callTool("saferico_history", { path: proj }, ctx);
    assert.equal(h.scans.length, 1);
    assert.equal(h.scans[0].history_id, scan.history_id);

    fs.copyFileSync(path.join(root, "examples", "token-fixed", "GameToken.sol"), path.join(proj, "src", "GameToken.sol"));
    const v = await callTool("saferico_verify_fix", { baseline_scan_id: scan.history_id }, ctx);
    assert.equal(v.verdict, "improved");
    const f = await callTool("saferico_finding", { scan_id: scan.history_id, finding: "F1", context: 0 }, ctx);
    assert.match(f.code.text, /function mint/, "the snapshot came back with the scan");
  } finally {
    delete process.env.SAFERICO_HISTORY_DIR;
  }
  assert.equal(historyDir(), null, "under node --test, history is off unless asked for");
});

test("the pull-request comment links each finding to its line at the head commit", () => {
  const body = commentBody({
    failOn: "high", gate: { verdict: "fail" }, counts: { critical: 1, high: 0, medium: 0, low: 1, info: 0 },
    findings: [{ id: "SAFE-0006", sev: "critical", title: "Missing | Access", file: "Token.sol", line: 23, fn: "mint" }],
    suppressed: [{ id: "SAFE-0138", sev: "low", title: "Floating pragma", file: "Token.sol", line: 2, suppressed: { reason: "pinned in foundry.toml" } }],
    scope: { base: "abc123" },
  }, { repoUrl: "https://github.com/o/r", sha: "deadbeef", prefix: "contracts" });
  assert.ok(body.startsWith(MARKER));
  assert.match(body, /gate ❌ FAIL/);
  assert.match(body, /\(https:\/\/github\.com\/o\/r\/blob\/deadbeef\/contracts\/Token\.sol#L23\)/);
  assert.match(body, /Missing \\\| Access/);
  assert.match(body, /pinned in foundry\.toml/);
  assert.match(body, /against `abc123`/);
});

test("the CLI writes HTML and JSON side by side, and a PoC on its own", async () => {
  fresh();
  const dir = project();
  const out = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-cli-out-"));
  const code = await runCli("scan", [dir, "--html", path.join(out, "r.html"), "--json-out", path.join(out, "r.json"), "--quiet"], { out: sink(), err: sink(), ctx });
  assert.equal(code, 1);
  assert.match(fs.readFileSync(path.join(out, "r.html"), "utf8"), /SaferICO findings report/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(out, "r.json"), "utf8")).gate.verdict, "fail");
  fresh();
  const o = sink();
  assert.equal(await runCli("poc", [dir, "--finding", "SAFE-0006", "--out", path.join(dir, "test", "F.t.sol")], { out: o, err: sink(), ctx }), 0);
  assert.match(o.text, /Foundry test written/);
  assert.ok(fs.existsSync(path.join(dir, "test", "F.t.sol")));
});

test("the engine's own precision pass is applied and credited", async (t) => {
  const { ENGINE_PRECISION } = await import("../lib/tools.mjs");
  if (!ENGINE_PRECISION) return t.skip("an engine older than 1.3.0 has no pass of its own");
  fresh();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-engine-pass-"));
  fs.writeFileSync(path.join(dir, "X.sol"), "pragma solidity 0.8.24;\ncontract X { uint public a; function f() external { a = 1; } }\n");
  const engine = { ...fakeEngine(), engine: { analyze: () => ({ findings: [{ id: "SAFE-0040", sev: "medium", title: "Locked Ether", fn: null, detail: "ether can be locked" }], contractName: "X", score: 90 }) } };
  const r = await callTool("saferico_scan", { path: dir }, { engine });
  assert.equal(r.total_findings, 0, "nothing here accepts ether, so nothing can be locked");
  assert.equal(r.precision.dropped_detail[0].by, "engine");
  assert.equal(r.precision.dropped_detail[0].rule, "ether-has-exit");
});
