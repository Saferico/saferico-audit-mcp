/**
 * Exploit tests for each attack class, and the prove loop around them.
 *
 * Offline, these check what the generator writes for every planted flaw in
 * bench/contracts: the attack class, and that the effect is asserted rather
 * than left as a TODO. With Foundry on the machine (forge on PATH, or
 * SAFERICO_FORGE), they also compile and run every test: each planted flaw
 * must be proven, and none of the fixed copies in bench/fixed may be.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { outlineFiles } from "../lib/outline.mjs";
import { foundryTest, KINDS } from "../lib/poc.mjs";
import { runExploit, forgeVersion, safeRel } from "../lib/forgerun.mjs";
import { callTool, resetSession } from "../lib/tools.mjs";
import { reset } from "../lib/store.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bench = path.join(root, "bench", "contracts");
const expected = JSON.parse(fs.readFileSync(path.join(root, "bench", "expected.json"), "utf8"));
const planted = expected.cases.filter((c) => c.accept.length);

const KIND = {
  "01-reentrancy.sol": "reentrancy", "02-txorigin.sol": "tx-origin", "03-unchecked-call.sol": "unchecked-call",
  "04-delegatecall.sol": "delegatecall", "05-weak-random.sol": "weak-randomness", "06-unprotected-mint.sol": "access-control",
  "07-unbounded-loop.sol": "unbounded-loop", "08-spot-oracle.sol": "spot-oracle", "09-selfdestruct.sol": "selfdestruct",
  "10-signature-replay.sol": "signature-replay", "11-division-order.sol": "division-order", "12-pre08-overflow.sol": "overflow",
};

function build(file, id, dir = bench) {
  const source = fs.readFileSync(path.join(dir, file), "utf8");
  const contract = outlineFiles({ [file]: source }).contracts.find((c) => c.kind === "contract");
  const pragma = (/^\s*pragma\s+solidity\s+[^;]+;/m.exec(source) || [])[0];
  const finding = { id, title: "planted", sev: "high", file, line: 1, ref: "F1" };
  return { source, make: (importPath) => foundryTest({ finding, contract, fn: null, importPath, pragma, source }) };
}

test("every planted flaw gets its own attack with the effect asserted", () => {
  assert.equal(KINDS.length, 12);
  for (const c of planted) {
    const t = build(c.file, c.accept[0]).make(`../src/${c.file}`);
    assert.equal(t.kind, KIND[c.file], c.file);
    assert.equal(t.asserts, true, `${c.file}: the effect must be asserted, not left as a TODO`);
    assert.ok(!/TODO/.test(t.source), `${c.file}: no TODO in a test that claims to prove`);
    assert.match(t.source, new RegExp(`function ${t.testName}\\(\\) public`));
  }
});

test("the attacks read the contract: helpers, setup and the exact effect", () => {
  const re = build("01-reentrancy.sol", "SAFE-0001").make("x").source;
  assert.match(re, /target\.deposit\{value: msg\.value\}\(\);/);
  assert.match(re, /if \(depth < 20 && address\(target\)\.balance >= 1 ether\) \{ depth\+\+; target\.withdraw\(\); \}/);
  const uc = build("03-unchecked-call.sol", "SAFE-0026").make("x").source;
  assert.match(uc, /target\.credit\(address\(rej\), 1 ether\);/);
  assert.match(uc, /assertTrue\(target\.paid\(address\(rej\)\)/);
  const dc = build("04-delegatecall.sol", "SAFE-0028").make("x").source;
  assert.match(dc, /abi\.encodeWithSignature\("pwn\(address\)", attacker\)/);
  assert.match(dc, /assertEq\(target\.owner\(\), attacker/);
  const sig = build("10-signature-replay.sol", "SAFE-0044").make("x").source;
  assert.match(sig, /new Claim\(vm\.addr\(SIGNER_KEY\)\)/);
  assert.match(sig, /vm\.sign\(SIGNER_KEY, keccak256\(abi\.encodePacked\(attacker, uint256\(1e18\)\)\)\)/);
  assert.match(sig, /assertEq\(target\.claimed\(attacker\), 2 \* uint256\(1e18\)/);
  const ov = build("12-pre08-overflow.sol", "SAFE-0016").make("x").source;
  assert.match(ov, /^pragma solidity 0\.7\.6;/m);
  assert.match(ov, /type\(uint256\)\.max/);
  const or = build("08-spot-oracle.sol", "SAFE-0022").make("x").source;
  assert.match(or, /new CollateralValuer\(IPair\(address\(pool\)\)\)/);
});

test("the generator declines rather than invent an attack it cannot read", () => {
  // A replay-protected claim: the hash carries a nonce, so no replay test is claimed.
  const src = `pragma solidity 0.8.24;
contract Claim {
  address public signer; mapping(address => uint256) public nonces; mapping(address => uint256) public claimed;
  constructor(address signer_) { signer = signer_; }
  function claim(uint256 amount, bytes memory signature) external {
    bytes32 hash = keccak256(abi.encodePacked(msg.sender, amount, nonces[msg.sender]++));
    require(ecrecover(hash, 0, bytes32(0), bytes32(0)) == signer);
    claimed[msg.sender] += amount;
  }
}`;
  const contract = outlineFiles({ "C.sol": src }).contracts[0];
  const t = foundryTest({ finding: { id: "SAFE-0044", title: "replay", sev: "high", file: "C.sol", line: 1 }, contract, fn: null, importPath: "x", pragma: "pragma solidity 0.8.24;", source: src });
  assert.equal(t.asserts, false);
  // A 0.8 contract reverts instead of wrapping, so no overflow test is claimed either.
  const src8 = "pragma solidity 0.8.24;\ncontract L { mapping(address => uint256) public balances; function withdraw(uint256 a) external { balances[msg.sender] -= a; } }\n";
  const c8 = outlineFiles({ "L.sol": src8 }).contracts[0];
  const t8 = foundryTest({ finding: { id: "SAFE-0016", title: "overflow", sev: "high", file: "L.sol", line: 1 }, contract: c8, fn: null, importPath: "x", pragma: "pragma solidity 0.8.24;", source: src8 });
  assert.equal(t8.asserts, false);
});

test("a path from a verified source cannot leave the throwaway project", () => {
  assert.equal(safeRel("/Users/someone/repo/contracts/A.sol"), "Users/someone/repo/contracts/A.sol");
  assert.equal(safeRel("../../etc/x.sol"), "etc/x.sol");
  assert.equal(safeRel("C:\\\\work\\\\A.sol"), "work/A.sol");
});

test("saferico_prove records each verdict and every export shows it", async () => {
  reset(); resetSession();
  const fake = path.join(root, "test", "helpers", "fake-forge.mjs");
  const prev = process.env.SAFERICO_FORGE;
  process.env.SAFERICO_FORGE = fake;
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-prove-"));
    fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "GameToken.sol"));
    const ctx = { engine: fakeEngine() };
    const scan = await callTool("saferico_scan", { path: dir }, ctx);
    const p = await callTool("saferico_prove", { scan_id: scan.scan_id }, ctx);
    assert.equal(p.forge, "forge Version: 0.0.0-fake");
    assert.ok(p.ran >= 1);
    assert.ok(p.proven >= 1);
    const mint = p.results.find((r) => r.verdict === "proven");
    assert.equal(mint.attack, "access-control");
    const md = await callTool("saferico_export", { scan_id: scan.scan_id, format: "markdown" }, ctx);
    assert.match(md.content, /✅ proven/);
    assert.match(md.content, /Proof: proven exploitable/);
    const html = await callTool("saferico_export", { scan_id: scan.scan_id, format: "html" }, ctx);
    assert.match(html.content, /class="proven"/);
    const sarif = await callTool("saferico_sarif", { scan_id: scan.scan_id }, ctx);
    const res = (sarif.sarif || sarif).runs[0].results.find((r) => r.properties.proof === "proven");
    assert.ok(res, "SARIF carries the verdict");
    assert.match(res.message.text, /^\[Proven exploitable by a Foundry test\]/);

    process.env.FAKE_FORGE = "fail";
    const q = await callTool("saferico_poc", { scan_id: scan.scan_id, finding: mint.finding, run: true }, ctx);
    assert.equal(q.proof.verdict, "not_reproduced");
    assert.equal(q.proof.detail, "an outsider minted to themselves");
    process.env.FAKE_FORGE = "compile";
    const c = await callTool("saferico_poc", { scan_id: scan.scan_id, finding: mint.finding, run: true }, ctx);
    assert.equal(c.proof.verdict, "compile_error");
  } finally {
    delete process.env.FAKE_FORGE;
    if (prev === undefined) delete process.env.SAFERICO_FORGE; else process.env.SAFERICO_FORGE = prev;
  }
});

const forge = forgeVersion(process.env.SAFERICO_FORGE || "forge");
test("with Foundry: every planted flaw is proven and no fixed copy is", { skip: !forge && "Foundry is not installed here" }, () => {
  for (const c of planted) {
    const b = build(c.file, c.accept[0]);
    const r = runExploit({ sources: { [c.file]: b.source }, file: c.file, build: b.make });
    assert.equal(r.verdict, "proven", `${c.file}: ${r.detail || ""}\n${r.output || ""}`);
  }
  const fixedDir = path.join(root, "bench", "fixed");
  for (const file of fs.readdirSync(fixedDir).filter((f) => f.endsWith(".sol"))) {
    const id = planted.find((c) => file.startsWith(c.file.slice(0, 3))).accept[0];
    const b = build(file, id, fixedDir);
    const r = runExploit({ sources: { [file]: b.source }, file, build: b.make });
    assert.notEqual(r.verdict, "proven", `${file} is fixed, yet the attack was reported as working`);
  }
});

test("a contract that holds an ERC-20 gets a working token, and the theft is measured in it", () => {
  const vault = path.join(root, "examples", "vault");
  const t = build("Vault.sol", "SAFE-0007", vault);
  const src = t.make("x").source;
  assert.match(src, /contract SaferICOMockToken/);
  assert.match(src, /new Vault\(IERC20\(address\(token\)\)\)/);
  assert.match(src, /token\.mint\(address\(target\), 1000e18\)/);
  assert.match(src, /assertEq\(token\.balanceOf\(address\(p\)\), 1000e18/);
});

test("the prove command lists each verdict and fails the step when a finding is proven", async () => {
  reset(); resetSession();
  const { runCli } = await import("../lib/cli.mjs");
  const prev = process.env.SAFERICO_FORGE;
  process.env.SAFERICO_FORGE = path.join(root, "test", "helpers", "fake-forge.mjs");
  try {
    let text = "";
    const out = { write: (x) => { text += x; } };
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-prove-cli-"));
    fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "GameToken.sol"));
    const code = await runCli("prove", [dir, "--html", path.join(dir, "r.html")], { out, err: out, ctx: { engine: fakeEngine() } });
    assert.equal(code, 1);
    assert.match(text, /PROVEN\s+F\d+\s+Missing Access Control/);
    assert.match(fs.readFileSync(path.join(dir, "r.html"), "utf8"), /class="proven"/);
  } finally {
    if (prev === undefined) delete process.env.SAFERICO_FORGE; else process.env.SAFERICO_FORGE = prev;
  }
});
