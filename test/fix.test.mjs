/**
 * Patches for findings, and the check that a patch stops the attack without
 * breaking the function. Offline tests read the patches; with Foundry they
 * run every attack before and after, and the legitimate use after.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { outlineFiles } from "../lib/outline.mjs";
import { foundryTest } from "../lib/poc.mjs";
import { fixFor, unifiedDiff } from "../lib/fix.mjs";
import { runExploit, forgeVersion } from "../lib/forgerun.mjs";
import { callTool, resetSession } from "../lib/tools.mjs";
import { reset } from "../lib/store.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const bench = path.join(root, "bench", "contracts");
const expected = JSON.parse(fs.readFileSync(path.join(root, "bench", "expected.json"), "utf8"));
const planted = expected.cases.filter((c) => c.accept.length);
const load = (file, id, dir = bench) => {
  const source = fs.readFileSync(path.join(dir, file), "utf8");
  const contract = outlineFiles({ [file]: source }).contracts.find((c) => c.kind === "contract");
  const finding = { id, title: "planted", sev: "high", file, line: 1, ref: "F1" };
  return { source, contract, finding, fix: fixFor({ finding, contract, fn: null, source }) };
};

const PATCH = {
  "01-reentrancy.sol": /require\(_saferico_lock == 1, "reentrant call"\);/,
  "02-txorigin.sol": /require\(msg\.sender == owner, "not owner"\);/,
  "03-unchecked-call.sol": /\(bool ok, \) = who\.call\{value: owed\[who\]\}\(""\);\n\s+require\(ok, "call failed"\);/,
  "04-delegatecall.sol": /function forward[^{]*\{\n\s+require\(msg\.sender == owner, "not owner"\);/,
  "06-unprotected-mint.sol": /address public owner = msg\.sender;[\s\S]*function mint[^{]*\{\n\s+require\(msg\.sender == owner/,
  "09-selfdestruct.sol": /function destroy\(\) external \{\n\s+require\(msg\.sender == owner/,
  "11-division-order.sol": /return \(amount \* RATE_BPS\) \/ 10000;/,
  "12-pre08-overflow.sol": /require\(balances\[msg\.sender\] >= amount, "insufficient balance"\);\n\s+balances\[msg\.sender\] -= amount;/,
};

test("a mechanical patch for each class that has one, and guidance for the rest", () => {
  for (const c of planted) {
    const { fix } = load(c.file, c.accept[0]);
    if (PATCH[c.file]) {
      assert.equal(fix.applied, true, c.file);
      assert.match(fix.patched, PATCH[c.file], c.file);
      assert.ok(fix.changes.length >= 1);
    } else {
      assert.equal(fix.applied, false, c.file);
      assert.match(fix.reason, /design|not patched automatically/, c.file);
    }
  }
});

test("an Ownable contract gets its own modifier, and a role-based one is left to a person", () => {
  const own = "pragma solidity ^0.8.20;\nimport {Ownable} from \"x/Ownable.sol\";\ncontract P is Ownable {\n    mapping(address => uint256) public balanceOf;\n    constructor() Ownable(msg.sender) {}\n    function mint(address to, uint256 a) external {\n        balanceOf[to] += a;\n    }\n}\n";
  const c = outlineFiles({ "P.sol": own }).contracts.find((x) => x.name === "P");
  const f = fixFor({ finding: { id: "SAFE-0006", title: "x", file: "P.sol", line: 1 }, contract: c, fn: null, source: own });
  assert.match(f.patched, /function mint\(address to, uint256 a\) external onlyOwner \{/);
  assert.ok(!/address public owner/.test(f.patched), "no second owner next to Ownable's");
  const ac = own.replace(/Ownable/g, "AccessControl").replace("AccessControl(msg.sender)", "AccessControl()");
  const c2 = outlineFiles({ "P.sol": ac }).contracts.find((x) => x.name === "P");
  const f2 = fixFor({ finding: { id: "SAFE-0006", title: "x", file: "P.sol", line: 1 }, contract: c2, fn: null, source: ac });
  assert.equal(f2.applied, false);
  assert.match(f2.reason, /onlyRole/);
});

test("the diff is a unified diff with context", () => {
  const d = unifiedDiff("a\nb\nc\nd\ne\nf\ng\n", "a\nb\nc\nX\nd\ne\nf\ng\n", "A.sol");
  assert.match(d, /^--- a\/A\.sol\n\+\+\+ b\/A\.sol\n@@ -1,6 \+1,7 @@\n a\n b\n c\n\+X\n d\n e\n f\n/);
});

test("saferico_fix verifies, then writes only on request and only over the scanned text", async () => {
  reset(); resetSession();
  const prev = process.env.SAFERICO_FORGE;
  process.env.SAFERICO_FORGE = path.join(root, "test", "helpers", "fake-forge.mjs");
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-fix-"));
    fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "GameToken.sol"));
    const ctx = { engine: fakeEngine() };
    const scan = await callTool("saferico_scan", { path: dir }, ctx);
    const r = await callTool("saferico_fix", { scan_id: scan.scan_id, finding: "SAFE-0006" }, ctx);
    assert.equal(r.patched, true);
    assert.equal(r.verification.verdict, "verified");
    assert.equal(r.verification.attack_before, "proven");
    assert.equal(r.verification.attack_after, "not_reproduced");
    assert.equal(r.written, false);
    assert.match(r.diff, /\+\s+require\(msg\.sender == owner, "not owner"\);/);
    assert.ok(!/require\(msg\.sender == owner, "not owner"\);\n\s+totalSupply/.test(fs.readFileSync(path.join(dir, "GameToken.sol"), "utf8")), "nothing written yet");

    const w = await callTool("saferico_fix", { scan_id: scan.scan_id, finding: "SAFE-0006", write: true }, ctx);
    assert.equal(w.written, path.join(dir, "GameToken.sol"));
    assert.match(fs.readFileSync(w.written, "utf8"), /require\(msg\.sender == owner, "not owner"\);/);
    await assert.rejects(() => callTool("saferico_fix", { scan_id: scan.scan_id, finding: "SAFE-0006", write: true }, ctx), /changed since the scan/);

    const g = await callTool("saferico_fix", { scan_id: scan.scan_id, finding: "SAFE-0138" }, ctx);
    assert.equal(g.patched, false);
    assert.ok(g.guidance);
  } finally {
    if (prev === undefined) delete process.env.SAFERICO_FORGE; else process.env.SAFERICO_FORGE = prev;
  }
});

const forge = forgeVersion(process.env.SAFERICO_FORGE || "forge");
test("with Foundry: each patch stops its attack and keeps the function working", { skip: !forge && "Foundry is not installed here" }, () => {
  for (const c of planted.filter((x) => PATCH[x.file])) {
    const { source, contract, finding, fix } = load(c.file, c.accept[0]);
    const pragma = (/^\s*pragma\s+solidity\s+[^;]+;/m.exec(source) || [])[0];
    const mk = (mode) => (importPath) => foundryTest({ finding, contract, fn: null, importPath, pragma, source, mode });
    assert.equal(runExploit({ sources: { [c.file]: source }, file: c.file, build: mk("attack") }).verdict, "proven", `${c.file} before`);
    const after = runExploit({ sources: { [c.file]: fix.patched }, file: c.file, build: mk("attack") });
    assert.equal(after.verdict, "not_reproduced", `${c.file} after: ${after.output || ""}`);
    const live = runExploit({ sources: { [c.file]: fix.patched }, file: c.file, build: mk("liveness") });
    assert.equal(live.verdict, "proven", `${c.file} still works: ${live.output || ""}`);
  }
});

test("with Foundry: inside a Foundry project, imports resolve through its remappings", { skip: !forge && "Foundry is not installed here" }, async () => {
  if (process.env.SAFERICO_FORGE && /fake/.test(process.env.SAFERICO_FORGE)) return;
  reset(); resetSession();
  const P = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "saferico-proj-")), "proj");
  fs.mkdirSync(path.join(P, "src", "tokens"), { recursive: true });
  fs.mkdirSync(path.join(P, "lib", "mylib", "src"), { recursive: true });
  fs.writeFileSync(path.join(P, "lib", "mylib", "src", "Ownable.sol"), "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\nabstract contract Ownable {\n    address private _owner;\n    constructor(address o) { _owner = o; }\n    modifier onlyOwner() { require(msg.sender == _owner, \"Ownable: caller is not the owner\"); _; }\n    function owner() public view returns (address) { return _owner; }\n}\n");
  fs.writeFileSync(path.join(P, "src", "tokens", "Points.sol"), "// SPDX-License-Identifier: MIT\npragma solidity ^0.8.20;\nimport {Ownable} from \"mylib/Ownable.sol\";\ncontract Points is Ownable {\n    mapping(address => uint256) public balanceOf;\n    constructor() Ownable(msg.sender) {}\n    function mint(address to, uint256 amount) external {\n        balanceOf[to] += amount;\n    }\n}\n");
  fs.writeFileSync(path.join(P, "foundry.toml"), "[profile.default]\nsrc = \"src\"\nlibs = [\"lib\"]\nremappings = [\"mylib/=lib/mylib/src/\"]\n");
  const engine = { ...fakeEngine(), engine: { analyze: (src) => (/contract Points/.test(src) ? { findings: [{ id: "SAFE-0006", sev: "critical", title: "Missing Access Control", fn: "mint", detail: "x" }], contractName: "Points", score: 10 } : { findings: [], score: 100 }) } };
  const scan = await callTool("saferico_scan", { path: path.join(P, "src", "tokens") }, { engine });
  const p = await callTool("saferico_prove", { scan_id: scan.scan_id }, { engine });
  assert.equal(p.results[0].verdict, "proven", JSON.stringify(p.results[0]));
  const f = await callTool("saferico_fix", { scan_id: scan.scan_id, finding: "F1" }, { engine });
  assert.match(f.diff, /external onlyOwner \{/);
  assert.equal(f.verification.verdict, "verified", JSON.stringify(f.verification));
  assert.ok(fs.existsSync(path.join(P, "lib", "mylib", "src", "Ownable.sol")), "the project's own library is untouched");
});

test("the scan keeps the source byte for byte, so a fix is written over exactly what was scanned", async () => {
  reset(); resetSession();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-verbatim-"));
  const text = "// SPDX-License-Identifier: MIT\npragma solidity 0.8.24;\n/// Fees — in basis points ; see docs .\ncontract T {\n    uint256 public a ;\n    function setA(uint256 x) external { a = x ; }\n}\n";
  fs.writeFileSync(path.join(dir, "T.sol"), text);
  const scan = await callTool("saferico_scan", { path: dir }, { engine: fakeEngine() });
  const f = await callTool("saferico_finding", { scan_id: scan.scan_id, finding: "F1", context: 20 }, { engine: fakeEngine() });
  assert.ok(f.code.text.includes("Fees — in basis points ; see docs ."), "comments and spacing are not rewritten");
  assert.ok(f.code.text.includes("uint256 public a ;"));
});

test("the fix command prints the diff and the verdict, and writes only with --write", async () => {
  reset(); resetSession();
  const { runCli } = await import("../lib/cli.mjs");
  const prev = process.env.SAFERICO_FORGE;
  process.env.SAFERICO_FORGE = path.join(root, "test", "helpers", "fake-forge.mjs");
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-fix-cli-"));
    fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "GameToken.sol"));
    let text = "";
    const out = { write: (x) => { text += x; } };
    assert.equal(await runCli("fix", [dir, "--finding", "SAFE-0006"], { out, err: out, ctx: { engine: fakeEngine() } }), 0);
    assert.match(text, /^--- a\/GameToken\.sol/m);
    assert.match(text, /^Verified: the attack worked on the original code/m);
    assert.match(text, /Nothing was written/);
  } finally {
    if (prev === undefined) delete process.env.SAFERICO_FORGE; else process.env.SAFERICO_FORGE = prev;
  }
});
