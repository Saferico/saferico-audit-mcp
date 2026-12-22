#!/usr/bin/env node
/**
 * The checks that need the real network, run against the real services.
 *
 * Unit tests run the loop against a stand-in engine and a mocked Sourcify, so
 * they pass offline and say nothing about whether the real things still answer
 * the way the code expects. This script asks them:
 *
 *   1. the real SaferICO engine, downloaded and hash-checked, over bench/
 *   2. Sourcify, for a handful of well-known verified mainnet contracts
 *   3. Slither as a second engine, when the machine has it or may install it
 *   4. Foundry, compiling and running the exploit test saferico_poc writes
 *   5. saferico_prove over the real engine's findings on bench/, planted and clean
 *   6. a real Foundry project with OpenZeppelin: prove a finding and verify its fix
 *
 * It prints what happened and writes the same lines to the GitHub job summary.
 * A service that cannot be reached is reported as unreachable, not as a pass.
 *
 *   node scripts/live-check.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import os from "node:os";
import { spawnSync } from "node:child_process";
import { callTool, resetSession } from "../lib/tools.mjs";
import { get, reset } from "../lib/store.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const lines = [];
const say = (s = "") => { lines.push(s); process.stdout.write(s + "\n"); };
let problems = 0;

const ADDRESSES = [
  { chain: "ethereum", address: "0xC02aaA39b223FE8D0A0e5C4F27eAD9083C756Cc2", name: "WETH9" },
  { chain: "ethereum", address: "0x000000000022D473030F116dDEE9F6B43aC78BA3", name: "Uniswap Permit2" },
  { chain: "ethereum", address: "0xd9Db270c1B5E3Bd161E8c8503c55cEABeE709552", name: "Safe singleton 1.3.0" },
  { chain: "ethereum", address: "0x1F98431c8aD98523631AE4a59f267346ea31F984", name: "Uniswap V3 Factory" },
  { chain: "base", address: "0xfb1bffC9d739B8D520DaF37dF666da4C687191EA", name: "Safe L2 1.3.0 on Base" },
  { chain: "ethereum", address: "0xA0b86991c6218b36c1d19D4a2e9Eb0cE3606eB48", name: "USDC (a proxy)", proxy: true },
];

say("## Live checks");
say("");

/* 1. The real engine over the benchmark corpus. */
say("### Real engine on bench/");
let engineOk = false;
try {
  reset(); resetSession();
  const scan = await callTool("saferico_scan", { path: path.join(root, "bench", "contracts"), failOn: "none" });
  engineOk = true;
  const expected = JSON.parse(fs.readFileSync(path.join(root, "bench", "expected.json"), "utf8"));
  const found = get(scan.scan_id).result.findings;
  const byFile = new Map();
  for (const f of found) { if (!byFile.has(f.file)) byFile.set(f.file, new Set()); byFile.get(f.file).add(f.id); }
  const planted = expected.cases.filter((c) => (c.accept || []).length);
  const caught = planted.filter((c) => c.accept.some((id) => (byFile.get(c.file) || new Set()).has(id)));
  say(`- engine ${scan.engine.version}, ${scan.engine.detectors} detectors, ${scan.files_analysed} files, ${scan.total_findings} active findings`);
  say(`- planted flaws caught: **${caught.length} of ${planted.length}**`);
  for (const c of planted.filter((x) => !caught.includes(x))) say(`  - missed: ${c.file}`);
} catch (e) {
  say(`- unreachable or failed: ${String((e && e.message) || e).split("\n")[0]}`);
}
say("");

/* 2. Sourcify, for real verified contracts. */
say("### Scan by address (Sourcify)");
let sourcifyHits = 0;
let sourcifyReached = false;
for (const t of ADDRESSES) {
  try {
    reset(); resetSession();
    const s = await callTool("saferico_scan_address", { chain: t.chain, address: t.address, failOn: "none" });
    sourcifyReached = true;
    sourcifyHits += 1;
    const c = s.counts;
    say(`- ${t.name} (${t.chain}): ${s.onchain.match || "verified"}, ${s.onchain.files_scanned} file(s) scanned${s.onchain.deployed_file ? ` from ${s.onchain.deployed_file} and its imports` : ""}, ${s.onchain.files_not_in_deployed_contract || 0} not part of the deployed contract, ${s.onchain.dependencies_skipped} library file(s) skipped, ${c.critical} critical / ${c.high} high / ${c.medium} medium / ${c.low} low / ${c.info} info`);
    if (s.onchain.proxy) say(`  - proxy (${s.onchain.proxy.proxy_type || "type unknown"}): scanned the implementation ${s.onchain.proxy.scanned === "implementation" ? s.onchain.proxy.implementation : "no, the proxy itself"}`);
    if (t.proxy && !(s.onchain.proxy && s.onchain.proxy.scanned === "implementation")) { problems += 1; say("  - PROBLEM: the proxy was not followed to its implementation"); }
    if (s.onchain.files_scanned < 1) { problems += 1; say("  - PROBLEM: nothing was scanned"); }
  } catch (e) {
    const msg = String((e && e.message) || e).split("\n")[0];
    if (/No verified source/.test(msg)) sourcifyReached = true;
    if (/Could not load the SaferICO engine/.test(msg)) sourcifyReached = true;
    say(`- ${t.name} (${t.chain}): ${msg.slice(0, 200)}`);
  }
}
if (sourcifyReached && !sourcifyHits && engineOk) { problems += 1; say("- PROBLEM: Sourcify answered but no contract could be scanned"); }
say("");

/* 3. Slither as a second engine. */
say("### Slither cross-check on examples/vault");
try {
  reset(); resetSession();
  const s = await callTool("saferico_scan", { path: path.join(root, "examples", "vault"), slither: "on", failOn: "none" });
  const sl = s.slither;
  if (!sl) say("- Slither was not reported at all");
  else if (!sl.ran) say(`- Slither did not run: ${sl.error}${sl.hint ? ` (${sl.hint})` : ""}`);
  else say(`- Slither ${sl.version}: ${sl.confirmed_by_both} SaferICO finding(s) confirmed by both engines, ${sl.found_by_slither_only} found by Slither alone`);
} catch (e) {
  say(`- failed: ${String((e && e.message) || e).split("\n")[0]}`);
}

say("");

/* 4. The generated exploit test, compiled and run by Foundry. */
say("### Foundry exploit test from saferico_poc");
const forge = spawnSync("forge", ["--version"], { encoding: "utf8" });
if (forge.status !== 0) say("- Foundry is not installed here, so the generated test was not run");
else if (!engineOk) say("- skipped: the engine was unreachable");
else {
  try {
    const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-poc-live-"));
    const init = spawnSync("forge", ["init", "--no-git", "--force", dir], { encoding: "utf8" });
    if (init.status !== 0) throw new Error(`forge init failed: ${(init.stderr || init.stdout).trim().split("\n").pop()}`);
    for (const f of ["src", "test", "script"]) fs.rmSync(path.join(dir, f), { recursive: true, force: true });
    fs.mkdirSync(path.join(dir, "src"));
    fs.copyFileSync(path.join(root, "examples", "token", "GameToken.sol"), path.join(dir, "src", "GameToken.sol"));
    reset(); resetSession();
    const scan = await callTool("saferico_scan", { path: path.join(dir, "src"), failOn: "none" });
    const all = get(scan.scan_id).result.findings;
    const pick = all.find((f) => f.fn === "mint" && /access/i.test(f.title)) || all.find((f) => f.fn === "mint");
    if (!pick) { problems += 1; say("- PROBLEM: the engine raised nothing on the unguarded mint"); }
    else {
      const p = await callTool("saferico_poc", { scan_id: scan.scan_id, finding: pick.id, output_path: path.join(dir, "test", "Exploit.t.sol") });
      const run = spawnSync("forge", ["test", "--root", dir, "--match-test", p.test_name, "-vv"], { encoding: "utf8", timeout: 600000 });
      const out = `${run.stdout || ""}${run.stderr || ""}`;
      const passed = /\[PASS\]/.test(out) && run.status === 0;
      say(`- ${pick.id} (${pick.title}) on GameToken.mint: ${p.attack} test, ${p.asserts_effect ? "asserts the effect" : "assertion left as a TODO"}, forge: **${passed ? "PASS, the exploit works" : "did not pass"}**`);
      if (!passed) { problems += 1; say("  - PROBLEM: the generated test did not compile or did not pass"); say("```"); say(out.trim().split("\n").slice(-25).join("\n")); say("```"); }
    }
  } catch (e) {
    problems += 1;
    say(`- PROBLEM: ${String((e && e.message) || e).split("\n")[0]}`);
  }
}

say("");

/* 5. saferico_prove on what the real engine reports over bench/. */
say("### saferico_prove on the real engine's findings over bench/");
if (forge.status !== 0 || !engineOk) say("- skipped: needs both Foundry and the engine");
else {
  try {
    reset(); resetSession();
    const scan = await callTool("saferico_scan", { path: path.join(root, "bench", "contracts"), failOn: "none" });
    const p = await callTool("saferico_prove", { scan_id: scan.scan_id, max: 200, min_severity: "info" });
    const expected = JSON.parse(fs.readFileSync(path.join(root, "bench", "expected.json"), "utf8"));
    const findings = get(scan.scan_id).result.findings;
    const byRef = new Map(findings.map((f) => [f.ref, f]));
    const planted = expected.cases.filter((c) => c.accept.length);
    const clean = new Set(expected.cases.filter((c) => !c.accept.length).map((c) => c.file));
    const provenPlanted = planted.filter((c) => p.results.some((r) => r.verdict === "proven" && byRef.get(r.finding).file === c.file && c.accept.includes(r.detector)));
    const onClean = p.results.filter((r) => clean.has(byRef.get(r.finding).file));
    const cleanProven = onClean.filter((r) => r.verdict === "proven");
    say(`- ${p.ran} test(s) run over ${findings.length} findings: ${p.proven} proven, ${p.not_reproduced} not reproduced, ${p.compile_error} did not compile, ${p.no_attack} with no attack to build`);
    say(`- planted flaws proven from the engine's own findings: **${provenPlanted.length} of ${planted.length}**`);
    for (const c of planted.filter((x) => !provenPlanted.includes(x))) {
      const mine = p.results.filter((r) => byRef.get(r.finding).file === c.file && c.accept.includes(r.detector));
      say(`  - ${c.file}: ${mine.length ? mine.map((r) => `${r.detector} ${r.verdict}${r.detail ? ` (${String(r.detail).slice(0, 80)})` : ""}`).join("; ") : "the engine raised none of the accepted classes"}`);
    }
    say(`- findings on the 3 clean contracts that a test "proved": **${cleanProven.length}** (${onClean.filter((r) => r.verdict === "not_reproduced").length} were run and not reproduced)`);
    if (cleanProven.length) { problems += 1; say("  - PROBLEM: a clean contract was proven exploitable"); for (const r of cleanProven) say(`    - ${r.finding} ${r.detector} ${r.title}`); }
    for (const r of p.results.filter((x) => x.verdict === "compile_error").slice(0, 5)) say(`  - did not compile: ${r.finding} ${r.detector} on ${byRef.get(r.finding).file}: ${String(r.detail || "").slice(0, 160)}`);
  } catch (e) {
    problems += 1;
    say(`- PROBLEM: ${String((e && e.message) || e).split("\n")[0]}`);
  }
}

say("");

/* 6. A real Foundry project that imports OpenZeppelin. */
say("### A Foundry project with OpenZeppelin: prove, then fix");
if (forge.status !== 0 || !engineOk) say("- skipped: needs both Foundry and the engine");
else {
  try {
    const proj = path.join(fs.mkdtempSync(path.join(os.tmpdir(), "saferico-oz-")), "app");
    const sh = (args) => spawnSync("forge", args, { encoding: "utf8", timeout: 600000 });
    const init = sh(["init", "--no-git", "--force", proj]);
    if (init.status !== 0) throw new Error(`forge init: ${(init.stderr || init.stdout).trim().split("\n").pop()}`);
    const inst = spawnSync("forge", ["install", "OpenZeppelin/openzeppelin-contracts@v5.1.0", "--no-git"], { cwd: proj, encoding: "utf8", timeout: 600000 });
    if (inst.status !== 0) throw new Error(`forge install: ${(inst.stderr || inst.stdout).trim().split("\n").pop()}`);
    for (const d of ["src", "test", "script"]) fs.rmSync(path.join(proj, d), { recursive: true, force: true });
    fs.mkdirSync(path.join(proj, "src"));
    fs.writeFileSync(path.join(proj, "remappings.txt"), "@openzeppelin/contracts/=lib/openzeppelin-contracts/contracts/\n");
    fs.writeFileSync(path.join(proj, "src", "Points.sol"), [
      "// SPDX-License-Identifier: MIT",
      "pragma solidity ^0.8.20;",
      "",
      'import {ERC20} from "@openzeppelin/contracts/token/ERC20/ERC20.sol";',
      'import {Ownable} from "@openzeppelin/contracts/access/Ownable.sol";',
      "",
      "/// A loyalty token whose mint was left open.",
      'contract Points is ERC20, Ownable {',
      '    constructor() ERC20("Points", "PTS") Ownable(msg.sender) {}',
      "",
      "    function mint(address to, uint256 amount) external {",
      "        _mint(to, amount);",
      "    }",
      "}",
      "",
    ].join("\n"));
    reset(); resetSession();
    const scan = await callTool("saferico_scan", { path: path.join(proj, "src"), failOn: "none" });
    const fs6 = get(scan.scan_id).result.findings;
    const target = fs6.find((f) => f.fn === "mint" && /access|unprotected|privileged/i.test(f.title)) || fs6.find((f) => f.fn === "mint");
    if (!target) { problems += 1; say(`- PROBLEM: the engine raised nothing on the open mint (${fs6.length} findings)`); }
    else {
      const p = await callTool("saferico_prove", { scan_id: scan.scan_id, findings: [target.ref] });
      const r = p.results[0] || {};
      say(`- ${target.id} (${target.title}) on Points.mint: **${r.verdict}**${r.detail ? ` (${String(r.detail).slice(0, 120)})` : ""}`);
      if (r.verdict !== "proven") { problems += 1; say("  - PROBLEM: the open mint was not proven"); if (r.output) { say("```"); say(String(r.output).split("\n").slice(-15).join("\n")); say("```"); } }
      const fx = await callTool("saferico_fix", { scan_id: scan.scan_id, finding: target.ref });
      say(`- the fix: ${fx.patched ? (fx.diff.split("\n").filter((l) => /^[+-][^+-]/.test(l)).join(" / ")) : fx.guidance}`);
      say(`- verification: **${fx.verification ? fx.verification.verdict : "none"}**${fx.verification && fx.verification.blocked_by ? `, the attack now stops at "${fx.verification.blocked_by}"` : ""}`);
      if (!fx.verification || fx.verification.verdict !== "verified") { problems += 1; say("  - PROBLEM: the fix was not verified"); if (fx.verification && fx.verification.output) { say("```"); say(String(fx.verification.output).split("\n").slice(-15).join("\n")); say("```"); } }
    }
  } catch (e) {
    problems += 1;
    say(`- PROBLEM: ${String((e && e.message) || e).split("\n")[0]}`);
  }
}

if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
process.exitCode = problems ? 1 : 0;
