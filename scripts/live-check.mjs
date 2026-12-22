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
 *
 * It prints what happened and writes the same lines to the GitHub job summary.
 * A service that cannot be reached is reported as unreachable, not as a pass.
 *
 *   node scripts/live-check.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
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

if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
process.exitCode = problems ? 1 : 0;
