#!/usr/bin/env node
/**
 * How well the exploit-test generator proves real flaws, and whether it ever
 * "proves" a fixed one. Needs Foundry; needs no engine and no network beyond
 * the solc download Foundry does itself.
 *
 *   bench/contracts  12 contracts, one planted flaw each: each should be proven
 *   bench/fixed      the same contracts with the flaw fixed: none may be proven
 *   saferico_fix     each planted flaw with a mechanical fix is patched; the
 *                    attack must fail on the patch and the function still work
 *
 * Writes the result to the GitHub job summary when there is one, and exits 1
 * if a planted flaw is not proven or a fixed contract is.
 *
 *   node scripts/prove-bench.mjs
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { outlineFiles } from "../lib/outline.mjs";
import { foundryTest } from "../lib/poc.mjs";
import { fixFor } from "../lib/fix.mjs";
import { runExploit, forgeVersion } from "../lib/forgerun.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const expected = JSON.parse(fs.readFileSync(path.join(root, "bench", "expected.json"), "utf8"));
const planted = expected.cases.filter((c) => c.accept.length);
const lines = [];
const say = (s = "") => { lines.push(s); process.stdout.write(s + "\n"); };

function prove(dir, file, id) {
  const source = fs.readFileSync(path.join(dir, file), "utf8");
  const contract = outlineFiles({ [file]: source }).contracts.find((c) => c.kind === "contract");
  const pragma = (/^\s*pragma\s+solidity\s+[^;]+;/m.exec(source) || [])[0];
  const finding = { id, title: "planted", sev: "high", file, line: 1, ref: "F1" };
  const make = (importPath) => foundryTest({ finding, contract, fn: null, importPath, pragma, source });
  return { kind: make("x").kind, ...runExploit({ sources: { [file]: source }, file, build: make }) };
}

const forge = forgeVersion();
say("### Exploit tests: planted flaws and their fixes");
if (!forge) {
  say("- Foundry is not installed here, so nothing was run.");
  if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
  process.exit(0);
}
say(`- ${forge}`);
let proven = 0;
const misses = [];
for (const c of planted) {
  const r = prove(path.join(root, "bench", "contracts"), c.file, c.accept[0]);
  if (r.verdict === "proven") proven += 1; else misses.push(`${c.file}: ${r.verdict}${r.detail ? `, ${r.detail}` : ""}`);
  say(`  - ${c.file} (${r.kind}): ${r.verdict}`);
}
const fixedDir = path.join(root, "bench", "fixed");
const fixed = fs.readdirSync(fixedDir).filter((f) => f.endsWith(".sol")).sort();
let falseProofs = 0;
for (const file of fixed) {
  const id = planted.find((c) => file.startsWith(c.file.slice(0, 3))).accept[0];
  const r = prove(fixedDir, file, id);
  if (r.verdict === "proven") falseProofs += 1;
  say(`  - fixed ${file}: ${r.verdict}${r.detail ? ` (${r.detail})` : ""}`);
}
let fixed2 = 0;
let patchable = 0;
const badFixes = [];
for (const c of planted) {
  const dir = path.join(root, "bench", "contracts");
  const source = fs.readFileSync(path.join(dir, c.file), "utf8");
  const contract = outlineFiles({ [c.file]: source }).contracts.find((x) => x.kind === "contract");
  const finding = { id: c.accept[0], title: "planted", sev: "high", file: c.file, line: 1, ref: "F1" };
  const fx = fixFor({ finding, contract, fn: null, source });
  if (!fx.applied) { say(`  - fix ${c.file}: no automatic fix (design decision)`); continue; }
  patchable += 1;
  const pragma = (/^\s*pragma\s+solidity\s+[^;]+;/m.exec(source) || [])[0];
  const mk = (mode) => (importPath) => foundryTest({ finding, contract, fn: null, importPath, pragma, source, mode });
  const after = runExploit({ sources: { [c.file]: fx.patched }, file: c.file, build: mk("attack") });
  const live = runExploit({ sources: { [c.file]: fx.patched }, file: c.file, build: mk("liveness") });
  const ok = after.verdict === "not_reproduced" && live.verdict === "proven";
  if (ok) fixed2 += 1; else badFixes.push(`${c.file}: attack ${after.verdict}, legitimate use ${live.verdict}`);
  say(`  - fix ${c.file}: attack after the patch ${after.verdict}${after.detail ? ` (${after.detail})` : ""}, legitimate use ${live.verdict === "proven" ? "still works" : live.verdict}`);
}
say(`- planted flaws proven: **${proven} of ${planted.length}**`);
say(`- fixed contracts wrongly proven: **${falseProofs} of ${fixed.length}**`);
say(`- automatic fixes verified (attack stopped, function still works): **${fixed2} of ${patchable}**`);
for (const m of misses) say(`  - not proven: ${m}`);
for (const m of badFixes) say(`  - fix not verified: ${m}`);
if (process.env.GITHUB_STEP_SUMMARY) fs.appendFileSync(process.env.GITHUB_STEP_SUMMARY, lines.join("\n") + "\n");
process.exitCode = proven === planted.length && falseProofs === 0 && fixed2 === patchable ? 0 : 1;
