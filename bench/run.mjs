#!/usr/bin/env node
/**
 * The benchmark, and the numbers nobody wants to publish.
 *
 * A security tool that only reports what it catches is advertising. This runs
 * the engine over a corpus whose flaws were labelled by hand before the corpus
 * was ever scanned, and writes down three things: what it caught, what it
 * missed, and what it said about code with nothing wrong in it.
 *
 * THE GROUND TRUTH IS OURS. These are contracts written for this repository,
 * with one flaw planted in each, labelled by the same person who wrote them.
 * That is weaker than an independent dataset and it is stated in the output,
 * because a benchmark that oversells its own authority is worse than none.
 *
 *   node bench/run.mjs            writes bench/RESULTS.md and bench/results.json
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { callTool } from "../lib/tools.mjs";
import { get } from "../lib/store.mjs";
import { AUDIT_URL } from "../lib/brief.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const benchDir = path.join(root, "bench");
const expected = JSON.parse(fs.readFileSync(path.join(benchDir, "expected.json"), "utf8"));

const scan = await callTool("saferico_scan", { path: path.join("bench", "contracts"), failOn: "none" });
const all = get(scan.scan_id).result.findings;

const byFile = new Map();
for (const f of all) {
  if (!byFile.has(f.file)) byFile.set(f.file, []);
  byFile.get(f.file).push(f);
}

const cases = expected.cases.map((c) => {
  const fired = byFile.get(c.file) || [];
  const firedIds = [...new Set(fired.map((f) => f.id))];
  const caught = c.accept.filter((id) => firedIds.includes(id));
  const missed = c.accept.filter((id) => !firedIds.includes(id));
  const extras = fired.filter((f) => !c.accept.includes(f.id));
  return {
    ...c,
    fired: fired.map((f) => ({ id: f.id, severity: f.sev, line: f.line, title: f.title, confidence: f.confidence && f.confidence.level })),
    firedIds,
    caught,
    missed,
    extras,
    ok: c.kind === "clean" ? fired.length === 0 : caught.length > 0,
  };
});

const vulnerable = cases.filter((c) => c.kind === "vulnerable");
const clean = cases.filter((c) => c.kind === "clean");
const caughtCount = vulnerable.filter((c) => c.caught.length).length;
const cleanHits = clean.reduce((n, c) => n + c.fired.length, 0);
const totalFindings = all.length;
const extrasTotal = cases.reduce((n, c) => n + c.extras.length, 0);
const pct = (a, b) => (b ? `${Math.round((a / b) * 100)}%` : "n/a");

const lines = [];
lines.push("# Benchmark: what the free scan catches, and what it misses");
lines.push("");
lines.push(
  `Corpus: ${cases.length} contracts (${vulnerable.length} with one flaw planted each, ${clean.length} with nothing planted). ` +
  `Engine ${scan.engine.version}, ${scan.engine.detectors} detectors. Run ${new Date().toISOString().slice(0, 10)}.`
);
lines.push("");
lines.push("## The numbers");
lines.push("");
lines.push(`- **Flaws caught: ${caughtCount} of ${vulnerable.length}** (${pct(caughtCount, vulnerable.length)})`);
lines.push(`- **Findings on the clean contracts: ${cleanHits}** across ${clean.length} files`);
lines.push(`- Findings in total on the corpus: ${totalFindings}`);
lines.push(`- Findings beyond the planted flaw: ${extrasTotal} (${extrasTotal - cleanHits} on the vulnerable contracts, ${cleanHits} on the clean ones)`);
lines.push("");
lines.push(
  "Read the recall as a floor, not a ceiling, and read the clean-contract number as noise you will have to triage. " +
  "Both are the point of publishing this."
);
lines.push("");

lines.push("## Case by case");
lines.push("");
lines.push("| Contract | Planted flaw | Caught by | Result |");
lines.push("| --- | --- | --- | --- |");
for (const c of cases) {
  const where = c.caught.length
    ? c.fired.filter((f) => c.accept.includes(f.id)).map((f) => `${f.id} line ${f.line}`).slice(0, 2).join(", ")
    : "none";
  const verdict =
    c.kind === "clean"
      ? c.fired.length === 0
        ? "clean, nothing reported"
        : `${c.fired.length} finding(s) on clean code`
      : c.caught.length
        ? "caught"
        : "**missed**";
  lines.push(`| \`${c.file}\` | ${c.planted} | ${where} | ${verdict} |`);
}
lines.push("");

const misses = vulnerable.filter((c) => !c.caught.length);
lines.push("## What it misses");
lines.push("");
if (!misses.length) {
  lines.push("Nothing in this corpus was missed. That is a statement about a 12-flaw corpus, not about the engine.");
} else {
  for (const m of misses) {
    lines.push(`- **\`${m.file}\`**: ${m.planted}. Expected one of ${m.accept.join(", ")}; the engine reported ${m.firedIds.length ? m.firedIds.join(", ") : "nothing at all"}.`);
  }
}
lines.push("");
lines.push(
  "A miss is the most useful line in this document: it is a class of bug that will not appear in a scan report, " +
  "so a reviewer who trusts the scan alone will not look for it."
);
lines.push("");

lines.push("## What it reports on code with nothing wrong");
lines.push("");
for (const c of clean) {
  if (!c.fired.length) {
    lines.push(`- \`${c.file}\`: nothing. The engine stayed quiet on careful code.`);
    continue;
  }
  lines.push(`- \`${c.file}\`: ${c.fired.length} finding(s): ${c.fired.map((f) => `${f.id} (${f.severity}, line ${f.line}, ${f.confidence})`).join(", ")}`);
}
lines.push("");
lines.push(
  "These are the false positives a person has to triage. Most are file-level: the detector matched a pattern somewhere " +
  "in the file and named no line, which is exactly what `confidence: file-level` warns about."
);
lines.push("");

lines.push("## Other findings on the vulnerable contracts");
lines.push("");
lines.push("Not the planted flaw, but not necessarily wrong either: these are real patterns the detectors saw elsewhere in the same file.");
lines.push("");
for (const c of vulnerable) {
  if (!c.extras.length) continue;
  const ids = [...new Set(c.extras.map((e) => e.id))];
  lines.push(`- \`${c.file}\`: ${ids.join(", ")}`);
}
lines.push("");

lines.push("## How this corpus was labelled");
lines.push("");
lines.push(
  "Each contract was written with one flaw and its expected class was recorded in `bench/expected.json` before the corpus was scanned. " +
  "`accept` lists the classes that would correctly describe the flaw; any one of them counts as a catch. " +
  "The labels are the work of this repository's authors, not an independent dataset, so treat the recall figure as a self-assessment with a method attached."
);
lines.push("");
lines.push("Reproduce: `npm run bench`. Contracts: `bench/contracts/`. Labels: `bench/expected.json`.");
lines.push("");
lines.push(`A scan is not an audit: the flaws this corpus does not contain are business logic, economic design and key management. ${AUDIT_URL}`);
lines.push("");

fs.writeFileSync(path.join(benchDir, "RESULTS.md"), lines.join("\n"));
fs.writeFileSync(
  path.join(benchDir, "results.json"),
  JSON.stringify(
    {
      generated_at: new Date().toISOString(),
      engine: scan.engine,
      totals: { cases: cases.length, vulnerable: vulnerable.length, clean: clean.length, caught: caughtCount, findings: totalFindings, clean_contract_findings: cleanHits, extras: extrasTotal },
      cases: cases.map((c) => ({ file: c.file, kind: c.kind, planted: c.planted, accept: c.accept, caught: c.caught, missed: c.missed, fired: c.fired, ok: c.ok })),
    },
    null,
    2
  ) + "\n"
);

process.stdout.write(
  `\nbench: ${caughtCount}/${vulnerable.length} flaws caught, ${cleanHits} findings on clean code, ${totalFindings} findings total\n` +
  `written: bench/RESULTS.md, bench/results.json\n\n`
);
