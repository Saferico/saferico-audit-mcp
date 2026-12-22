/**
 * The same loop, from a terminal or a CI job.
 *
 *   saferico-audit-mcp scan contracts/ --fail-on high --sarif saferico.sarif
 *   saferico-audit-mcp scan 0xdAC1…1ec7 --chain ethereum
 *   saferico-audit-mcp outline src/
 *
 * Paid scanners charge for CI. This runs the exact code path the MCP tools
 * run, where every command is a callTool(), and exits 1 when the gate fails,
 * so it drops into any pipeline as one step.
 */
import { callTool } from "./tools.mjs";

const SCAN_FLAGS = new Set(["fail-on", "sarif", "markdown", "json", "exclude", "slither", "max-files", "engine-version", "chain", "no-ignore-file", "include-dependencies", "quiet", "base", "staged", "path", "out", "project", "notes", "category", "severity", "limit", "raw", "no-baseline", "write-baseline", "html", "finding", "json-out", "run", "max", "min-severity", "write", "no-verify"]);
const BOOLEAN = new Set(["json", "no-ignore-file", "include-dependencies", "quiet", "staged", "raw", "no-baseline", "write-baseline", "run", "write", "no-verify"]);

function parse(argv) {
  const pos = [];
  const opts = {};
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (!a.startsWith("--")) { pos.push(a); continue; }
    const [k, inline] = a.slice(2).split(/=(.*)/s);
    if (BOOLEAN.has(k)) { opts[k] = true; continue; }
    const v = inline !== undefined ? inline : argv[++i];
    if (v === undefined || v.startsWith("--")) throw new Error(`--${k} needs a value.`);
    if (k === "exclude") (opts.exclude = opts.exclude || []).push(...v.split(",").map((s) => s.trim()).filter(Boolean));
    else opts[k] = v;
  }
  return { pos, opts };
}

const ICON = { critical: "CRIT", high: "HIGH", medium: "MED ", low: "LOW ", info: "INFO" };

export async function runCli(command, argv, { out = process.stdout, err = process.stderr, ctx = {} } = {}) {
  const { pos, opts } = parse(argv);
  for (const k of Object.keys(opts)) {
    if (!SCAN_FLAGS.has(k)) throw new Error(`Unknown option --${k}. Try --help.`);
  }

  if (command === "outline") {
    if (!pos[0]) throw new Error("Usage: saferico-audit-mcp outline <path>");
    const o = await callTool("saferico_outline", { path: pos[0] }, ctx);
    if (opts.json) { out.write(JSON.stringify(o, null, 2) + "\n"); return 0; }
    const s = o.stats;
    out.write(`${s.contracts} contract(s), ${s.functions} function(s), ${s.entry_points} entry point(s), ${s.callable_by_anyone} state-changing and callable by anyone\n\n`);
    if (o.look_first.length) {
      out.write("Look first:\n");
      for (const l of o.look_first) out.write(`  ${l.contract}.${l.function}  ${l.location}  [${l.flags.join(", ")}]\n`);
    }
    return 0;
  }

  if (command === "detectors") {
    const args = { query: pos[0] || "", limit: opts.limit ? Number(opts.limit) : 25 };
    if (opts.category) args.category = opts.category;
    if (opts.severity) args.severity = opts.severity;
    const c = await callTool("saferico_detectors", args, ctx);
    if (opts.json) { out.write(JSON.stringify(c, null, 2) + "\n"); return 0; }
    out.write(`${c.total_matching} class(es) of ${c.classes} · catalogue ${c.catalogue_version}\n\n`);
    for (const r of c.rows) {
      out.write(`  ${ICON[r.severity] || r.severity}  ${r.id}  ${r.title}\n`);
      out.write(`        ${r.category}${r.swc ? ` · ${r.swc}` : ""}${r.cwe ? ` · ${r.cwe}` : ""}\n`);
      out.write(`        ${r.explanation}\n`);
    }
    return 0;
  }

  if (command === "brief") {
    const target = pos[0] || ".";
    const scan = await callTool("saferico_scan", { path: target, failOn: opts["fail-on"] || "high" }, ctx);
    const brief = await callTool("saferico_audit_brief", {
      scan_id: scan.scan_id,
      ...(opts.project ? { project: opts.project } : {}),
      ...(opts.notes ? { notes: opts.notes } : {}),
    }, ctx);
    const outPath = opts.out || "AUDIT-BRIEF.md";
    const { writeFileSync } = await import("node:fs");
    writeFileSync(outPath, brief.markdown);
    err.write(`brief written: ${outPath} (${brief.markdown.split("\n").length} lines)\n`);
    return 0;
  }

  if (command === "poc") {
    const target = pos[0];
    if (!target || !opts.finding) throw new Error("Usage: saferico-audit-mcp poc <path> --finding F1 [--out test/F1.t.sol]");
    const scan = await callTool("saferico_scan", { path: target, failOn: "none" }, ctx);
    const p = await callTool("saferico_poc", { scan_id: scan.scan_id, finding: opts.finding, ...(opts.out ? { output_path: opts.out, overwrite: true } : {}), ...(opts.run ? { run: true } : {}) }, ctx);
    if (opts.out) out.write(`Foundry test written to ${p.written_to} (${p.attack} attack on ${p.contract}${p.function ? `.${p.function}` : ""}). Run: ${p.run}\n`);
    else if (!opts.run) out.write(p.source);
    if (p.proof) out.write(`Ran it: ${p.proof.verdict}${p.proof.detail ? ` (${p.proof.detail})` : ""}\n`);
    return 0;
  }

  if (command === "fix") {
    const target = pos[0];
    if (!target || !opts.finding) throw new Error("Usage: saferico-audit-mcp fix <path> --finding F1 [--write] [--no-verify]");
    const scan = await callTool("saferico_scan", { path: target, failOn: "none" }, ctx);
    const r = await callTool("saferico_fix", { scan_id: scan.scan_id, finding: opts.finding, ...(opts.write ? { write: true } : {}), ...(opts["no-verify"] ? { verify: false } : {}) }, ctx);
    if (opts.json) { out.write(JSON.stringify(r, null, 2) + "\n"); return 0; }
    if (!r.patched) { out.write(`${r.finding} ${r.title} (${r.detector}): no automatic fix. ${r.guidance}\n`); return 0; }
    out.write(r.diff);
    for (const c of r.changes) out.write(`- ${c}\n`);
    if (r.verification) out.write(`${r.verification.summary || r.verification.detail}\n`);
    out.write(r.written ? `Written to ${r.written}\n` : `${r.note}\n`);
    const v = r.verification && r.verification.verdict;
    return v && !["verified", "verified_attack_only", "forge_missing"].includes(v) ? 1 : 0;
  }

  if (command === "prove") {
    const target = pos[0] || ".";
    const scan = await callTool("saferico_scan", { path: target, failOn: "none", ...(opts.chain ? { chain: opts.chain } : {}) }, ctx);
    const r = await callTool("saferico_prove", {
      scan_id: scan.scan_id,
      ...(opts.max ? { max: Number(opts.max) } : {}),
      ...(opts["min-severity"] ? { min_severity: opts["min-severity"] } : {}),
    }, ctx);
    if (opts.sarif) await callTool("saferico_export", { scan_id: scan.scan_id, format: "sarif", output_path: opts.sarif, overwrite: true }, ctx);
    if (opts.markdown) await callTool("saferico_export", { scan_id: scan.scan_id, format: "markdown", output_path: opts.markdown, overwrite: true }, ctx);
    if (opts.html) await callTool("saferico_export", { scan_id: scan.scan_id, format: "html", output_path: opts.html, overwrite: true }, ctx);
    if (opts.json) { out.write(JSON.stringify(r, null, 2) + "\n"); return r.proven ? 1 : 0; }
    if (!r.forge) { err.write(r.note + "\n"); return 2; }
    out.write(`${r.forge} · ${r.ran} exploit test(s) run · ${r.proven} proven, ${r.not_reproduced} not reproduced, ${r.compile_error} did not compile, ${r.no_attack} with no attack to build\n`);
    const MARK = { proven: "PROVEN ", not_reproduced: "no     ", compile_error: "compile", no_attack: "-      ", timeout: "timeout" };
    for (const x of r.results) out.write(`  ${MARK[x.verdict] || x.verdict}  ${x.finding}  ${x.title} (${x.detector})${x.detail && x.verdict !== "no_attack" ? `: ${x.detail}` : ""}\n`);
    if (r.left) out.write(`  … ${r.left} more not run. Use --max\n`);
    return r.proven ? 1 : 0;
  }

  if (command === "diff") {
    const target = opts.path || pos[0] || ".";
    const scan = await callTool("saferico_scan_diff", {
      path: target,
      ...(opts.base ? { base: opts.base } : {}),
      ...(opts.staged ? { staged: true } : {}),
      failOn: opts["fail-on"] || "high",
      ...(opts["max-files"] ? { maxFiles: Number(opts["max-files"]) } : {}),
      ...(opts["no-ignore-file"] ? { useIgnoreFile: false } : {}),
      ...(opts["no-baseline"] ? { useBaseline: false } : {}),
      ...(opts.raw ? { raw: true } : {}),
      ...(opts["engine-version"] ? { engineVersion: opts["engine-version"] } : {}),
    }, ctx);

    if (!scan.scan_id) {
      out.write("nothing to audit: no .sol file changed\n");
      return 0;
    }
    if (opts.sarif) await callTool("saferico_export", { scan_id: scan.scan_id, format: "sarif", output_path: opts.sarif, overwrite: true }, ctx);
    if (opts.markdown) await callTool("saferico_export", { scan_id: scan.scan_id, format: "markdown", output_path: opts.markdown, overwrite: true }, ctx);
    if (opts.html) await callTool("saferico_export", { scan_id: scan.scan_id, format: "html", output_path: opts.html, overwrite: true }, ctx);
  if (opts["json-out"]) await callTool("saferico_export", { scan_id: scan.scan_id, format: "json", output_path: opts["json-out"], overwrite: true }, ctx);
    if (opts.json) {
      const full = await callTool("saferico_export", { scan_id: scan.scan_id, format: "json" }, ctx);
      out.write(full.content + "\n");
    } else if (!opts.quiet) {
      const c = scan.counts;
      out.write(`SaferICO diff against ${scan.scope.base} · ${scan.changed_files} changed file(s) · ${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low, ${c.info} info\n`);
      const page = await callTool("saferico_findings", { scan_id: scan.scan_id, limit: 50 }, ctx);
      for (const r of page.rows) out.write(`  ${ICON[r.severity] || r.severity}  ${r.location}  ${r.title} (${r.detector})\n`);
      if (page.more) out.write(`  … ${page.more} more. Use --sarif for all of them\n`);
      out.write(`${scan.covers}\n`);
      out.write(`Gate (${opts["fail-on"] || "high"}): ${scan.gate.verdict.toUpperCase()}. ${scan.gate.reason}\n`);
    }
    return scan.gate.verdict === "fail" ? 1 : 0;
  }

  if (command !== "scan") throw new Error(`Unknown command "${command}". Commands: scan, diff, brief, outline, detectors, poc.`);
  const target = pos[0];
  if (!target) throw new Error("Usage: saferico-audit-mcp scan <path|0xaddress> [--fail-on high] [--sarif out.sarif] [--markdown out.md] [--write-baseline]");
  if (opts["write-baseline"] && /^0x[0-9a-fA-F]{40}$/.test(target)) throw new Error("--write-baseline is for a folder in your repository, not a deployed address.");

  const failOn = opts["fail-on"] || "high";
  let scan;
  if (/^0x[0-9a-fA-F]{40}$/.test(target)) {
    scan = await callTool("saferico_scan_address", {
      address: target, chain: opts.chain || "ethereum", failOn,
      ...(opts["include-dependencies"] ? { includeDependencies: true } : {}),
      ...(opts["engine-version"] ? { engineVersion: opts["engine-version"] } : {}),
    }, ctx);
  } else {
    const maxFiles = opts["max-files"] ? Number(opts["max-files"]) : undefined;
    if (maxFiles !== undefined && (!Number.isInteger(maxFiles) || maxFiles < 1)) throw new Error("--max-files must be a whole number of at least 1.");
    scan = await callTool("saferico_scan", {
      path: target, failOn,
      ...(maxFiles ? { maxFiles } : {}),
      ...(opts.exclude ? { exclude: opts.exclude } : {}),
      ...(opts.slither ? { slither: opts.slither } : {}),
      ...(opts["no-ignore-file"] ? { useIgnoreFile: false } : {}),
      /* A fresh baseline is written from the whole scan, not from what an old
         baseline left over, so --write-baseline also turns the old one off. */
      ...(opts["no-baseline"] || opts["write-baseline"] ? { useBaseline: false } : {}),
      ...(opts.raw ? { raw: true } : {}),
      ...(opts["engine-version"] ? { engineVersion: opts["engine-version"] } : {}),
    }, ctx);
  }

  if (opts["write-baseline"]) {
    const b = await callTool("saferico_export", { scan_id: scan.scan_id, format: "baseline", overwrite: true }, ctx);
    const n = JSON.parse(b.content).entries.reduce((k, e) => k + e.count, 0);
    out.write(`Baseline written to ${b.written_to}: ${n} open finding(s) recorded as pre-existing. Commit it; later scans fail only on new findings.\n`);
    return 0;
  }

  if (opts.sarif) await callTool("saferico_export", { scan_id: scan.scan_id, format: "sarif", output_path: opts.sarif, overwrite: true }, ctx);
  if (opts.markdown) await callTool("saferico_export", { scan_id: scan.scan_id, format: "markdown", output_path: opts.markdown, overwrite: true }, ctx);
  if (opts.html) await callTool("saferico_export", { scan_id: scan.scan_id, format: "html", output_path: opts.html, overwrite: true }, ctx);
  if (opts["json-out"]) await callTool("saferico_export", { scan_id: scan.scan_id, format: "json", output_path: opts["json-out"], overwrite: true }, ctx);

  if (opts.json) {
    const full = await callTool("saferico_export", { scan_id: scan.scan_id, format: "json" }, ctx);
    out.write(full.content + "\n");
  } else if (!opts.quiet) {
    const c = scan.counts;
    out.write(`SaferICO ${scan.engine.version ?? "?"} · ${scan.files_analysed} file(s) · ${c.critical} critical, ${c.high} high, ${c.medium} medium, ${c.low} low, ${c.info} info`);
    out.write(scan.suppressed_findings ? ` · ${scan.suppressed_findings} suppressed\n` : "\n");
    const page = await callTool("saferico_findings", { scan_id: scan.scan_id, limit: 50 }, ctx);
    for (const r of page.rows) out.write(`  ${ICON[r.severity] || r.severity}  ${r.location}  ${r.title} (${r.detector})\n`);
    if (page.more) out.write(`  … ${page.more} more. Use --markdown or --sarif for all of them\n`);
    for (const w of scan.warnings || []) err.write(`warning: ${w}\n`);
    if (opts.sarif) out.write(`SARIF written to ${opts.sarif}\n`);
    if (opts.markdown) out.write(`Report written to ${opts.markdown}\n`);
    if (opts.html) out.write(`HTML report written to ${opts.html}\n`);
    out.write(`Gate (${failOn}): ${scan.gate.verdict.toUpperCase()}. ${scan.gate.reason}\n`);
    out.write("Automated detectors only; not an audit. Human-reviewed audits: https://saferico.com\n");
  }
  return scan.gate.verdict === "fail" ? 1 : 0;
}
