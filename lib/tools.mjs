/**
 * The tools an agent sees, and what each one actually does.
 *
 * Every scan in here is performed by the SaferICO detector engine through the
 * `saferico` package: the same 201 detectors the CLI runs, on this machine,
 * with nothing uploaded. This server does not re-implement a single detector.
 * What it adds is the shape of an audit loop an agent can actually finish:
 * map the code, scan once, keep the result, read one finding with its code,
 * get an order of work, edit, verify the edit against the baseline, record
 * the false positives, and export the result for CI and for a reviewer.
 */
import { plainDeep } from "./text.mjs";
import { refine } from "./precision.mjs";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import * as engineLib from "saferico";
const { scanPath, scanSource, engineInfo, loadEngine, SEVERITIES } = engineLib;
/* saferico 1.3.0 carries its own precision pass (46 evidence rules that follow
   inheritance across the scanned files) and a diff mode that reads the
   unchanged files for that evidence. 1.2.x has neither, so both are detected
   rather than assumed: the server works on either and says which it ran. */
export const ENGINE_PRECISION = typeof engineLib.refine === "function";
import { put, get, listHistory, rewrite } from "./store.mjs";
import { foundryTest, kindOf } from "./poc.mjs";
import { fixFor, unifiedDiff } from "./fix.mjs";
import { runExploit, forgeVersion } from "./forgerun.mjs";
import { excerpt } from "./snippet.mjs";
import { triage, planText, WEIGHT } from "./triage.mjs";
import { diffScans } from "./verify.mjs";
import { renderBrief, AUDIT_URL, DOCS_URL } from "./brief.mjs";
import { loadCatalog, searchCatalog } from "./catalog.mjs";
import { confidenceOf } from "./confidence.mjs";
import { changedFiles, scanFileList, isRepo, confineFiles } from "./diff.mjs";
import { loadBaseline, buildBaseline, BASELINE_FILE } from "./baseline.mjs";
import { applySuppressions, countOf, effectiveGate, loadIgnoreFile, findingKey, ignoreEntry, IGNORE_FILE } from "./suppress.mjs";
import { outlineFiles, findFunction } from "./outline.mjs";
import { sarifFor, markdownReport, htmlReport, snippetFrom } from "./export.mjs";
import { fetchVerified, materialise, chainId } from "./sourcify.mjs";

const SEVERITY_ENUM = [...SEVERITIES, "none"];
const PREVIEW = 15;
/* A snapshot of the scanned files is what lets saferico_finding show the code
   that was analysed rather than whatever is on disk after an edit. Bounded, so
   a scan of a huge monorepo cannot hold the process's memory hostage. */
const SNAPSHOT_LIMIT = 16 * 1024 * 1024;

/* --------------------------------- engine -------------------------------- */

/* One loaded engine per origin and version, for the life of the process.
   Downloading and verifying the bundle on every call would make an agent's
   second question slower than its first, and a fix loop asks a lot of them. */
const engines = new Map();
async function engineFor(version, ctx = {}) {
  if (ctx.engine) return ctx.engine; // injected (tests, embedding)
  const key = `${ctx.origin || "default"}|${version || "latest"}`;
  if (!engines.has(key)) {
    engines.set(key, loadEngine({
      version: version || "latest",
      ...(ctx.origin ? { origin: ctx.origin } : {}),
      onLog: (m) => process.stderr.write(`[saferico-audit-mcp] ${m}\n`),
    }));
  }
  try {
    return await engines.get(key);
  } catch (e) {
    engines.delete(key);
    throw new Error(
      `Could not load the SaferICO engine ${version && version !== "latest" ? version : "(latest)"}: ${(e && e.message) || e}\n` +
      `The engine is downloaded from ${AUDIT_URL} on first use and verified by SHA-256. If this machine is offline, run the scan somewhere with network access once; the engine is then cached for this process. ` +
      `saferico_outline needs no engine and works offline.`
    );
  }
}

/* ---------------------------- session state ---------------------------- */

/* Dismissals outlive one scan: a false positive marked on scan-1 should still
   be marked on scan-2 of the same code. They are kept per target. */
const sessionDismissals = new Map();
export function resetSession() { sessionDismissals.clear(); }

const targetKey = (entry) => (entry.kind === "source" ? `source:${entry.label}` : `path:${entry.root}`);

/* ------------------------------- results ------------------------------- */

/** The free scan's own limit, stated in every scan result, not only in the docs. */
const LIMIT_NOTE =
  "Automated detectors only: this finds known vulnerability patterns, not business-logic or economic flaws. " +
  `A signed, human-reviewed audit is a separate engagement: ${AUDIT_URL}`;

const loc = (f) => `${f.file}:${f.line}`;

function expandHome(p) {
  return typeof p === "string" && (p === "~" || p.startsWith("~/")) ? path.join(os.homedir(), p.slice(1)) : p;
}

/** Read every analysed file once, right after the scan. */
function snapshot(root, result) {
  const sources = {};
  let bytes = 0;
  let complete = true;
  for (const pf of result.perFile || []) {
    if (pf.skipped || !pf.file) continue;
    try {
      const text = fs.readFileSync(path.join(root, pf.file), "utf8");
      if (bytes + text.length > SNAPSHOT_LIMIT) { complete = false; continue; }
      bytes += text.length;
      sources[pf.file] = text;
    } catch {
      complete = false;
    }
  }
  return { sources, complete };
}

/** What a stored scan says once suppressions are applied. */
function viewOf(entry) {
  const all = entry.result.findings || [];
  const dismissed = [...(entry.dismissed || []), ...(sessionDismissals.get(targetKey(entry)) || [])];
  const { active, suppressed } = applySuppressions(all, {
    sources: entry.sources || {},
    rules: (entry.ignore && entry.ignore.rules) || [],
    dismissed,
    baseline: entry.baseline || null,
  });
  const proofs = entry.proofs || {};
  for (const f of [...active, ...suppressed]) if (proofs[f.ref]) f.proof = proofs[f.ref];
  const counts = countOf(active);
  const eff = effectiveGate(entry.result, counts);
  return { all, active, suppressed, counts, gate: eff.gate, gateCounts: eff.counts };
}

function slitherSummary(sl) {
  if (!sl) return null;
  if (!sl.ran) return { ran: false, error: sl.error || null, hint: sl.hint || null };
  return {
    ran: true,
    version: sl.version,
    confirmed_by_both: sl.confirmed,
    found_by_slither_only: sl.slitherOnly,
    slither_counts: sl.counts,
    slither_only: (sl.findings || [])
      .filter((f) => !(f.confirmedBy && f.confirmedBy.length))
      .slice(0, 10)
      .map((f) => ({ severity: f.sev, check: f.check, title: f.title, location: loc(f) })),
  };
}


/**
 * Swap in the refined findings and make the counts, the gate and the score
 * agree with them. Nothing is dropped quietly: the removed findings travel
 * with the result and the report says how many there were.
 */
function applyPrecision(result, precision) {
  const before = (result.findings || []).length;
  /* The engine's own pass, when it ran, comes first in the record: its drops
     never reached this server, so they are counted from what it reported. */
  const prior = result.precision && Array.isArray(result.precision.dropped) ? result.precision : null;
  const tag = (list, by) => (list || []).map((x) => ({ ...x, by }));
  const engineDropped = prior ? tag(prior.dropped, "engine") : [];
  const engineDowngraded = prior ? tag(prior.downgraded, "engine") : [];
  result.findings = precision.kept;
  result.precision = {
    dropped: [...engineDropped, ...tag(precision.dropped, "server")],
    downgraded: [...engineDowngraded, ...tag(precision.downgraded, "server")],
    engine_pass: Boolean(prior),
    before: before + engineDropped.length,
    after: precision.kept.length,
  };
  const counts = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of precision.kept) counts[f.sev] = (counts[f.sev] || 0) + 1;
  result.counts = counts;
  result.gate = effectiveGate({ failOn: result.failOn || "high", counts, slither: result.slither }, counts).gate;
  /* The score stays the engine's own number, computed over every finding it
     produced. It is not recomputed here: inventing a formula for it would make
     the score a number this repo made up rather than one the engine stands
     behind. `precision.before` says what it was computed over. */
}

function summarise(entry) {
  const r = entry.result;
  const v = viewOf(entry);
  const preview = v.active.slice(0, PREVIEW).map((f) => ({
    ref: f.ref,
    severity: f.sev,
    detector: f.id,
    title: f.title,
    location: loc(f),
    ...(f.fn ? { function: f.fn } : {}),
    ...(Array.isArray(f.confirmedBy) && f.confirmedBy.length ? { confirmed_by: f.confirmedBy } : {}),
  }));
  const out = {
    scan_id: entry.id,
    ...(entry.history_id ? { history_id: entry.history_id } : {}),
    kind: entry.kind,
    target: entry.kind === "source" ? entry.label : entry.target || entry.label,
    files_analysed: r.files ?? 0,
    files_skipped: r.skipped ?? 0,
    counts: v.counts,
    total_findings: v.active.length,
    suppressed_findings: v.suppressed.length,
    gate: v.gate,
    score: r.score,
    engine: {
      version: r.engine?.version ?? null,
      detectors: r.engine?.detectors ?? null,
      vulnerability_classes: r.engine?.vulnClasses ?? null,
    },
    findings: preview,
    more_findings: Math.max(0, v.active.length - preview.length),
    next: v.active.length
      ? "saferico_triage gives an ordered fix plan; saferico_finding opens one finding with its code; saferico_outline maps the attack surface."
      : "Nothing active to fix. Read `limits` before reporting this as clean.",
    limits: LIMIT_NOTE,
    human_audit: AUDIT_URL,
  };
  if (r.precision && (r.precision.dropped.length || r.precision.downgraded.length)) {
    out.precision = {
      findings_before: r.precision.before,
      findings_after: r.precision.after,
      dropped: r.precision.dropped.length,
      downgraded_to_info: r.precision.downgraded.length,
      note: "The precision pass removed findings whose mitigating evidence is in the scanned source. Nothing is hidden: saferico_export lists them, and raw: true turns the pass off.",
      dropped_detail: r.precision.dropped.slice(0, 10),
    };
  }
  if (v.suppressed.length) {
    out.suppressed = v.suppressed.slice(0, 10).map((f) => ({ ref: f.ref, severity: f.sev, detector: f.id, location: loc(f), by: f.suppressed.by, reason: f.suppressed.reason }));
  }
  if (r.slither) out.slither = slitherSummary(r.slither);
  if (entry.onchain) out.onchain = entry.onchain;
  if (entry.warnings && entry.warnings.length) out.warnings = [...entry.warnings];
  return out;
}

/**
 * Attach the catalogue's explanation to every finding, and grade its confidence.
 *
 * A finding that says "SAFE-0249 at line 29" sends the reader to look up what
 * SAFE-0249 means. The catalogue already knows: what the class is, why it
 * matters, a code example of the fix, a proof-of-concept sketch and the SWC/CWE
 * ids. Attaching it here means one tool result is enough to act on.
 *
 * If the catalogue cannot be fetched the scan still stands: findings keep the
 * engine's own text and `catalogue` says it was unavailable. A scan must never
 * fail because the explanatory layer is offline.
 */
async function enrich(findings, version) {
  let catalog = null;
  let catalogError = null;
  try {
    catalog = await loadCatalog({ version });
  } catch (e) {
    catalogError = (e && e.message) || String(e);
  }
  const enriched = (findings || []).map((f) => {
    const c = catalog && catalog.byId.get(f.id);
    return {
      ...f,
      category: (c && c.category) || f.category || null,
      explanation: (c && c.explanation) || f.description || "",
      fix_code: (c && c.fix) || null,
      poc: (c && c.poc) || null,
      references: (c && c.references) || null,
      confidence: confidenceOf(f),
    };
  });
  return { findings: enriched, catalogVersion: catalog ? catalog.version : null, catalogError };
}

async function store(entry) {
  const withRefs = (entry.result.findings || []).map((f, i) => ({ ...f, ref: `F${i + 1}` }));
  const enriched = await enrich(withRefs, entry.result.engine && entry.result.engine.version);
  const full = {
    ...entry,
    result: { ...entry.result, findings: enriched.findings },
    catalog: enriched.catalogVersion,
    catalogError: enriched.catalogError,
  };
  const id = put(full);
  return get(id);
}

/** Resolve a finding by its ref (F3) or by detector id, with a useful refusal. */
/** The contract and function a finding sits in, and a builder for its exploit test. */
function pocFor(entry, finding) {
  const src = sourceFor(entry, finding);
  if (src.source == null) throw new Error(`The source of ${finding.file} is not available, so no test can be written for it.`);
  const o = outlineFiles({ [finding.file]: src.source });
  const real = o.contracts.filter((c) => c.kind !== "interface" && c.kind !== "library");
  let contract = null;
  let fn = null;
  for (const c of real) for (const f of c.functions) {
    const byName = finding.fn && f.name === finding.fn;
    const byLine = finding.line >= f.line && finding.line <= f.endLine;
    if (byName || (!finding.fn && byLine)) { contract = c; fn = f; }
  }
  if (!contract) contract = real.find((c) => c.kind === "contract") || real[0] || null;
  if (!contract) throw new Error(`${finding.file} holds no deployable contract, so there is nothing to deploy in a test.`);
  if (/abstract/.test(contract.kind)) throw new Error(`${contract.name} is abstract. Write the test against the contract that inherits it.`);
  const pragma = (/^\s*pragma\s+solidity\s+[^;]+;/m.exec(src.source) || ["pragma solidity ^0.8.20;"])[0].trim();
  return { contract, fn, source: src.source, build: (importPath) => foundryTest({ finding, contract, fn, importPath, pragma, source: src.source }) };
}

/** Run a finding's exploit test with Foundry and record the verdict on the scan. */
/** The finding's file and what it imports, so one broken file elsewhere does not stop the test. */
function closureFor(entry, finding, p, replace = null) {
  const all = entry.kind === "source" ? { [finding.file]: entry.source } : { ...(entry.sources || {}) };
  if (all[finding.file] == null) all[finding.file] = p.source;
  if (replace) all[finding.file] = replace;
  const sources = {};
  const queue = [finding.file];
  while (queue.length) {
    const f = queue.shift();
    if (sources[f] != null || all[f] == null) continue;
    sources[f] = all[f];
    const re = /\bimport\s+(?:[^"';]*\bfrom\s+)?["']([^"']+)["']/g;
    let m;
    while ((m = re.exec(all[f]))) {
      const spec = m[1];
      const rel = spec.startsWith(".") ? path.posix.normalize(path.posix.join(path.posix.dirname(f), spec)) : spec;
      if (all[rel] != null) queue.push(rel);
      else { const hit = Object.keys(all).find((k) => k.endsWith("/" + spec) || k === spec); if (hit) queue.push(hit); }
    }
  }
  return sources;
}

/** Run a finding's exploit test with Foundry and record the verdict on the scan. */
function proveOne(entry, finding, p) {
  const r = runExploit({ sources: closureFor(entry, finding, p), file: finding.file, build: p.build, project: projectFor(entry) });
  const rec = { verdict: r.verdict, test_name: r.testName || null, kind: kindOf(finding), detail: r.detail || null, at: new Date().toISOString(), forge: forgeVersion() };
  entry.proofs = { ...(entry.proofs || {}), [finding.ref]: rec };
  return { ...rec, ...(r.verdict === "proven" ? {} : { output: r.output || null }) };
}

/** The Foundry project a scanned folder sits in, if any: its root holds foundry.toml. */
function projectFor(entry) {
  if (!entry.root || (entry.kind !== "path" && entry.kind !== "diff")) return null;
  let dir = path.resolve(entry.root);
  try { if (fs.statSync(dir).isFile()) dir = path.dirname(dir); } catch { return null; }
  for (let i = 0; i < 8; i++) {
    if (fs.existsSync(path.join(dir, "foundry.toml"))) return { root: dir, scanRoot: path.resolve(entry.root) };
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return null;
}

function resolveFinding(entry, wanted) {
  const findings = entry.result.findings || [];
  const raw = String(wanted || "").trim();
  const byRef = findings.find((f) => f.ref.toLowerCase() === raw.toLowerCase());
  if (byRef) return { finding: byRef, others: [] };
  const byId = findings.filter((f) => String(f.id).toLowerCase() === raw.toLowerCase());
  if (byId.length) return { finding: byId[0], others: byId.slice(1) };
  throw new Error(
    `No finding "${raw}" in ${entry.id}. That scan has ${findings.length} finding(s)` +
    (findings.length ? `: ${findings.slice(0, 10).map((f) => f.ref).join(", ")}${findings.length > 10 ? " …" : ""}.` : ".")
  );
}

/** The code a finding was produced from: the snapshot, never the live file. */
function sourceFor(entry, finding) {
  if (entry.kind === "source") return { source: entry.source, stale: false };
  const snap = entry.sources && entry.sources[finding.file];
  let now = null;
  try { now = fs.readFileSync(path.join(entry.root, finding.file), "utf8"); } catch { /* deleted or moved */ }
  if (snap == null) {
    if (now == null) return { source: null, error: `Could not re-read ${path.join(entry.root, finding.file)}.` };
    return { source: now, stale: false, note: "Read from disk: this file was not in the scan snapshot." };
  }
  return { source: snap, stale: now !== null && now !== snap };
}

/** Run a path scan and store it. Shared by scan, scan_address and verify_fix. */
async function runPathScan(abs, opts, ctx, extra = {}) {
  const engine = await engineFor(opts.engineVersion, ctx);
  const maxFiles = Number.isInteger(opts.maxFiles) ? opts.maxFiles : 400;
  const result = plainDeep(await scanPath(abs, {
    failOn: opts.failOn || "high",
    ...(opts.raw ? { raw: true } : {}),
    maxFiles,
    exclude: opts.exclude || [],
    slither: opts.slither || "off",
    ...(ctx.origin ? { origin: ctx.origin } : {}),
    engine,
  }));
  if (!result.files) {
    throw new Error(
      `No Solidity files were read under ${opts.displayPath || abs}` +
      (result.skipped ? ` (${result.skipped} file(s) skipped: no contract body).` : ".") +
      " Point the tool at the directory that actually holds the contracts."
    );
  }
  const root = abs.endsWith(".sol") ? path.dirname(abs) : abs;
  const snap = snapshot(root, result);
  const precision = opts.raw ? { kept: result.findings || [], dropped: [], downgraded: [] } : refine(result.findings || [], snap.sources);
  applyPrecision(result, precision);
  const ignore = opts.useIgnoreFile === false ? { path: null, rules: [], warnings: [] } : loadIgnoreFile(root);
  const baseline = opts.useBaseline === false ? null : loadBaseline(root);
  const warnings = [...ignore.warnings, ...((baseline && baseline.warnings) || [])];
  if (baseline && baseline.path && baseline.entries.length) {
    warnings.push(`Applied the baseline ${baseline.path}${baseline.created ? ` (written ${baseline.created})` : ""}: findings already in it are reported as pre-existing and do not fail the gate.`);
  }
  /* A scan that stopped at the file cap must not look like a full scan. */
  if (!abs.endsWith(".sol") && (result.files || 0) + (result.skipped || 0) >= maxFiles) {
    warnings.push(`The scan stopped at maxFiles=${maxFiles}. Files beyond the cap were not read: raise maxFiles or narrow the path before calling this clean.`);
  }
  if (!snap.complete) warnings.push("Some scanned files were too large to keep a snapshot of; saferico_finding reads those from disk.");
  if (ignore.path && ignore.rules.length) warnings.push(`Applied ${ignore.rules.length} rule(s) from ${ignore.path}.`);
  if (result.slither && !result.slither.ran) warnings.push(`Slither did not run: ${result.slither.error}${result.slither.hint ? `. ${result.slither.hint}` : ""}`);

  return await store({
    kind: "path",
    target: abs,
    root,
    result,
    sources: snap.sources,
    ignore,
    baseline: baseline && baseline.entries.length ? baseline : null,
    warnings,
    options: {
      failOn: opts.failOn || "high", maxFiles, exclude: opts.exclude || [], slither: opts.slither || "off",
      engineVersion: result.engine?.version || opts.engineVersion || null, useIgnoreFile: opts.useIgnoreFile !== false,
      useBaseline: opts.useBaseline !== false, raw: Boolean(opts.raw),
    },
    ...extra,
  });
}

async function runSourceScan(source, opts, ctx) {
  const engine = await engineFor(opts.engineVersion, ctx);
  const label = opts.label || "source.sol";
  const result = plainDeep(await scanSource(source, { failOn: opts.failOn || "high", label, ...(opts.raw ? { raw: true } : {}), ...(ctx.origin ? { origin: ctx.origin } : {}), engine }));
  const precision = opts.raw ? { kept: result.findings || [], dropped: [], downgraded: [] } : refine(result.findings || [], { [label]: source });
  applyPrecision(result, precision);
  if (result.skipped) throw new Error(`That source could not be analysed: ${result.skipped}`);
  return await store({
    kind: "source",
    source,
    label,
    result,
    sources: { [label]: source },
    ignore: { path: null, rules: [], warnings: [] },
    warnings: [],
    options: { failOn: opts.failOn || "high", engineVersion: result.engine?.version || opts.engineVersion || null, raw: Boolean(opts.raw) },
  });
}

/**
 * Scan an explicit list of files under `root` and store it as a diff scan.
 *
 * This goes through the same steps a path scan does (the engine's text in our
 * voice, the snapshot, the precision pass, the ignore file and the baseline),
 * so a changed file gets the same answer from saferico_scan_diff as it does
 * from saferico_scan. It did not before: the diff path skipped all of them,
 * so an inline `saferico-disable` comment, a committed ignore entry and the
 * precision pass were ignored on exactly the pull requests CI gates.
 */
async function runDiffScan(root, files, opts, ctx, scope) {
  const loaded = await engineFor(opts.engineVersion, ctx);
  /* With saferico 1.3.0 the diff goes through the engine's own scan, which
     reports only the changed files but reads the whole tree for inheritance:
     a modifier declared in an unchanged parent is still evidence. */
  const result = plainDeep(ENGINE_PRECISION
    ? await scanPath(root, {
      failOn: opts.failOn || "high",
      onlyFiles: files.map((f) => path.join(root, f)),
      /* The cap is on files READ for context. A changed file beyond the
         default 400 would otherwise be dropped from the scan without a word. */
      maxFiles: 5000,
      ...(opts.raw ? { raw: true } : {}),
      ...(ctx.origin ? { origin: ctx.origin } : {}),
      engine: loaded,
    })
    : await scanFileList(root, files, {
      engine: loaded.engine,
      engineInfo: {
        version: loaded.version, createdAt: loaded.createdAt,
        detectors: loaded.detectors, vulnClasses: loaded.vulnClasses, sha256: loaded.sha256,
      },
      failOn: opts.failOn || "high",
    }));
  if (!result.files) {
    const why = (result.perFile || []).filter((f) => f.skipped).slice(0, 3).map((f) => `${f.file}: ${f.skipped}`).join("; ");
    throw new Error(
      `None of the ${files.length} changed .sol file(s) could be analysed${why ? ` (${why})` : ""}. ` +
      "Refusing to report a clean diff for a change that was never read."
    );
  }
  const snap = snapshot(root, result);
  const precision = opts.raw ? { kept: result.findings || [], dropped: [], downgraded: [] } : refine(result.findings || [], snap.sources);
  applyPrecision(result, precision);
  const ignore = opts.useIgnoreFile === false ? { path: null, rules: [], warnings: [] } : loadIgnoreFile(root);
  const baseline = opts.useBaseline === false ? null : loadBaseline(root);
  const warnings = [...ignore.warnings, ...((baseline && baseline.warnings) || [])];
  const read = new Set((result.perFile || []).map((f) => f.file));
  const unread = files.filter((f) => !read.has(f));
  if (unread.length) warnings.push(`${unread.length} changed file(s) were not read (a vendored or build folder, or past the file cap): ${unread.slice(0, 5).join(", ")}.`);
  if (ignore.path && ignore.rules.length) warnings.push(`Applied ${ignore.rules.length} rule(s) from ${ignore.path}.`);
  if (baseline && baseline.path && baseline.entries.length) {
    warnings.push(`Applied the baseline ${baseline.path}${baseline.created ? ` (written ${baseline.created})` : ""}.`);
  }
  if (!snap.complete) warnings.push("Some scanned files were too large to keep a snapshot of; saferico_finding reads those from disk.");
  return await store({
    kind: "diff",
    target: root,
    root,
    label: root,
    result,
    sources: snap.sources,
    ignore,
    baseline: baseline && baseline.entries.length ? baseline : null,
    warnings,
    scope,
    options: {
      failOn: opts.failOn || "high",
      engineVersion: result.engine?.version || opts.engineVersion || null,
      useIgnoreFile: opts.useIgnoreFile !== false, useBaseline: opts.useBaseline !== false, raw: Boolean(opts.raw),
    },
  });
}

const OUTLINE_SKIP = new Set(["node_modules", "lib", "out", "cache", "artifacts", "build", "dist", "typechain", "typechain-types", "coverage", "forge-cache"]);

/** Collect Solidity for the outline from a path, a string or a stored scan. */
function filesForOutline(a) {
  if (a.scan_id) {
    const entry = get(a.scan_id);
    return { files: entry.sources || {}, target: entry.kind === "path" ? entry.target : entry.label };
  }
  if (a.source) return { files: { [a.label || "source.sol"]: a.source }, target: a.label || "source.sol" };
  const abs = path.resolve(expandHome(a.path));
  if (!fs.existsSync(abs)) throw new Error(`No such path: ${a.path}`);
  const files = {};
  const walk = (dir, root, depth) => {
    if (depth > 12 || Object.keys(files).length >= 400) return;
    let entries;
    try { entries = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const e of entries) {
      const full = path.join(dir, e.name);
      if (e.isDirectory()) {
        if (e.name.startsWith(".") || OUTLINE_SKIP.has(e.name)) continue;
        walk(full, root, depth + 1);
      } else if (e.isFile() && e.name.endsWith(".sol")) {
        files[path.relative(root, full).split(path.sep).join("/")] = fs.readFileSync(full, "utf8");
      }
    }
  };
  if (fs.statSync(abs).isFile()) files[path.basename(abs)] = fs.readFileSync(abs, "utf8");
  else walk(abs, abs, 0);
  if (!Object.keys(files).length) throw new Error(`No Solidity files under ${a.path}.`);
  return { files, target: abs };
}

/* -------------------------------- tools -------------------------------- */

const RO = { readOnlyHint: true, destructiveHint: false, idempotentHint: true };

export const TOOLS = [
  {
    name: "saferico_scan",
    title: "Scan Solidity in a directory",
    description:
      "Audit every .sol file under a local path with the SaferICO 201-detector engine, run on this machine with nothing uploaded. " +
      "Returns severity counts, the pass/fail gate, a code score and the worst findings, and keeps the full result under a scan_id " +
      "that the other saferico tools refer to. Honours inline `saferico-disable` comments and a .saferico-ignore.json file. " +
      "Set slither to \"on\" to cross-check with Slither as a second engine when it is installed. Use this first.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory or single .sol file to audit. Relative paths resolve against the server's working directory; ~ is your home directory." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass the gate. Default: high." },
        maxFiles: { type: "integer", minimum: 1, description: "Stop after this many files. Default: 400." },
        exclude: { type: "array", items: { type: "string" }, description: "Paths to skip: substrings or globs such as \"test/**\" or \"script/**\"." },
        slither: { type: "string", enum: ["off", "on", "require"], description: "Run Slither as a second engine: on (if installed), require (fail without it), off. Default: off." },
        useIgnoreFile: { type: "boolean", description: "Apply .saferico-ignore.json if one is found. Default: true." },
        useBaseline: { type: "boolean", description: "Apply .saferico-baseline.json if one is found, so only findings added since it was written fail the gate. Default: true." },
        raw: { type: "boolean", description: "Skip the precision pass: report every finding the engine produced, including the ones the pass would drop. Default: false." },
        engineVersion: { type: "string", description: "Pin an engine version for a reproducible scan. Default: latest." },
      },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_scan_source",
    title: "Scan a Solidity string",
    description:
      "Audit a string of Solidity with the same engine, for a contract an agent is writing or reviewing rather than one already on disk. " +
      "Returns the same summary as saferico_scan and keeps the source with the scan_id so saferico_finding can show the exact code.",
    inputSchema: {
      type: "object",
      properties: {
        source: { type: "string", description: "The Solidity source to audit." },
        label: { type: "string", description: "Name for this source in the report. Default: source.sol." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass the gate. Default: high." },
        engineVersion: { type: "string", description: "Pin an engine version. Default: latest." },
      },
      required: ["source"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_scan_address",
    title: "Scan a deployed contract",
    description:
      "Fetch the verified source of a deployed contract from Sourcify (no API key, no account) and scan it like a local directory. " +
      "Give a chain name (ethereum, base, bsc, arbitrum, polygon, optimism, avalanche, …) or a chain id, and the address. " +
      "Only the chain and the address are sent to Sourcify. For a proxy, scan the implementation address.",
    inputSchema: {
      type: "object",
      properties: {
        address: { type: "string", description: "Contract address, 0x followed by 40 hex characters." },
        chain: { type: "string", description: "Chain name or numeric chain id. Default: ethereum (1)." },
        includeDependencies: { type: "boolean", description: "Also scan vendored libraries such as OpenZeppelin. Default: false." },
        followProxy: { type: "boolean", description: "When the address is a proxy that Sourcify can resolve, scan its implementation instead of the proxy shell. Default: true." },
        allSources: { type: "boolean", description: "Scan every file the verification carried. By default only the deployed contract's own file and what it imports are scanned, since a verification often includes the whole repository, tests included. Default: false." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass the gate. Default: high." },
        engineVersion: { type: "string", description: "Pin an engine version. Default: latest." },
      },
      required: ["address"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_outline",
    title: "Map contracts and attack surface",
    description:
      "Map Solidity code without compiling it: contracts, inheritance, every function with visibility, mutability and modifiers, " +
      "who calls what, and the entry points anyone can reach, with the unguarded privileged ones listed first. " +
      "Give `function` to get that function's full source, its callers and callees. Works offline and on code that does not compile. " +
      "Accepts a path, a source string, or a scan_id.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory or .sol file." },
        source: { type: "string", description: "A Solidity string instead of a path." },
        label: { type: "string", description: "Name for a source string. Default: source.sol." },
        scan_id: { type: "string", description: "Outline the exact files a stored scan read." },
        contract: { type: "string", description: "Only this contract." },
        function: { type: "string", description: "Return this function's source, callers and callees." },
      },
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
  {
    name: "saferico_triage",
    title: "Ordered fix plan",
    description:
      "Turn a stored scan into an order of work: active findings grouped by root cause, ranked by how much risk one fix removes. " +
      "Use this instead of working down the raw findings list. A detector that fired in six functions is one fix, not six.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from saferico_scan, saferico_scan_source or saferico_scan_address." },
        top: { type: "integer", minimum: 1, description: "How many steps to include in the plan. Default: 8." },
        minSeverity: { type: "string", enum: [...SEVERITIES], description: "Leave out findings below this severity. Default: include all." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
  {
    name: "saferico_finding",
    title: "One finding, with its code",
    description:
      "Open a single finding from a stored scan: severity, detector, the reason it fired, the detector's own guidance, the enclosing function's " +
      "access and modifiers, and the code around it with line numbers, from the snapshot taken at scan time, so it still matches after an edit. " +
      "Accepts the finding ref (F3) or a detector id (SAFE-0001).",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool." },
        finding: { type: "string", description: "Finding ref such as F3, or a detector id such as SAFE-0001." },
        context: { type: "integer", minimum: 0, description: "Lines of code to show either side of the finding. Default: 5, at most 40." },
      },
      required: ["scan_id", "finding"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
  {
    name: "saferico_findings",
    title: "Page through findings",
    description:
      "List findings from a stored scan with filters, for scans too large to read in one result. Each row carries the finding ref that saferico_finding accepts.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool." },
        severity: { type: "string", enum: [...SEVERITIES], description: "Only this severity." },
        detector: { type: "string", description: "Only this detector id." },
        file: { type: "string", description: "Only findings whose path contains this substring." },
        include_suppressed: { type: "boolean", description: "Also list suppressed findings, marked as such. Default: false." },
        limit: { type: "integer", minimum: 1, description: "Rows per call. Default: 25." },
        offset: { type: "integer", minimum: 0, description: "Rows to skip. Default: 0." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
  {
    name: "saferico_dismiss",
    title: "Mark findings as not a bug",
    description:
      "Record that one or more findings were reviewed and are false positives, with a reason. They leave the gate and the fix plan for the rest " +
      "of the session (later scans of the same target included) and stay listed as suppressed in every report. Returns the .saferico-ignore.json " +
      "entries to commit so the decision survives. Only dismiss after reading the code: this is the one tool here that can hide a real bug.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool." },
        findings: { type: "array", items: { type: "string" }, description: "Finding refs such as F3, or detector ids (every site of that detector)." },
        reason: { type: "string", description: "Why these are not bugs. Required, and shown to every reader of the report." },
      },
      required: ["scan_id", "findings", "reason"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_verify_fix",
    title: "Verify an edit against a baseline",
    description:
      "Re-scan after an edit, with the baseline's own engine version and options, and diff it against the baseline: what the edit fixed, what is still there, " +
      "what it introduced, and what was merely suppressed rather than fixed. Use it before telling anyone a finding is fixed. It is the only tool here that can say a fix made things worse.",
    inputSchema: {
      type: "object",
      properties: {
        baseline_scan_id: { type: "string", description: "The scan taken before the edit." },
        path: { type: "string", description: "Directory or .sol file to re-scan. Defaults to the baseline's own target for a path scan." },
        source: { type: "string", description: "Edited Solidity source. Required when the baseline was a source string." },
        label: { type: "string", description: "Name for a source re-scan. Defaults to the baseline label." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Gate for the new scan. Default: the baseline's gate." },
      },
      required: ["baseline_scan_id"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_export",
    title: "Export SARIF, Markdown, HTML or JSON",
    description:
      "Export a stored scan as SARIF 2.1.0 (GitHub code scanning, GitLab, IDEs; suppressed findings carry their justification), " +
      "a full Markdown findings report with code and guidance, the same report as one self-contained HTML page, JSON, or a baseline file that lets a legacy codebase gate only on new findings. Returns the content, and writes it to output_path when one is given.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool." },
        format: { type: "string", enum: ["sarif", "markdown", "html", "json", "baseline"], description: "Output format. Default: sarif. `html` is one self-contained page to send a client, with no script and no outside request. `baseline` writes the findings that are open now as .saferico-baseline.json, so later scans gate only on new ones." },
        output_path: { type: "string", description: "Write the export here (.sarif/.json for sarif, .md for markdown, .html for html, .json for json and baseline). For baseline it defaults to .saferico-baseline.json in the scanned folder. An existing file is not overwritten unless overwrite is true." },
        overwrite: { type: "boolean", description: "Replace output_path if it exists. Default: false." },
        project: { type: "string", description: "Project name for the Markdown title." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_audit_brief",
    title: "Brief for a human audit",
    description:
      "Render a markdown brief for a stored scan: scope, findings by class, what the team suppressed and why, and an explicit list of what an automated scan cannot judge. " +
      "This is the handoff document for a human-reviewed audit at saferico.com, not a substitute for one.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool." },
        project: { type: "string", description: "Project name for the brief's title." },
        notes: { type: "string", description: "Anything the team wants the reviewer to know, in markdown." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
  {
    name: "saferico_engine_info",
    title: "Engine versions",
    description: "List the published SaferICO detector-engine versions and which one is current. Pin one with engineVersion to make a scan reproducible.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_detectors",
    title: "Browse the vulnerability catalogue",
    description:
      "Search the catalogue the engine reports against: 203 vulnerability classes with severity, category, SWC and CWE ids, a plain explanation, a fix written as code and a proof-of-concept sketch. " +
      "Use it to learn what a detector means, or to see what the engine can and cannot see before trusting a scan. 201 checks run over these 203 classes.",
    inputSchema: {
      type: "object",
      properties: {
        query: { type: "string", description: "Text matched against id, title, category, explanation, SWC and CWE." },
        category: { type: "string", description: "Exact category, for example Access Control or Reentrancy." },
        severity: { type: "string", enum: [...SEVERITIES], description: "Only classes at this severity." },
        limit: { type: "integer", minimum: 1, description: "Rows to return. Default 25." },
      },
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_detector",
    title: "One vulnerability class in full",
    description:
      "The full card for one class: what it is, why it matters, the fix as code, a proof-of-concept sketch, SWC and CWE, and how often it fired in a scan when scan_id is given.",
    inputSchema: {
      type: "object",
      properties: {
        detector_id: { type: "string", description: "Catalogue id such as SAFE-0001." },
        scan_id: { type: "string", description: "Optional scan to count this class in." },
      },
      required: ["detector_id"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_scan_diff",
    title: "Scan only what changed",
    description:
      "Audit just the .sol files that changed: the working tree against HEAD by default, the index with staged, or everything since a ref with base (the pull-request question). " +
      "Returns the same shape as saferico_scan plus the scope it diffed, so a pass on a diff is never mistaken for a clean repository. Needs a git working tree.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Repository root. Default: the server's working directory." },
        base: { type: "string", description: "Diff against this ref, for example origin/main. Omit for the working tree against HEAD." },
        staged: { type: "boolean", description: "Only what is staged in the index. Cannot be combined with base." },
        files: { type: "array", items: { type: "string" }, description: "Explicit .sol paths relative to path, when git is not the source of truth. Paths outside path are refused." },
        useIgnoreFile: { type: "boolean", description: "Apply .saferico-ignore.json if one is found. Default: true." },
        useBaseline: { type: "boolean", description: "Apply .saferico-baseline.json if one is found. Default: true." },
        raw: { type: "boolean", description: "Skip the precision pass. Default: false." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass. Default: high." },
        maxFiles: { type: "integer", minimum: 1, description: "Stop after this many changed files. Default 200." },
        engineVersion: { type: "string", description: "Pin an engine version. Default: latest." },
      },
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: true },
  },
  {
    name: "saferico_poc",
    title: "Foundry exploit test for a finding",
    description:
      "Write a Foundry test that tries to exploit one finding: the contract deployed in setUp, an attacker address, the call the finding says should not succeed, " +
      "and an assertion that it did. Access control, reentrancy, tx.origin and selfdestruct get their own attack shape; where the effect is obvious (an outsider minting to themselves, " +
      "taking ownership) the assertion is real, elsewhere it is marked TODO. A passing test proves the finding; a failing one means it is not reachable that way. " +
      "Returns the test source, and writes it to output_path (a .t.sol file) when one is given.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool." },
        finding: { type: "string", description: "Finding ref such as F3, or a detector id." },
        output_path: { type: "string", description: "Write the test here, e.g. test/F3.t.sol. Must end in .t.sol. Not overwritten unless overwrite is true." },
        overwrite: { type: "boolean", description: "Replace output_path if it exists. Default: false." },
        import_path: { type: "string", description: "How the test imports the contract. Default: the relative path from output_path to the scanned file, or ../<file>." },
        run: { type: "boolean", description: "Also compile and run the test with Foundry in a throwaway project, and record the verdict (proven, not_reproduced, compile_error) on the scan. Needs forge on PATH. Default: false." },
      },
      required: ["scan_id", "finding"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_fix",
    title: "Fix a finding and prove the fix",
    description:
      "Write a patch for one finding and check it with Foundry: the exploit test must work on the original code and fail on the patched code, and a second test checks that the legitimate use of the function still works. " +
      "Mechanical fixes exist for missing access control, selfdestruct and delegatecall (restricted to the owner), tx.origin (msg.sender instead), unchecked calls (required to succeed), reentrancy (a lock), pre-0.8 overflow (a balance check) and division before multiplication. " +
      "For weak randomness, oracles, unbounded loops and signature replay it returns guidance instead, because the fix is a design decision. Returns a unified diff; writes the file only with write: true, and only when the fix verified.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool, or a history id." },
        finding: { type: "string", description: "Finding ref such as F3, or a detector id." },
        verify: { type: "boolean", description: "Run the attack and the legitimate-use test with Foundry. Default: true." },
        write: { type: "boolean", description: "Apply the patch to the file on disk, when it verified and the file has not changed since the scan. Default: false." },
      },
      required: ["scan_id", "finding"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: false, destructiveHint: false, idempotentHint: false, openWorldHint: false },
  },
  {
    name: "saferico_prove",
    title: "Prove findings with Foundry",
    description:
      "For each finding, build an exploit test (as saferico_poc does), run it with Foundry, and say which findings are proven exploitable: the attack ran and its effect happened. " +
      "Twelve attack classes are built automatically, among them reentrancy, tx.origin, unchecked calls, delegatecall, weak randomness, selfdestruct, unbounded loops, spot-price oracles, signature replay, division before multiplication, pre-0.8 overflow and missing access control. " +
      "A finding whose attack does not work is reported as not_reproduced, which is the strongest sign of a false positive this server can give. Verdicts are recorded on the scan and shown in every export. Needs forge on PATH; nothing leaves the machine.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from a scan tool, or a history id." },
        findings: { type: "array", items: { type: "string" }, description: "Only these refs or detector ids. Default: every active finding at min_severity or above." },
        min_severity: { type: "string", enum: ["critical", "high", "medium", "low", "info"], description: "Default: low." },
        max: { type: "integer", minimum: 1, description: "Run at most this many tests. Default 10." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_history",
    title: "Scans from earlier sessions",
    description:
      "List the scans saved on this machine from earlier sessions, newest first, with their history ids. Any tool that takes a scan_id accepts a history id, " +
      "so saferico_verify_fix can compare today's code against last week's scan after the server restarted. Nothing leaves the machine; SAFERICO_HISTORY=off turns saving off.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Only scans of this folder or file." },
        limit: { type: "integer", minimum: 1, description: "How many to list. Default 20." },
      },
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
  {
    name: "saferico_sarif",
    title: "SARIF 2.1.0 for code scanning",
    description:
      "The SARIF 2.1.0 document for a stored scan, as an object: one rule per detector with its security-severity and SWC/CWE tags, one result per finding, and a fingerprint per finding so code scanning tracks it across edits. " +
      "In CI, saferico_export or `saferico-audit-mcp scan --sarif report.sarif` writes the same document to a file.",
    inputSchema: {
      type: "object",
      properties: { scan_id: { type: "string", description: "Id from any saferico scan tool." } },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { ...RO, openWorldHint: false },
  },
];

/* ------------------------------ validation ----------------------------- */

/**
 * Enforce the schema each tool publishes.
 *
 * A declared constraint that is not checked is worse than none: an agent that
 * passes `failOn: "catastrophic"` would otherwise get a gate that cannot be
 * applied and a verdict that looks like a pass. Small on purpose; these
 * schemas use string, integer, boolean, string arrays, enum, minimum,
 * required and additionalProperties only.
 */
export function validateArgs(tool, args) {
  const schema = tool.inputSchema || {};
  const props = schema.properties || {};
  const a = args === undefined || args === null ? {} : args;

  if (typeof a !== "object" || Array.isArray(a)) throw new Error(`${tool.name}: arguments must be an object.`);

  if (schema.additionalProperties === false) {
    const unknown = Object.keys(a).filter((k) => !Object.prototype.hasOwnProperty.call(props, k));
    if (unknown.length) {
      throw new Error(
        `${tool.name}: unknown argument${unknown.length > 1 ? "s" : ""} ${unknown.map((u) => `"${u.slice(0, 40)}"`).join(", ")}. ` +
        `Accepted: ${Object.keys(props).join(", ") || "(none)"}.`
      );
    }
  }

  for (const key of schema.required || []) {
    const v = a[key];
    if (v === undefined || v === null || (typeof v === "string" && !v.trim()) || (Array.isArray(v) && !v.length)) {
      throw new Error(`${tool.name}: "${key}" is required.`);
    }
  }

  for (const [key, spec] of Object.entries(props)) {
    if (!Object.prototype.hasOwnProperty.call(a, key) || a[key] === undefined) continue;
    const v = a[key];
    if (spec.type === "string" && typeof v !== "string") throw new Error(`${tool.name}: "${key}" must be a string.`);
    if (spec.type === "boolean" && typeof v !== "boolean") throw new Error(`${tool.name}: "${key}" must be true or false.`);
    if (spec.type === "integer") {
      if (!Number.isInteger(v)) throw new Error(`${tool.name}: "${key}" must be an integer.`);
      const min = typeof spec.minimum === "number" ? spec.minimum : 1;
      if (v < min) throw new Error(`${tool.name}: "${key}" must be at least ${min}.`);
    }
    if (spec.type === "array") {
      if (!Array.isArray(v)) throw new Error(`${tool.name}: "${key}" must be a list.`);
      if (v.length > 200) throw new Error(`${tool.name}: "${key}" may hold at most 200 items.`);
      if (spec.items && spec.items.type === "string" && v.some((x) => typeof x !== "string" || !x.trim())) {
        throw new Error(`${tool.name}: every item of "${key}" must be a non-empty string.`);
      }
    }
    if (Array.isArray(spec.enum) && !spec.enum.includes(v)) {
      throw new Error(`${tool.name}: "${key}" must be one of ${spec.enum.join(", ")}; got ${JSON.stringify(String(v).slice(0, 40))}.`);
    }
  }
  return a;
}

/* ------------------------------- execution ----------------------------- */

const brief = (list) =>
  list.slice(0, 10).map((f) => ({
    ref: f.ref || null, severity: f.sev, detector: f.id, title: f.title, location: loc(f),
    ...(f.suppressed ? { suppressed: f.suppressed.reason } : {}),
  }));

const refNum = (f) => Number(String(f.ref || "F0").slice(1)) || 0;

export async function callTool(name, args, ctx = {}) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`Unknown tool: ${String(name).slice(0, 64)}`);
  const a = validateArgs(tool, args);
  const failOn = a.failOn || "high";

  if (name === "saferico_engine_info") {
    const info = await engineInfo(ctx.origin ? { origin: ctx.origin } : {});
    return {
      current: info.latest,
      versions: info.versions,
      note: info.note,
      detectors: "The engine states its own detector count in every scan result. Do not assume a number.",
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_scan") {
    const abs = path.resolve(expandHome(a.path));
    if (!fs.existsSync(abs)) throw new Error(`No such path: ${a.path} (resolved to ${abs}).`);
    const stat = fs.statSync(abs);
    if (!stat.isDirectory() && !abs.endsWith(".sol")) throw new Error(`Not a directory or a .sol file: ${a.path}`);
    const entry = await runPathScan(abs, {
      failOn, maxFiles: a.maxFiles, exclude: a.exclude, slither: a.slither,
      useIgnoreFile: a.useIgnoreFile, useBaseline: a.useBaseline, raw: a.raw, engineVersion: a.engineVersion || ctx.engineVersion, displayPath: a.path,
    }, ctx);
    return summarise(entry);
  }

  if (name === "saferico_scan_source") {
    const entry = await runSourceScan(a.source, { failOn, label: a.label, raw: a.raw, engineVersion: a.engineVersion || ctx.engineVersion }, ctx);
    return summarise(entry);
  }

  if (name === "saferico_scan_address") {
    const id = chainId(a.chain);
    let fetched = await fetchVerified({
      chain: id, address: a.address,
      ...(ctx.sourcifyOrigin ? { origin: ctx.sourcifyOrigin } : {}),
      ...(ctx.fetch ? { fetchImpl: ctx.fetch } : {}),
    });
    /* A proxy's own source is a few lines of delegatecall; the logic, and the
       bugs, live in the implementation. Sourcify resolves EIP-1967 and the
       other common patterns, so follow it unless told not to. */
    let proxyInfo = null;
    if (fetched.proxy && a.followProxy !== false) {
      const impl = fetched.proxy.implementations[0];
      proxyInfo = { proxy_address: fetched.address, proxy_type: fetched.proxy.type, implementation: impl ? impl.address : null, implementations: fetched.proxy.implementations.length };
      if (impl) {
        try {
          fetched = await fetchVerified({
            chain: id, address: impl.address,
            ...(ctx.sourcifyOrigin ? { origin: ctx.sourcifyOrigin } : {}),
            ...(ctx.fetch ? { fetchImpl: ctx.fetch } : {}),
          });
          proxyInfo.scanned = "implementation";
        } catch (e) {
          proxyInfo.scanned = "proxy";
          proxyInfo.implementation_error = String((e && e.message) || e).split("\n")[0].slice(0, 200);
        }
      } else {
        proxyInfo.scanned = "proxy";
      }
    }
    const where = ctx.tmpDir ? { baseDir: ctx.tmpDir } : {};
    let m = materialise(fetched, { includeDependencies: !!a.includeDependencies, allSources: !!a.allSources, ...where });
    const warnings = [];
    if (!m.written.length && m.dependencies.length) {
      /* A token that is nothing but OpenZeppelin is still worth scanning;
         a noisy scan beats none. */
      m = materialise(fetched, { includeDependencies: true, allSources: !!a.allSources, ...where });
      warnings.push("Every verified file looked like a library, so the libraries were scanned too.");
    }
    const entry = await runPathScan(m.dir, { failOn, engineVersion: a.engineVersion || ctx.engineVersion, useIgnoreFile: false, useBaseline: false }, ctx, {
      onchain: {
        chain_id: fetched.chainId,
        address: fetched.address,
        match: fetched.match,
        contract: fetched.contractName,
        compiler: fetched.compiler,
        files_scanned: m.written.length,
        dependencies_skipped: a.includeDependencies || warnings.length ? 0 : m.dependencies.length,
        deployed_file: m.target,
        ...(proxyInfo ? { proxy: proxyInfo } : {}),
        files_not_in_deployed_contract: m.outside.length,
        source: "sourcify.dev",
      },
    });
    entry.warnings.push(...warnings);
    if (!proxyInfo && fetched.proxy && a.followProxy === false) {
      entry.warnings.push(`${fetched.address} is a proxy (${fetched.proxy.type || "type not stated"}). followProxy is false, so the proxy shell was scanned, not the logic behind it.`);
    }
    if (proxyInfo && proxyInfo.scanned === "implementation") {
      entry.warnings.push(`${proxyInfo.proxy_address} is a ${proxyInfo.proxy_type || "proxy"}; its implementation ${proxyInfo.implementation} was scanned instead. The implementation can be changed by whoever controls the proxy, so this result is only as current as the upgrade it reflects.`);
    } else if (proxyInfo) {
      entry.warnings.push(`${proxyInfo.proxy_address} is a proxy, but its implementation could not be fetched${proxyInfo.implementation_error ? ` (${proxyInfo.implementation_error})` : ""}, so only the proxy shell was scanned.`);
    }
    if (m.outside.length) {
      entry.warnings.push(`The verification carried ${m.outside.length} file(s) the deployed contract does not import (tests, scripts, other contracts in the repository). Only ${m.target} and its imports were scanned; allSources: true scans them all.`);
    }
    return summarise(entry);
  }

  if (name === "saferico_outline") {
    const given = ["path", "source", "scan_id"].filter((k) => a[k]);
    if (given.length !== 1) throw new Error("saferico_outline: give exactly one of `path`, `source` or `scan_id`.");
    const { files, target } = filesForOutline(a);
    const o = outlineFiles(files);
    if (a.function) {
      const hits = findFunction(o, a.function, a.contract);
      if (!hits.length) {
        const known = o.contracts.flatMap((c) => c.functions.map((f) => `${c.name}.${f.name}`)).slice(0, 40);
        throw new Error(`No function "${a.function}"${a.contract ? ` in ${a.contract}` : ""}. Known: ${known.join(", ") || "(none)"}.`);
      }
      return {
        target,
        matches: hits.map(({ contract, fn }) => {
          const src = files[contract.file];
          const lines = src == null ? [] : src.split("\n").slice(fn.line - 1, fn.endLine);
          const width = String(fn.endLine).length;
          return {
            contract: contract.name,
            contract_inherits: contract.inherits,
            function: fn.name,
            kind: fn.kind,
            location: `${contract.file}:${fn.line}-${fn.endLine}`,
            visibility: fn.visibility,
            mutability: fn.mutability,
            modifiers: fn.modifiers,
            access: fn.access || null,
            flags: fn.flags,
            calls: fn.calls,
            called_by: fn.calledBy,
            source: lines.length ? lines.map((l, i) => `${String(fn.line + i).padStart(width)} | ${l}`).join("\n") : null,
          };
        }),
        note: "Structural reading only: access is inferred from modifier names and msg.sender checks. Read the code before relying on it.",
      };
    }
    const contracts = a.contract ? o.contracts.filter((c) => c.name === a.contract) : o.contracts;
    if (a.contract && !contracts.length) throw new Error(`No contract "${a.contract}". Known: ${o.contracts.map((c) => c.name).join(", ")}.`);
    return {
      target,
      stats: o.stats,
      look_first: a.contract ? o.look_first.filter((s) => s.contract === a.contract) : o.look_first,
      contracts: contracts.map((c) => ({
        name: c.name,
        kind: c.kind,
        location: `${c.file}:${c.line}`,
        inherits: c.inherits,
        functions: c.functions.map((f) => ({
          name: f.name, kind: f.kind, line: f.line, visibility: f.visibility, mutability: f.mutability,
          modifiers: f.modifiers, access: f.access || null, flags: f.flags, calls: f.calls, called_by: f.calledBy,
        })),
      })),
      note:
        "Flags are places to look, not findings. `callable-by-anyone` means public/external, state-changing, with no access modifier or msg.sender check the reader could see. " +
        "Run saferico_scan for the detector findings.",
    };
  }

  if (name === "saferico_triage") {
    const entry = get(a.scan_id);
    const v = viewOf(entry);
    const pool = a.minSeverity ? v.active.filter((f) => SEVERITIES.indexOf(f.sev) <= SEVERITIES.indexOf(a.minSeverity)) : v.active;
    const t = triage(pool, { top: Number.isInteger(a.top) ? a.top : 8 });
    return {
      scan_id: entry.id,
      target: entry.kind === "source" ? entry.label : entry.target || entry.label,
      counts: v.counts,
      gate: v.gate,
      distinct_causes: t.groupCount,
      findings: t.findingCount,
      suppressed_findings: v.suppressed.length,
      plan: t.plan,
      plan_text: planText(t.plan),
      note: t.findingCount
        ? `Ranked by risk removed per fix: a detector's weight (${WEIGHT.critical} critical, ${WEIGHT.high} high, ${WEIGHT.medium} medium, ${WEIGHT.low} low) times how many places it fired. After each fix, run saferico_verify_fix.`
        : "The scan reported nothing active to fix.",
      limits: LIMIT_NOTE,
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_finding") {
    const entry = get(a.scan_id);
    const { finding, others } = resolveFinding(entry, a.finding);
    const v = viewOf(entry);
    const sup = v.suppressed.find((f) => f.ref === finding.ref);
    const src = sourceFor(entry, finding);
    const context = Number.isInteger(a.context) ? Math.min(a.context, 40) : 5;

    let enclosing = null;
    if (src.source != null) {
      try {
        const o = outlineFiles({ [finding.file]: src.source });
        for (const c of o.contracts) for (const fn of c.functions) {
          if (finding.line >= fn.line && finding.line <= fn.endLine && (!enclosing || fn.line >= enclosing.line)) {
            enclosing = { contract: c.name, function: fn.name, line: fn.line, visibility: fn.visibility, mutability: fn.mutability, modifiers: fn.modifiers, access: fn.access || null, flags: fn.flags };
          }
        }
      } catch { /* the outline is a convenience; never fail the finding on it */ }
    }

    return {
      scan_id: entry.id,
      ref: finding.ref,
      detector: finding.id,
      severity: finding.sev,
      title: finding.title,
      location: { file: finding.file, line: finding.line, function: finding.fn || null },
      why_it_fired: finding.detail || null,
      what_the_class_is: finding.explanation || finding.description || null,
      fix_example: finding.fix_code || null,
      proof_of_concept: finding.poc || null,
      category: finding.category || null,
      confidence: finding.confidence || null,
      references: finding.references || null,
      detector_guidance: finding.description || null,
      standards: { swc: finding.swc || null, cwe: finding.cwe || null },
      ...(Array.isArray(finding.confirmedBy) && finding.confirmedBy.length ? { confirmed_by: finding.confirmedBy, slither_checks: finding.slitherChecks || [] } : {}),
      enclosing_function: enclosing,
      code: src.source == null ? { error: src.error } : { ...excerpt(src.source, finding.line, { context }), from: entry.kind === "source" ? "scanned source" : "scan snapshot" },
      ...(src.stale ? { stale: "The file has changed on disk since this scan. The code above is what was scanned; run saferico_verify_fix to see the effect of the edit." } : {}),
      ...(src.note ? { code_note: src.note } : {}),
      ...(sup ? { suppressed: sup.suppressed } : {}),
      same_detector_elsewhere: others.length ? others.map((f) => ({ ref: f.ref, location: loc(f) })) : [],
      other_findings: v.active
        .filter((f) => f.ref !== finding.ref)
        .slice(0, 8)
        .map((f) => ({ ref: f.ref, severity: f.sev, title: f.title, location: loc(f) })),
      if_false_positive: {
        inline: `// saferico-disable-next-line ${finding.id} -- <why this is not a bug>   (directly above line ${finding.line})`,
        ignore_file_entry: ignoreEntry(finding, "<why this is not a bug>"),
        tool: `saferico_dismiss with findings ["${finding.ref}"] and a reason`,
      },
      limits: LIMIT_NOTE,
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_findings") {
    const entry = get(a.scan_id);
    const v = viewOf(entry);
    const pool = a.include_suppressed ? [...v.active, ...v.suppressed].sort((x, y) => refNum(x) - refNum(y)) : v.active;
    const filtered = pool.filter(
      (f) =>
        (!a.severity || f.sev === a.severity) &&
        (!a.detector || String(f.id).toLowerCase() === a.detector.toLowerCase()) &&
        (!a.file || String(f.file).toLowerCase().includes(String(a.file).toLowerCase()))
    );
    const limit = Number.isInteger(a.limit) ? a.limit : 25;
    const offset = Number.isInteger(a.offset) ? a.offset : 0;
    const page = filtered.slice(offset, offset + limit);
    return {
      scan_id: entry.id,
      total_matching: filtered.length,
      total_in_scan: v.all.length,
      suppressed_in_scan: v.suppressed.length,
      offset,
      limit,
      rows: page.map((f) => ({
        ref: f.ref,
        severity: f.sev,
        detector: f.id,
        title: f.title,
        location: loc(f),
        ...(f.fn ? { function: f.fn } : {}),
        detail: String(f.detail || "").slice(0, 240) || null,
        ...(f.suppressed ? { suppressed: f.suppressed } : {}),
      })),
      more: Math.max(0, filtered.length - (offset + page.length)),
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_dismiss") {
    const entry = get(a.scan_id);
    const reason = a.reason.trim();
    if (reason.length < 8) throw new Error("saferico_dismiss: give a real reason (at least a short sentence). It is printed in every report next to the finding.");
    const all = entry.result.findings || [];
    const picked = new Map();
    for (const want of a.findings) {
      const raw = want.trim();
      const byRef = all.filter((f) => f.ref.toLowerCase() === raw.toLowerCase());
      const hits = byRef.length ? byRef : all.filter((f) => String(f.id).toLowerCase() === raw.toLowerCase());
      if (!hits.length) throw new Error(`No finding "${raw}" in ${entry.id}. Nothing was dismissed.`);
      for (const f of hits) picked.set(f.ref, f);
    }
    const key = targetKey(entry);
    const list = sessionDismissals.get(key) || [];
    for (const f of picked.values()) {
      const k = findingKey(f);
      const existing = list.find((d) => d.key === k);
      if (existing) existing.reason = reason;
      else list.push({ key: k, reason });
    }
    sessionDismissals.set(key, list);
    const v = viewOf(entry);
    const severe = [...picked.values()].some((f) => f.sev === "critical" || f.sev === "high");
    return {
      scan_id: entry.id,
      dismissed: [...picked.values()].map((f) => ({ ref: f.ref, severity: f.sev, detector: f.id, location: loc(f) })),
      counts: v.counts,
      gate: v.gate,
      suppressed_findings: v.suppressed.length,
      persist: {
        file: entry.kind === "path" ? path.join(entry.root, IGNORE_FILE) : IGNORE_FILE,
        add_to_ignore_list: [...picked.values()].map((f) => ignoreEntry(f, reason)),
        note: "Dismissals last for this server session. Commit these entries to keep them, so CI and the next session agree.",
      },
      ...(severe ? { warning: "A critical or high finding was dismissed. Make sure a person has read that code: the brief and every export list it as a team decision." } : {}),
    };
  }

  if (name === "saferico_verify_fix") {
    const base = get(a.baseline_scan_id);
    if (a.path && a.source) throw new Error("Give one of `path` or `source`, not both. They describe two different edits.");
    if (base.kind === "source" && !a.source) throw new Error("The baseline was a source string, so give the edited code as `source`.");
    if ((base.kind === "path" || base.kind === "diff") && a.source) {
      throw new Error("The baseline was a path scan, so re-scan with `path` (or omit it to re-scan the same target). Comparing a string to a directory would report every file as changed.");
    }
    if (base.kind === "diff" && a.path && path.resolve(expandHome(a.path)) !== base.root) {
      throw new Error(`The baseline was a diff scan of ${base.root}. Omit \`path\`: the same files are re-scanned there.`);
    }
    const gate = a.failOn || base.result.failOn || "high";
    const opts = base.options || {};
    /* Same engine, same options as the baseline. A diff between two engine
       versions reports detector changes as fixes and regressions. */
    const engineVersion = opts.engineVersion || base.result.engine?.version || ctx.engineVersion;
    let entry;
    const warnings = [];

    if (base.kind === "path") {
      const abs = path.resolve(expandHome(a.path || base.target));
      if (!fs.existsSync(abs)) throw new Error(`No such path: ${a.path || base.target}`);
      const newRoot = abs.endsWith(".sol") ? path.dirname(abs) : abs;
      if (newRoot !== base.root) {
        warnings.push(`The re-scan root (${newRoot}) differs from the baseline's (${base.root}). File paths are compared relative to each root, so findings in files outside the overlap read as fixed or new.`);
      }
      entry = await runPathScan(abs, {
        failOn: gate, maxFiles: opts.maxFiles, exclude: opts.exclude, slither: opts.slither,
        useIgnoreFile: opts.useIgnoreFile, useBaseline: opts.useBaseline, raw: opts.raw, engineVersion,
      }, ctx, base.onchain ? { onchain: base.onchain } : {});
    } else if (base.kind === "diff") {
      /* The same files the diff scan read, not a fresh diff: the edit under
         test may itself have changed which files git reports as changed. */
      const files = (base.scope && base.scope.files) || [];
      const still = files.filter((f) => fs.existsSync(path.join(base.root, f)));
      if (still.length < files.length) warnings.push(`${files.length - still.length} file(s) from the baseline diff no longer exist; their findings read as fixed.`);
      if (!still.length) throw new Error("None of the files the baseline diff scanned exists any more, so there is nothing to compare.");
      entry = await runDiffScan(base.root, still, {
        failOn: gate, engineVersion, useIgnoreFile: opts.useIgnoreFile, useBaseline: opts.useBaseline, raw: opts.raw,
      }, ctx, { ...(base.scope || {}), files: still });
    } else {
      entry = await runSourceScan(a.source, { failOn: gate, label: a.label || base.label || "source.sol", raw: opts.raw, engineVersion }, ctx);
    }

    const vb = viewOf(base);
    const va = viewOf(entry);
    /* The diff runs over the CODE, suppressed or not. Otherwise an edit that
       only adds a `saferico-disable` comment would be reported as a fix. */
    const diff = diffScans(vb.all, va.all);
    const supBefore = new Set(vb.suppressed.map((f) => f.ref));
    const supAfter = new Map(va.suppressed.map((f) => [f.ref, f]));
    const newlySuppressed = diff.remaining
      .filter((m) => supAfter.has(m.after.ref) && !supBefore.has(m.before.ref))
      .map((m) => supAfter.get(m.after.ref));
    const added = diff.added.map((f) => supAfter.get(f.ref) || f);

    let guidance =
      diff.verdict === "improved"
        ? "The edit removed findings and added none. Keep it."
        : diff.verdict === "worse"
          ? "Nothing was fixed and the edit introduced findings. Revert or fix them."
          : diff.verdict === "unchanged"
            ? "Nothing changed in the code's findings. The edit did not touch what the detectors flagged."
            : diff.netWorse
              ? "The edit fixed something but introduced a worse finding. Read `introduced` before keeping it."
              : "Both fixed and introduced findings: check the new ones are intended.";
    if (newlySuppressed.length) {
      guidance += ` ${newlySuppressed.length} finding(s) were suppressed, not fixed: they are still in the code and are listed under newly_suppressed.`;
    }
    const allWarnings = [...warnings, ...(entry.warnings || [])];

    return {
      baseline_scan_id: base.id,
      new_scan_id: entry.id,
      engine_version: entry.result.engine?.version ?? null,
      verdict: diff.verdict,
      reason: diff.reason,
      net_worse: diff.netWorse,
      counts: { before: vb.counts, after: va.counts },
      gate: { before: vb.gate, after: va.gate },
      score: { before: base.result.score, after: entry.result.score },
      fixed: brief(diff.fixed),
      fixed_total: diff.fixed.length,
      still_present: brief(diff.remaining.map((m) => supAfter.get(m.after.ref) || m.after)),
      still_present_total: diff.remaining.length,
      introduced: brief(added),
      introduced_total: added.length,
      newly_suppressed: brief(newlySuppressed),
      newly_suppressed_total: newlySuppressed.length,
      guidance,
      ...(allWarnings.length ? { warnings: allWarnings } : {}),
      limits: LIMIT_NOTE,
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_export") {
    const entry = get(a.scan_id);
    const v = viewOf(entry);
    const format = a.format || "sarif";
    let content;
    if (format === "sarif") content = JSON.stringify(sarifFor(entry, v), null, 2);
    else if (format === "markdown") content = markdownReport(entry, v, { project: a.project || "", version: ctx.version || "", snippet: snippetFrom(entry.sources) });
    else if (format === "html") content = htmlReport(entry, v, { project: a.project || "", version: ctx.version || "", snippet: snippetFrom(entry.sources) });
    else if (format === "baseline") {
      /* Open findings, plus those already covered by an older baseline that are
         still in the code. Findings suppressed with a reason keep that reason
         and stay out of the baseline. */
      const open = [...v.active, ...v.suppressed.filter((f) => f.suppressed.by === "baseline")];
      content = JSON.stringify(buildBaseline(open, { engine: entry.result.engine?.version || null }), null, 2);
    } else {
      content = JSON.stringify({
        scan_id: entry.id,
        target: entry.kind === "source" ? entry.label : entry.target || entry.label,
        engine: entry.result.engine,
        failOn: entry.result.failOn,
        gate: v.gate,
        counts: v.counts,
        raw_counts: entry.result.counts,
        score: entry.result.score,
        files: entry.result.perFile,
        findings: v.active,
        suppressed: v.suppressed,
        ...(entry.result.slither ? { slither: entry.result.slither } : {}),
        ...(entry.onchain ? { onchain: entry.onchain } : {}),
      }, null, 2);
    }

    let written = null;
    const outPath = a.output_path || (format === "baseline" && entry.root ? path.join(entry.root, BASELINE_FILE) : null);
    if (outPath) {
      const out = path.resolve(expandHome(outPath));
      const allowed = { sarif: [".sarif", ".json"], markdown: [".md", ".markdown"], html: [".html", ".htm"], json: [".json"], baseline: [".json"] }[format];
      if (!allowed.some((ext) => out.toLowerCase().endsWith(ext))) {
        throw new Error(`output_path for ${format} must end in ${allowed.join(" or ")}; got ${outPath}.`);
      }
      if (fs.existsSync(out) && !a.overwrite) throw new Error(`${outPath} already exists. Pass overwrite: true to replace it.`);
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, content.endsWith("\n") ? content : content + "\n");
      written = out;
    }
    const big = content.length > 60000;
    return {
      scan_id: entry.id,
      format,
      written_to: written,
      bytes: Buffer.byteLength(content),
      content: big && written ? content.slice(0, 2000) + "\n… (truncated here; the full export is in written_to)" : content,
      ...(format === "sarif" ? { github: "Upload with github/codeql-action/upload-sarif to see the findings in the Security tab and on pull requests." } : {}),
      ...(format === "baseline" ? { note: "Commit this file. Scans of this folder then fail only on findings that are not in it; the ones in it stay listed as pre-existing." } : {}),
    };
  }

  if (name === "saferico_audit_brief") {
    const entry = get(a.scan_id);
    return {
      scan_id: entry.id,
      markdown: renderBrief(entry, { project: a.project || "", notes: a.notes || "", version: ctx.version || "", view: viewOf(entry) }),
      human_audit: AUDIT_URL,
      docs: DOCS_URL,
      note: "Save this as AUDIT-BRIEF.md and hand it to the reviewer. It states its own limits on purpose.",
    };
  }

  if (name === "saferico_detectors") {
    const catalog = await loadCatalog({ version: ctx.engineVersion });
    const found = searchCatalog(catalog, {
      query: a.query || "",
      category: a.category || "",
      severity: a.severity || "",
      limit: Number.isInteger(a.limit) ? a.limit : 25,
    });
    return {
      catalogue_version: catalog.version,
      classes: catalog.entries.length,
      detectors: "201 checks run over these classes. A class without a check is documented, not enforced.",
      categories: catalog.categories,
      total_matching: found.total,
      showing: found.rows.length,
      rows: found.rows.map((e) => ({
        id: e.id, severity: e.severity, category: e.category, title: e.title,
        swc: e.swc, cwe: e.cwe, explanation: e.explanation,
      })),
      more: Math.max(0, found.total - found.rows.length),
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_detector") {
    const catalog = await loadCatalog({ version: ctx.engineVersion });
    const card = catalog.byId.get(String(a.detector_id).trim().toUpperCase());
    if (!card) {
      throw new Error(
        `No catalogue entry "${a.detector_id}". Ids look like SAFE-0001 and run to SAFE-0310; ` +
        "use saferico_detectors with a query to find the one you want."
      );
    }
    let fired = null;
    if (a.scan_id) {
      const entry = get(a.scan_id);
      const hits = viewOf(entry).all.filter((f) => f.id === card.id);
      fired = { scan_id: entry.id, count: hits.length, at: hits.slice(0, 10).map((f) => ({ ref: f.ref, location: loc(f) })) };
    }
    return { ...card, fired, human_audit: AUDIT_URL };
  }

  if (name === "saferico_scan_diff") {
    const root = path.resolve(expandHome(a.path || "."));
    if (!fs.existsSync(root) || !fs.statSync(root).isDirectory()) throw new Error(`No such directory: ${a.path || "."}`);
    if (a.staged && a.base) throw new Error("Give `staged` or `base`, not both: they answer different questions.");
    if (a.files && (a.staged || a.base)) throw new Error("Give `files`, or let git choose them with `base`/`staged`, not both.");

    const explicit = Array.isArray(a.files) && a.files.length;
    if (!explicit && !isRepo(root)) {
      throw new Error(
        `${root} is not a git repository, so there is nothing to diff against. ` +
        "Pass `files` with explicit .sol paths, or use saferico_scan for a full scan."
      );
    }

    let refused = [];
    let files;
    if (explicit) {
      const c = confineFiles(root, a.files);
      files = c.keep;
      refused = c.refused;
      if (!files.length) throw new Error(`None of the given files is a .sol file inside ${root}: ${refused.slice(0, 5).join(", ")}.`);
    } else {
      files = changedFiles(root, { base: a.base || "", staged: Boolean(a.staged) });
    }

    const scopeBase = explicit ? "an explicit file list" : a.base || (a.staged ? "index" : "HEAD");
    const limit = Number.isInteger(a.maxFiles) ? a.maxFiles : 200;
    const capped = files.slice(0, limit);

    if (!capped.length) {
      return {
        scan_id: null,
        changed_files: 0,
        scope: { base: scopeBase, staged: Boolean(a.staged), root },
        counts: { critical: 0, high: 0, medium: 0, low: 0, info: 0 },
        total_findings: 0,
        gate: { verdict: "pass", reason: "No .sol file changed, so there was nothing to audit." },
        covers: "Nothing was scanned: the diff was empty. This says nothing about the rest of the repository.",
        limits: LIMIT_NOTE,
        human_audit: AUDIT_URL,
      };
    }

    const entry = await runDiffScan(root, capped, {
      failOn: a.failOn || "high", engineVersion: a.engineVersion || ctx.engineVersion,
      useIgnoreFile: a.useIgnoreFile, useBaseline: a.useBaseline, raw: a.raw,
    }, ctx, { base: scopeBase, staged: Boolean(a.staged), files: capped });
    if (refused.length) entry.warnings.push(`Refused ${refused.length} path(s) that are not .sol files inside ${root}: ${refused.slice(0, 5).join(", ")}.`);
    if (files.length > capped.length) entry.warnings.push(`${files.length - capped.length} changed file(s) beyond maxFiles=${limit} were not scanned.`);

    const summary = summarise(entry);
    summary.changed_files = capped.length;
    summary.files_not_scanned = Math.max(0, files.length - capped.length);
    summary.scope = entry.scope;
    summary.covers =
      `Only these ${capped.length} changed file(s) were audited, against ${scopeBase}. ` +
      "The rest of the repository was not scanned in this run, so a pass here is not a clean repository.";
    summary.next = summary.total_findings
      ? "saferico_triage for the order of work, saferico_verify_fix after the edit."
      : "Nothing in the change triggered a detector. Run saferico_scan on the whole tree before shipping.";
    return summary;
  }

  if (name === "saferico_poc") {
    const entry = get(a.scan_id);
    const { finding } = resolveFinding(entry, a.finding);
    let out = null;
    if (a.output_path) {
      out = path.resolve(expandHome(a.output_path));
      if (!out.endsWith(".t.sol")) throw new Error(`output_path must end in .t.sol, as Foundry expects; got ${a.output_path}.`);
      if (fs.existsSync(out) && !a.overwrite) throw new Error(`${a.output_path} already exists. Pass overwrite: true to replace it.`);
    }
    const root = entry.root || null;
    let importPath = a.import_path || null;
    if (!importPath) {
      if (out && root && entry.kind !== "source") {
        let rel = path.relative(path.dirname(out), path.join(root, finding.file)).split(path.sep).join("/");
        if (!rel.startsWith(".")) rel = "./" + rel;
        importPath = rel;
      } else importPath = `../${finding.file}`;
    }
    const p = pocFor(entry, finding);
    const t = p.build(importPath);
    if (out) {
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, t.source);
    }
    const res = {
      scan_id: entry.id,
      finding: finding.ref,
      detector: finding.id,
      attack: t.kind,
      contract: p.contract.name,
      function: t.function,
      test_name: t.testName,
      asserts_effect: t.asserts,
      written_to: out,
      source: t.source,
      run: `forge test --match-test ${t.testName} -vvvv`,
      note: t.asserts
        ? "The assertion checks the effect itself. If the test passes, the finding is proven exploitable as written."
        : "Fill in the TODO lines (constructor arguments, the state the attack needs, the assertion) before treating a pass as proof.",
    };
    if (a.run) {
      const r = proveOne(entry, finding, p);
      res.proof = r;
      rewrite(entry);
    }
    return res;
  }

  if (name === "saferico_fix") {
    const entry = get(a.scan_id);
    const { finding } = resolveFinding(entry, a.finding);
    const p = pocFor(entry, finding);
    const fx = fixFor({ finding, contract: p.contract, fn: p.fn, source: p.source });
    const res = { scan_id: entry.id, finding: finding.ref, detector: finding.id, title: finding.title, kind: fx.kind, file: finding.file };
    if (!fx.applied) return { ...res, patched: false, guidance: fx.reason, note: "No patch was written. The guidance says what the fix needs." };
    res.patched = true;
    res.changes = fx.changes;
    res.diff = unifiedDiff(p.source, fx.patched, finding.file);
    if (a.verify !== false) {
      if (!forgeVersion()) res.verification = { verdict: "forge_missing", detail: "Foundry is not installed here, so the fix was not checked. Install it from https://getfoundry.sh." };
      else {
        const pragma = (/^\s*pragma\s+solidity\s+[^;]+;/m.exec(p.source) || ["pragma solidity ^0.8.20;"])[0].trim();
        const mk = (mode) => (importPath) => foundryTest({ finding, contract: p.contract, fn: p.fn, importPath, pragma, source: p.source, mode });
        const project = projectFor(entry);
        const before = runExploit({ sources: closureFor(entry, finding, p), file: finding.file, build: mk("attack"), project });
        const after = runExploit({ sources: closureFor(entry, finding, p, fx.patched), file: finding.file, build: mk("attack"), project });
        const live = mk("liveness")("x").asserts
          ? runExploit({ sources: closureFor(entry, finding, p, fx.patched), file: finding.file, build: mk("liveness"), project })
          : { verdict: "not_checked" };
        let verdict;
        if (before.verdict !== "proven") verdict = "not_verifiable";
        else if (after.verdict === "compile_error") verdict = "patch_does_not_compile";
        else if (after.verdict === "proven") verdict = "attack_still_works";
        else if (after.verdict !== "not_reproduced") verdict = "not_verifiable";
        else if (live.verdict === "not_reproduced" || live.verdict === "compile_error") verdict = "fix_breaks_function";
        else verdict = live.verdict === "proven" ? "verified" : "verified_attack_only";
        const READ = {
          verified: "Verified: the attack worked on the original code, fails on the patched code, and the legitimate use of the function still works.",
          verified_attack_only: "The attack worked on the original and fails on the patch. Whether the function still does its job was not checked; run your own tests.",
          attack_still_works: "The patch did not stop the attack. Do not apply it as it is.",
          fix_breaks_function: "The patch stops the attack, but the legitimate use of the function fails too. Do not apply it as it is.",
          patch_does_not_compile: "The patched code did not compile here.",
          not_verifiable: "The attack could not be shown to work on the original code, so the patch cannot be checked this way.",
        };
        res.verification = {
          verdict,
          summary: READ[verdict],
          attack_before: before.verdict,
          attack_after: after.verdict,
          legitimate_use_after: live.verdict,
          ...(after.verdict === "not_reproduced" ? { blocked_by: after.detail || null } : {}),
          ...(verdict === "verified" || verdict === "verified_attack_only" ? {} : { output: (after.verdict === "proven" ? after.output : live.output || after.output || before.output) || null }),
        };
        entry.fixes = { ...(entry.fixes || {}), [finding.ref]: { verdict, at: new Date().toISOString() } };
        rewrite(entry);
      }
    }
    if (a.write) {
      if (entry.kind !== "path" && entry.kind !== "diff") throw new Error("Only a scan of files on this machine can be patched in place. The diff is in the result.");
      const v = res.verification && res.verification.verdict;
      if (v && !["verified", "verified_attack_only", "forge_missing"].includes(v)) {
        res.written = false;
        res.note = `Not written: ${res.verification.summary}`;
        return res;
      }
      const target = path.join(entry.root, finding.file);
      const now = fs.readFileSync(target, "utf8");
      if (now !== p.source) throw new Error(`${finding.file} changed since the scan. Scan again, then fix.`);
      fs.writeFileSync(target, fx.patched);
      res.written = target;
    } else res.written = false;
    res.note = res.written ? "The patch was written. Run your own tests, then saferico_verify_fix to see the finding gone." : "Nothing was written. Pass write: true to apply the patch, or apply the diff yourself.";
    return res;
  }

  if (name === "saferico_prove") {
    const entry = get(a.scan_id);
    if (!forgeVersion()) {
      return { scan_id: entry.id, forge: null, ran: 0, results: [], note: "Foundry is not installed on this machine, so nothing was run. Install it from https://getfoundry.sh, or write the tests with saferico_poc and run them where Foundry is." };
    }
    const v = viewOf(entry);
    const rank = { critical: 0, high: 1, medium: 2, low: 3, info: 4 };
    const floor = rank[a.min_severity || "low"] ?? 3;
    let pool = v.active;
    if (Array.isArray(a.findings) && a.findings.length) {
      const want = new Set(a.findings.map((x) => String(x).toLowerCase()));
      pool = [...v.active, ...v.suppressed].filter((f) => want.has(f.ref.toLowerCase()) || want.has(String(f.id).toLowerCase()));
    } else pool = pool.filter((f) => (rank[f.sev] ?? 4) <= floor);
    pool = [...pool].sort((x, y) => (rank[x.sev] ?? 4) - (rank[y.sev] ?? 4) || refNum(x) - refNum(y));
    const max = Number.isInteger(a.max) ? a.max : 10;
    const results = [];
    let ran = 0;
    for (const f of pool) {
      if (ran >= max) break;
      let p;
      try { p = pocFor(entry, f); } catch (e) { results.push({ finding: f.ref, detector: f.id, title: f.title, verdict: "no_attack", detail: String(e.message || e) }); continue; }
      const probe = p.build(`../src/${f.file}`);
      if (!probe.asserts) {
        results.push({ finding: f.ref, detector: f.id, title: f.title, attack: probe.kind, verdict: "no_attack", detail: "No attack with a checked effect could be built from the source for this finding. saferico_poc writes a scaffold to finish by hand." });
        continue;
      }
      ran += 1;
      const r = proveOne(entry, f, p);
      results.push({ finding: f.ref, detector: f.id, title: f.title, sev: f.sev, attack: probe.kind, ...r });
    }
    rewrite(entry);
    const count = (k) => results.filter((r) => r.verdict === k).length;
    return {
      scan_id: entry.id,
      forge: forgeVersion(),
      ran,
      proven: count("proven"),
      not_reproduced: count("not_reproduced"),
      compile_error: count("compile_error"),
      no_attack: count("no_attack"),
      results,
      left: Math.max(0, pool.length - results.length),
      note: "proven: a generated Foundry test attacked the contract and the exploit's effect happened. not_reproduced: the attack ran and nothing happened, which often means a false positive, or a setup the generator could not infer. " +
        "Every proof is recorded on the scan, so saferico_export marks proven findings in SARIF, Markdown and HTML.",
    };
  }

  if (name === "saferico_history") {
    const h = listHistory({ target: a.path ? path.resolve(expandHome(a.path)) : "", limit: Number.isInteger(a.limit) ? a.limit : 20 });
    return {
      enabled: h.enabled,
      folder: h.dir,
      scans: h.scans,
      note: h.enabled
        ? "Pass a history_id as scan_id or baseline_scan_id to any tool. The folder holds your source snapshots and findings, readable only by you."
        : "Saving is off (SAFERICO_HISTORY=off), so only this session's scans exist.",
    };
  }

  if (name === "saferico_sarif") {
    const entry = get(a.scan_id);
    const sarif = sarifFor(entry, viewOf(entry));
    return {
      scan_id: entry.id,
      version: sarif.version,
      rules: sarif.runs[0].tool.driver.rules.length,
      results: sarif.runs[0].results.length,
      sarif,
      note: "Save this as report.sarif and upload it with github/codeql-action/upload-sarif, or run `saferico-audit-mcp scan --sarif report.sarif` in CI.",
      human_audit: AUDIT_URL,
    };
  }

  throw new Error(`Unknown tool: ${String(name).slice(0, 64)}`);
}
