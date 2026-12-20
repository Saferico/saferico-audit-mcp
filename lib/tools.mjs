/**
 * The tools an agent sees, and what each one actually does.
 *
 * Every scan in here is performed by the SaferICO detector engine through the
 * `saferico` package — the same 201 detectors the CLI runs, on this machine,
 * with nothing uploaded. This server does not re-implement a single detector.
 * What it adds is the shape of an audit loop an agent can actually finish:
 * scan once, keep the result, read one finding with its code, get an order of
 * work, edit, then verify the edit against the baseline.
 */
import fs from "node:fs";
import path from "node:path";
import { scanPath, scanSource, engineInfo, loadEngine, SEVERITIES } from "saferico";
import { put, get } from "./store.mjs";
import { excerpt } from "./snippet.mjs";
import { triage, planText, WEIGHT } from "./triage.mjs";
import { diffScans } from "./verify.mjs";
import { renderBrief, AUDIT_URL, DOCS_URL } from "./brief.mjs";

const SEVERITY_ENUM = [...SEVERITIES, "none"];
const PREVIEW = 15;

/* One loaded engine per version, for the life of the process. Downloading and
   verifying the engine bundle on every tool call would make an agent's second
   question slower than its first, and a fix loop asks a lot of questions. */
const engines = new Map();
async function engineFor(version) {
  const key = version || "latest";
  if (!engines.has(key)) {
    engines.set(key, loadEngine({ version: key, onLog: (m) => process.stderr.write(`[saferico-audit-mcp] ${m}\n`) }));
  }
  try {
    return await engines.get(key);
  } catch (e) {
    engines.delete(key);
    throw new Error(
      `Could not load the SaferICO engine ${key === "latest" ? "(latest)" : key}: ${(e && e.message) || e}\n` +
      `The engine is downloaded from ${AUDIT_URL} on first use and verified by SHA-256. If this machine is offline, run the scan somewhere with network access once; the engine is then cached for this process.`
    );
  }
}

/* ------------------------------- results ------------------------------- */

/** The free scan's own limit, stated in every scan result, not only in the docs. */
const LIMIT_NOTE =
  "Automated detectors only: this finds known vulnerability patterns, not business-logic or economic flaws. " +
  `A signed, human-reviewed audit is a separate engagement — ${AUDIT_URL}`;

const loc = (f) => `${f.file}:${f.line}`;

function summarise(entry) {
  const r = entry.result;
  const findings = r.findings || [];
  const preview = findings.slice(0, PREVIEW).map((f) => ({
    ref: f.ref,
    severity: f.sev,
    detector: f.id,
    title: f.title,
    location: loc(f),
  }));
  return {
    scan_id: entry.id,
    kind: entry.kind,
    target: entry.kind === "path" ? entry.target : entry.label,
    files_analysed: r.files ?? 0,
    files_skipped: r.skipped ?? 0,
    counts: r.counts,
    total_findings: findings.length,
    gate: r.gate,
    score: r.score,
    engine: {
      version: r.engine?.version ?? null,
      detectors: r.engine?.detectors ?? null,
      vulnerability_classes: r.engine?.vulnClasses ?? null,
    },
    findings: preview,
    more_findings: Math.max(0, findings.length - preview.length),
    next: findings.length
      ? "saferico_triage gives an ordered fix plan; saferico_finding opens one finding with its code."
      : "Nothing to fix. Read `limits` before reporting this as clean.",
    limits: LIMIT_NOTE,
    human_audit: AUDIT_URL,
  };
}

function store(entry) {
  const withRefs = {
    ...entry,
    result: {
      ...entry.result,
      findings: (entry.result.findings || []).map((f, i) => ({ ...f, ref: `F${i + 1}` })),
    },
  };
  const id = put(withRefs);
  return { ...withRefs, id };
}

/** Resolve a finding by its ref (F3) or by detector id, with a useful refusal. */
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

/** The source a stored scan was produced from, for a code excerpt. */
function sourceFor(entry, finding) {
  if (entry.kind === "source") return { source: entry.source, label: entry.label };
  const abs = path.join(entry.root, finding.file);
  try {
    return { source: fs.readFileSync(abs, "utf8"), label: finding.file };
  } catch (e) {
    return { source: null, label: finding.file, error: `Could not re-read ${abs}: ${(e && e.message) || e}` };
  }
}

/* -------------------------------- tools -------------------------------- */

export const TOOLS = [
  {
    name: "saferico_scan",
    title: "Scan Solidity in a directory",
    description:
      "Audit every .sol file under a local path with the SaferICO 201-detector engine, run on this machine with nothing uploaded. " +
      "Returns severity counts, the pass/fail gate, a code score and the worst findings, and keeps the full result under a scan_id " +
      "that the other saferico tools refer to. Use this first.",
    inputSchema: {
      type: "object",
      properties: {
        path: { type: "string", description: "Directory or single .sol file to audit. Relative paths resolve against the server's working directory." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Worst severity still allowed to pass the gate. Default: high." },
        maxFiles: { type: "integer", description: "Stop after this many files. Default: 400." },
        engineVersion: { type: "string", description: "Pin an engine version for a reproducible scan. Default: latest." },
      },
      required: ["path"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "saferico_scan_source",
    title: "Scan a Solidity string",
    description:
      "Audit a string of Solidity with the same engine — for a contract an agent is writing or reviewing rather than one already on disk. " +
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
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "saferico_triage",
    title: "Ordered fix plan",
    description:
      "Turn a stored scan into an order of work: findings grouped by root cause, ranked by how much risk one fix removes. " +
      "Use this instead of working down the raw findings list — a detector that fired in six functions is one fix, not six.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from saferico_scan or saferico_scan_source." },
        top: { type: "integer", description: "How many steps to include in the plan. Default: 8." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_finding",
    title: "One finding, with its code",
    description:
      "Open a single finding from a stored scan: severity, detector, the reason it fired, the detector's own guidance, and the code around it " +
      "with line numbers, read from the same revision that was scanned. Accepts the finding ref (F3) or a detector id (SAFE-0001).",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from saferico_scan or saferico_scan_source." },
        finding: { type: "string", description: "Finding ref such as F3, or a detector id such as SAFE-0001." },
        context: { type: "integer", description: "Lines of code to show either side of the finding. Default: 5." },
      },
      required: ["scan_id", "finding"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_findings",
    title: "Page through findings",
    description:
      "List findings from a stored scan with filters, for scans too large to read in one result. Each row carries the finding ref that saferico_finding accepts.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from saferico_scan or saferico_scan_source." },
        severity: { type: "string", enum: [...SEVERITIES], description: "Only this severity." },
        file: { type: "string", description: "Only findings whose path contains this substring." },
        limit: { type: "integer", description: "Rows per call. Default: 25." },
        offset: { type: "integer", description: "Rows to skip. Default: 0." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_verify_fix",
    title: "Verify an edit against a baseline",
    description:
      "Re-scan after an edit and diff it against an earlier scan: what the edit fixed, what is still there, and what it introduced. " +
      "Use it before telling anyone a finding is fixed — it is the only tool here that can say a fix made things worse.",
    inputSchema: {
      type: "object",
      properties: {
        baseline_scan_id: { type: "string", description: "The scan taken before the edit." },
        path: { type: "string", description: "Directory or .sol file to re-scan. Omit when the baseline was a source string." },
        source: { type: "string", description: "Edited Solidity source. Omit when the baseline was a path scan." },
        label: { type: "string", description: "Name for a source re-scan. Defaults to the baseline label." },
        failOn: { type: "string", enum: SEVERITY_ENUM, description: "Gate for the new scan. Default: the baseline's gate." },
      },
      required: ["baseline_scan_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
  {
    name: "saferico_audit_brief",
    title: "Brief for a human audit",
    description:
      "Render a markdown brief for a stored scan: scope, findings by class, and an explicit list of what an automated scan cannot judge. " +
      "This is the handoff document for a human-reviewed audit at saferico.com, not a substitute for one.",
    inputSchema: {
      type: "object",
      properties: {
        scan_id: { type: "string", description: "Id from saferico_scan or saferico_scan_source." },
        project: { type: "string", description: "Project name for the brief's title." },
        notes: { type: "string", description: "Anything the team wants the reviewer to know, in markdown." },
      },
      required: ["scan_id"],
      additionalProperties: false,
    },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: false },
  },
  {
    name: "saferico_engine_info",
    title: "Engine versions",
    description: "List the published SaferICO detector-engine versions and which one is current. Pin one with engineVersion to make a scan reproducible.",
    inputSchema: { type: "object", properties: {}, additionalProperties: false },
    annotations: { readOnlyHint: true, destructiveHint: false, idempotentHint: true, openWorldHint: true },
  },
];

/* ------------------------------ validation ----------------------------- */

/**
 * Enforce the schema each tool publishes.
 *
 * A declared constraint that is not checked is worse than none: an agent that
 * passes `failOn: "catastrophic"` would otherwise get a gate that cannot be
 * applied and a verdict that looks like a pass. Small on purpose — these
 * schemas use string, integer, enum, required and additionalProperties only.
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
    if (v === undefined || v === null || (typeof v === "string" && !v.trim())) {
      throw new Error(`${tool.name}: "${key}" is required.`);
    }
  }

  for (const [key, spec] of Object.entries(props)) {
    if (!Object.prototype.hasOwnProperty.call(a, key) || a[key] === undefined) continue;
    const v = a[key];
    if (spec.type === "string" && typeof v !== "string") throw new Error(`${tool.name}: "${key}" must be a string.`);
    if (spec.type === "integer" && !Number.isInteger(v)) throw new Error(`${tool.name}: "${key}" must be an integer.`);
    if (spec.type === "integer" && typeof v === "number" && v < 1) throw new Error(`${tool.name}: "${key}" must be at least 1.`);
    if (Array.isArray(spec.enum) && !spec.enum.includes(v)) {
      throw new Error(`${tool.name}: "${key}" must be one of ${spec.enum.join(", ")} — got ${JSON.stringify(String(v).slice(0, 40))}.`);
    }
  }
  return a;
}

/* ------------------------------- execution ----------------------------- */

export async function callTool(name, args, ctx = {}) {
  const tool = TOOLS.find((t) => t.name === name);
  if (!tool) throw new Error(`Unknown tool: ${String(name).slice(0, 64)}`);
  const a = validateArgs(tool, args);
  const failOn = a.failOn || "high";

  if (name === "saferico_engine_info") {
    const info = await engineInfo({ origin: ctx.origin });
    return {
      current: info.latest,
      versions: info.versions,
      note: info.note,
      detectors: "The engine states its own detector count in every scan result — do not assume a number.",
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_scan") {
    const abs = path.resolve(a.path);
    if (!fs.existsSync(abs)) throw new Error(`No such path: ${a.path}`);
    const stat = fs.statSync(abs);
    if (!stat.isDirectory() && !abs.endsWith(".sol")) {
      throw new Error(`Not a directory or a .sol file: ${a.path}`);
    }
    const engine = await engineFor(a.engineVersion || ctx.engineVersion);
    const result = await scanPath(abs, {
      failOn,
      maxFiles: Number.isInteger(a.maxFiles) ? a.maxFiles : 400,
      origin: ctx.origin,
      engine,
    });
    /* An audit of nothing must never look like a clean audit. */
    if (!result.files) {
      throw new Error(
        `No Solidity files were read under ${a.path}` +
        (result.skipped ? ` (${result.skipped} file(s) skipped: no contract body).` : ".") +
        " Point the tool at the directory that actually holds the contracts."
      );
    }
    const entry = store({
      kind: "path",
      target: abs,
      root: abs.endsWith(".sol") ? path.dirname(abs) : abs,
      result,
    });
    return summarise(entry);
  }

  if (name === "saferico_scan_source") {
    const engine = await engineFor(a.engineVersion || ctx.engineVersion);
    const label = a.label || "source.sol";
    const result = await scanSource(a.source, { failOn, label, origin: ctx.origin, engine });
    if (result.skipped) {
      throw new Error(`That source could not be analysed: ${result.skipped}`);
    }
    const entry = store({ kind: "source", source: a.source, label, result });
    return summarise(entry);
  }

  if (name === "saferico_triage") {
    const entry = get(a.scan_id);
    const t = triage(entry.result.findings || [], { top: Number.isInteger(a.top) ? a.top : 8 });
    return {
      scan_id: entry.id,
      target: entry.kind === "path" ? entry.target : entry.label,
      counts: entry.result.counts,
      gate: entry.result.gate,
      distinct_causes: t.groupCount,
      findings: t.findingCount,
      plan: t.plan,
      plan_text: planText(t.plan),
      note: t.findingCount
        ? `Ranked by risk removed per fix: a detector's weight (${WEIGHT.critical} critical, ${WEIGHT.high} high, ${WEIGHT.medium} medium, ${WEIGHT.low} low) times how many places it fired.`
        : "The scan reported nothing to fix.",
      limits: LIMIT_NOTE,
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_finding") {
    const entry = get(a.scan_id);
    const { finding, others } = resolveFinding(entry, a.finding);
    const src = sourceFor(entry, finding);
    const context = Number.isInteger(a.context) ? Math.min(a.context, 40) : 5;
    return {
      scan_id: entry.id,
      ref: finding.ref,
      detector: finding.id,
      severity: finding.sev,
      title: finding.title,
      location: { file: finding.file, line: finding.line, function: finding.fn || null },
      why_it_fired: finding.detail || null,
      detector_guidance: finding.description || null,
      standards: { swc: finding.swc || null, cwe: finding.cwe || null },
      code: src.source == null ? { error: src.error } : excerpt(src.source, finding.line, { context }),
      same_detector_elsewhere: others.length
        ? others.map((f) => ({ ref: f.ref, location: loc(f) }))
        : [],
      other_findings: (entry.result.findings || [])
        .filter((f) => f.ref !== finding.ref)
        .slice(0, 8)
        .map((f) => ({ ref: f.ref, severity: f.sev, title: f.title, location: loc(f) })),
      limits: LIMIT_NOTE,
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_findings") {
    const entry = get(a.scan_id);
    const all = entry.result.findings || [];
    const filtered = all.filter(
      (f) =>
        (!a.severity || f.sev === a.severity) &&
        (!a.file || String(f.file).toLowerCase().includes(String(a.file).toLowerCase()))
    );
    const limit = Number.isInteger(a.limit) ? a.limit : 25;
    const offset = Number.isInteger(a.offset) ? a.offset : 0;
    const page = filtered.slice(offset, offset + limit);
    return {
      scan_id: entry.id,
      total_matching: filtered.length,
      total_in_scan: all.length,
      offset,
      limit,
      rows: page.map((f) => ({
        ref: f.ref,
        severity: f.sev,
        detector: f.id,
        title: f.title,
        location: loc(f),
        detail: String(f.detail || "").slice(0, 240) || null,
      })),
      more: Math.max(0, filtered.length - (offset + page.length)),
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_verify_fix") {
    const base = get(a.baseline_scan_id);
    if (!a.path && !a.source) {
      throw new Error("Give the edited code: `path` for a directory/file re-scan, or `source` for a source-string re-scan.");
    }
    if (a.path && a.source) {
      throw new Error("Give one of `path` or `source`, not both — they describe two different edits.");
    }
    const gate = a.failOn || base.result.failOn || "high";
    const engine = await engineFor(ctx.engineVersion);
    let result;
    let entry;

    if (a.path) {
      const abs = path.resolve(a.path);
      if (!fs.existsSync(abs)) throw new Error(`No such path: ${a.path}`);
      result = await scanPath(abs, { failOn: gate, origin: ctx.origin, engine });
      if (!result.files) throw new Error(`No Solidity files were read under ${a.path} — refusing to diff an empty scan.`);
      entry = store({ kind: "path", target: abs, root: abs.endsWith(".sol") ? path.dirname(abs) : abs, result });
    } else {
      const label = a.label || base.label || "source.sol";
      result = await scanSource(a.source, { failOn: gate, label, origin: ctx.origin, engine });
      if (result.skipped) throw new Error(`That source could not be analysed: ${result.skipped}`);
      entry = store({ kind: "source", source: a.source, label, result });
    }

    const diff = diffScans(base.result.findings || [], entry.result.findings || []);
    const brief = (list) =>
      list.slice(0, 10).map((f) => ({ ref: f.ref || null, severity: f.sev, detector: f.id, title: f.title, location: loc(f) }));

    return {
      baseline_scan_id: base.id,
      new_scan_id: entry.id,
      verdict: diff.verdict,
      reason: diff.reason,
      net_worse: diff.netWorse,
      counts: diff.counts,
      gate: { before: base.result.gate, after: entry.result.gate },
      score: { before: base.result.score, after: entry.result.score },
      fixed: brief(diff.fixed),
      fixed_total: diff.fixed.length,
      still_present: brief(diff.remaining.map((m) => m.after)),
      still_present_total: diff.remaining.length,
      introduced: brief(diff.added),
      introduced_total: diff.added.length,
      guidance:
        diff.verdict === "improved"
          ? "The edit removed findings and added none. Keep it."
          : diff.verdict === "worse"
            ? "Nothing was fixed and the edit introduced findings. Revert or fix them."
            : diff.verdict === "unchanged"
              ? "Nothing changed. The edit did not touch what the detectors flagged."
              : diff.netWorse
                ? "The edit fixed something but introduced a worse finding. Read `introduced` before keeping it."
                : "Both fixed and introduced findings: check the new ones are intended.",
      limits: LIMIT_NOTE,
      human_audit: AUDIT_URL,
    };
  }

  if (name === "saferico_audit_brief") {
    const entry = get(a.scan_id);
    return {
      scan_id: entry.id,
      markdown: renderBrief(entry, { project: a.project || "", notes: a.notes || "", version: ctx.version || "" }),
      human_audit: AUDIT_URL,
      docs: DOCS_URL,
      note: "Save this as AUDIT-BRIEF.md and hand it to the reviewer. It states its own limits on purpose.",
    };
  }

  throw new Error(`Unknown tool: ${String(name).slice(0, 64)}`);
}
