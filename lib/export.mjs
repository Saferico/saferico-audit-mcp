/**
 * The scan, in the formats other tools read.
 *
 *   sarif     SARIF 2.1.0 for GitHub code scanning, GitLab, Azure DevOps and
 *             every IDE that shows SARIF. Suppressed findings are kept, with a
 *             `suppressions` entry and its justification, which is how SARIF
 *             viewers show "reviewed, not a bug" instead of hiding it.
 *   markdown  A full findings report: every finding with its reason, the
 *             detector's guidance and the code, then the suppressed ones.
 *   json      The stored result as data, for a script or a dashboard.
 *
 * Paid scanners put export and CI behind a plan. These are plain functions
 * over a result that is already on the machine.
 */
import { toSarif } from "saferico";
import { excerpt } from "./snippet.mjs";
import { AUDIT_URL } from "./brief.mjs";

const ORDER = ["critical", "high", "medium", "low", "info"];

/** Markdown-safe single-line cell. */
export const cell = (s) => String(s == null ? "" : s).replace(/\r?\n/g, " ").replace(/\|/g, "\\|");

export function sarifFor(entry, view) {
  const result = entry.result;
  const all = [...view.active, ...view.suppressed].sort(
    (a, b) => Number(String(a.ref).slice(1)) - Number(String(b.ref).slice(1))
  );
  const sarif = toSarif({ ...result, findings: all, target: entry.kind === "path" || entry.kind === "diff" ? entry.root : undefined });
  const run = sarif.runs[0];
  run.tool.driver.name = "SaferICO";
  run.tool.driver.informationUri = AUDIT_URL;
  run.results.forEach((r, i) => {
    const f = all[i];
    r.properties = { ...(r.properties || {}), ref: f.ref, severity: f.sev, ...(f.fn ? { function: f.fn } : {}) };
    r.partialFingerprints = { "saferico/v1": `${f.id}|${f.file}|${f.fn || ""}` };
    if (f.suppressed) {
      r.suppressions = [{
        kind: f.suppressed.by === "inline" ? "inSource" : "external",
        status: "accepted",
        justification: f.suppressed.reason,
      }];
    }
  });
  return sarif;
}

export function markdownReport(entry, view, { project = "", version = "", snippet = (f) => null } = {}) {
  const r = entry.result;
  const name = project || entry.label || entry.target || "contract";
  const lines = [];
  const counts = view.counts;
  lines.push(`# SaferICO findings report — ${name}`);
  lines.push("");
  lines.push(
    `Engine ${r.engine?.version ?? "?"} (${r.engine?.detectors ?? "?"} detectors), run locally. ` +
    `Gate at \`${r.failOn || "high"}\`: **${String(view.gate.verdict).toUpperCase()}** — ${view.gate.reason}`
  );
  lines.push("");
  lines.push(ORDER.map((s) => `${counts[s] || 0} ${s}`).join(" · ") + ` — ${view.active.length} active, ${view.suppressed.length} suppressed`);
  lines.push("");

  if (view.active.length) {
    lines.push("| Ref | Severity | Finding | Location |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of view.active) lines.push(`| ${f.ref} | ${f.sev} | ${cell(f.title)} (\`${cell(f.id)}\`) | \`${cell(f.file)}:${f.line}\`${f.fn ? ` ${cell(f.fn)}()` : ""} |`);
    lines.push("");
  }

  for (const f of view.active) {
    lines.push(`## ${f.ref} · ${String(f.sev).toUpperCase()} · ${f.title}`);
    lines.push("");
    lines.push(`- Detector: \`${f.id}\`${f.swc ? ` · SWC-${f.swc}` : ""}${f.cwe ? ` · CWE-${f.cwe}` : ""}`);
    lines.push(`- Location: \`${f.file}:${f.line}\`${f.fn ? ` in \`${f.fn}()\`` : ""}`);
    if (Array.isArray(f.confirmedBy) && f.confirmedBy.length) lines.push(`- Also reported by: ${f.confirmedBy.join(", ")}`);
    lines.push("");
    if (f.detail) { lines.push(`**Why it fired.** ${f.detail}`); lines.push(""); }
    if (f.description) { lines.push(`**Guidance.** ${f.description}`); lines.push(""); }
    const code = snippet(f);
    if (code) {
      lines.push("```solidity");
      lines.push(code);
      lines.push("```");
      lines.push("");
    }
  }

  if (view.suppressed.length) {
    lines.push("## Suppressed findings");
    lines.push("");
    lines.push("Marked as reviewed and not a bug by the team. They are excluded from the gate and listed so a reviewer can check each decision.");
    lines.push("");
    lines.push("| Ref | Severity | Finding | Location | How | Reason |");
    lines.push("| --- | --- | --- | --- | --- | --- |");
    for (const f of view.suppressed) {
      lines.push(`| ${f.ref} | ${f.sev} | ${cell(f.title)} (\`${cell(f.id)}\`) | \`${cell(f.file)}:${f.line}\` | ${f.suppressed.by} | ${cell(f.suppressed.reason)} |`);
    }
    lines.push("");
  }

  const sl = r.slither;
  if (sl) {
    lines.push("## Slither cross-check");
    lines.push("");
    if (sl.ran) {
      lines.push(`Slither ${sl.version} ran as a second engine: ${sl.confirmed} SaferICO finding(s) confirmed, ${sl.slitherOnly} found by Slither alone.`);
      const only = (sl.findings || []).filter((f) => !(f.confirmedBy && f.confirmedBy.length)).slice(0, 40);
      if (only.length) {
        lines.push("");
        lines.push("| Severity | Check | Location |");
        lines.push("| --- | --- | --- |");
        for (const f of only) lines.push(`| ${f.sev} | ${cell(f.title || f.check)} (\`${cell(f.check)}\`) | \`${cell(f.file)}:${f.line}\` |`);
      }
    } else {
      lines.push(`Slither was requested and did not run: ${cell(sl.error)}`);
    }
    lines.push("");
  }

  lines.push("---");
  lines.push("");
  lines.push(
    "Automated detectors find known vulnerability patterns. They do not judge business logic, economic design, key management or integrations, " +
    `and a finding is a shape to confirm, not a proven exploit. A signed, human-reviewed audit is a separate engagement: ${AUDIT_URL}`
  );
  lines.push("");
  lines.push(`_Generated by saferico-audit-mcp${version ? ` ${version}` : ""}. The scan ran locally; no source left this machine._`);
  lines.push("");
  return lines.join("\n");
}

/** Code for a finding from a stored snapshot, as plain numbered lines. */
export function snippetFrom(sources) {
  return (f) => {
    const src = sources && sources[f.file];
    if (src == null) return null;
    return excerpt(src, f.line, { context: 3 }).text;
  };
}
