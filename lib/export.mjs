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

/** How each proof verdict reads in a report. */
export const PROOF_TEXT = {
  proven: "proven exploitable: a generated Foundry test attacked the contract and the exploit's effect happened",
  not_reproduced: "not reproduced: the generated attack ran and its effect did not happen, which often means a false positive",
  no_assertion: "a test ran, but it asserts nothing yet",
  compile_error: "the generated test did not compile here",
  timeout: "the generated test ran too long",
  forge_missing: "not run: Foundry is not installed",
};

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
    r.properties = { ...(r.properties || {}), ref: f.ref, severity: f.sev, ...(f.fn ? { function: f.fn } : {}), ...(f.proof ? { proof: f.proof.verdict, ...(f.proof.test_name ? { proofTest: f.proof.test_name } : {}) } : {}) };
    if (f.proof && f.proof.verdict === "proven" && r.message && r.message.text) r.message.text = `[Proven exploitable by a Foundry test] ${r.message.text}`;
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
  lines.push(`# SaferICO findings report: ${name}`);
  lines.push("");
  lines.push(
    `Engine ${r.engine?.version ?? "?"} (${r.engine?.detectors ?? "?"} detectors), run locally. ` +
    `Gate at \`${r.failOn || "high"}\`: **${String(view.gate.verdict).toUpperCase()}**. ${view.gate.reason}`
  );
  lines.push("");
  lines.push(ORDER.map((s) => `${counts[s] || 0} ${s}`).join(" · ") + `. ${view.active.length} active, ${view.suppressed.length} suppressed`);
  lines.push("");

  if (view.active.length) {
    lines.push("| Ref | Severity | Finding | Location |");
    lines.push("| --- | --- | --- | --- |");
    for (const f of view.active) lines.push(`| ${f.ref} | ${f.sev} | ${cell(f.title)} (\`${cell(f.id)}\`)${f.proof && f.proof.verdict === "proven" ? " ✅ proven" : ""} | \`${cell(f.file)}:${f.line}\`${f.fn ? ` ${cell(f.fn)}()` : ""} |`);
    lines.push("");
  }

  for (const f of view.active) {
    lines.push(`## ${f.ref} · ${String(f.sev).toUpperCase()} · ${f.title}`);
    lines.push("");
    lines.push(`- Detector: \`${f.id}\`${f.swc ? ` · SWC-${f.swc}` : ""}${f.cwe ? ` · CWE-${f.cwe}` : ""}`);
    lines.push(`- Location: \`${f.file}:${f.line}\`${f.fn ? ` in \`${f.fn}()\`` : ""}`);
    if (Array.isArray(f.confirmedBy) && f.confirmedBy.length) lines.push(`- Also reported by: ${f.confirmedBy.join(", ")}`);
    if (f.proof) lines.push(`- Proof: ${PROOF_TEXT[f.proof.verdict] || f.proof.verdict}${f.proof.test_name ? ` (\`${f.proof.test_name}\`)` : ""}`);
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

/* ------------------------------- html ---------------------------------- */

const esc = (s) => String(s == null ? "" : s)
  .replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;").replace(/"/g, "&quot;").replace(/'/g, "&#39;");

const SEV_COLOR = { critical: "#b42318", high: "#c4320a", medium: "#b54708", low: "#175cd3", info: "#475467" };

/**
 * One self-contained HTML file: no script, no external font, no request of
 * any kind when it is opened, so it can be mailed to a client or attached to
 * a ticket and it reads the same everywhere. Every value from a scan is
 * escaped: a contract can name a function `<script>` and the report stays a
 * report.
 */
export function htmlReport(entry, view, { project = "", version = "", snippet = (f) => null } = {}) {
  const r = entry.result;
  const name = project || entry.label || entry.target || "contract";
  const counts = view.counts;
  const chip = (sev, n) => `<span class="chip" style="--c:${SEV_COLOR[sev]}"><b>${n}</b> ${sev}</span>`;
  const verdict = String(view.gate.verdict).toUpperCase();
  const rows = view.active.map((f) => `
      <tr><td>${esc(f.ref)}</td><td><span class="sev" style="--c:${SEV_COLOR[f.sev] || "#475467"}">${esc(f.sev)}</span></td>
      <td><a href="#${esc(f.ref)}">${esc(f.title)}</a>${f.proof && f.proof.verdict === "proven" ? ' <span class="proven">proven</span>' : ""}<div class="muted">${esc(f.id)}</div></td>
      <td><code>${esc(f.file)}:${esc(f.line)}</code>${f.fn ? `<div class="muted">${esc(f.fn)}()</div>` : ""}</td></tr>`).join("");
  const cards = view.active.map((f) => {
    const code = snippet(f);
    return `
    <section class="card" id="${esc(f.ref)}">
      <h3><span class="sev" style="--c:${SEV_COLOR[f.sev] || "#475467"}">${esc(f.sev)}</span> ${esc(f.ref)} · ${esc(f.title)}</h3>
      <p class="muted"><code>${esc(f.id)}</code>${f.swc ? ` · SWC-${esc(String(f.swc).replace(/^SWC-/i, ""))}` : ""}${f.cwe ? ` · CWE-${esc(String(f.cwe).replace(/^CWE-/i, ""))}` : ""} · <code>${esc(f.file)}:${esc(f.line)}</code>${f.fn ? ` in <code>${esc(f.fn)}()</code>` : ""}${f.confidence ? ` · ${esc(f.confidence.level)}` : ""}</p>
      ${f.proof ? `<p class="${f.proof.verdict === "proven" ? "proofok" : "muted"}"><b>Proof.</b> ${esc(PROOF_TEXT[f.proof.verdict] || f.proof.verdict)}${f.proof.test_name ? ` (<code>${esc(f.proof.test_name)}</code>)` : ""}</p>` : ""}
      ${f.detail ? `<p><b>Why it fired.</b> ${esc(f.detail)}</p>` : ""}
      ${f.explanation || f.description ? `<p><b>What it means.</b> ${esc(f.explanation || f.description)}</p>` : ""}
      ${code ? `<pre><code>${esc(code)}</code></pre>` : ""}
      ${f.fix_code ? `<details><summary>Fix example</summary><pre><code>${esc(f.fix_code)}</code></pre></details>` : ""}
    </section>`;
  }).join("");
  const sup = view.suppressed.length ? `
    <h2>Suppressed findings (${view.suppressed.length})</h2>
    <p class="muted">Marked by the team as reviewed and not a bug, or present in the baseline. They do not count toward the gate and are listed so a reviewer can check each decision.</p>
    <table><thead><tr><th>Ref</th><th>Severity</th><th>Finding</th><th>Location</th><th>How</th><th>Reason</th></tr></thead><tbody>
    ${view.suppressed.map((f) => `<tr><td>${esc(f.ref)}</td><td>${esc(f.sev)}</td><td>${esc(f.title)} <span class="muted">${esc(f.id)}</span></td><td><code>${esc(f.file)}:${esc(f.line)}</code></td><td>${esc(f.suppressed.by)}</td><td>${esc(f.suppressed.reason)}</td></tr>`).join("")}
    </tbody></table>` : "";
  const prec = r.precision && (r.precision.dropped || []).length
    ? `<p class="muted">The precision pass removed ${r.precision.dropped.length} finding(s) whose mitigation is in the scanned source, and downgraded ${(r.precision.downgraded || []).length}. Each one is listed in the JSON export with its rule and reason.</p>` : "";
  return `<!DOCTYPE html>
<html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>SaferICO findings report: ${esc(name)}</title>
<style>
  :root { color-scheme: light; font-family: ui-sans-serif, system-ui, -apple-system, "Segoe UI", sans-serif; color: #101828; }
  body { max-width: 980px; margin: 32px auto; padding: 0 20px; line-height: 1.5; }
  h1 { font-size: 26px; margin: 0 0 4px; } h2 { font-size: 19px; margin-top: 36px; } h3 { font-size: 16px; margin: 0 0 6px; }
  .muted { color: #667085; font-size: 13px; }
  .chips { display: flex; gap: 8px; flex-wrap: wrap; margin: 16px 0; }
  .chip { border: 1px solid var(--c); color: var(--c); border-radius: 999px; padding: 2px 12px; font-size: 13px; }
  .sev { background: var(--c); color: #fff; border-radius: 4px; padding: 1px 7px; font-size: 12px; text-transform: uppercase; }
  .proven { background: #067647; color: #fff; border-radius: 4px; padding: 1px 6px; font-size: 11px; text-transform: uppercase; }
  .proofok { color: #067647; }
  .gate { display: inline-block; padding: 6px 12px; border-radius: 6px; font-weight: 600; }
  .gate.fail { background: #fef3f2; color: #b42318; } .gate.pass { background: #ecfdf3; color: #067647; }
  table { border-collapse: collapse; width: 100%; font-size: 14px; } th, td { text-align: left; padding: 7px 8px; border-bottom: 1px solid #eaecf0; vertical-align: top; }
  .card { border: 1px solid #eaecf0; border-radius: 10px; padding: 16px 18px; margin: 14px 0; }
  pre { background: #f8f9fc; border: 1px solid #eaecf0; border-radius: 8px; padding: 10px 12px; overflow-x: auto; font-size: 12.5px; }
  code { font-family: ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  a { color: #175cd3; text-decoration: none; }
  footer { margin: 40px 0 20px; font-size: 13px; color: #667085; border-top: 1px solid #eaecf0; padding-top: 14px; }
  @media print { .card { break-inside: avoid; } a { color: inherit; } }
</style></head><body>
<h1>SaferICO findings report: ${esc(name)}</h1>
<div class="muted">Engine ${esc(r.engine?.version ?? "?")} · ${esc(r.engine?.detectors ?? "?")} detectors · ${esc(r.files ?? 0)} file(s) · generated ${esc(new Date().toISOString().slice(0, 10))}${entry.onchain ? ` · ${esc(entry.onchain.address)} on chain ${esc(entry.onchain.chain_id)}` : ""}</div>
<p><span class="gate ${view.gate.verdict === "fail" ? "fail" : "pass"}">Gate at ${esc(r.failOn || "high")}: ${esc(verdict)}</span> <span class="muted">${esc(view.gate.reason)}</span></p>
<div class="chips">${ORDER.map((s) => chip(s, counts[s] || 0)).join("")}</div>
${prec}
${view.active.length ? `<h2>Findings (${view.active.length})</h2><table><thead><tr><th>Ref</th><th>Severity</th><th>Finding</th><th>Location</th></tr></thead><tbody>${rows}</tbody></table>${cards}` : "<p>No active findings. Read the limits below before treating that as clean.</p>"}
${sup}
<footer>
  Automated detectors find known vulnerability patterns. They do not judge business logic, economic design, key management or integrations,
  and a finding is a shape to confirm, not a proven exploit. A signed, human-reviewed audit is a separate engagement:
  <a href="${esc(AUDIT_URL)}">${esc(AUDIT_URL)}</a>.<br>
  Generated by saferico-audit-mcp${version ? ` ${esc(version)}` : ""}. The scan ran locally; no source left the machine.
</footer>
</body></html>
`;
}
