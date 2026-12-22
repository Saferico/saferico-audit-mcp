/**
 * The pull-request comment: what this change adds, in the place reviewers
 * already read.
 *
 * Paid CI scanners post on the pull request; SARIF alone lands in the
 * Security tab, which most reviewers never open. One comment per pull
 * request, found again by a hidden marker and edited in place on every push,
 * so a busy branch does not collect twenty bot comments.
 */

export const MARKER = "<!-- saferico-audit-mcp -->";

const ORDER = ["critical", "high", "medium", "low", "info"];
const ICON = { critical: "🔴", high: "🟠", medium: "🟡", low: "🔵", info: "⚪" };
const cell = (s) => String(s == null ? "" : s).replace(/\r?\n/g, " ").replace(/\|/g, "\\|").replace(/</g, "&lt;");

/**
 * @param {object} report  the JSON export of a scan (format "json")
 * @param {{repoUrl?: string, sha?: string, prefix?: string, limit?: number}} opts
 *   prefix is the path from the repository root to the scanned folder, so a
 *   finding links to the right line of the right file at the right commit.
 */
export function commentBody(report, { repoUrl = "", sha = "", prefix = "", limit = 25 } = {}) {
  const counts = report.counts || {};
  const findings = report.findings || [];
  const suppressed = report.suppressed || [];
  const verdict = String((report.gate && report.gate.verdict) || "unknown").toUpperCase();
  const link = (f) => {
    const file = [prefix, f.file].filter(Boolean).join("/").replace(/\/+/g, "/").replace(/^\.\//, "");
    const label = `${f.file}:${f.line}`;
    return repoUrl && sha ? `[\`${cell(label)}\`](${repoUrl}/blob/${sha}/${encodeURI(file)}#L${Number(f.line) || 1})` : `\`${cell(label)}\``;
  };
  const lines = [MARKER, `### SaferICO: gate ${verdict === "FAIL" ? "❌ FAIL" : "✅ PASS"} at \`${cell(report.failOn || "high")}\``, ""];
  lines.push(ORDER.map((s) => `${ICON[s]} ${counts[s] || 0} ${s}`).join(" · ") + (suppressed.length ? ` · ${suppressed.length} suppressed` : ""));
  if (report.scope && report.scope.base) lines.push("", `Scanned only the files this change touched (against \`${cell(report.scope.base)}\`).`);
  lines.push("");
  if (findings.length) {
    lines.push("| | Finding | Where |", "| --- | --- | --- |");
    for (const f of findings.slice(0, limit)) {
      lines.push(`| ${ICON[f.sev] || ""} ${cell(f.sev)} | ${cell(f.title)} (\`${cell(f.id)}\`)${f.fn ? ` in \`${cell(f.fn)}()\`` : ""} | ${link(f)} |`);
    }
    if (findings.length > limit) lines.push("", `…and ${findings.length - limit} more in the SARIF upload and the job summary.`);
  } else {
    lines.push("No active findings in what was scanned.");
  }
  if (suppressed.length) {
    lines.push("", "<details><summary>Suppressed with a reason</summary>", "");
    for (const f of suppressed.slice(0, limit)) lines.push(`- ${cell(f.title)} (\`${cell(f.id)}\`) at ${link(f)}: ${cell(f.suppressed && f.suppressed.reason)}`);
    lines.push("", "</details>");
  }
  lines.push("", "<sub>Automated detector pass by [saferico-audit-mcp](https://github.com/Saferico/saferico-audit-mcp), run on the CI runner. It finds known patterns, not business-logic flaws. A signed human audit: https://saferico.com</sub>");
  return lines.join("\n");
}
