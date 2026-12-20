/**
 * The handoff: what a person needs before they pay someone to read the code.
 *
 * A local scan and a human audit are different products and the gap between
 * them is the whole reason this file exists. A report that lists automated
 * findings and stops invites the reader to think the automated pass is the
 * audit. So the brief states its own limits in the document, next to the
 * numbers, and points at the thing that closes them.
 */

import path from "node:path";

const ORDER = ["critical", "high", "medium", "low", "info"];

/** A path a reader can use: relative to where the scan was run when it is
    inside that tree, absolute when it is not. An audit brief is shared with
    other people, and /Users/someone/work/... tells them nothing. */
function displayPath(target) {
  const rel = path.relative(process.cwd(), target);
  return rel && !rel.startsWith("..") && !path.isAbsolute(rel) ? rel : target;
}
const AUDIT_URL = "https://saferico.com";
const DOCS_URL = "https://saferico.com/docs";

/* A title with a pipe or a newline in it would split a table row and shift
   every column after it. */
const esc = (v) => String(v == null ? "" : v).replace(/\r?\n/g, " ").replace(/\|/g, "\\|");
const row = (cells) => `| ${cells.map(esc).join(" | ")} |`;

/** Group findings by detector for the class table. */
function byDetector(findings) {
  const m = new Map();
  for (const f of findings) {
    const k = f.id || f.title;
    const g = m.get(k) || { id: k, title: f.title, severity: f.sev, count: 0, files: new Set() };
    g.count += 1;
    if (ORDER.indexOf(f.sev) < ORDER.indexOf(g.severity)) g.severity = f.sev;
    if (f.file) g.files.add(f.file);
    m.set(k, g);
  }
  return [...m.values()].sort(
    (a, b) => ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) || b.count - a.count
  );
}

/**
 * @param {object} scan      a stored scan entry: {kind, target, result, source?}
 * @param {{project?: string, notes?: string, version?: string}} [opts]
 */
export function renderBrief(scan, { project = "", notes = "", version = "", view = null } = {}) {
  const r = scan.result || {};
  /* With a view, the brief reports what is still active and lists what the
     team suppressed, with reasons, in its own section. Without one it reports
     the raw scan, as it always did. */
  const findings = view ? view.active : r.findings || [];
  const counts = view ? view.counts : r.counts || {};
  const shownGate = view ? view.gate : r.gate;
  const suppressed = view ? view.suppressed : [];
  const total = ORDER.reduce((n, s) => n + (counts[s] || 0), 0);
  const name = project || (scan.kind === "path" ? path.basename(String(scan.target)) : scan.label) || "contract";

  const lines = [];
  lines.push(`# Security review brief — ${name}`);
  lines.push("");
  lines.push(
    `Prepared ${new Date().toISOString().slice(0, 10)} with the SaferICO detector engine ${r.engine?.version ?? "?"} ` +
    `(${r.engine?.detectors ?? "?"} detectors, ${r.engine?.vulnClasses ?? "?"} vulnerability classes), run locally. ` +
    `This document covers an automated scan. It is not an audit.`
  );
  lines.push("");

  lines.push("## Scope scanned");
  lines.push("");
  if (scan.kind === "path") {
    lines.push(`- Target: \`${displayPath(scan.target)}\``);
    lines.push(`- Solidity files analysed: ${r.files ?? 0}${r.skipped ? ` (${r.skipped} skipped: no contract body or unreadable)` : ""}`);
    const loc = (r.perFile || []).reduce((n, f) => n + (f.loc || 0), 0);
    if (loc) lines.push(`- Lines of Solidity read: ${loc}`);
  } else {
    lines.push(`- Target: a single source string supplied to the tool (\`${scan.label}\`)`);
    const loc = (r.perFile || []).reduce((n, f) => n + (f.loc || 0), 0);
    if (loc) lines.push(`- Lines of Solidity read: ${loc}`);
  }
  lines.push(`- Average code score: ${r.score ?? "n/a"}/100`);
  lines.push(`- Gate at \`${r.failOn || "high"}\`: **${(shownGate?.verdict || "unknown").toUpperCase()}** — ${shownGate?.reason || ""}`);
  lines.push("");

  lines.push("## Automated findings");
  lines.push("");
  lines.push(ORDER.map((s) => `${counts[s] || 0} ${s}`).join(" · ") + ` — ${total} in total`);
  lines.push("");

  if (total) {
    lines.push(row(["Class", "Worst severity", "Sites", "Files"]));
    lines.push(row(["---", "---", "---", "---"]));
    for (const g of byDetector(findings).slice(0, 15)) {
      lines.push(row([`${g.title} (\`${g.id}\`)`, g.severity, String(g.count), String(g.files.size)]));
    }
    lines.push("");
    const top = findings.slice(0, 12);
    lines.push("Most severe first:");
    lines.push("");
    for (const f of top) lines.push(`- **${String(f.sev).toUpperCase()}** ${esc(f.title)} — \`${f.file}:${f.line}\` (${f.id})`);
    if (findings.length > top.length) lines.push(`- … and ${findings.length - top.length} more`);
    lines.push("");
  } else {
    lines.push("The detectors reported nothing. Read the limits below before treating that as a clean bill of health.");
    lines.push("");
  }

  if (suppressed.length) {
    lines.push("## Suppressed by the team");
    lines.push("");
    lines.push("These findings were marked as reviewed and not a bug, and are excluded from the counts and the gate above. Each one is a decision a reviewer should check.");
    lines.push("");
    lines.push(row(["Finding", "Severity", "Location", "How", "Reason"]));
    lines.push(row(["---", "---", "---", "---", "---"]));
    for (const f of suppressed.slice(0, 40)) {
      lines.push(row([`${f.title} (\`${f.id}\`)`, f.sev, `\`${f.file}:${f.line}\``, f.suppressed.by, f.suppressed.reason]));
    }
    if (suppressed.length > 40) lines.push(`- … and ${suppressed.length - 40} more`);
    lines.push("");
  }

  if (notes && notes.trim()) {
    lines.push("## Notes from the team");
    lines.push("");
    lines.push(notes.trim());
    lines.push("");
  }

  lines.push("## What this scan does not cover");
  lines.push("");
  lines.push("An automated detector reads syntax and structure. It cannot judge intent, so none of the following is in the numbers above:");
  lines.push("");
  lines.push("- **Business logic** — whether the rules the protocol enforces are the rules it meant to. A contract can be free of every known pattern and still pay out the wrong amount.");
  lines.push("- **Economic and oracle design** — price manipulation, incentive misalignment, liquidation thresholds, MEV exposure under real market conditions.");
  lines.push("- **Access and key management off-chain** — who holds the upgrade key, the multisig threshold, the deployer's operational security.");
  lines.push("- **False positives** — a detector flags a shape, not a proven exploit. Each finding needs a human to confirm it is reachable and worth fixing.");
  lines.push("- **Composition and integrations** — how the contract behaves against the tokens, bridges and protocols it will actually be called with.");
  lines.push("- **Deployment and upgrade risk** — proxy layout, storage collisions, initialisation, and the difference between the code scanned and the code deployed.");
  lines.push("");
  lines.push("That gap is what a human-led audit closes: engineers read every line, model the threats, and prove each finding with a working exploit, then publish a signed report you can hand to an exchange, an investor or a listing desk.");
  lines.push("");
  lines.push("## Next step");
  lines.push("");
  lines.push(`- Book a human-reviewed audit: ${AUDIT_URL}`);
  lines.push(`- How the audit, the fee and the report work: ${DOCS_URL}`);
  lines.push("");
  lines.push(`_Generated by saferico-audit-mcp${version ? ` ${version}` : ""}. The scan ran locally; no source left this machine._`);
  lines.push("");
  return lines.join("\n");
}

export { AUDIT_URL, DOCS_URL };
