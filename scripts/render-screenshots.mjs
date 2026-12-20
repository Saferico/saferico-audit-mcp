#!/usr/bin/env node
/**
 * Turn a real transcript into the images in docs/.
 *
 * The input is docs/demo-output.txt — the actual output of `node scripts/demo.mjs`,
 * captured from a real MCP session against a real scan. Nothing here invents a
 * line of it; this script only decides where each panel breaks and colours the
 * words a terminal would colour. Re-run after changing the demo:
 *
 *   node scripts/demo.mjs > docs/demo-output.txt
 *   node scripts/render-screenshots.mjs
 *   google-chrome --headless --hide-scrollbars --window-size=1180,<h> \
 *     --screenshot=docs/screenshot-scan.png docs/screenshot-scan.html
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const transcript = fs.readFileSync(path.join(root, "docs", "demo-output.txt"), "utf8").replace(/\r/g, "");

/* Split on the rules the demo prints, so a panel boundary is a section the
   server actually emitted rather than a line count that drifts. */
const RULE = /^─{40,}$/;
const lines = transcript.split("\n");
const sections = [];
let current = null;
for (let i = 0; i < lines.length; i++) {
  if (RULE.test(lines[i])) {
    const title = (lines[i + 1] || "").trim();
    current = { title, body: [] };
    sections.push(current);
    i += 2; // skip the title and the closing rule
    continue;
  }
  if (current) current.body.push(lines[i]);
}

const esc = (s) => s.replace(/&/g, "&amp;").replace(/</g, "&lt;").replace(/>/g, "&gt;");

/* Wrap the few very long lines (a detector's own fix guidance runs to 200
   characters) so a panel does not clip the end of the sentence. The words are
   the server's; only the line breaks are added, and they are added at word
   boundaries with a hanging indent so the shape still reads as a transcript. */
const MAX_COLS = 112;
const wrap = (line) => {
  if (line.length <= MAX_COLS) return [line];
  const indent = (line.match(/^\s*/) || [""])[0].length;
  const hanging = " ".repeat(Math.min(indent + 6, 24));
  const words = line.trimStart().split(" ");
  const out = [];
  let cur = line.slice(0, indent) + words[0];
  for (const w of words.slice(1)) {
    if (cur.length + 1 + w.length > MAX_COLS) {
      out.push(cur);
      cur = hanging + w;
    } else {
      cur += " " + w;
    }
  }
  out.push(cur);
  return out;
};

const paint = (line) => {
  let out = esc(line);
  out = out.replace(/\b(CRITICAL)\b/g, '<span class="critical">$1</span>');
  out = out.replace(/\b(HIGH)\b/g, '<span class="high">$1</span>');
  out = out.replace(/\b(MEDIUM)\b/g, '<span class="medium">$1</span>');
  out = out.replace(/\b(LOW)\b/g, '<span class="low">$1</span>');
  out = out.replace(/\b(IMPROVED|UNCHANGED)\b/g, '<span class="ok">$1</span>');
  out = out.replace(/\b(FAIL|WORSE)\b/g, '<span class="critical">$1</span>');
  out = out.replace(/(https:\/\/saferico\.com)/g, '<span class="link">$1</span>');
  out = out.replace(/^(\s*)(\d+\.\s\[)/, '$1<span class="step">$2</span>');
  out = out.replace(/(saferico_[a-z_]+)/g, '<span class="tool">$1</span>');
  return out || "&nbsp;";
};

const frame = (title, body) => `<!doctype html>
<html><head><meta charset="utf-8"><title>${esc(title)}</title>
<style>
  :root { color-scheme: dark; }
  * { box-sizing: border-box; }
  body { margin: 0; padding: 28px; background: #0d1117; font: 15px/1.55 ui-monospace, SFMono-Regular, Menlo, Consolas, monospace; }
  .window { background: #161b22; border: 1px solid #30363d; border-radius: 10px; overflow: hidden; box-shadow: 0 18px 50px rgba(0,0,0,.45); }
  .bar { display: flex; align-items: center; gap: 8px; padding: 11px 14px; background: #1c2129; border-bottom: 1px solid #30363d; }
  .dot { width: 11px; height: 11px; border-radius: 50%; }
  .r { background: #ff5f57 } .y { background: #febc2e } .g { background: #28c840 }
  .name { margin-left: 8px; color: #8b949e; font-size: 13px; }
  pre { margin: 0; padding: 20px 22px; color: #e6edf3; white-space: pre; overflow: hidden; }
  .critical { color: #ff7b72; font-weight: 700 }
  .high { color: #ffa657; font-weight: 700 }
  .medium { color: #e3b341 }
  .low { color: #79c0ff }
  .ok { color: #3fb950; font-weight: 700 }
  .link { color: #79c0ff; text-decoration: underline }
  .tool { color: #d2a8ff }
  .step { color: #d2a8ff; font-weight: 700 }
</style></head>
<body><div class="window">
  <div class="bar"><span class="dot r"></span><span class="dot y"></span><span class="dot g"></span>
    <span class="name">claude-code — saferico-audit-mcp (MCP stdio) — ${esc(title)}</span></div>
  <pre>${body.flatMap(wrap).map(paint).join("\n")}</pre>
</div></body></html>`;

const find = (needle) => sections.find((s) => s.title.includes(needle));

const panels = [
  {
    file: "screenshot-scan",
    title: "scan + triage",
    parts: [find("connected"), find("saferico_scan ·"), find("saferico_triage ·")],
  },
  {
    file: "screenshot-finding",
    title: "outline, catalogue and one finding",
    parts: [find("saferico_outline ·"), find("saferico_detectors ·"), find("saferico_finding ·"), find("saferico_detector ·")],
  },
  {
    file: "screenshot-verify",
    title: "verify the fix + scan only what changed",
    parts: [find("saferico_verify_fix ·"), find("saferico_scan_diff ·")],
  },
  {
    file: "screenshot-sarif",
    title: "SARIF + the audit brief",
    parts: [find("saferico_sarif ·"), find("saferico_audit_brief ·")],
  },
];

for (const panel of panels) {
  const body = [];
  for (const part of panel.parts) {
    if (!part) continue;
    if (body.length) body.push("");
    body.push(`── ${part.title} ${"─".repeat(Math.max(0, 68 - part.title.length))}`);
    body.push(...part.body);
  }
  const html = frame(panel.title, body);
  fs.writeFileSync(path.join(root, "docs", `${panel.file}.html`), html);
  const height = Math.round(body.flatMap(wrap).length * 23.3 + 120);
  console.log(`${panel.file}.html  lines=${body.flatMap(wrap).length}  window-size=1240,${height}`);
}
