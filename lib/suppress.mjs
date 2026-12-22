/**
 * False positives, handled on the record.
 *
 * A heuristic scanner is loud on purpose, and a team that cannot mark a
 * finding "reviewed, not a bug" stops reading the scanner at all. Paid tools
 * sell this as "finding exclusions". Here it is three plain mechanisms, and
 * none of them makes a finding disappear: a suppressed finding leaves the gate
 * and the fix plan, and stays in every report under its own heading, with the
 * reason someone gave for it. An auditor reading the brief sees exactly what
 * the team chose to wave through.
 *
 *   1. Inline, in the Solidity itself:
 *        // saferico-disable-next-line SAFE-0012 -- owner is a timelock
 *        function setFee(uint256 f) external { ... }
 *      `saferico-disable-line` works as a trailing comment on the same line,
 *      and `saferico-disable-file` anywhere in the file covers the whole file.
 *      No detector id means every detector. Text after `--` is the reason.
 *
 *   2. A `.saferico-ignore.json` file in the scanned directory or any parent
 *      up to the repository root:
 *        { "ignore": [ { "detector": "SAFE-0012", "file": "src/Fee.sol",
 *                        "function": "setFee", "reason": "owner is a timelock" } ] }
 *      `file` accepts a substring or a glob (`src/**`); `detector`, `file` and
 *      `function` are all optional, but an entry must give at least one of
 *      them and a reason. An entry that matches everything is refused.
 *
 *   3. In the session, with the saferico_dismiss tool, which also prints the
 *      ignore-file entry so the decision can be committed.
 *
 * Lines are matched as the engine reports them. A function-level finding is
 * reported on the function's declaration line, so the comment goes directly
 * above the `function` keyword.
 */
import { plain } from "./text.mjs";
import { baselineBudget, baselineKey } from "./baseline.mjs";
import fs from "node:fs";
import path from "node:path";
import { gate as gateOf, SEVERITIES } from "saferico";

export const IGNORE_FILE = ".saferico-ignore.json";

const DIRECTIVE = /saferico-disable-(next-line|line|file)\b([^\n]*)/g;

/** Parse the ids and reason that follow a directive. */
function parseTail(tail) {
  const raw = String(tail || "").replace(/\*\/.*$/, "");
  const [idsPart, ...rest] = raw.split("--");
  const ids = idsPart
    .split(/[\s,]+/)
    .map((s) => s.trim())
    .filter((s) => /^[A-Za-z][\w.-]*$/.test(s));
  const reason = rest.join("--").trim() || null;
  return { ids, reason };
}

/**
 * Inline directives in one file.
 * @returns {Array<{scope: "line"|"file", line: number|null, ids: string[], reason: string|null, at: number}>}
 */
export function parseInline(source) {
  const out = [];
  const lines = String(source == null ? "" : source).split("\n");
  for (let i = 0; i < lines.length; i++) {
    const text = lines[i];
    if (!text.includes("saferico-disable-")) continue;
    // Only inside a comment: a string literal that mentions the word is not a directive.
    const commentAt = Math.min(
      ...[text.indexOf("//"), text.indexOf("/*"), /^\s*\*/.test(text) ? text.search(/\*/) : -1].filter((n) => n >= 0),
      Infinity
    );
    if (!Number.isFinite(commentAt)) continue;
    DIRECTIVE.lastIndex = 0;
    let m;
    while ((m = DIRECTIVE.exec(text))) {
      if (m.index < commentAt) continue;
      const { ids, reason } = parseTail(m[2]);
      const kind = m[1];
      if (kind === "file") out.push({ scope: "file", line: null, ids, reason, at: i + 1 });
      else if (kind === "line") out.push({ scope: "line", line: i + 1, ids, reason, at: i + 1 });
      else {
        // next-line skips blank lines and further comment lines, so a short
        // stack of directives above one function all apply to it.
        let j = i + 1;
        while (j < lines.length && (/^\s*$/.test(lines[j]) || /^\s*(\/\/|\/\*|\*)/.test(lines[j]))) j++;
        out.push({ scope: "line", line: j + 1, ids, reason, at: i + 1 });
      }
    }
  }
  return out;
}

/** Glob or substring match, the same rules saferico's --exclude uses. */
export function pathMatches(rel, pattern) {
  if (!pattern) return true;
  const p = String(pattern).replace(/\\/g, "/");
  const r = String(rel || "").replace(/\\/g, "/");
  if (!/[*?]/.test(p)) return r === p || r.endsWith("/" + p) || r.includes(p);
  let src = "";
  for (let i = 0; i < p.length; i++) {
    const c = p[i];
    if (c === "*" && p[i + 1] === "*") {
      if (p[i + 2] === "/") { src += "(?:.*/)?"; i += 2; } else { src += ".*"; i += 1; }
    } else if (c === "*") src += "[^/]*";
    else if (c === "?") src += "[^/]";
    else src += c.replace(/[.+^${}()|[\]\\/]/g, "\\$&");
  }
  return new RegExp("^(?:.*/)?" + src + "$").test(r);
}

/**
 * Find and read the nearest ignore file, walking up from `start` to the first
 * directory that holds `.git` (the repository root) or the filesystem root.
 * @returns {{path: string|null, rules: object[], warnings: string[]}}
 */
export function loadIgnoreFile(start) {
  const warnings = [];
  if (!start) return { path: null, rules: [], warnings };
  let dir = path.resolve(start);
  try { if (!fs.statSync(dir).isDirectory()) dir = path.dirname(dir); } catch { return { path: null, rules: [], warnings }; }

  for (let depth = 0; depth < 25; depth++) {
    const candidate = path.join(dir, IGNORE_FILE);
    if (fs.existsSync(candidate)) {
      let parsed;
      try {
        parsed = JSON.parse(fs.readFileSync(candidate, "utf8"));
      } catch (e) {
        warnings.push(`${IGNORE_FILE} at ${candidate} is not valid JSON and was ignored: ${(e && e.message) || e}`);
        return { path: candidate, rules: [], warnings };
      }
      const list = Array.isArray(parsed) ? parsed : Array.isArray(parsed && parsed.ignore) ? parsed.ignore : [];
      const rules = [];
      list.forEach((r, i) => {
        if (!r || typeof r !== "object") { warnings.push(`${IGNORE_FILE} entry ${i + 1} is not an object; skipped.`); return; }
        const detector = typeof r.detector === "string" ? r.detector.trim() : "";
        const file = typeof r.file === "string" ? r.file.trim() : "";
        const fn = typeof r.function === "string" ? r.function.trim() : "";
        const reason = typeof r.reason === "string" ? r.reason.trim() : "";
        if (!detector && !file && !fn) {
          warnings.push(`${IGNORE_FILE} entry ${i + 1} names no detector, file or function, so it would hide everything and was refused.`);
          return;
        }
        if (!reason) {
          warnings.push(`${IGNORE_FILE} entry ${i + 1} has no reason, so it was refused. Say why the finding is not a bug.`);
          return;
        }
        rules.push({ detector: detector || null, file: file || null, function: fn || null, reason });
      });
      return { path: candidate, rules, warnings };
    }
    if (fs.existsSync(path.join(dir, ".git"))) break;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return { path: null, rules: [], warnings };
}

/** Stable identity of a finding that survives line shifts. */
export const findingKey = (f) => `${f.id || f.title}|${f.file}|${f.fn || ""}`;

/**
 * Split findings into active and suppressed.
 *
 * @param {object[]} findings
 * A baseline is applied last: a finding the team already reviewed keeps that
 * reason, and only what is left can be counted against the baseline.
 *
 * @param {{sources?: Record<string,string>, rules?: object[], dismissed?: Array<{key: string, reason: string}>, baseline?: object}} ctx
 */
export function applySuppressions(findings, { sources = {}, rules = [], dismissed = [], baseline = null } = {}) {
  const budget = baselineBudget(baseline);
  const inlineByFile = new Map();
  const inlineFor = (file) => {
    if (!inlineByFile.has(file)) inlineByFile.set(file, sources[file] != null ? parseInline(sources[file]) : []);
    return inlineByFile.get(file);
  };
  const dismissedByKey = new Map(dismissed.map((d) => [d.key, d]));

  const active = [];
  const suppressed = [];
  for (const f of findings || []) {
    let hit = null;

    for (const d of inlineFor(f.file)) {
      const idOk = !d.ids.length || d.ids.some((x) => x.toLowerCase() === String(f.id).toLowerCase());
      if (!idOk) continue;
      if (d.scope === "file" || d.line === f.line) {
        hit = { by: "inline", reason: d.reason || "inline saferico-disable comment (no reason given)", at: `${f.file}:${d.at}` };
        break;
      }
    }

    if (!hit) {
      for (const r of rules) {
        if (r.detector && r.detector.toLowerCase() !== String(f.id).toLowerCase()) continue;
        if (r.file && !pathMatches(f.file, r.file)) continue;
        if (r.function && r.function !== (f.fn || "")) continue;
        hit = { by: "ignore-file", reason: r.reason };
        break;
      }
    }

    if (!hit) {
      const d = dismissedByKey.get(findingKey(f));
      if (d) hit = { by: "dismissed", reason: d.reason };
    }

    if (!hit && budget.size) {
      const k = baselineKey(f);
      const left = budget.get(k) || 0;
      if (left > 0) {
        budget.set(k, left - 1);
        hit = { by: "baseline", reason: `pre-existing: in the baseline${baseline.created ? ` written ${baseline.created}` : ""}, not introduced by this change` };
      }
    }

    if (hit) suppressed.push({ ...f, suppressed: hit });
    else active.push(f);
  }
  return { active, suppressed };
}

export function countOf(list) {
  const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
  for (const f of list) {
    const s = SEVERITIES.includes(f.sev) ? f.sev : "info";
    c[s] += 1;
  }
  return c;
}

/**
 * The gate over what is still active. When Slither ran with gate "add", the
 * findings only Slither saw still count. They are not SaferICO's to suppress.
 */
export function effectiveGate(result, activeCounts) {
  const counts = { ...activeCounts };
  const sl = result && result.slither;
  if (sl && sl.ran && sl.gate !== "off" && sl.counts && result.counts) {
    for (const k of Object.keys(counts)) {
      counts[k] += Math.max(0, (Number(sl.counts[k]) || 0) - (Number(result.counts[k]) || 0));
    }
  }
  const gate = gateOf(counts, result.failOn || "high");
  return { counts, gate: { ...gate, reason: plain(gate.reason) } };
}

/** The ignore-file entry that records one dismissal, ready to commit. */
export function ignoreEntry(f, reason) {
  return { detector: f.id, file: f.file, ...(f.fn ? { function: f.fn } : {}), reason };
}
