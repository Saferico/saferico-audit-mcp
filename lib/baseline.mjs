/**
 * A baseline: gate only what is new.
 *
 * A legacy codebase that has never been scanned arrives with eighty findings,
 * and a gate that fails on all of them is a gate somebody switches off on day
 * one. The baseline records what was there when the team started, so CI fails
 * on findings the next pull request adds, and the old ones stay visible in
 * every report, marked as pre-existing, until someone fixes them.
 *
 *   .saferico-baseline.json   written by `saferico-audit-mcp scan --write-baseline`
 *                             or saferico_export with format "baseline"
 *
 * Matching is by detector, file and function, the same identity verify_fix
 * uses, so a baseline survives the line shifts of ordinary edits. It is a
 * multiset: if a function had two findings of one detector when the baseline
 * was written, a third one is new.
 *
 * What a baseline never does: hide a finding. A baselined finding leaves the
 * gate and the fix plan and is listed, with the date of the baseline, under
 * suppressed in every result, brief and export.
 */
import fs from "node:fs";
import path from "node:path";

export const BASELINE_FILE = ".saferico-baseline.json";

const keyOf = (detector, file, fn) => `${detector}|${file}|${fn || ""}`;

/** Build a baseline document from a list of findings. */
export function buildBaseline(findings, { engine = null, now = new Date() } = {}) {
  const counts = new Map();
  for (const f of findings || []) {
    const k = keyOf(f.id, f.file, f.fn);
    const row = counts.get(k) || { detector: f.id, file: f.file, ...(f.fn ? { function: f.fn } : {}), severity: f.sev, count: 0 };
    row.count += 1;
    counts.set(k, row);
  }
  return {
    version: 1,
    created: now.toISOString().slice(0, 10),
    engine,
    note: "Findings present when this baseline was written. They are reported as pre-existing and do not fail the gate. Delete a line once it is fixed.",
    entries: [...counts.values()].sort((a, b) => a.file.localeCompare(b.file) || a.detector.localeCompare(b.detector)),
  };
}

/**
 * Find and read the nearest baseline, from `start` up to the repository root.
 * @returns {{path: string|null, created: string|null, entries: object[], warnings: string[]}}
 */
export function loadBaseline(start) {
  const none = { path: null, created: null, entries: [], warnings: [] };
  if (!start) return none;
  let dir = path.resolve(start);
  try { if (!fs.statSync(dir).isDirectory()) dir = path.dirname(dir); } catch { return none; }
  for (let depth = 0; depth < 25; depth++) {
    const candidate = path.join(dir, BASELINE_FILE);
    if (fs.existsSync(candidate)) {
      try {
        const doc = JSON.parse(fs.readFileSync(candidate, "utf8"));
        const entries = (Array.isArray(doc && doc.entries) ? doc.entries : [])
          .filter((e) => e && typeof e.detector === "string" && typeof e.file === "string")
          .map((e) => ({ detector: e.detector, file: e.file, function: typeof e.function === "string" ? e.function : null, count: Number.isInteger(e.count) && e.count > 0 ? e.count : 1 }));
        return { path: candidate, created: typeof doc.created === "string" ? doc.created : null, entries, warnings: [] };
      } catch (e) {
        return { ...none, path: candidate, warnings: [`${BASELINE_FILE} at ${candidate} is not valid JSON and was ignored: ${(e && e.message) || e}`] };
      }
    }
    if (fs.existsSync(path.join(dir, ".git"))) break;
    const up = path.dirname(dir);
    if (up === dir) break;
    dir = up;
  }
  return none;
}

/** A fresh, consumable budget per key, so each view counts from the start. */
export function baselineBudget(baseline) {
  const m = new Map();
  for (const e of (baseline && baseline.entries) || []) {
    const k = keyOf(e.detector, e.file, e.function);
    m.set(k, (m.get(k) || 0) + e.count);
  }
  return m;
}

export const baselineKey = (f) => keyOf(f.id, f.file, f.fn);
