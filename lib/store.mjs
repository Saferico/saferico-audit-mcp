/**
 * Scans kept in memory for the life of the server process.
 *
 * An agent works in a loop: scan, read one finding, fix it, verify against the
 * baseline. Every one of those steps would otherwise re-run the engine, and a
 * rescan of a 300-file repo between two tool calls is exactly the kind of cost
 * that makes an agent stop using a tool. So a scan is done once and referred to
 * by a short id afterwards.
 *
 * Two rules keep the ids trustworthy:
 *   - an id that was never issued is an ERROR, never an empty scan. A tool that
 *     answers "0 findings" for a typo is a tool that tells an agent a contract
 *     is clean when nothing was read.
 *   - the store is bounded. A long session should not grow without limit, and
 *     evicting the oldest scan is harmless: the agent holds the newest ones.
 */

import { plainDeep } from "./text.mjs";

const MAX_SCANS = 40;

/** scan id -> entry. Insertion order is used for eviction (oldest first). */
const scans = new Map();
let counter = 0;

/** Store a finished scan and hand back its id. */
export function put(entry) {
  counter += 1;
  const id = `scan-${counter}`;
  /* Engine text is normalised once, here, so every later reader (finding,
     brief, SARIF, export, diff) sees the same sentences. */
  scans.set(id, plainDeep({ ...entry, id, createdAt: new Date().toISOString() }));
  while (scans.size > MAX_SCANS) {
    const oldest = scans.keys().next().value;
    scans.delete(oldest);
  }
  return id;
}

/** Fetch a stored scan, or throw with the ids that do exist. */
export function get(id) {
  if (typeof id !== "string" || !id.trim()) {
    throw new Error("scan_id is required: it is the id returned by saferico_scan or saferico_scan_source.");
  }
  const hit = scans.get(id.trim());
  if (!hit) {
    const known = [...scans.keys()];
    throw new Error(
      `Unknown scan_id "${id}". ${known.length
        ? `This server has: ${known.join(", ")}. Use one of those, or run saferico_scan first.`
        : "No scan has run in this session yet. Call saferico_scan (a path) or saferico_scan_source (a string) first."}`
    );
  }
  return hit;
}

/** Test hook: forget everything. */
export function reset() {
  scans.clear();
  counter = 0;
}

/** What the store holds, for diagnostics. */
export function list() {
  return [...scans.values()].map((s) => ({
    scan_id: s.id,
    kind: s.kind,
    target: s.target,
    findings: (s.result && s.result.findings ? s.result.findings.length : 0),
    createdAt: s.createdAt,
  }));
}
