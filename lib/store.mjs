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

import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import crypto from "node:crypto";
import { plainDeep } from "./text.mjs";

const MAX_SCANS = 40;

/* ------------------------------ history -------------------------------- */
/*
 * Scans also outlive the process, on this machine only.
 *
 * An agent's session ends, a client restarts the server, a laptop sleeps: the
 * in-memory ids are gone, and "verify my fix against yesterday's scan" had no
 * answer. So each scan is also written to a private cache folder under a
 * history id (h-…), and every tool that takes a scan_id accepts one.
 *
 * It is the user's own source and findings, so the folder is created 0700 and
 * the files 0600, nothing is ever sent anywhere, the newest 100 are kept, and
 * SAFERICO_HISTORY=off turns it off. SAFERICO_HISTORY_DIR moves it.
 */
const MAX_HISTORY = 100;
const MAX_HISTORY_BYTES = 24 * 1024 * 1024;

export function historyDir() {
  if (process.env.SAFERICO_HISTORY_DIR) return path.resolve(process.env.SAFERICO_HISTORY_DIR);
  /* node --test runs each file in a child with this set; a test that wants
     history sets SAFERICO_HISTORY_DIR to a temp folder instead. */
  if (String(process.env.SAFERICO_HISTORY || "").toLowerCase() === "off" || process.env.NODE_TEST_CONTEXT) return null;
  const base = process.env.XDG_CACHE_HOME
    || (process.platform === "win32" ? process.env.LOCALAPPDATA : null)
    || (process.platform === "darwin" ? path.join(os.homedir(), "Library", "Caches") : path.join(os.homedir(), ".cache"));
  return base ? path.join(base, "saferico-audit-mcp", "scans") : null;
}

const HISTORY_ID = /^h-\d{8}-\d{6}-[0-9a-f]{6}$/;

function stamp(d = new Date()) {
  const p = (n) => String(n).padStart(2, "0");
  return `${d.getUTCFullYear()}${p(d.getUTCMonth() + 1)}${p(d.getUTCDate())}-${p(d.getUTCHours())}${p(d.getUTCMinutes())}${p(d.getUTCSeconds())}`;
}

function persist(entry) {
  const dir = historyDir();
  if (!dir) return null;
  try {
    fs.mkdirSync(dir, { recursive: true, mode: 0o700 });
    const hid = `h-${stamp()}-${crypto.randomBytes(3).toString("hex")}`;
    let doc = JSON.stringify({ ...entry, history_id: hid });
    if (doc.length > MAX_HISTORY_BYTES) doc = JSON.stringify({ ...entry, history_id: hid, sources: {}, sourcesDropped: true });
    if (doc.length > MAX_HISTORY_BYTES) return null;
    fs.writeFileSync(path.join(dir, `${hid}.json`), doc, { mode: 0o600 });
    const files = fs.readdirSync(dir).filter((f) => HISTORY_ID.test(f.replace(/\.json$/, ""))).sort();
    for (const old of files.slice(0, Math.max(0, files.length - MAX_HISTORY))) fs.rmSync(path.join(dir, old), { force: true });
    return hid;
  } catch {
    return null; // history is a convenience; a read-only disk must not fail a scan
  }
}

function loadHistory(hid) {
  const dir = historyDir();
  if (!dir || !HISTORY_ID.test(hid)) return null;
  try {
    return JSON.parse(fs.readFileSync(path.join(dir, `${hid}.json`), "utf8"));
  } catch {
    return null;
  }
}

/** Saved scans, newest first, optionally only those of one target. */
export function listHistory({ target = "", limit = 20 } = {}) {
  const dir = historyDir();
  if (!dir || !fs.existsSync(dir)) return { dir, enabled: Boolean(dir), scans: [] };
  const want = target ? path.resolve(target) : "";
  const out = [];
  for (const f of fs.readdirSync(dir).sort().reverse()) {
    const hid = f.replace(/\.json$/, "");
    if (!HISTORY_ID.test(hid)) continue;
    const e = loadHistory(hid);
    if (!e) continue;
    if (want && path.resolve(e.root || e.target || "") !== want && path.resolve(e.target || "") !== want) continue;
    const findings = (e.result && e.result.findings) || [];
    out.push({
      history_id: hid,
      kind: e.kind,
      target: e.kind === "source" ? e.label : e.target,
      created: e.createdAt,
      engine: e.result && e.result.engine ? e.result.engine.version : null,
      findings: findings.length,
      counts: e.result ? e.result.counts : null,
      gate: e.result && e.result.gate ? e.result.gate.verdict : null,
      ...(e.onchain ? { onchain: { chain_id: e.onchain.chain_id, address: e.onchain.address } } : {}),
    });
    if (out.length >= limit) break;
  }
  return { dir, enabled: true, scans: out };
}

/** scan id -> entry. Insertion order is used for eviction (oldest first). */
const scans = new Map();
let counter = 0;

/** Store a finished scan and hand back its id. */
export function put(entry) {
  counter += 1;
  const id = `scan-${counter}`;
  /* Engine text is normalised once, here, so every later reader (finding,
     brief, SARIF, export, diff) sees the same sentences. */
  const stored = plainDeep({ ...entry, id, createdAt: new Date().toISOString() });
  const hid = persist(stored);
  if (hid) stored.history_id = hid;
  scans.set(id, stored);
  while (scans.size > MAX_SCANS) {
    const oldest = scans.keys().next().value;
    scans.delete(oldest);
  }
  return id;
}

/**
 * Save a stored scan again after something was added to it (proof verdicts),
 * over its own history file. A scan that was never saved stays unsaved.
 */
export function rewrite(entry) {
  const dir = historyDir();
  const hid = entry && entry.history_id;
  if (!dir || !hid || !HISTORY_ID.test(hid)) return false;
  try {
    let doc = JSON.stringify(entry);
    if (doc.length > MAX_HISTORY_BYTES) doc = JSON.stringify({ ...entry, sources: {}, sourcesDropped: true });
    if (doc.length > MAX_HISTORY_BYTES) return false;
    fs.writeFileSync(path.join(dir, `${hid}.json`), doc, { mode: 0o600 });
    return true;
  } catch {
    return false;
  }
}

/** Fetch a stored scan, or throw with the ids that do exist. */
export function get(id) {
  if (typeof id !== "string" || !id.trim()) {
    throw new Error("scan_id is required: it is the id returned by saferico_scan or saferico_scan_source.");
  }
  let hit = scans.get(id.trim());
  if (!hit && HISTORY_ID.test(id.trim())) {
    /* A scan from an earlier session. It comes back under its own history id
       and is kept in memory from now on, so later calls do not re-read it. */
    const loaded = loadHistory(id.trim());
    if (loaded) {
      hit = { ...loaded, id: id.trim() };
      scans.set(hit.id, hit);
    }
  }
  if (!hit) {
    const known = [...scans.keys()];
    throw new Error(
      `Unknown scan_id "${id}". ${known.length
        ? `This server has: ${known.join(", ")}. Use one of those, or run saferico_scan first.`
        : "No scan has run in this session yet. Call saferico_scan (a path) or saferico_scan_source (a string) first."}` +
      (HISTORY_ID.test(id.trim()) ? " That looks like a history id, and no saved scan has it: saferico_history lists the ones on this machine." : "")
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
