/**
 * The vulnerability catalogue behind the detectors.
 *
 * The engine ships two files: the detectors (201 checks) and a database of the
 * vulnerability classes they can report (203 entries). The database is what
 * makes a finding useful to a person: what the class is, why it matters, a code
 * example of the fix, a proof-of-concept sketch, and the SWC/CWE identifiers.
 *
 * This loads that database directly rather than reading it out of a scan,
 * because the same entry is needed when nothing was found yet (the detector
 * browser) and when a single finding needs its explanation. It is fetched from
 * the same published manifest and verified against the same SHA-256 as the
 * engine, so the catalogue cannot drift from the code that produced a finding.
 *
 * TWO NUMBERS, ONE CHARACTER APART. `SAFE_DETECTORS.count` is how many CHECKS
 * the engine runs (201). The database is how many CLASSES it can report (203).
 * A class without a check is documented, not enforced; a check can map to more
 * than one class. Reporting one as the other is the kind of confident wrong
 * number that survives for a year, so both are reported as themselves.
 */
import vm from "node:vm";
import { plain, plainDeep } from "./text.mjs";
import crypto from "node:crypto";
import { readManifest, DEFAULT_ORIGIN } from "saferico";

let cached = null;

const sha256 = (s) => crypto.createHash("sha256").update(s, "utf8").digest("hex");

async function fetchText(url, what) {
  let last = "";
  for (let attempt = 1; attempt <= 3; attempt++) {
    try {
      const res = await fetch(url, { headers: { "User-Agent": "saferico-audit-mcp" }, signal: AbortSignal.timeout(20000) });
      if (res.ok) return res.text();
      last = `HTTP ${res.status}`;
      if (![403, 408, 425, 429, 500, 502, 503, 504].includes(res.status)) break;
    } catch (e) {
      last = (e && e.message) || String(e);
    }
    if (attempt < 3) await new Promise((r) => setTimeout(r, attempt * 750));
  }
  throw new Error(`Could not download the ${what} from ${url}: ${last}`);
}

/**
 * Load and verify the catalogue for the engine version a scan used.
 * Cached per process: a fix loop asks for explanations repeatedly.
 */
export async function loadCatalog({ origin = DEFAULT_ORIGIN, version = "latest" } = {}) {
  const key = `${origin}::${version}`;
  if (cached && cached.key === key) return cached;

  const manifest = await readManifest(origin);
  const want = !version || version === "latest" ? manifest.latest : version;
  const entry = (manifest.versions || []).find((v) => v.version === want);
  if (!entry) throw new Error(`Unknown engine version "${want}": no catalogue to load.`);

  const sandbox = { console: { log() {}, warn() {}, error() {} } };
  sandbox.window = sandbox;
  sandbox.globalThis = sandbox;
  sandbox.self = sandbox;
  const ctx = vm.createContext(sandbox);

  /* Both files, in the order the engine loads them. The detector bundle
     REGISTERS extra classes into SAFE_DB as it loads, so reading the database
     alone gives 98 of the 203 entries: the other 105 only exist once the
     detectors have run. Loading one file and calling it the catalogue would
     silently answer "no such class" for half of them. */
  for (const key of ["db", "detectors"]) {
    const file = entry.files[key];
    const url = file.url.startsWith("http") ? file.url : origin + file.url;
    const src = await fetchText(url, key === "db" ? "vulnerability database" : "detector bundle");

    const got = sha256(src);
    if (got !== file.sha256) {
      throw new Error(
        `The ${key} file does not match the published hash.\n  expected ${file.sha256}\n  received ${got}\n` +
        "Refusing to describe findings with a catalogue that is not the one this engine version published."
      );
    }
    vm.runInContext(src, ctx, { filename: url, timeout: 30000 });
  }

  const db = sandbox.SAFE_DB;
  if (!db || typeof db !== "object") throw new Error("The vulnerability database loaded but exposed no catalogue.");

  const entries = Object.entries(db).map(([id, e]) => plainDeep({
    id,
    title: e.t || id,
    severity: e.s || "info",
    category: e.c || "Uncategorised",
    swc: e.w || null,
    cwe: e.cwe || null,
    explanation: e.d || "",
    fix: e.fix || "",
    poc: e.poc || "",
    references: e.ref || "",
  }));

  cached = {
    key,
    version: entry.version,
    entries,
    byId: new Map(entries.map((e) => [e.id, e])),
    categories: [...new Set(entries.map((e) => e.category))].sort(),
  };
  return cached;
}

/** Search the catalogue. Plain substring match, because agent queries are short. */
export function searchCatalog(catalog, { query = "", category = "", severity = "", limit = 25 } = {}) {
  const q = String(query || "").toLowerCase().trim();
  const cat = String(category || "").toLowerCase().trim();
  const sev = String(severity || "").toLowerCase().trim();

  const rows = catalog.entries.filter((e) => {
    if (cat && e.category.toLowerCase() !== cat) return false;
    if (sev && e.severity !== sev) return false;
    if (!q) return true;
    return (
      e.id.toLowerCase().includes(q) ||
      e.title.toLowerCase().includes(q) ||
      e.category.toLowerCase().includes(q) ||
      e.explanation.toLowerCase().includes(q) ||
      (e.swc || "").toLowerCase().includes(q) ||
      (e.cwe || "").toLowerCase().includes(q)
    );
  });

  return { total: rows.length, rows: rows.slice(0, Math.max(1, limit)) };
}
