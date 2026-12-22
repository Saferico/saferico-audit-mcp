/**
 * Text that came out of the engine, not out of this repo.
 *
 * The engine writes its sentences with em dashes, and so did this repo until
 * someone read a report and asked why every line had one. Normalising at the
 * boundary keeps the output in one voice without rewriting the engine's words:
 * the meaning survives, the punctuation is ours.
 */
const DASH = /\s*—\s*/g;

export function plain(s) {
  if (typeof s !== "string") return s;
  return s.replace(DASH, ", ").replace(/,\s*,/g, ",").replace(/\s+([.,;:])/g, "$1").trim();
}

/* Code is never prose: a source snapshot must stay byte for byte what was
   scanned, or the finding, the proof and the fix all read different code. */
const VERBATIM = new Set(["sources", "source", "root", "target", "file", "files"]);

export function plainDeep(v) {
  if (typeof v === "string") return plain(v);
  if (Array.isArray(v)) return v.map(plainDeep);
  if (v && typeof v === "object") {
    const out = {};
    for (const [k, val] of Object.entries(v)) out[k] = VERBATIM.has(k) ? val : plainDeep(val);
    return out;
  }
  return v;
}
