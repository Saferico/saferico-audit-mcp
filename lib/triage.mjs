/**
 * Turning a list of findings into an order of work.
 *
 * A raw scan is sorted worst-first, which is the right default for reading and
 * the wrong one for fixing: it lists the same defect five times if it appears
 * in five functions, and it never says which single change removes the most
 * risk. An agent asked to "fix the audit findings" needs the second thing.
 *
 * So: group by detector (one detector = one root cause), score each group by
 * the severity weight of every finding in it, and hand back a plan. A critical
 * that appears in four places outranks a lone critical, because fixing the
 * pattern once usually fixes all four.
 */

export const WEIGHT = { critical: 40, high: 20, medium: 8, low: 3, info: 1 };
const ORDER = ["critical", "high", "medium", "low", "info"];

const worst = (a, b) => (ORDER.indexOf(a) <= ORDER.indexOf(b) ? a : b);

/** One-line fix direction from the detector's own text, trimmed at a sentence. */
function fixLine(finding) {
  const text = String(finding.description || finding.detail || "").trim();
  if (!text) return null;
  const first = text.split(/(?<=\.)\s+/)[0];
  return first.length > 400 ? first.slice(0, 397) + "…" : first;
}

/**
 * @param {Array<object>} findings  as returned by the saferico engine
 * @param {{top?: number, locationsPerGroup?: number}} [opts]
 */
export function triage(findings, { top = 8, locationsPerGroup = 5 } = {}) {
  const list = Array.isArray(findings) ? findings : [];
  const groups = new Map();

  for (const f of list) {
    const key = f.id || f.title || "unknown";
    let g = groups.get(key);
    if (!g) {
      g = {
        detector: key,
        title: f.title || key,
        severity: f.sev || f.severity || "info",
        count: 0,
        score: 0,
        files: new Set(),
        locations: [],
        guidance: fixLine(f),
        swc: f.swc || null,
        cwe: f.cwe || null,
      };
      groups.set(key, g);
    }
    const sev = f.sev || f.severity || "info";
    g.count += 1;
    g.score += WEIGHT[sev] ?? 1;
    g.severity = worst(g.severity, sev);
    if (f.file) g.files.add(f.file);
    if (g.locations.length < locationsPerGroup) {
      g.locations.push({ file: f.file || null, line: f.line ?? null, fn: f.fn || null });
    }
    if (!g.guidance) g.guidance = fixLine(f);
  }

  const ranked = [...groups.values()]
    .map((g) => ({ ...g, files: [...g.files] }))
    .sort(
      (a, b) =>
        b.score - a.score ||
        ORDER.indexOf(a.severity) - ORDER.indexOf(b.severity) ||
        b.count - a.count ||
        a.detector.localeCompare(b.detector)
    );

  const plan = ranked.slice(0, Math.max(0, top)).map((g, i) => ({
    step: i + 1,
    detector: g.detector,
    title: g.title,
    severity: g.severity,
    occurrences: g.count,
    score: g.score,
    where: g.locations,
    fix: g.guidance,
  }));

  return {
    groups: ranked,
    plan,
    groupCount: ranked.length,
    findingCount: list.length,
  };
}

/** The plan as text an agent (or a person) can read in one screen. */
export function planText(plan) {
  if (!plan.length) return "Nothing to fix: the scan reported no findings.";
  return plan
    .map((p) => {
      const where = p.where
        .map((w) => `${w.file || "?"}:${w.line ?? "?"}${w.fn ? ` (${w.fn})` : ""}`)
        .join(", ");
      const more = p.occurrences > p.where.length ? ` +${p.occurrences - p.where.length} more` : "";
      return `${p.step}. [${String(p.severity).toUpperCase()} ×${p.occurrences}] ${p.title} (${p.detector})\n   at ${where}${more}\n   fix: ${p.fix || "see the finding detail"}`;
    })
    .join("\n");
}
