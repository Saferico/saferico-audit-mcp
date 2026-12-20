/**
 * Did the fix work?
 *
 * An agent that edits a contract needs the answer to three things, not one:
 * what it fixed, what is still there, and what it broke. A plain rescan answers
 * the first two badly and the third not at all — and "score went from 8 to 24"
 * is not a fix report.
 *
 * MATCHING IS THE WHOLE PROBLEM. Matching on line number looks obvious and is
 * wrong: a fix that adds an access-control modifier shifts every line below it,
 * so every finding moves and the diff claims the agent fixed five things and
 * introduced five new ones. Findings are therefore matched on what does not
 * move — the detector, the file, and the function — with line as a last
 * resort only inside one file.
 */

/** Severity order, low index = worse. */
const ORDER = ["critical", "high", "medium", "low", "info"];

const keyOf = (f, withFn) => `${f.id || f.title}|${f.file}|${withFn ? f.fn || "" : ""}`;

/**
 * @param {Array<object>} before
 * @param {Array<object>} after
 */
export function diffScans(before, after) {
  const b = Array.isArray(before) ? before.slice() : [];
  const a = Array.isArray(after) ? after.slice() : [];
  const usedA = new Set();
  const usedB = new Set();
  const remaining = [];

  /* Pass 1: same detector, same file, same function. This survives any edit
     that does not rename the function, including line shifts. */
  const indexA = new Map();
  a.forEach((f, i) => {
    if (!f.fn) return;
    const k = keyOf(f, true);
    if (!indexA.has(k)) indexA.set(k, []);
    indexA.get(k).push(i);
  });
  b.forEach((f, i) => {
    if (!f.fn) return;
    const bucket = indexA.get(keyOf(f, true));
    if (bucket && bucket.length) {
      const j = bucket.shift();
      usedA.add(j);
      usedB.add(i);
      remaining.push({ before: f, after: a[j], lineShift: (a[j].line ?? 0) - (f.line ?? 0) });
    }
  });

  /* Pass 2: same detector, same file, function unknown or renamed — pair the
     closest line numbers. Two findings of one detector in one file are almost
     always the same defect seen twice, and pairing them by proximity is far
     less wrong than calling both of them new. */
  for (let i = 0; i < b.length; i++) {
    if (usedB.has(i)) continue;
    const f = b[i];
    let best = -1;
    let bestGap = Infinity;
    for (let j = 0; j < a.length; j++) {
      if (usedA.has(j)) continue;
      const g = a[j];
      if ((g.id || g.title) !== (f.id || f.title)) continue;
      if (g.file !== f.file) continue;
      const gap = Math.abs((g.line ?? 0) - (f.line ?? 0));
      if (gap < bestGap) { bestGap = gap; best = j; }
    }
    if (best >= 0) {
      usedA.add(best);
      usedB.add(i);
      remaining.push({ before: f, after: a[best], lineShift: (a[best].line ?? 0) - (f.line ?? 0) });
    }
  }

  const fixed = b.filter((_, i) => !usedB.has(i));
  const added = a.filter((_, i) => !usedA.has(i));

  const count = (list) => {
    const c = { critical: 0, high: 0, medium: 0, low: 0, info: 0 };
    for (const f of list) {
      const s = f.sev || f.severity || "info";
      if (s in c) c[s] += 1;
    }
    return c;
  };

  const worstOf = (list) => {
    for (const s of ORDER) if (list.some((f) => (f.sev || f.severity) === s)) return s;
    return null;
  };

  const beforeCounts = count(b);
  const afterCounts = count(a);

  /* The verdict answers one question: is this edit safe to keep?
   *
   * Four words, and one of them is a warning rather than a grade. "mixed" is
   * the honest answer to most real edits — something fixed, something new —
   * and hiding it behind "improved" because the total went down is the exact
   * lie that gets a contract shipped. `netWorse` carries the one fact a total
   * cannot: whether the worst thing in the file got worse. */
  const worstBefore = worstOf(b);
  const worstAfter = worstOf(a);
  const netWorse =
    worstAfter !== null &&
    (worstBefore === null || ORDER.indexOf(worstAfter) < ORDER.indexOf(worstBefore));

  let verdict;
  let reason;
  if (!added.length && fixed.length) {
    verdict = "improved";
    reason = `${fixed.length} finding(s) gone, nothing new.`;
  } else if (!added.length && !fixed.length) {
    verdict = "unchanged";
    reason = remaining.length
      ? "No finding changed. The edit did not touch what the detectors flagged."
      : "Both scans are empty.";
  } else if (added.length && !fixed.length) {
    verdict = "worse";
    reason = `${added.length} new finding(s) and nothing fixed.`;
  } else {
    verdict = "mixed";
    reason = `${fixed.length} fixed, ${added.length} new` + (netWorse ? ` — and the worst severity went from ${worstBefore} to ${worstAfter}.` : ".");
  }

  return {
    verdict,
    reason,
    netWorse,
    fixed,
    added,
    remaining,
    counts: { before: beforeCounts, after: afterCounts },
  };
}
