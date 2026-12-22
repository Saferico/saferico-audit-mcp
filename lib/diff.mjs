/**
 * Scan only what changed.
 *
 * An agent working through a PR does not need the other 400 files re-read on
 * every edit, and neither does a CI job on a pull request: the interesting
 * question is whether THIS change added a vulnerability. So the file list comes
 * from git and only those files are analysed.
 *
 * The honesty problem with a diff scan is the word "clean". A diff scan says
 * nothing about the rest of the repository, so its result must never be
 * mistaken for a full one. Every diff result therefore carries `scope` with the
 * base it diffed against, the number of files it looked at, and an explicit
 * `covers` line. The gate still works the same way.
 */
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import path from "node:path";
import { gate, SEVERITIES } from "saferico";

/* Not exported by the engine package, and too small to be worth another
   dependency edge: the same five keys, in the same order, that gate() reads. */
const zeroCounts = () => ({ critical: 0, high: 0, medium: 0, low: 0, info: 0 });

/** Directories that are never the project's own code. Kept in step with the engine. */
const SKIP = [/\/node_modules\//, /\/\.git\//, /\/lib\/(openzeppelin|forge-std|solmate|ds-test)\//i, /\/(mocks?|fixtures?)\//i];

function git(root, args) {
  return execFileSync("git", ["-C", root, ...args], {
    encoding: "utf8",
    maxBuffer: 16 * 1024 * 1024,
    stdio: ["ignore", "pipe", "pipe"],
  }).trim();
}

export function isRepo(root) {
  try {
    git(root, ["rev-parse", "--is-inside-work-tree"]);
    return true;
  } catch {
    return false;
  }
}

export function headCommit(root) {
  try {
    return git(root, ["rev-parse", "HEAD"]);
  } catch {
    return null;
  }
}

/**
 * A ref from the caller, checked before git sees it.
 *
 * ⚠️ git reads an argument that starts with "-" as an option, wherever it
 * stands. A `base` of `--output=/some/file` made `git diff` write a file, and
 * because that diff then listed nothing the scan answered "no .sol file
 * changed, pass". So a base must look like a ref, and must resolve to a commit
 * before anything is diffed: an unknown ref is an error, never an empty diff.
 */
export function checkBase(root, base) {
  const b = String(base || "").trim();
  if (!b) return "";
  if (b.length > 200 || b.startsWith("-") || /[\s\0~^:?*\[\\]/.test(b.replace(/~\d*$|\^\d*$/g, "")) || b.includes("..")) {
    throw new Error(`"${b.slice(0, 60)}" is not a git ref. Give a branch, a tag or a commit, for example origin/main or HEAD~3.`);
  }
  try {
    git(root, ["rev-parse", "--verify", "--quiet", "--end-of-options", `${b}^{commit}`]);
  } catch {
    throw new Error(`git does not know the ref "${b}" in ${root}. Fetch it first (git fetch origin main), or check the spelling.`);
  }
  return b;
}

/**
 * Which .sol files changed, relative to `root`.
 *   staged  only what is in the index (a pre-commit hook's question)
 *   base    everything since a ref (a pull request's question)
 *   neither the working tree against HEAD, plus untracked files
 *
 * `--relative` matters when `root` is a subdirectory of the repository: without
 * it git prints paths from the top of the repository, the file is then looked
 * for under root/root, and every changed file is "skipped".
 */
export function changedFiles(root, { base = "", staged = false } = {}) {
  const out = new Set();
  const add = (text) => text.split("\n").map((s) => s.trim()).filter(Boolean).forEach((f) => out.add(f));
  const diff = ["diff", "--relative", "--name-only", "--diff-filter=ACMR", "--no-ext-diff"];

  if (staged) {
    add(git(root, [...diff, "--cached"]));
  } else if (base) {
    const ref = checkBase(root, base);
    /* ref...HEAD is the merge-base form: it answers "what does this branch
       add", not "what differs from a base that has moved on since". When the
       two share no history, fall back to the two-dot form. */
    try {
      add(git(root, [...diff, `${ref}...HEAD`, "--"]));
    } catch {
      add(git(root, [...diff, ref, "--"]));
    }
  } else {
    add(git(root, [...diff, "HEAD", "--"]));
    add(git(root, ["ls-files", "--others", "--exclude-standard"]));
  }

  return [...out].filter((f) => f.endsWith(".sol") && !SKIP.some((re) => re.test("/" + f)));
}

/**
 * An explicit file list from the caller, confined to `root`.
 * Only .sol files inside the tree are scanned; the rest are reported, not read.
 */
export function confineFiles(root, files) {
  const base = path.resolve(root);
  const keep = [];
  const refused = [];
  for (const raw of files) {
    const rel = String(raw).replace(/\\/g, "/").replace(/^\.\//, "");
    const abs = path.resolve(base, rel);
    const inside = abs === base || abs.startsWith(base + path.sep);
    if (!inside || !rel.endsWith(".sol")) { refused.push(String(raw)); continue; }
    keep.push(path.relative(base, abs).split(path.sep).join("/"));
  }
  return { keep: [...new Set(keep)], refused };
}

/** Scan an explicit list of files, merging the results into one scan result. */
export async function scanFileList(root, files, { engine, engineInfo = null, failOn = "high" } = {}) {
  const counts = zeroCounts();
  const findings = [];
  const perFile = [];
  const scores = [];
  const read = [];

  for (const rel of files) {
    const abs = path.join(root, rel);
    let source;
    try {
      source = fs.readFileSync(abs, "utf8");
    } catch (e) {
      perFile.push({ file: rel, skipped: `could not read: ${(e && e.message) || e}` });
      continue;
    }
    if (!source.trim()) {
      perFile.push({ file: rel, skipped: "empty file" });
      continue;
    }
    const res = analyzeOne(engine, source, rel);
    if (res.skipped) {
      perFile.push({ file: rel, skipped: res.skipped });
      continue;
    }
    for (const sev of SEVERITIES) counts[sev] += res.counts[sev];
    findings.push(...res.findings);
    if (res.score !== null) scores.push(res.score);
    perFile.push({ file: rel, contract: res.contract, loc: res.loc, counts: res.counts });
    read.push(rel);
  }

  const rank = (s) => SEVERITIES.indexOf(s);
  findings.sort((a, b) => rank(a.sev) - rank(b.sev) || a.file.localeCompare(b.file) || a.line - b.line);

  return {
    counts,
    findings,
    perFile,
    score: scores.length ? Math.round(scores.reduce((a, b) => a + b, 0) / scores.length) : null,
    files: read.length,
    skipped: perFile.filter((f) => f.skipped).length,
    gate: gate(counts, failOn),
    failOn,
    engine: engineInfo,
  };
}

/* One place that turns a source string into a result, so the diff path and the
   normal path agree on what a finding is. scanSource from the engine package is
   async and also loads the engine; here the engine is already loaded, so the
   analysis itself is called directly. */
function analyzeOne(engine, source, label) {
  let r;
  try {
    r = engine.analyze(source);
  } catch (e) {
    return { skipped: String((e && e.message) || e), counts: zeroCounts(), findings: [] };
  }
  if (!r || r.error) return { skipped: (r && r.error) || "no result", counts: zeroCounts(), findings: [] };

  const counts = zeroCounts();
  const findings = [];
  for (const f of r.findings || []) {
    const sev = SEVERITIES.includes(f.sev) ? f.sev : "info";
    counts[sev] += 1;
    findings.push({
      id: f.id,
      sev,
      title: f.title,
      file: label,
      line: lineFor(source, f),
      detail: f.detail || "",
      description: f.description || "",
      swc: f.swc || null,
      cwe: f.cwe || null,
      fn: f.fn || null,
    });
  }
  return {
    counts,
    findings,
    contract: r.contractName || null,
    loc: r.sloc || r.loc || 0,
    score: typeof r.score === "number" ? r.score : null,
  };
}

/* The engine's own line rule, restated: prefer the named function's declaration,
   then a "line N" the detector stated, then line 1 which reads as "somewhere in
   this file" rather than as false precision. */
function lineFor(source, f) {
  if (f && f.fn) {
    const re = new RegExp(`function\\s+${String(f.fn).replace(/[^\w$]/g, "")}\\s*\\(`);
    const m = re.exec(source);
    if (m) return source.slice(0, m.index).split("\n").length;
  }
  const lm = /\bline\s+(\d+)\b/i.exec(String((f && f.detail) || ""));
  if (lm) {
    const n = Number(lm[1]);
    if (n > 0 && n <= source.split("\n").length) return n;
  }
  return 1;
}
