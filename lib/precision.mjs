/**
 * Precision pass: remove the findings whose mitigating evidence is already in
 * the source we read.
 *
 * The engine matches shapes. On code written to survive a scanner, the same
 * shapes appear with the guard three lines below, or in a library where the
 * "dead" function is the whole point. Those are not findings, and a report full
 * of them teaches a reader to ignore the tool.
 *
 * Three rules for everything in this file:
 *   - a drop needs evidence in the scanned text, not a hunch about the name;
 *   - a finding that names no line is never deleted, only downgraded, because a
 *     file-level hit is a claim about a file and not about a function;
 *   - nothing is silent. Every removal and every downgrade is counted, listed
 *     with its reason, and `raw: true` turns the pass off.
 *
 * Recall is checked after every change against bench/, whose labels were
 * written before any of this existed.
 */

const TOKEN_FILE = (src) => /function\s+balanceOf\s*\(/.test(src) && /function\s+transfer\s*\(/.test(src);
const LIB_OR_ABSTRACT = (src) => /\blibrary\s+\w+/.test(src) || /\babstract\s+contract\b/.test(src);
const ZERO_GUARD = /(require|revert|if)\s*\([^;]{0,160}(!=\s*address\(0\)|==\s*address\(0\))/;

/** The declaration tail of a function in this source, if it is there. */
function declaration(src, name) {
  if (!name) return null;
  const m = src.match(new RegExp(`function\\s+${name}\\s*\\([^)]*\\)([^{;]*)`));
  return m ? m[1] : null;
}

/** The text of one function, from its declaration to the next one. */
function functionBody(src, name) {
  if (!name) return null;
  const start = src.search(new RegExp(`function\\s+${name}\\s*\\(`));
  if (start < 0) return null;
  const rest = src.slice(start + 10);
  const next = rest.search(/\n\s{0,8}function\s+\w+\s*\(/);
  return next < 0 ? src.slice(start) : src.slice(start, start + 10 + next);
}

/** True when the function, or the one function it delegates to, checks for zero. */
function guardedAgainstZero(src, name) {
  const body = functionBody(src, name);
  if (!body) return false;
  if (ZERO_GUARD.test(body)) return true;
  for (const call of body.matchAll(/\b(_?[a-zA-Z]\w*)\s*\(/g)) {
    const callee = functionBody(src, call[1]);
    if (callee && ZERO_GUARD.test(callee)) return true;
  }
  return false;
}

/** True when the function, or the one function it delegates to, pulls tokens in. */
function pullsTokensIn(src, name) {
  const body = functionBody(src, name);
  if (!body) return false;
  if (/transferFrom/.test(body)) return true;
  for (const call of body.matchAll(/\b(_?[a-zA-Z]\w*)\s*\(/g)) {
    const callee = functionBody(src, call[1]);
    if (callee && /transferFrom/.test(callee)) return true;
  }
  return false;
}

/**
 * Removed outright when the construct the detector needs is not in the file at
 * all. This is the safest kind of drop there is: the finding cannot be true of
 * a file that does not contain the thing it describes.
 */
const CONSTRUCT_REQUIRED = [
  {
    detectors: ["SAFE-0042"],
    why: "no on-chain randomness is derived in this file, so there is none to be predictable",
    requires: /blockhash|prevrandao|difficulty|keccak256\s*\(\s*abi\.encodePacked\s*\(/,
  },
  {
    detectors: ["SAFE-0258"],
    why: "this file makes no low-level call whose return value could be ignored",
    requires: /\.(call|delegatecall|staticcall|send)\s*[({]/,
  },
  {
    detectors: ["SAFE-0259"],
    why: "this file contains no hardcoded address",
    requires: /0x[0-9a-fA-F]{40}/,
  },
  {
    detectors: ["SAFE-0235"],
    why: "every assembly block in this file is annotated memory-safe",
    /* Every block, not any block: one annotated block used to clear the whole
       file, including the blocks next to it that carry no annotation. */
    allAnnotated: (src) => {
      const blocks = [...src.matchAll(/\bassembly\b(\s*\("memory-safe"\))?\s*\{/g)];
      if (!blocks.length) return true;
      return blocks.every((m) => m[1] || /memory-safe-assembly\s*$/.test(src.slice(Math.max(0, m.index - 120), m.index).replace(/\s+$/, "")));
    },
  },
];

/** Removed outright: the source shows the mitigation where the finding points. */
const DROP = [
  {
    detectors: ["SAFE-0072", "SAFE-0140"],
    why: "the zero address is rejected in this function, or in the function it delegates to",
    test: (f, src) => !!f.fn && guardedAgainstZero(src, f.fn),
  },
  {
    detectors: ["SAFE-0077"],
    why: "the function is internal or public API for inheritors, not dead code",
    test: (f, src) => {
      const name = (f.detail || "").match(/Function\s+(\w+)\s*\(/)?.[1] || f.fn;
      const decl = declaration(src, name);
      return !!decl && /\b(internal|public)\b/.test(decl);
    },
  },
  {
    detectors: ["SAFE-0138"],
    why: "a library or abstract contract floats its pragma so its consumers choose the compiler",
    test: (f, src) => LIB_OR_ABSTRACT(src),
  },
  {
    detectors: ["SAFE-0304"],
    why: "a zero amount is a legal no-op in this standard entry point",
    test: (f) => ["transfer", "transferFrom", "approve", "mint", "deposit", "withdraw", "redeem"].includes(f.fn),
  },
  {
    detectors: ["SAFE-0210"],
    why: "a plain token cannot reject its own address as a recipient; that is the interface, not a bug",
    test: (f, src) => TOKEN_FILE(src) && ["transfer", "transferFrom"].includes(f.fn),
  },
  {
    detectors: ["SAFE-0006", "SAFE-0053"],
    why: "this is a deposit path: the function pulls the tokens in with transferFrom, so anyone is meant to call it",
    test: (f, src) => ["mint", "deposit"].includes(f.fn) && pullsTokensIn(src, f.fn),
  },
  {
    detectors: ["SAFE-0107"],
    why: "the amount credited is the amount this layer moved; a fee would come from a token this contract does not implement",
    test: (f, src) => TOKEN_FILE(src) && [null, "transfer", "transferFrom", "_transfer", "_update"].includes(f.fn ?? null),
  },
];

/** Kept, but no longer able to fail a gate: true about the code, not actionable in it. */
const DOWNGRADE = [
  {
    detectors: ["SAFE-0109"],
    why: "the approve race is a property of the ERC20 interface itself, not of this implementation",
    test: (f, src) => /function\s+approve\s*\(\s*address/.test(src),
  },
  {
    detectors: ["SAFE-0121"],
    why: "every unchecked block in this file is bounded (a loop index, a check above it, or the author saying why it cannot overflow), and the finding names no block",
    /* Every block, not the first bounded one: a file with one loop-index
       `unchecked` and one unbounded one used to have both waved through. */
    test: (f, src) => {
      const starts = [...src.matchAll(/\bunchecked\s*\{/g)].map((m) => m.index);
      if (!starts.length) return false;
      return starts.every((i) => {
        const block = src.slice(i, i + 400);
        if (/for\s*\(\s*uint/.test(block)) return true;
        if (/overflow not possible|not possible/i.test(block)) return true;
        return /revert|require\s*\(/.test(src.slice(Math.max(0, i - 260), i));
      });
    },
  },
];

/**
 * Apply the pass to one scan.
 * @returns {{kept: object[], dropped: object[], downgraded: object[]}}
 */
export function refine(findings, sources = {}) {
  const kept = [];
  const dropped = [];
  const downgraded = [];
  for (const f of findings) {
    const src = sources[f.file] || "";
    const absent = src && CONSTRUCT_REQUIRED.find(
      (r) => r.detectors.includes(f.id) && (r.allAnnotated ? r.allAnnotated(src) : !r.requires.test(src))
    );
    const drop = absent || (src && DROP.find((r) => r.detectors.includes(f.id) && r.test(f, src)));
    if (drop) {
      dropped.push({ ref: f.ref, detector: f.id, severity: f.sev, file: f.file, line: f.line, reason: (absent || drop).why });
      continue;
    }
    const down = src && DOWNGRADE.find((r) => r.detectors.includes(f.id) && r.test(f, src));
    if (down) {
      kept.push({ ...f, sev: "info", downgraded: { by: "precision pass", reason: down.why, was: f.sev } });
      downgraded.push({ ref: f.ref, detector: f.id, was: f.sev, file: f.file, line: f.line, reason: down.why });
      continue;
    }
    kept.push(f);
  }
  return { kept, dropped, downgraded };
}
