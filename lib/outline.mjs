/**
 * The attack surface of a Solidity codebase, without a compiler.
 *
 * Before an agent can fix a finding it has to know the code: which contract a
 * function lives in, what it inherits, who calls it, and which entry points
 * anyone on-chain can reach. Agents otherwise answer those questions with grep
 * and whole-file reads, which cost tokens and miss things. Paid tools and
 * Slither-MCP answer them from a full compiler pipeline; this answers the ones
 * an audit loop needs from the source text alone, so it works on any file,
 * with any pragma, offline, in milliseconds — including on code that does not
 * compile yet.
 *
 * It is a structural reader, not a type checker. Every flag it raises is a
 * place to look, phrased as such, never a verdict.
 */

const KEYWORDS = new Set([
  "public", "external", "internal", "private", "view", "pure", "payable", "nonpayable",
  "virtual", "override", "returns", "constant", "immutable",
]);

/* Modifiers whose names say "only some callers get through". A function that
   carries one of these is guarded as far as a structural reader can tell. */
const ACCESS_MODIFIER = /^(only\w*|auth\w*|requires?Auth\w*|restricted|isAuthorized|whenAuthorized|ownerOnly|adminOnly|governance\w*|onlyGov\w*|hasRole|requireRole|checkRole|initializer|reinitializer|onlyInitializing|onlyProxy|onlyDelegateCall|notDelegated|onlyEntryPoint|isOwner|isAdmin)$/i;

/* Inline checks that do the same job without a modifier. */
const INLINE_GUARD = [
  /\bmsg\.sender\s*(==|!=)/,
  /(==|!=)\s*msg\.sender\b/,
  /\b_?(check|require|enforce|assert)(Owner|Role|Admin|Auth|Authorized|Governance|OnlyOwner|Caller|Sender)\w*\s*\(/i,
  /\bhasRole\s*\(/,
  /\b_msgSender\(\)\s*(==|!=)/,
  /(==|!=)\s*_msgSender\(\)/,
  /\bisAuthorized\s*\(/,
  /\bauthorizeUpgrade\b/,
  /\b_authorizeUpgrade\s*\(/,
  /\bonlyOwner\b/,
];

/* Names that usually mean "privileged". An unguarded one is worth reading first. */
const PRIVILEGED_NAME = /^(set|change|configure|grant|revoke|mint|burnFrom|sweep|rescue|recover|emergency|upgrade|pause|unpause|kill|destroy|transferOwnership|renounceOwnership|initiali[sz]e|whitelist|blacklist|blocklist|allowlist|drain|migrate|withdraw(All|Fees?|Tokens?|ETH|Eth|Native|Funds|Treasury|Stuck|Protocol|Owner|Admin)|setOwner|changeOwner)/;

const SINKS = [
  { flag: "delegatecall", re: /\.delegatecall\s*\(/ },
  { flag: "low-level-call", re: /\.call\s*(\{[^}]*\})?\s*\(/ },
  { flag: "selfdestruct", re: /\bselfdestruct\s*\(|\bsuicide\s*\(/ },
  { flag: "tx.origin", re: /\btx\.origin\b/ },
  { flag: "ecrecover", re: /\becrecover\s*\(/ },
  { flag: "assembly", re: /\bassembly\s*(\("memory-safe"\)\s*)?\{/ },
  { flag: "eth-transfer", re: /\.(transfer|send)\s*\(\s*[^,)]*\)/ },
  { flag: "block-timestamp", re: /\bblock\.timestamp\b|\bnow\b/ },
  { flag: "block-randomness", re: /\bblock\.(prevrandao|difficulty)\b|\bblockhash\s*\(/ },
];

/**
 * Replace comments and string literals with spaces, keeping every newline, so
 * offsets and line numbers in the masked text match the original exactly.
 */
export function mask(source) {
  const s = String(source == null ? "" : source);
  let out = "";
  let i = 0;
  while (i < s.length) {
    const c = s[i];
    const n = s[i + 1];
    if (c === "/" && n === "/") {
      while (i < s.length && s[i] !== "\n") { out += " "; i++; }
    } else if (c === "/" && n === "*") {
      out += "  "; i += 2;
      while (i < s.length && !(s[i] === "*" && s[i + 1] === "/")) { out += s[i] === "\n" ? "\n" : " "; i++; }
      if (i < s.length) { out += "  "; i += 2; }
    } else if (c === '"' || c === "'") {
      const q = c;
      out += q; i++;
      while (i < s.length && s[i] !== q && s[i] !== "\n") {
        if (s[i] === "\\" && i + 1 < s.length) { out += "  "; i += 2; continue; }
        out += " "; i++;
      }
      if (i < s.length && s[i] === q) { out += q; i++; }
    } else {
      out += c; i++;
    }
  }
  return out;
}

const lineAt = (starts, index) => {
  let lo = 0, hi = starts.length - 1;
  while (lo < hi) {
    const mid = (lo + hi + 1) >> 1;
    if (starts[mid] <= index) lo = mid; else hi = mid - 1;
  }
  return lo + 1;
};

function lineStarts(text) {
  const starts = [0];
  for (let i = 0; i < text.length; i++) if (text[i] === "\n") starts.push(i + 1);
  return starts;
}

/** Index of the brace that closes the one at `open`, or -1. */
function matchBrace(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === "{") depth++;
    else if (text[i] === "}") { depth--; if (depth === 0) return i; }
  }
  return -1;
}

/** Index just past the paren that closes the one at `open`, or -1. */
function matchParen(text, open) {
  let depth = 0;
  for (let i = open; i < text.length; i++) {
    if (text[i] === "(") depth++;
    else if (text[i] === ")") { depth--; if (depth === 0) return i + 1; }
  }
  return -1;
}

/** Split a header's specifier list into visibility, mutability and modifiers. */
function parseSpecifiers(spec) {
  const out = { visibility: null, mutability: "nonpayable", modifiers: [], virtual: false, override: false };
  // Drop `returns (...)` and `override(...)` argument lists first.
  let s = spec.replace(/\breturns\s*\([^)]*(\([^)]*\)[^)]*)*\)/g, " ");
  if (/\boverride\b/.test(s)) out.override = true;
  s = s.replace(/\boverride\s*\([^)]*\)/g, " override ");
  const tokens = [];
  const re = /([A-Za-z_$][\w$]*)(\s*\([^()]*(\([^()]*\)[^()]*)*\))?/g;
  let m;
  while ((m = re.exec(s))) tokens.push(m[1]);
  for (const t of tokens) {
    if (t === "public" || t === "external" || t === "internal" || t === "private") out.visibility = t;
    else if (t === "view" || t === "pure" || t === "payable") out.mutability = t;
    else if (t === "virtual") out.virtual = true;
    else if (t === "override") out.override = true;
    else if (!KEYWORDS.has(t)) out.modifiers.push(t);
  }
  return out;
}

/**
 * Outline one source file.
 * @param {string} source
 * @param {string} file  label for the report
 */
export function outlineSource(source, file = "source.sol") {
  const text = mask(source);
  const starts = lineStarts(text);
  const contracts = [];

  const header = /\b(abstract\s+contract|contract|interface|library)\s+([A-Za-z_$][\w$]*)([^{;]*)\{/g;
  let m;
  while ((m = header.exec(text))) {
    const kind = m[1].replace(/\s+/g, " ");
    const name = m[2];
    const tail = m[3] || "";
    const isMatch = /\bis\b([\s\S]*)$/.exec(tail);
    const inherits = isMatch
      ? isMatch[1].split(",").map((x) => x.replace(/\([\s\S]*\)/, "").trim()).filter(Boolean)
      : [];
    const open = m.index + m[0].length - 1;
    const close = matchBrace(text, open);
    if (close < 0) continue;
    const body = text.slice(open + 1, close);
    const bodyOffset = open + 1;
    const fns = [];

    // Functions, constructors, receive/fallback and modifiers, at this contract's top level.
    const fnRe = /\b(function\s+([A-Za-z_$][\w$]*)|constructor|receive|fallback|modifier\s+([A-Za-z_$][\w$]*))\s*\(/g;
    let f;
    let depth = 0;
    let scanned = 0;
    while ((f = fnRe.exec(body))) {
      // Track brace depth so nested blocks do not count as top-level members.
      for (let i = scanned; i < f.index; i++) {
        if (body[i] === "{") depth++;
        else if (body[i] === "}") depth--;
      }
      scanned = f.index;
      if (depth !== 0) continue;
      const word = f[1];
      const isModifier = word.startsWith("modifier");
      const fname = f[2] || f[3] || word;
      const kindOf = isModifier ? "modifier" : word.startsWith("function") ? "function" : word;
      const parenOpen = f.index + f[0].length - 1;
      const parenEnd = matchParen(body, parenOpen);
      if (parenEnd < 0) continue;
      // Specifiers run to the body's `{` or a `;` (no body).
      let j = parenEnd;
      let pd = 0;
      while (j < body.length) {
        const ch = body[j];
        if (ch === "(") pd++;
        else if (ch === ")") pd--;
        else if (pd === 0 && (ch === "{" || ch === ";")) break;
        j++;
      }
      const spec = parseSpecifiers(body.slice(parenEnd, j));
      const hasBody = body[j] === "{";
      const bodyEnd = hasBody ? matchBrace(body, j) : j;
      const fnBody = hasBody && bodyEnd > 0 ? body.slice(j + 1, bodyEnd) : "";
      const startLine = lineAt(starts, bodyOffset + f.index);
      const endLine = lineAt(starts, bodyOffset + (bodyEnd > 0 ? bodyEnd : j));

      const visibility = spec.visibility || (kind === "interface" ? "external" : kindOf === "receive" || kindOf === "fallback" ? "external" : kindOf === "function" ? "public" : null);
      const entry = {
        kind: kindOf,
        name: fname,
        line: startLine,
        endLine,
        visibility,
        mutability: kindOf === "receive" ? "payable" : spec.mutability,
        modifiers: spec.modifiers,
        implemented: hasBody,
        params: body.slice(parenOpen + 1, parenEnd - 1).replace(/\s+/g, " ").trim(),
        flags: [],
        calls: [],
        _body: fnBody,
      };

      if (hasBody && kindOf !== "modifier") {
        for (const s of SINKS) if (s.re.test(fnBody)) entry.flags.push(s.flag);
        const reachable = (visibility === "public" || visibility === "external") && kindOf !== "constructor";
        const changesState = entry.mutability !== "view" && entry.mutability !== "pure";
        const guardedByModifier = spec.modifiers.some((x) => ACCESS_MODIFIER.test(x));
        const guardedInline = INLINE_GUARD.some((re) => re.test(fnBody));
        entry.access = !reachable ? "internal" : guardedByModifier ? "modifier" : guardedInline ? "inline-check" : "anyone";
        const isHook = kindOf === "receive" || kindOf === "fallback";
        if (reachable && changesState && entry.access === "anyone" && !isHook) {
          entry.flags.push("callable-by-anyone");
          if (PRIVILEGED_NAME.test(fname)) entry.flags.push("privileged-name-unguarded");
        }
        if (/^initiali[sz]e/i.test(fname) && reachable && !spec.modifiers.some((x) => /initializ/i.test(x)) && !/\binitialized\b|_initialized|initializing/i.test(fnBody)) {
          entry.flags.push("initializer-without-guard");
        }
        if (entry.mutability === "payable") entry.flags.push("payable");
      }
      fns.push(entry);
      fnRe.lastIndex = hasBody && bodyEnd > 0 ? bodyEnd + 1 : j + 1;
      // Recount depth from the new position next time.
      scanned = fnRe.lastIndex;
    }

    contracts.push({
      kind,
      name,
      file,
      line: lineAt(starts, m.index),
      endLine: lineAt(starts, close),
      inherits,
      functions: fns,
    });
    header.lastIndex = close + 1;
  }

  // Internal call graph within this file: who calls which known function.
  const names = new Set(contracts.flatMap((c) => c.functions.filter((f) => f.kind === "function").map((f) => f.name)));
  for (const c of contracts) {
    for (const f of c.functions) {
      const called = new Set();
      const callRe = /\b([A-Za-z_$][\w$]*)\s*\(/g;
      let cm;
      while ((cm = callRe.exec(f._body))) if (names.has(cm[1]) && cm[1] !== f.name) called.add(cm[1]);
      // Modifiers applied to a function are calls too.
      f.calls = [...called];
    }
  }
  return contracts;
}

/** Outline a set of files: `{ path: source }`. */
export function outlineFiles(files) {
  const contracts = [];
  for (const [file, source] of Object.entries(files || {})) contracts.push(...outlineSource(source, file));

  // Callers across the whole set, by name.
  const callers = new Map();
  for (const c of contracts) for (const f of c.functions) for (const callee of f.calls) {
    if (!callers.has(callee)) callers.set(callee, []);
    callers.get(callee).push(`${c.name}.${f.name}`);
  }
  for (const c of contracts) for (const f of c.functions) {
    f.calledBy = [...new Set(callers.get(f.name) || [])];
  }

  const surface = [];
  for (const c of contracts) {
    if (c.kind === "interface") continue;
    for (const f of c.functions) {
      if (f.kind === "modifier" || !f.implemented) continue;
      if (f.visibility !== "public" && f.visibility !== "external") continue;
      if (f.kind === "constructor") continue;
      surface.push({
        contract: c.name,
        function: f.name,
        location: `${c.file}:${f.line}`,
        mutability: f.mutability,
        access: f.access,
        modifiers: f.modifiers,
        flags: f.flags,
      });
    }
  }

  const rank = (s) =>
    (s.flags.includes("privileged-name-unguarded") ? 100 : 0) +
    (s.flags.includes("initializer-without-guard") ? 90 : 0) +
    (s.flags.includes("delegatecall") ? 60 : 0) +
    (s.flags.includes("selfdestruct") ? 60 : 0) +
    (s.flags.includes("callable-by-anyone") ? 20 : 0) +
    (s.flags.includes("low-level-call") ? 15 : 0) +
    (s.flags.includes("tx.origin") ? 15 : 0) +
    (s.flags.includes("payable") ? 5 : 0);
  const lookFirst = surface.filter((s) => rank(s) >= 20).sort((a, b) => rank(b) - rank(a)).slice(0, 15);

  return {
    contracts: contracts.map((c) => ({
      ...c,
      functions: c.functions.map(({ _body, ...rest }) => rest),
    })),
    surface,
    look_first: lookFirst,
    stats: {
      files: Object.keys(files || {}).length,
      contracts: contracts.filter((c) => c.kind !== "interface").length,
      interfaces: contracts.filter((c) => c.kind === "interface").length,
      functions: contracts.reduce((n, c) => n + c.functions.filter((f) => f.kind !== "modifier").length, 0),
      entry_points: surface.length,
      state_changing_entry_points: surface.filter((s) => s.mutability !== "view" && s.mutability !== "pure").length,
      callable_by_anyone: surface.filter((s) => s.flags.includes("callable-by-anyone")).length,
    },
  };
}

/** Find one function (optionally in one contract) across an outline. */
export function findFunction(outline, name, contract) {
  const hits = [];
  for (const c of outline.contracts) {
    if (contract && c.name !== contract) continue;
    for (const f of c.functions) if (f.name === name) hits.push({ contract: c, fn: f });
  }
  return hits;
}
