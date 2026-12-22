/**
 * A fix for one finding, written as a patch to the source, for the classes
 * where the safe fix is mechanical.
 *
 * A suggested fix is only as good as the evidence that it works. So the patch
 * here is not the end: saferico_fix runs the same exploit test against the
 * original and the patched source, and calls the fix verified only when the
 * attack worked before and fails after.
 *
 * Mechanical fixes, by class:
 *   access-control, selfdestruct, delegatecall  restrict the function to the owner
 *                                               (adding an owner set to the deployer when there is none)
 *   tx-origin                                   authorise msg.sender instead of tx.origin
 *   unchecked-call                              require the low-level call to succeed
 *   reentrancy                                  a lock on the function, taken before and released after
 *   overflow (pre-0.8)                          check the balance before subtracting
 *   division-order                              multiply before dividing
 *
 * Weak randomness, spot-price oracles, unbounded loops and signature replay
 * have no fix that is safe to apply without a design decision (an oracle, a
 * cap, a nonce scheme), so they get guidance instead of a patch.
 */
import { kindOf, modelOf } from "./poc.mjs";

const NO_PATCH = {
  "weak-randomness": "Take randomness from a verifiable source (Chainlink VRF, or a commit-reveal scheme) instead of block values. That changes the protocol, so it is not patched automatically.",
  "spot-oracle": "Read a time-weighted average price (a TWAP over several blocks) or a Chainlink feed instead of the pool's current reserves. The choice of oracle is a design decision, so it is not patched automatically.",
  "unbounded-loop": "Cap the list, or replace the loop with a pull pattern where each holder claims their own share. Either changes how the contract is used, so it is not patched automatically.",
  "signature-replay": "Put a per-signer nonce, the chain id and this contract's address into the signed message (EIP-712 does all three), and mark each nonce used. That changes what signers sign, so it is not patched automatically.",
  generic: "This class has no mechanical fix. The catalogue entry for the detector (saferico_detector) has the guidance and a fix example.",
};

/** Character offsets of a function's body braces in the file. */
function bodyOf(source, f) {
  const lines = source.split("\n");
  let start = 0;
  for (let i = 0; i < f.line - 1; i++) start += lines[i].length + 1;
  let end = start;
  for (let i = f.line - 1; i < f.endLine && i < lines.length; i++) end += lines[i].length + 1;
  const open = source.indexOf("{", start);
  if (open < 0 || open > end) return null;
  let depth = 0;
  for (let i = open; i < source.length; i++) {
    if (source[i] === "{") depth++;
    else if (source[i] === "}" && --depth === 0) return { open, close: i };
  }
  return null;
}

const indentAfter = (source, at) => {
  const nl = source.indexOf("\n", at);
  const m = /^[ \t]*/.exec(source.slice(nl + 1));
  return m && m[0].length ? m[0] : "        ";
};

/** The opening brace of a contract's body. */
function contractOpen(source, contract) {
  const lines = source.split("\n");
  let start = 0;
  for (let i = 0; i < contract.line - 1; i++) start += lines[i].length + 1;
  return source.indexOf("{", start);
}

/**
 * @returns {{kind: string, applied: boolean, patched?: string, changes?: string[], reason?: string}}
 */
export function fixFor({ finding, contract, fn, source }) {
  const kind = kindOf(finding);
  if (NO_PATCH[kind] || kind === "generic") return { kind, applied: false, reason: NO_PATCH[kind] || NO_PATCH.generic };
  const m = modelOf(contract, source);
  const f = fn ? m.fns.find((x) => x.name === fn.name && x.line === fn.line) : null;
  const pick = (test) => (f && test(f) ? f : m.callable.find(test) || null);

  const guard = (target) => {
    const b = bodyOf(source, target);
    if (!b) return { kind, applied: false, reason: `Could not find the body of ${target.name}().` };
    if (/\bmsg\.sender\s*==\s*owner\b|\bonlyOwner\b/.test(target.header + target.body)) return { kind, applied: false, reason: `${target.name}() already checks the owner.` };
    const hasModifier = /\bmodifier\s+onlyOwner\b/.test(source) || (contract.inherits || []).some((x) => /^Ownable/.test(x));
    if (!hasModifier && (contract.inherits || []).some((x) => /AccessControl/.test(x))) return { kind, applied: false, reason: `${contract.name} uses role-based access control. Add onlyRole(<the right role>) to ${target.name}(); which role is a decision this patch cannot make.` };
    const hasOwner = /\baddress(\s+payable)?\s+(public\s+|internal\s+|private\s+)*owner\b/.test(m.text);
    const changes = [];
    let out = source;
    if (hasModifier) {
      const header = out.slice(0, b.open).replace(/\s*$/, "");
      out = `${header} onlyOwner ${out.slice(b.open)}`;
      changes.push(`${target.name}() is now onlyOwner.`);
      return { kind, applied: true, patched: out, changes };
    }
    const ind = indentAfter(out, b.open);
    out = `${out.slice(0, b.open + 1)}\n${ind}require(msg.sender == owner, "not owner");${out.slice(b.open + 1)}`;
    changes.push(`${target.name}() now requires the caller to be the owner.`);
    if (!hasOwner) {
      if (/\bowner\b/.test(m.text)) return { kind, applied: false, reason: "The contract uses the name owner for something other than an address, so no owner can be added safely." };
      const open = contractOpen(out, contract);
      const ind2 = indentAfter(out, open);
      out = `${out.slice(0, open + 1)}\n${ind2}address public owner = msg.sender;${out.slice(open + 1)}`;
      changes.unshift("Added an owner, set to the deployer, because the contract had none.");
    }
    return { kind, applied: true, patched: out, changes };
  };

  if (kind === "access-control") {
    const t = pick((x) => /^(mint|set|burn|withdraw|sweep|transferOwnership|changeOwner|initialize)/i.test(x.name) && !/view|pure/.test(x.mutability || ""));
    return t ? guard(t) : { kind, applied: false, reason: "No privileged function to restrict was found." };
  }
  if (kind === "selfdestruct") {
    const t = pick((x) => /\bselfdestruct\s*\(|\bsuicide\s*\(/.test(x.body));
    return t ? guard(t) : { kind, applied: false, reason: "No function that calls selfdestruct was found." };
  }
  if (kind === "delegatecall") {
    const t = pick((x) => /\.delegatecall\s*\(/.test(x.body));
    return t ? guard(t) : { kind, applied: false, reason: "No function that calls delegatecall was found." };
  }

  if (kind === "tx-origin") {
    const t = pick((x) => /tx\.origin/.test(x.body));
    if (!t) return { kind, applied: false, reason: "No function reads tx.origin." };
    const b = bodyOf(source, t);
    const body = source.slice(b.open, b.close);
    const fixed = body.replace(/\btx\.origin\b/g, "msg.sender");
    return { kind, applied: true, patched: source.slice(0, b.open) + fixed + source.slice(b.close), changes: [`${t.name}() authorises msg.sender instead of tx.origin, so a contract the owner calls cannot act with the owner's authority.`] };
  }

  if (kind === "unchecked-call") {
    const t = pick((x) => /\.call\s*[({.]/.test(x.body));
    if (!t) return { kind, applied: false, reason: "No low-level call was found." };
    const b = bodyOf(source, t);
    const body = source.slice(b.open, b.close);
    let n = 0;
    const fixed = body.replace(/^([ \t]*)((?![^\n]*=)[^\n;]*?\.call\s*(?:\{[^}]*\})?\s*\([^;]*\))\s*;/gm, (all, ind, expr) => {
      n += 1;
      return `${ind}(bool ok${n > 1 ? n : ""}, ) = ${expr.trim()};\n${ind}require(ok${n > 1 ? n : ""}, "call failed");`;
    });
    if (!n) return { kind, applied: false, reason: `The call in ${t.name}() already keeps its result. Check that the result is required.` };
    return { kind, applied: true, patched: source.slice(0, b.open) + fixed + source.slice(b.close), changes: [`${t.name}() now reverts when the low-level call fails, instead of carrying on as if it had paid.`] };
  }

  if (kind === "reentrancy") {
    const t = pick((x) => /\.call\s*\{\s*value|\.call\.value\(|\.send\s*\(|\.transfer\s*\(/.test(x.body));
    if (!t) return { kind, applied: false, reason: "No function that sends ether was found." };
    if (/\breturn\b/.test(t.body)) return { kind, applied: false, reason: `${t.name}() returns from the middle, so a lock cannot be released safely by a patch. Add OpenZeppelin's nonReentrant modifier instead.` };
    if (/\bnonReentrant\b/.test(t.header)) return { kind, applied: false, reason: `${t.name}() is already nonReentrant.` };
    let out = source;
    const b = bodyOf(out, t);
    const ind = indentAfter(out, b.open);
    const closeLine = out.lastIndexOf("\n", b.close);
    out = `${out.slice(0, closeLine)}\n${ind}_saferico_lock = 1;${out.slice(closeLine)}`;
    out = `${out.slice(0, b.open + 1)}\n${ind}require(_saferico_lock == 1, "reentrant call");\n${ind}_saferico_lock = 2;${out.slice(b.open + 1)}`;
    const open = contractOpen(out, contract);
    out = `${out.slice(0, open + 1)}\n${indentAfter(out, open)}uint256 private _saferico_lock = 1;${out.slice(open + 1)}`;
    return { kind, applied: true, patched: out, changes: [`${t.name}() takes a lock on entry and releases it on exit, so it cannot be entered again while it is sending ether.`, "The lock covers this function only. If another function shares its state, guard it too, or use OpenZeppelin's ReentrancyGuard on all of them."] };
  }

  if (kind === "overflow") {
    const t = pick((x) => /\[\s*msg\.sender\s*\]\s*-=/.test(x.body));
    if (!t) return { kind, applied: false, reason: "No subtraction from a caller's balance was found." };
    const b = bodyOf(source, t);
    const body = source.slice(b.open, b.close);
    let n = 0;
    const fixed = body.replace(/^([ \t]*)(\w+)\s*\[\s*msg\.sender\s*\]\s*-=\s*([^;]+);/gm, (all, ind, map, amt) => {
      n += 1;
      return `${ind}require(${map}[msg.sender] >= ${amt.trim()}, "insufficient balance");\n${all}`;
    });
    if (!n) return { kind, applied: false, reason: "The subtraction is not in a form this patch handles." };
    return { kind, applied: true, patched: source.slice(0, b.open) + fixed + source.slice(b.close), changes: [`${t.name}() checks the balance before subtracting, so it reverts instead of wrapping to a huge number.`, "Moving the contract to Solidity 0.8 or later does this for every operation."] };
  }

  if (kind === "division-order") {
    const t = pick((x) => /\(\s*\w+\s*\/\s*[\w.]+\s*\)\s*\*\s*[\w.]+/.test(x.body));
    if (!t) return { kind, applied: false, reason: "No division before a multiplication was found." };
    const b = bodyOf(source, t);
    const body = source.slice(b.open, b.close);
    const fixed = body.replace(/\(\s*(\w+)\s*\/\s*([\w.]+)\s*\)\s*\*\s*([\w.]+)/g, "($1 * $3) / $2");
    return { kind, applied: true, patched: source.slice(0, b.open) + fixed + source.slice(b.close), changes: [`${t.name}() multiplies before it divides, so the remainder is no longer thrown away.`, "Check that the product cannot overflow for the largest input you accept."] };
  }

  return { kind, applied: false, reason: NO_PATCH.generic };
}

/** A unified diff between two texts, with three lines of context. */
export function unifiedDiff(a, b, file = "Contract.sol") {
  const A = a.split("\n");
  const B = b.split("\n");
  const n = A.length;
  const m = B.length;
  if (n * m > 25_000_000) return `--- a/${file}\n+++ b/${file}\n(file too large to diff here)\n`;
  const L = Array.from({ length: n + 1 }, () => new Uint32Array(m + 1));
  for (let i = n - 1; i >= 0; i--) for (let j = m - 1; j >= 0; j--) L[i][j] = A[i] === B[j] ? L[i + 1][j + 1] + 1 : Math.max(L[i + 1][j], L[i][j + 1]);
  const ops = [];
  let i = 0;
  let j = 0;
  while (i < n && j < m) {
    if (A[i] === B[j]) { ops.push([" ", A[i], i, j]); i++; j++; } else if (L[i + 1][j] >= L[i][j + 1]) { ops.push(["-", A[i], i, j]); i++; } else { ops.push(["+", B[j], i, j]); j++; }
  }
  while (i < n) { ops.push(["-", A[i], i, j]); i++; }
  while (j < m) { ops.push(["+", B[j], i, j]); j++; }
  const out = [`--- a/${file}`, `+++ b/${file}`];
  const changed = ops.map((o, k) => (o[0] !== " " ? k : -1)).filter((k) => k >= 0);
  let k = 0;
  while (k < changed.length) {
    let s = Math.max(0, changed[k] - 3);
    let e = Math.min(ops.length - 1, changed[k] + 3);
    while (k + 1 < changed.length && changed[k + 1] - 3 <= e + 1) { k++; e = Math.min(ops.length - 1, changed[k] + 3); }
    const hunk = ops.slice(s, e + 1);
    const aStart = hunk[0][2] + 1;
    const bStart = hunk[0][3] + 1;
    const aLen = hunk.filter((o) => o[0] !== "+").length;
    const bLen = hunk.filter((o) => o[0] !== "-").length;
    out.push(`@@ -${aStart},${aLen} +${bStart},${bLen} @@`);
    for (const o of hunk) out.push(`${o[0]}${o[1]}`);
    k++;
  }
  return out.join("\n") + "\n";
}
