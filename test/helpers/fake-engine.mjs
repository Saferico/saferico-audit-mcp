/**
 * A stand-in for the SaferICO engine, so the whole tool loop can be tested
 * without the network. It is deliberately small and predictable: three
 * detectors with fixed ids, firing on shapes that are easy to add and remove
 * in a test. The real engine is exercised by test/scan.integration.test.mjs.
 */

const FN = /function\s+([A-Za-z_$][\w$]*)\s*\(([^)]*)\)([^{;]*)\{/g;

function bodyAt(src, open) {
  let depth = 0;
  for (let i = open; i < src.length; i++) {
    if (src[i] === "{") depth++;
    else if (src[i] === "}") { depth--; if (depth === 0) return src.slice(open + 1, i); }
  }
  return "";
}

export function fakeEngine({ version = "test-1" } = {}) {
  const analyze = (source) => {
    if (!/\bcontract\s+\w+/.test(source)) return { error: "no contract body" };
    const findings = [];
    if (/pragma\s+solidity\s+\^/.test(source)) {
      findings.push({ id: "SAFE-0138", sev: "low", title: "Floating Pragma", detail: "pragma uses ^", description: "Pin the compiler version." });
    }
    let m;
    FN.lastIndex = 0;
    while ((m = FN.exec(source))) {
      const [, name, , spec] = m;
      const body = bodyAt(source, m.index + m[0].length - 1);
      const reachable = /\b(external|public)\b/.test(spec);
      const readOnly = /\b(view|pure)\b/.test(spec);
      const guarded = /\bonly\w*/.test(spec) || /msg\.sender\s*==/.test(body);
      if (reachable && !readOnly && !guarded && /^(mint|set|burnFrom)/.test(name)) {
        findings.push({ id: "SAFE-0006", sev: "critical", title: "Missing Access Control", fn: name, detail: `${name} changes privileged state with no access check`, description: "Restrict the function with an access-control modifier. Anyone can call it today." });
      }
      if (/tx\.origin/.test(body)) {
        findings.push({ id: "SAFE-0040", sev: "high", title: "tx.origin Authentication", fn: name, detail: "authorisation reads tx.origin", description: "Use msg.sender for authorisation." });
      }
    }
    const crit = findings.filter((f) => f.sev === "critical").length;
    const high = findings.filter((f) => f.sev === "high").length;
    return {
      findings,
      contractName: (/\bcontract\s+(\w+)/.exec(source) || [])[1] || null,
      sloc: source.split("\n").length,
      score: Math.max(0, 100 - crit * 30 - high * 15 - (findings.length - crit - high) * 2),
    };
  };
  return {
    engine: { analyze },
    version,
    createdAt: "2026-12-20",
    detectors: 3,
    vulnClasses: 3,
    sha256: { detectors: "test", db: "test" },
  };
}
