/**
 * Compile and run one generated exploit test with Foundry, in a throwaway
 * project, and say what happened.
 *
 * The project holds a copy of the scanned sources under src/, the test under
 * test/, and a foundry.toml that maps forge-std to the small stand-in shipped
 * in poc-kit/, so nothing has to be cloned. FFI and file access are off, the
 * user's own Foundry settings are not read, and the folder is deleted after.
 *
 * Verdicts:
 *   proven        the test passed and it asserts the exploit's effect
 *   no_assertion  the test passed, but it is a scaffold with nothing asserted
 *   not_reproduced  the attack ran and its effect did not happen
 *   compile_error the sources or the test did not compile here
 *   forge_missing Foundry is not installed on this machine
 *   timeout       forge took longer than the limit
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { spawnSync } from "node:child_process";
import { fileURLToPath } from "node:url";

const KIT = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..", "poc-kit", "forge-std");

/** A path that stays inside the folder it is joined to. */
export function safeRel(file) {
  const parts = String(file).replace(/\\/g, "/").split("/").filter((s) => s && s !== "." && s !== ".." && !/^[A-Za-z]:$/.test(s));
  return parts.join("/") || "Contract.sol";
}

let forgeCache;
export function forgeVersion(bin = process.env.SAFERICO_FORGE || "forge") {
  if (forgeCache && forgeCache.bin === bin) return forgeCache.version;
  const r = spawnSync(bin, ["--version"], { encoding: "utf8", timeout: 20000 });
  const version = r.status === 0 ? (r.stdout || "").split("\n")[0].trim() : null;
  forgeCache = { bin, version };
  return version;
}

/**
 * @param {object} p
 * @param {Record<string,string>} p.sources  relative path -> Solidity, every file the contract needs
 * @param {string} p.file       the relative path of the file the test imports
 * @param {(importPath: string) => {source: string, testName: string, asserts: boolean}} p.build
 * @param {number} [p.timeoutMs]
 */
export function runExploit({ sources, file, build, timeoutMs = 300000 }) {
  const bin = process.env.SAFERICO_FORGE || "forge";
  if (!forgeVersion(bin)) return { verdict: "forge_missing", detail: "Foundry is not installed here. Install it from https://getfoundry.sh and run the test with forge test." };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-prove-"));
  try {
    for (const [rel, text] of Object.entries(sources)) {
      if (!/\.sol$/i.test(rel) || typeof text !== "string") continue;
      const out = path.join(dir, "src", safeRel(rel));
      fs.mkdirSync(path.dirname(out), { recursive: true });
      fs.writeFileSync(out, text);
    }
    const t = build(`../src/${safeRel(file)}`);
    fs.mkdirSync(path.join(dir, "test"), { recursive: true });
    fs.writeFileSync(path.join(dir, "test", "Exploit.t.sol"), t.source);
    fs.writeFileSync(path.join(dir, "foundry.toml"), [
      "[profile.default]",
      'src = "src"',
      'test = "test"',
      'out = "out"',
      "libs = []",
      `remappings = ["forge-std/=${KIT.replace(/\\/g, "/")}/"]`,
      "ffi = false",
      "fs_permissions = []",
      "auto_detect_solc = true",
      "",
    ].join("\n"));
    const env = { ...process.env, FOUNDRY_FFI: "false", FOUNDRY_DISABLE_NIGHTLY_WARNING: "1", NO_COLOR: "1" };
    for (const k of Object.keys(env)) if (/^FOUNDRY_/.test(k) && !["FOUNDRY_FFI", "FOUNDRY_DISABLE_NIGHTLY_WARNING"].includes(k)) delete env[k];
    delete env.DAPP_REMAPPINGS;
    const r = spawnSync(bin, ["test", "--root", dir, "--match-test", t.testName, "-vv"], { encoding: "utf8", env, timeout: timeoutMs, maxBuffer: 16 * 1024 * 1024 });
    const out = `${r.stdout || ""}\n${r.stderr || ""}`.replace(new RegExp(dir.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "g"), "<project>");
    const tail = out.trim().split("\n").filter((l) => l.trim()).slice(-20).join("\n");
    if (r.error && /ETIMEDOUT/.test(String(r.error.code || r.error.message))) return { verdict: "timeout", testName: t.testName, asserts: t.asserts, detail: `forge ran longer than ${Math.round(timeoutMs / 1000)}s.`, output: tail };
    const pass = new RegExp(`\\[PASS\\]\\s+${t.testName}\\(`).test(out);
    const failLine = (new RegExp(`\\[FAIL[^\\]]*\\]\\s+${t.testName}\\(`).exec(out) || [])[0] || null;
    if (pass) return { verdict: t.asserts ? "proven" : "no_assertion", testName: t.testName, asserts: t.asserts, output: tail };
    if (failLine) {
      const reason = (/\[FAIL(?::\s*([^\]]*))?\]/.exec(failLine) || [])[1] || "the test failed";
      return { verdict: "not_reproduced", testName: t.testName, asserts: t.asserts, detail: reason.trim(), output: tail };
    }
    return { verdict: "compile_error", testName: t.testName, asserts: t.asserts, detail: (/Error[^\n]*\n[^\n]*/.exec(out) || ["forge did not run the test"])[0].trim(), output: tail };
  } finally {
    fs.rmSync(dir, { recursive: true, force: true });
  }
}
