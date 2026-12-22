/**
 * Compile and run one generated exploit test with Foundry, in a throwaway
 * project, and say what happened.
 *
 * The project holds a copy of the scanned sources under src/, the test under
 * test/, and a foundry.toml that maps forge-std to the small stand-in shipped
 * in poc-kit/, so nothing has to be cloned. FFI and file access are off, the
 * user's own Foundry settings are not read, and the folder is deleted after.
 *
 * Inside a Foundry project (a foundry.toml above the scanned folder), the
 * throwaway project is built from that project instead: its resolved
 * remappings, libraries, compiler and EVM settings, its source tree copied,
 * and its lib/ and node_modules/ linked, so contracts that import
 * OpenZeppelin or anything else the project uses compile as they do there.
 * The scanned files still come from the scan's snapshot.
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
/** The settings of a real Foundry project, as forge resolves them. */
function projectConfig(bin, root) {
  const r = spawnSync(bin, ["config", "--json", "--root", root], { encoding: "utf8", timeout: 60000, env: { ...process.env, FOUNDRY_FFI: "false", NO_COLOR: "1" } });
  if (r.status !== 0) return null;
  try { return JSON.parse(r.stdout); } catch { return null; }
}

const tomlStr = (s) => JSON.stringify(String(s));

/** Copy the .sol files of a project's source folder, at most `cap` of them. */
function copyTree(from, to, cap = 3000) {
  let n = 0;
  const walk = (dir) => {
    let items = [];
    try { items = fs.readdirSync(dir, { withFileTypes: true }); } catch { return; }
    for (const it of items) {
      if (n >= cap) return;
      if (it.isSymbolicLink()) continue;
      const p = path.join(dir, it.name);
      if (it.isDirectory()) { if (!/^(node_modules|lib|out|cache|\.git)$/.test(it.name)) walk(p); continue; }
      if (!/\.sol$/.test(it.name)) continue;
      const dst = path.join(to, path.relative(from, p));
      fs.mkdirSync(path.dirname(dst), { recursive: true });
      fs.copyFileSync(p, dst);
      n += 1;
    }
  };
  walk(from);
  return n;
}

export function runExploit({ sources, file, build, timeoutMs = 300000, project = null }) {
  const bin = process.env.SAFERICO_FORGE || "forge";
  if (!forgeVersion(bin)) return { verdict: "forge_missing", detail: "Foundry is not installed here. Install it from https://getfoundry.sh and run the test with forge test." };
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-prove-"));
  try {
    let importPath = `../src/${safeRel(file)}`;
    const toml = ["[profile.default]", 'test = "test"', 'out = "out"', 'cache_path = "cache"', "ffi = false", "fs_permissions = []"];
    const cfg = project ? projectConfig(bin, project.root) : null;
    const prefix = cfg ? path.relative(project.root, project.scanRoot).split(path.sep).join("/") : null;
    if (cfg && prefix !== null && !prefix.startsWith("..")) {
      /* The project's own layout and settings. */
      const srcDir = cfg.src || "src";
      copyTree(path.join(project.root, srcDir), path.join(dir, srcDir));
      for (const lib of [...(cfg.libs || ["lib"]), "node_modules"]) {
        const real = path.resolve(project.root, lib);
        const link = path.join(dir, lib);
        if (path.relative(project.root, real).startsWith("..") || !fs.existsSync(real) || fs.existsSync(link)) continue;
        fs.mkdirSync(path.dirname(link), { recursive: true });
        fs.symlinkSync(real, link, "dir");
      }
      for (const [rel, text] of Object.entries(sources)) {
        if (!/\.sol$/i.test(rel) || typeof text !== "string") continue;
        const out = path.join(dir, safeRel(prefix ? `${prefix}/${rel}` : rel));
        fs.mkdirSync(path.dirname(out), { recursive: true });
        fs.writeFileSync(out, text);
      }
      importPath = `../${safeRel(prefix ? `${prefix}/${file}` : file)}`;
      const remaps = (cfg.remappings || []).map((r) => String(r).replace(new RegExp(`^([^=]*=)${project.root.replace(/[.*+?^${}()|[\]\\]/g, "\\$&")}/?`), "$1"));
      if (!remaps.some((r) => r.startsWith("forge-std/"))) remaps.push(`forge-std/=${KIT.replace(/\\/g, "/")}/`);
      toml.push(`src = ${tomlStr(srcDir)}`, `libs = [${(cfg.libs || ["lib"]).map(tomlStr).join(", ")}]`, `remappings = [${remaps.map(tomlStr).join(", ")}]`);
      if (cfg.solc) toml.push(`solc = ${tomlStr(cfg.solc)}`); else toml.push("auto_detect_solc = true");
      if (cfg.evm_version) toml.push(`evm_version = ${tomlStr(cfg.evm_version)}`);
      if (cfg.via_ir) toml.push("via_ir = true");
      if (cfg.optimizer) toml.push("optimizer = true", `optimizer_runs = ${Number(cfg.optimizer_runs) || 200}`);
    } else {
      for (const [rel, text] of Object.entries(sources)) {
        if (!/\.sol$/i.test(rel) || typeof text !== "string") continue;
        const out = path.join(dir, "src", safeRel(rel));
        fs.mkdirSync(path.dirname(out), { recursive: true });
        fs.writeFileSync(out, text);
      }
      toml.push('src = "src"', "libs = []", `remappings = [${tomlStr(`forge-std/=${KIT.replace(/\\/g, "/")}/`)}]`, "auto_detect_solc = true");
    }
    const t = build(importPath);
    fs.mkdirSync(path.join(dir, "test"), { recursive: true });
    fs.writeFileSync(path.join(dir, "test", "Exploit.t.sol"), t.source);
    fs.writeFileSync(path.join(dir, "foundry.toml"), toml.join("\n") + "\n");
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
