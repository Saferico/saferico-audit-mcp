#!/usr/bin/env node
/* A stand-in for forge. It answers --version and `config --json`, and for
   `test` reports the test it was asked for. FAKE_FORGE picks the outcome:
   pass, fail, compile, or auto (the default): an attack fails when the code
   under test checks the owner, and passes otherwise; a "still works" test
   always passes. */
import fs from "node:fs";
import path from "node:path";
const args = process.argv.slice(2);
if (!args.length) process.exit(0); // picked up by node --test as a file: nothing to do
if (args[0] === "--version") { console.log("forge Version: 0.0.0-fake"); process.exit(0); }
if (args[0] === "config") { console.log(JSON.stringify({ src: "src", libs: ["lib"], remappings: [] })); process.exit(0); }
const name = args[args.indexOf("--match-test") + 1];
const root = args[args.indexOf("--root") + 1];
let mode = process.env.FAKE_FORGE || "auto";
if (mode === "auto") {
  let code = "";
  const walk = (d) => { for (const it of fs.readdirSync(d, { withFileTypes: true })) { const p = path.join(d, it.name); if (it.isDirectory() && it.name !== "test") walk(p); else if (p.endsWith(".sol")) code += fs.readFileSync(p, "utf8"); } };
  walk(root);
  mode = /still_works/.test(name) || !/require\(msg\.sender == owner|\bonlyOwner\b|_saferico_lock|require\(ok/.test(code) ? "pass" : "fail";
}
if (mode === "compile") { console.error("Error: Compiler run failed:\nError (7576): Undeclared identifier."); process.exit(1); }
console.log(mode === "pass" ? `[PASS] ${name}() (gas: 1)` : `[FAIL: not owner] ${name}() (gas: 1)`);
process.exit(mode === "pass" ? 0 : 1);
