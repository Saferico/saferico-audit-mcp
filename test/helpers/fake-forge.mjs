#!/usr/bin/env node
/* A stand-in for forge: answers --version, and for `test` reports the test it
   was asked for as passing, failing or not compiling, as FAKE_FORGE says. */
const args = process.argv.slice(2);
if (args[0] === "--version") { console.log("forge Version: 0.0.0-fake"); process.exit(0); }
const name = args[args.indexOf("--match-test") + 1];
const mode = process.env.FAKE_FORGE || "pass";
if (mode === "compile") { console.error("Error: Compiler run failed:\nError (7576): Undeclared identifier."); process.exit(1); }
console.log(mode === "pass" ? `[PASS] ${name}() (gas: 1)` : `[FAIL: an outsider minted to themselves] ${name}() (gas: 1)`);
process.exit(mode === "pass" ? 0 : 1);
