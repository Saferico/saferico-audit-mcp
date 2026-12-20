import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { spawnSync } from "node:child_process";
import { runCli } from "../lib/cli.mjs";
import { reset } from "../lib/store.mjs";
import { resetSession } from "../lib/tools.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const sink = () => { let s = ""; return { write: (x) => { s += x; }, get text() { return s; } }; };

test("scan exits 1 when the gate fails and writes SARIF and Markdown", async () => {
  reset(); resetSession();
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-cli-"));
  const out = sink(); const err = sink();
  const code = await runCli("scan", [path.join(root, "examples", "token"), "--sarif", path.join(dir, "r.sarif"), "--markdown", path.join(dir, "r.md")], { out, err, ctx: { engine: fakeEngine() } });
  assert.equal(code, 1);
  assert.match(out.text, /Gate \(high\): FAIL/);
  assert.match(out.text, /CRIT/);
  assert.equal(JSON.parse(fs.readFileSync(path.join(dir, "r.sarif"), "utf8")).version, "2.1.0");
  assert.match(fs.readFileSync(path.join(dir, "r.md"), "utf8"), /# SaferICO findings report/);
});

test("scan exits 0 on the fixed copy and --json prints data", async () => {
  reset(); resetSession();
  const out = sink();
  const code = await runCli("scan", [path.join(root, "examples", "token-fixed"), "--json"], { out, err: sink(), ctx: { engine: fakeEngine() } });
  assert.equal(code, 0);
  assert.equal(JSON.parse(out.text).gate.verdict, "pass");
});

test("unknown options and commands are refused", async () => {
  await assert.rejects(() => runCli("scan", ["x", "--fial-on", "high"], { out: sink(), err: sink() }), /Unknown option --fial-on/);
  await assert.rejects(() => runCli("lint", [], { out: sink(), err: sink() }), /Unknown command/);
});

test("outline runs offline from the real binary", () => {
  const r = spawnSync(process.execPath, [path.join(root, "bin", "server.mjs"), "outline", path.join(root, "examples", "vault")], { encoding: "utf8" });
  assert.equal(r.status, 0, r.stderr);
  assert.match(r.stdout, /Look first:/);
  assert.match(r.stdout, /Vault\.sweep/);
});
