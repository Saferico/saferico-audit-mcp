import test from "node:test";
import assert from "node:assert/strict";
import { TOOLS, validateArgs } from "../lib/tools.mjs";
import { put, get, reset, list } from "../lib/store.mjs";

const tool = (name) => TOOLS.find((t) => t.name === name);

test("unknown arguments are refused, not ignored", () => {
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", depth: 3 }), /unknown argument "depth"/);
});

test("a required argument cannot be blank", () => {
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "   " }), /"path" is required/);
});

test("an enum is enforced, so a typo cannot become a silent pass", () => {
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", failOn: "critcal" }), /must be one of/);
});

test("integers must be integers and at least 1", () => {
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", maxFiles: "5" }), /must be an integer/);
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", maxFiles: 0 }), /at least 1/);
});

test("each integer has its own minimum, so offset 0 is allowed", () => {
  assert.deepEqual(validateArgs(tool("saferico_findings"), { scan_id: "s", offset: 0 }), { scan_id: "s", offset: 0 });
  assert.throws(() => validateArgs(tool("saferico_findings"), { scan_id: "s", limit: 0 }), /at least 1/);
});

test("booleans and string lists are type-checked", () => {
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", useIgnoreFile: "yes" }), /true or false/);
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", exclude: "test/**" }), /must be a list/);
  assert.throws(() => validateArgs(tool("saferico_scan"), { path: "x", exclude: [""] }), /non-empty string/);
  assert.throws(() => validateArgs(tool("saferico_dismiss"), { scan_id: "s", findings: [], reason: "r" }), /"findings" is required/);
});

test("a valid call passes through untouched", () => {
  const args = { path: "contracts", failOn: "critical", maxFiles: 10 };
  assert.deepEqual(validateArgs(tool("saferico_scan"), args), args);
});

test("arguments may be omitted entirely when nothing is required", () => {
  assert.deepEqual(validateArgs(tool("saferico_engine_info"), undefined), {});
});

test("an unknown scan_id is an error that lists what the server does hold", () => {
  reset();
  assert.throws(() => get("scan-99"), /No scan has run in this session yet/);
  put({ kind: "source", label: "a.sol", source: "x", result: { findings: [] } });
  assert.throws(() => get("scan-99"), /This server has: scan-1/);
  assert.equal(get("scan-1").label, "a.sol");
});

test("scan ids increment and the store reports what it holds", () => {
  reset();
  put({ kind: "source", label: "a.sol", result: { findings: [] } });
  put({ kind: "source", label: "b.sol", result: { findings: [] } });
  assert.deepEqual(list().map((s) => s.scan_id), ["scan-1", "scan-2"]);
});

test("the store is bounded, so a long session cannot grow without limit", () => {
  reset();
  for (let i = 0; i < 45; i++) put({ kind: "source", label: `f${i}.sol`, result: { findings: [] } });
  const ids = list().map((s) => s.scan_id);
  assert.equal(ids.length, 40);
  assert.equal(ids[0], "scan-6");
  assert.throws(() => get("scan-1"), /Unknown scan_id/);
});
