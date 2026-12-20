import test from "node:test";
import assert from "node:assert/strict";
import { confidenceOf } from "../lib/confidence.mjs";

test("a finding with a function is located", () => {
  const c = confidenceOf({ line: 23, fn: "mint" });
  assert.equal(c.level, "located");
  assert.match(c.basis, /mint/);
  assert.ok(c.meaning);
});

test("a finding with a real line but no function is located", () => {
  assert.equal(confidenceOf({ line: 41, fn: null }).level, "located");
});

test("line 1 with no function is file-level, not located", () => {
  const c = confidenceOf({ line: 1, fn: null });
  assert.equal(c.level, "file-level");
  assert.match(c.basis, /no line/);
});

test("a missing line is file-level rather than an error", () => {
  assert.equal(confidenceOf({}).level, "file-level");
  assert.equal(confidenceOf(null).level, "file-level");
});

test("it never claims a probability", () => {
  const c = confidenceOf({ line: 5, fn: "x" });
  assert.deepEqual(Object.keys(c).sort(), ["basis", "level", "meaning"]);
});
