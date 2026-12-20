import test from "node:test";
import assert from "node:assert/strict";
import { excerpt } from "../lib/snippet.mjs";

const src = ["pragma solidity ^0.8.0;", "", "contract A {", "  function f() external {", "    x();", "  }", "}"].join("\n");

test("numbers the lines and marks the target", () => {
  const e = excerpt(src, 4, { context: 1 });
  assert.equal(e.startLine, 3);
  assert.equal(e.endLine, 5);
  assert.match(e.text, /^  3 \| contract A \{/m);
  assert.match(e.text, /^> 4 \|   function f\(\) external \{/m);
});

test("clamps at the top of the file", () => {
  const e = excerpt(src, 1, { context: 3 });
  assert.equal(e.startLine, 1);
  assert.match(e.text, /^> 1 \|/m);
});

test("clamps at the end of the file", () => {
  const e = excerpt(src, 7, { context: 3 });
  assert.equal(e.endLine, 7);
  assert.match(e.text, /^> 7 \| \}/m);
});

test("a line past the end does not render an empty box", () => {
  const e = excerpt(src, 999, { context: 1 });
  assert.equal(e.target, 7);
  assert.match(e.text, /\}/);
});

test("a missing line number falls back to the top rather than throwing", () => {
  const e = excerpt(src, null);
  assert.equal(e.target, 1);
});

test("long lines are clipped so one minified line cannot fill the result", () => {
  const e = excerpt("a".repeat(500), 1, { maxLineLength: 40 });
  assert.match(e.text, /…/);
  assert.ok(e.text.length < 120);
});

test("empty source is an empty excerpt, not a crash", () => {
  const e = excerpt("", 5);
  assert.equal(e.startLine, 1);
  assert.equal(e.endLine, 1);
});
