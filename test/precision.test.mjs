import test from "node:test";
import assert from "node:assert/strict";
import { refine } from "../lib/precision.mjs";

const F = (id, extra = {}) => ({ id, sev: "high", title: id, file: "A.sol", line: 1, fn: null, detail: "", ...extra });

test("precision: a zero-address guard in the same function removes the finding", () => {
  const src = `contract A {
  function setOwner(address who) external {
    require(who != address(0), "zero");
    owner = who;
  }
}`;
  const out = refine([F("SAFE-0072", { line: 3, fn: "setOwner" })], { "A.sol": src });
  assert.equal(out.kept.length, 0);
  assert.equal(out.dropped.length, 1);
  assert.match(out.dropped[0].reason, /zero address/);
});

test("precision: a guard one call deep still counts, because approve delegates to _approve", () => {
  const src = `contract A {
  function approve(address s, uint256 v) public returns (bool) {
    _approve(msg.sender, s, v);
    return true;
  }
  function _approve(address o, address s, uint256 v) internal {
    require(s != address(0), "zero");
  }
}`;
  const out = refine([F("SAFE-0072", { line: 2, fn: "approve" })], { "A.sol": src });
  assert.equal(out.dropped.length, 1);
});

test("precision: a file-level zero-address finding is kept, because the file alone is not evidence", () => {
  const src = `contract A {
  function a(address x) external { require(x != address(0), "z"); }
  function b(address x) external { owner = x; }
}`;
  const out = refine([F("SAFE-0072", { line: 1, fn: null })], { "A.sol": src });
  assert.equal(out.kept.length, 1);
  assert.equal(out.dropped.length, 0);
});

test("precision: a dead-code finding on an internal function is dropped, an external one is kept", () => {
  const src = `abstract contract A {
  function _helper() internal {}
  function publicEntry() external {}
}`;
  const dead = (name) => F("SAFE-0077", { line: 2, fn: name, detail: `Function ${name}() appears defined but never called - dead code.` });
  const out = refine([dead("_helper"), dead("publicEntry")], { "A.sol": src });
  assert.equal(out.dropped.length, 1);
  assert.equal(out.dropped[0].reason.includes("internal or public"), true);
  assert.equal(out.kept.length, 1);
});

test("precision: a floating pragma is dropped in a library, kept in a deployable contract", () => {
  const lib = `library L { function f() internal {} }`;
  const con = `contract C { uint x; }`;
  const out = refine([F("SAFE-0138", { file: "L.sol" }), F("SAFE-0138", { file: "C.sol" })], { "L.sol": lib, "C.sol": con });
  assert.equal(out.dropped.length, 1);
  assert.equal(out.kept.length, 1);
});

test("precision: an unchecked block over a bounded loop is downgraded, never deleted", () => {
  const src = `contract A { function f(uint[] calldata a) external { unchecked { for (uint i; i < a.length; ++i) { } } } }`;
  const out = refine([F("SAFE-0121")], { "A.sol": src });
  assert.equal(out.dropped.length, 0);
  assert.equal(out.kept.length, 1);
  assert.equal(out.kept[0].sev, "info");
});

test("precision: a zero amount on a standard entry point is dropped, on a custom function it is not", () => {
  const src = `contract A {
  function transfer(address to, uint256 v) external returns (bool) { return true; }
  function credit(uint256 v) external { }
}`;
  const out = refine([F("SAFE-0304", { fn: "transfer" }), F("SAFE-0304", { fn: "credit" })], { "A.sol": src });
  assert.equal(out.dropped.length, 1);
  assert.equal(out.kept.length, 1);
});

test("precision: a deposit path that pulls tokens in is not an unprotected mint", () => {
  const src = `contract V {
  function mint(uint256 shares, address to) external returns (uint256) {
    return _deposit(msg.sender, to, 1, shares);
  }
  function _deposit(address c, address r, uint256 a, uint256 s) internal returns (uint256) {
    asset.transferFrom(c, address(this), a);
    return s;
  }
}`;
  const out = refine([F("SAFE-0006", { line: 2, fn: "mint" }), F("SAFE-0053", { line: 2, fn: "mint" })], { "A.sol": src });
  assert.equal(out.dropped.length, 2);
});

test("precision: a mint that pulls nothing in is kept, which is the planted flaw in the benchmark", () => {
  const src = `contract T {
  function mint(address to, uint256 amount) external {
    totalSupply += amount;
    balanceOf[to] += amount;
  }
}`;
  const out = refine([F("SAFE-0006", { line: 2, fn: "mint" })], { "A.sol": src });
  assert.equal(out.kept.length, 1);
  assert.equal(out.dropped.length, 0);
});

test("precision: the approve race is downgraded to info, not deleted, and says so", () => {
  const src = `contract T { function approve(address s, uint256 v) external returns (bool) { return true; } }`;
  const out = refine([F("SAFE-0109", { sev: "medium", fn: "approve" })], { "A.sol": src });
  assert.equal(out.kept.length, 1);
  assert.equal(out.kept[0].sev, "info");
  assert.equal(out.kept[0].downgraded.was, "medium");
  assert.equal(out.downgraded.length, 1);
});

test("precision: with no source text, nothing is dropped", () => {
  const out = refine([F("SAFE-0077", { fn: "_x" }), F("SAFE-0138")], {});
  assert.equal(out.dropped.length, 0);
  assert.equal(out.kept.length, 2);
});

test("precision: one bounded unchecked block does not vouch for an unbounded one", () => {
  const src = `contract A {
  function f(uint[] calldata a) external { unchecked { for (uint i; i < a.length; ++i) { } } }
  function g(uint x, uint y) external pure returns (uint) { unchecked { return x * y; } }
}`;
  const out = refine([F("SAFE-0121")], { "A.sol": src });
  assert.equal(out.kept[0].sev, F("SAFE-0121").sev, "kept at its own severity");
  assert.equal(out.downgraded.length, 0);
});

test("precision: assembly is cleared only when every block is annotated memory-safe", () => {
  const both = `contract A { function f() external { assembly ("memory-safe") { } } function g() external { /// @solidity memory-safe-assembly
    assembly { } } }`;
  const mixed = `contract A { function f() external { assembly ("memory-safe") { } } function g() external { assembly { sstore(0, 1) } } }`;
  assert.equal(refine([F("SAFE-0235")], { "A.sol": both }).dropped.length, 1);
  assert.equal(refine([F("SAFE-0235")], { "A.sol": mixed }).dropped.length, 0);
});
