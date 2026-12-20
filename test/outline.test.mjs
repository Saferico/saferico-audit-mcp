import test from "node:test";
import assert from "node:assert/strict";
import { outlineSource, outlineFiles, mask } from "../lib/outline.mjs";

const SRC = `// SPDX-License-Identifier: MIT
pragma solidity 0.8.24;

interface IThing { function poke() external; }

abstract contract Base { function _guard() internal view virtual; }

/* contract Fake { function setOwner() external {} } — commented out */
contract Vault is Base, Ownable(msg.sender) {
    struct Pos { uint256 a; }
    mapping(address => Pos) internal pos;
    string constant NOTE = "function evil() external {";

    modifier onlyKeeper() { require(msg.sender == keeper, "k"); _; }

    function initialize(address o) external { owner = o; }
    function setFee(uint256 f) external onlyOwner { fee = f; }
    function setKeeper(address k) external { if (msg.sender != owner) revert(); keeper = k; }
    function rescue(address t) external { _send(t); }
    function harvest() external onlyKeeper { _send(address(this)); }
    function peek() external view returns (uint256) { return fee; }
    function _send(address t) internal { (bool ok,) = t.call{value: 1}(""); ok; }
    receive() external payable {}
}
`;

test("masking keeps line numbers and removes comments and strings", () => {
  const m = mask(SRC);
  assert.equal(m.split("\n").length, SRC.split("\n").length);
  assert.ok(!m.includes("Fake"));
  assert.ok(!m.includes("evil"));
});

test("contracts, inheritance and functions are read from source", () => {
  const cs = outlineSource(SRC, "Vault.sol");
  assert.deepEqual(cs.map((c) => c.name), ["IThing", "Base", "Vault"]);
  const v = cs.find((c) => c.name === "Vault");
  assert.deepEqual(v.inherits, ["Base", "Ownable"]);
  const names = v.functions.map((f) => f.name);
  assert.deepEqual(names, ["onlyKeeper", "initialize", "setFee", "setKeeper", "rescue", "harvest", "peek", "_send", "receive"]);
  const setFee = v.functions.find((f) => f.name === "setFee");
  assert.equal(setFee.line, 17);
  assert.deepEqual(setFee.modifiers, ["onlyOwner"]);
  assert.equal(setFee.access, "modifier");
  assert.equal(v.functions.find((f) => f.name === "peek").mutability, "view");
});

test("access is inferred from modifiers and inline msg.sender checks", () => {
  const v = outlineSource(SRC, "Vault.sol").find((c) => c.name === "Vault");
  const by = Object.fromEntries(v.functions.map((f) => [f.name, f]));
  assert.equal(by.setKeeper.access, "inline-check");
  assert.equal(by.harvest.access, "modifier");
  assert.equal(by.rescue.access, "anyone");
  assert.ok(by.rescue.flags.includes("privileged-name-unguarded"));
  assert.ok(by.initialize.flags.includes("initializer-without-guard"));
  assert.ok(by._send.flags.includes("low-level-call"));
  assert.equal(by._send.access, "internal");
  assert.ok(!by.receive.flags.includes("callable-by-anyone"), "receive() is meant to be callable");
  assert.ok(by.receive.flags.includes("payable"));
});

test("the surface ranks unguarded privileged functions first and builds callers", () => {
  const o = outlineFiles({ "Vault.sol": SRC });
  // An initializer anyone can call is the worst of them: whoever calls it first owns the contract.
  assert.deepEqual(o.look_first.slice(0, 2).map((s) => s.function), ["initialize", "rescue"]);
  assert.ok(!o.look_first.some((s) => s.function === "setFee"));
  const send = o.contracts.find((c) => c.name === "Vault").functions.find((f) => f.name === "_send");
  assert.deepEqual(send.calledBy.sort(), ["Vault.harvest", "Vault.rescue"]);
  assert.equal(o.stats.interfaces, 1);
});
