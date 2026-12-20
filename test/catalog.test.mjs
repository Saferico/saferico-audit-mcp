/**
 * The catalogue search, without the network.
 *
 * loadCatalog() fetches and verifies the published database, which is covered by
 * the integration test. The filtering rules are pure logic and are tested here
 * against a hand-made catalogue, so a broken query cannot hide behind a
 * network skip.
 */
import test from "node:test";
import assert from "node:assert/strict";
import { searchCatalog } from "../lib/catalog.mjs";

const catalog = {
  version: "test",
  categories: ["Access Control", "Reentrancy"],
  entries: [
    { id: "SAFE-0001", title: "Classic Single-Function Reentrancy", severity: "critical", category: "Reentrancy", swc: "SWC-107", cwe: "CWE-841", explanation: "An external call before the state update." },
    { id: "SAFE-0002", title: "Cross-Function Reentrancy", severity: "critical", category: "Reentrancy", swc: "SWC-107", cwe: "CWE-841", explanation: "Shared state left inconsistent." },
    { id: "SAFE-0006", title: "Missing Access Control on Privileged Function", severity: "critical", category: "Access Control", swc: "SWC-105", cwe: "CWE-284", explanation: "No authorization modifier." },
    { id: "SAFE-0138", title: "Floating Pragma", severity: "low", category: "Best Practice", swc: "SWC-103", cwe: "CWE-1104", explanation: "A caret range lets the compiler change." },
  ],
};
catalog.byId = new Map(catalog.entries.map((e) => [e.id, e]));

test("a text query matches title, explanation, SWC and CWE", () => {
  assert.equal(searchCatalog(catalog, { query: "reentrancy" }).total, 2);
  assert.equal(searchCatalog(catalog, { query: "SWC-103" }).total, 1);
  assert.equal(searchCatalog(catalog, { query: "CWE-284" }).total, 1);
  assert.equal(searchCatalog(catalog, { query: "caret" }).total, 1);
});

test("an id query finds exactly one class", () => {
  const hit = searchCatalog(catalog, { query: "SAFE-0006" });
  assert.equal(hit.total, 1);
  assert.equal(hit.rows[0].title, "Missing Access Control on Privileged Function");
});

test("category and severity narrow the set, and combine", () => {
  assert.equal(searchCatalog(catalog, { category: "Reentrancy" }).total, 2);
  assert.equal(searchCatalog(catalog, { severity: "low" }).total, 1);
  assert.equal(searchCatalog(catalog, { category: "Reentrancy", severity: "low" }).total, 0);
});

test("limit caps the rows but the total still says how many matched", () => {
  const res = searchCatalog(catalog, { limit: 1 });
  assert.equal(res.rows.length, 1);
  assert.equal(res.total, 4);
});

test("an empty query returns the catalogue, not nothing", () => {
  assert.equal(searchCatalog(catalog, {}).total, 4);
});

test("a query that matches nothing says zero rather than everything", () => {
  assert.equal(searchCatalog(catalog, { query: "zzzz" }).total, 0);
});
