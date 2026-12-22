/**
 * Scanning by address, with Sourcify mocked: the response shapes, the
 * fallback, and above all the path confinement, because the file names come
 * from whoever verified the contract.
 */
import test from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { chainId, checkAddress, confine, fetchVerified, materialise, importClosure } from "../lib/sourcify.mjs";
import { callTool, resetSession } from "../lib/tools.mjs";
import { reset } from "../lib/store.mjs";
import { fakeEngine } from "./helpers/fake-engine.mjs";

const ADDR = "0x1111111111111111111111111111111111111111";
const TOKEN = "pragma solidity ^0.8.0;\ncontract T {\n  function mint(address a, uint256 n) external { }\n}\n";
const OZ = "pragma solidity ^0.8.0;\ncontract ERC20 {\n  function setX() external {}\n}\n";

const json = (status, body) => ({ ok: status >= 200 && status < 300, status, json: async () => body });

function mockFetch(routes) {
  const calls = [];
  const fn = async (url) => {
    calls.push(url);
    for (const [re, res] of routes) if (re.test(url)) return typeof res === "function" ? res(url) : res;
    return json(404, {});
  };
  fn.calls = calls;
  return fn;
}

test("chain names and ids", () => {
  assert.equal(chainId("base"), 8453);
  assert.equal(chainId("BSC"), 56);
  assert.equal(chainId("42161"), 42161);
  assert.equal(chainId(undefined), 1);
  assert.throws(() => chainId("narnia"), /Unknown chain/);
  assert.throws(() => checkAddress("0x123"), /Not an EVM address/);
});

test("a hostile source path stays inside the scan folder", () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-conf-"));
  for (const evil of ["../../etc/passwd.sol", "/abs/x.sol", "C:\\win\\x.sol", "a/../../b.sol", "..", ""]) {
    const { abs } = confine(root, evil);
    assert.ok(abs === root || abs.startsWith(root + path.sep), `${evil} escaped to ${abs}`);
  }
  assert.equal(confine(root, "../../.bashrc").rel, ".bashrc");
});

test("v2 sources are read, and dependencies are left out by default", async () => {
  const fetchImpl = mockFetch([[/\/v2\/contract\/8453\//, json(200, {
    match: "exact_match",
    compilation: { name: "T", compilerVersion: "0.8.24" },
    sources: { "contracts/T.sol": { content: TOKEN }, "@openzeppelin/contracts/token/ERC20.sol": { content: OZ }, "../../evil.sol": { content: TOKEN } },
  })]]);
  const got = await fetchVerified({ chain: "base", address: ADDR, fetchImpl });
  assert.equal(got.contractName, "T");
  assert.equal(Object.keys(got.sources).length, 3);
  const base = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-mat-"));
  const m = materialise(got, { baseDir: base });
  assert.deepEqual(m.written.sort(), ["contracts/T.sol", "evil.sol"]);
  assert.deepEqual(m.dependencies, ["@openzeppelin/contracts/token/ERC20.sol"]);
  assert.ok(fs.existsSync(path.join(m.dir, "evil.sol")));
  assert.ok(!fs.existsSync(path.join(base, "evil.sol")));
});

test("falls back to the v1 files endpoint, and says so plainly when unverified", async () => {
  const v1 = mockFetch([[/\/files\/any\/1\//, json(200, { status: "partial", files: [{ name: "T.sol", path: "/x/contracts/full_match/1/0x/sources/src/T.sol", content: TOKEN }, { name: "metadata.json", path: "m", content: "{}" }] })]]);
  const got = await fetchVerified({ chain: 1, address: ADDR, fetchImpl: v1 });
  assert.deepEqual(Object.keys(got.sources), ["src/T.sol"]);
  assert.equal(got.match, "partial");
  assert.equal(v1.calls.length, 2);
  await assert.rejects(() => fetchVerified({ chain: 1, address: ADDR, fetchImpl: mockFetch([]) }), /No verified source on Sourcify/);
  await assert.rejects(() => fetchVerified({ chain: 1, address: ADDR, fetchImpl: mockFetch([[/./, json(500, {})]]) }), /HTTP 500/);
});

test("saferico_scan_address runs the normal scan over the fetched files", async () => {
  reset(); resetSession();
  const fetchImpl = mockFetch([[/\/v2\//, json(200, { match: "match", sources: { "src/T.sol": { content: TOKEN } } })]]);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-addr-"));
  const ctx = { engine: fakeEngine(), fetch: fetchImpl, tmpDir };
  const scan = await callTool("saferico_scan_address", { address: ADDR, chain: "bsc" }, ctx);
  assert.equal(scan.onchain.chain_id, 56);
  assert.equal(scan.onchain.files_scanned, 1);
  assert.equal(scan.counts.critical, 1);
  const f = await callTool("saferico_finding", { scan_id: scan.scan_id, finding: "F1", context: 1 }, ctx);
  assert.match(f.code.text, /function mint/);
});

test("a contract made only of library files is still scanned", async () => {
  reset(); resetSession();
  const fetchImpl = mockFetch([[/\/v2\//, json(200, { sources: { "@openzeppelin/contracts/ERC20.sol": { content: OZ } } })]]);
  const ctx = { engine: fakeEngine(), fetch: fetchImpl, tmpDir: fs.mkdtempSync(path.join(os.tmpdir(), "saferico-oz-")) };
  const scan = await callTool("saferico_scan_address", { address: ADDR }, ctx);
  assert.equal(scan.files_analysed, 1);
  assert.ok(scan.warnings.some((w) => /libraries were scanned too/.test(w)));
});

test("only the deployed contract's file and its imports are scanned by default", async () => {
  const sources = {
    "contracts/Factory.sol": { content: 'pragma solidity ^0.8.0;\nimport "./Pool.sol";\nimport {Lib} from "contracts/libraries/Lib.sol";\ncontract Factory { function setOwner(address o) external {} }\n' },
    "contracts/Pool.sol": { content: 'pragma solidity ^0.8.0;\nimport "./interfaces/IPool.sol";\ncontract Pool {}\n' },
    "contracts/interfaces/IPool.sol": { content: "interface IPool {}\n" },
    "contracts/libraries/Lib.sol": { content: "library Lib {}\n" },
    "contracts/test/TestCallee.sol": { content: "pragma solidity ^0.8.0;\ncontract TestCallee { function mint(address a, uint256 n) external {} }\n" },
    "contracts/periphery/Router.sol": { content: "contract Router {}\n" },
  };
  const fetchImpl = mockFetch([[/\/v2\//, json(200, { match: "exact_match", compilation: { name: "Factory", fullyQualifiedName: "contracts/Factory.sol:Factory" }, sources })]]);
  const got = await fetchVerified({ chain: 1, address: ADDR, fetchImpl });
  assert.equal(got.targetFile, "contracts/Factory.sol");
  const closure = importClosure(Object.fromEntries(Object.entries(sources).map(([k, v]) => [k, v.content])), "contracts/Factory.sol");
  assert.deepEqual([...closure].sort(), ["contracts/Factory.sol", "contracts/Pool.sol", "contracts/interfaces/IPool.sol", "contracts/libraries/Lib.sol"]);

  reset(); resetSession();
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-closure-"));
  const scan = await callTool("saferico_scan_address", { address: ADDR }, { engine: fakeEngine(), fetch: fetchImpl, tmpDir });
  assert.equal(scan.onchain.deployed_file, "contracts/Factory.sol");
  assert.equal(scan.onchain.files_not_in_deployed_contract, 2);
  assert.ok(!scan.findings.some((f) => /TestCallee/.test(f.location)), "test contracts are not the deployed code");
  assert.ok(scan.warnings.some((w) => /does not import/.test(w)));

  reset(); resetSession();
  const all = await callTool("saferico_scan_address", { address: ADDR, allSources: true }, { engine: fakeEngine(), fetch: fetchImpl, tmpDir });
  assert.equal(all.onchain.files_not_in_deployed_contract, 0);
  assert.ok(all.findings.some((f) => /TestCallee/.test(f.location)));
});

test("a proxy is followed to its implementation, and says so", async () => {
  const PROXY = "0x2222222222222222222222222222222222222222";
  const IMPL = "0x3333333333333333333333333333333333333333";
  const fetchImpl = mockFetch([
    [new RegExp(`/v2/contract/1/${PROXY}`), json(200, {
      match: "exact_match",
      proxyResolution: { isProxy: true, proxyType: "EIP1967Proxy", implementations: [{ address: IMPL, name: "TokenV2" }, { address: "not-an-address" }] },
      sources: { "Proxy.sol": { content: "pragma solidity 0.8.24;\ncontract Proxy { fallback() external payable {} }\n" } },
    })],
    [new RegExp(`/v2/contract/1/${IMPL}`), json(200, { match: "exact_match", sources: { "TokenV2.sol": { content: TOKEN } } })],
  ]);
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-proxy-"));
  reset(); resetSession();
  const s = await callTool("saferico_scan_address", { address: PROXY }, { engine: fakeEngine(), fetch: fetchImpl, tmpDir });
  assert.equal(s.onchain.proxy.scanned, "implementation");
  assert.equal(s.onchain.proxy.implementation, IMPL);
  assert.equal(s.onchain.proxy.implementations, 1, "a malformed implementation address is dropped");
  assert.equal(s.onchain.address, IMPL);
  assert.equal(s.counts.critical, 1);
  assert.ok(s.warnings.some((w) => /its implementation/.test(w)));

  reset(); resetSession();
  const shell = await callTool("saferico_scan_address", { address: PROXY, followProxy: false }, { engine: fakeEngine(), fetch: fetchImpl, tmpDir });
  assert.equal(shell.onchain.address, PROXY);
  assert.ok(shell.warnings.some((w) => /proxy shell was scanned/.test(w)));
});
