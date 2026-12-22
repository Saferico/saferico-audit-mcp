/**
 * Verified source for a deployed contract, from Sourcify. No API key.
 *
 * Paid scanners sell "scan by address" as a feature. The source of a verified
 * contract is public, and Sourcify serves it for every major EVM chain without
 * a key or an account, so the free version of the feature is a fetch and a
 * scan. What leaves this machine is the chain id and the address being asked
 * about, both already public, and nothing else.
 *
 * The files are written under the OS temp directory so the normal path scan,
 * the code excerpts and the outline all work on them unchanged. Paths come from
 * a third party, so every one is normalised and confined to that directory
 * before anything is written: a verified contract that names its file
 * `../../.bashrc` gets a file called `.bashrc` inside the scan folder, not a
 * new shell profile.
 */
import fs from "node:fs";
import os from "node:os";
import path from "node:path";

export const SOURCIFY = "https://sourcify.dev/server";

/** Common chain names, so an agent can say "base" instead of 8453. */
export const CHAINS = {
  ethereum: 1, mainnet: 1, eth: 1,
  sepolia: 11155111, holesky: 17000, hoodi: 560048,
  optimism: 10, op: 10, "optimism-sepolia": 11155420,
  bsc: 56, bnb: 56, "bsc-testnet": 97,
  gnosis: 100, xdai: 100,
  polygon: 137, matic: 137, "polygon-amoy": 80002, "polygon-zkevm": 1101,
  fantom: 250, sonic: 146,
  zksync: 324, "zksync-era": 324,
  moonbeam: 1284, moonriver: 1285,
  mantle: 5000,
  base: 8453, "base-sepolia": 84532,
  arbitrum: 42161, "arbitrum-one": 42161, "arbitrum-nova": 42170, "arbitrum-sepolia": 421614,
  celo: 42220,
  avalanche: 43114, avax: 43114, "avalanche-fuji": 43113,
  linea: 59144,
  blast: 81457,
  scroll: 534352,
  unichain: 130,
  berachain: 80094,
  worldchain: 480,
};

export function chainId(chain) {
  if (chain === undefined || chain === null || chain === "") return 1;
  const s = String(chain).trim().toLowerCase();
  if (/^\d+$/.test(s)) return Number(s);
  if (Object.prototype.hasOwnProperty.call(CHAINS, s)) return CHAINS[s];
  throw new Error(
    `Unknown chain "${chain}". Give a chain id (e.g. 8453) or one of: ${[...new Set(Object.keys(CHAINS))].slice(0, 40).join(", ")}.`
  );
}

export function checkAddress(address) {
  const a = String(address || "").trim();
  if (!/^0x[0-9a-fA-F]{40}$/.test(a)) throw new Error(`Not an EVM address: "${a.slice(0, 60)}". Expected 0x followed by 40 hex characters.`);
  return a;
}

/** A source path from a third party, made safe to write under `root`. */
export function confine(root, unsafe) {
  const parts = String(unsafe || "source.sol")
    .replace(/\\/g, "/")
    .replace(/^[a-zA-Z]:/, "")
    .split("/")
    .filter((p) => p && p !== "." && p !== "..")
    .map((p) => p.replace(/[\0<>:"|?*]/g, "_"));
  const rel = parts.length ? parts.join("/") : "source.sol";
  const abs = path.resolve(root, rel);
  if (abs !== root && !abs.startsWith(root + path.sep)) throw new Error(`Refusing source path outside the scan folder: ${unsafe}`);
  return { abs, rel };
}

/** Dependencies that are not the deployer's own code. */
export const DEPENDENCY = /(^|\/)(@openzeppelin|@uniswap|@chainlink|@aave|@balancer-labs|@prb|@solady|solady|solmate|forge-std|ds-test|openzeppelin-contracts(-upgradeable)?|node_modules)(\/|$)|(^|\/)lib\/(openzeppelin|forge-std|solmate|solady|ds-test)/i;

async function getJson(url, fetchImpl) {
  let res;
  try {
    res = await fetchImpl(url, { headers: { Accept: "application/json", "User-Agent": "saferico-audit-mcp" }, signal: AbortSignal.timeout(20000) });
  } catch (e) {
    const cause = e && e.cause ? ` (${e.cause.code || e.cause.message || e.cause})` : "";
    throw new Error(`Could not reach Sourcify at ${url}: ${(e && e.message) || e}${cause}`);
  }
  if (res.status === 404) return { notFound: true };
  if (!res.ok) throw new Error(`Sourcify answered HTTP ${res.status} for ${url}.`);
  try { return { json: await res.json() }; } catch { throw new Error(`Sourcify returned something that is not JSON for ${url}.`); }
}

/**
 * Fetch the verified sources for one deployment.
 * @returns {Promise<{chainId: number, address: string, match: string|null, contractName: string|null, compiler: string|null, sources: Record<string,string>}>}
 */
export async function fetchVerified({ chain, address, origin = SOURCIFY, fetchImpl = globalThis.fetch }) {
  const id = chainId(chain);
  const addr = checkAddress(address);

  // v2 API first: one request, sources and compilation metadata together.
  const v2 = await getJson(`${origin}/v2/contract/${id}/${addr}?fields=sources,compilation,proxyResolution`, fetchImpl);
  if (v2.json && v2.json.sources && typeof v2.json.sources === "object") {
    const sources = {};
    for (const [p, v] of Object.entries(v2.json.sources)) {
      const content = typeof v === "string" ? v : v && typeof v.content === "string" ? v.content : null;
      if (content != null) sources[p] = content;
    }
    if (Object.keys(sources).length) {
      const comp = v2.json.compilation || {};
      const fq = typeof comp.fullyQualifiedName === "string" ? comp.fullyQualifiedName : "";
      const targetFile = fq.includes(":") ? fq.slice(0, fq.lastIndexOf(":")) : null;
      return {
        chainId: id, address: addr,
        match: v2.json.match || v2.json.runtimeMatch || null,
        contractName: comp.name || null,
        compiler: comp.compilerVersion || null,
        targetFile: targetFile && Object.prototype.hasOwnProperty.call(sources, targetFile) ? targetFile : null,
        proxy: proxyOf(v2.json.proxyResolution),
        sources,
      };
    }
  }

  // v1 fallback, still served for older verifications.
  const v1 = await getJson(`${origin}/files/any/${id}/${addr}`, fetchImpl);
  const files = v1.json && Array.isArray(v1.json.files) ? v1.json.files : [];
  const sources = {};
  for (const f of files) {
    if (!f || typeof f.content !== "string") continue;
    const p = String(f.path || f.name || "");
    if (!p.endsWith(".sol")) continue;
    const m = /\/sources\/(.*)$/.exec(p);
    sources[m ? m[1] : f.name || p] = f.content;
  }
  if (!Object.keys(sources).length) {
    throw new Error(
      `No verified source on Sourcify for ${addr} on chain ${id}. The contract may be unverified, verified only on a block explorer, or a proxy. ` +
      `for a proxy, scan the implementation address instead.`
    );
  }
  return { chainId: id, address: addr, match: v1.json.status || null, contractName: null, compiler: null, targetFile: null, sources };
}

/**
 * What Sourcify says about a proxy, reduced to what a scan needs. The
 * implementation addresses come from a third party, so each one is checked
 * as an address before anything uses it.
 */
export function proxyOf(pr) {
  if (!pr || typeof pr !== "object" || !pr.isProxy) return null;
  const impls = (Array.isArray(pr.implementations) ? pr.implementations : [])
    .map((i) => (typeof i === "string" ? { address: i } : i))
    .filter((i) => i && typeof i.address === "string" && /^0x[0-9a-fA-F]{40}$/.test(i.address))
    .map((i) => ({ address: i.address, name: typeof i.name === "string" ? i.name.slice(0, 80) : null }));
  return { type: typeof pr.proxyType === "string" ? pr.proxyType.slice(0, 60) : null, implementations: impls };
}

/**
 * The files the deployed contract is actually built from: its own source file
 * and everything it imports, transitively.
 *
 * A verification carries every source the compiler saw, and a project built
 * with Hardhat or Foundry hands the compiler the whole repository: on Uniswap's
 * V3 Factory that is 357 files, tests and periphery included, for a contract
 * made of a handful. Scanning all of them reports findings in code that is not
 * deployed at that address. Source unit names are exactly the strings the
 * compiler resolved, so an import is either one of those keys or a path
 * relative to the importing file.
 */
export function importClosure(sources, target) {
  if (!target || !Object.prototype.hasOwnProperty.call(sources, target)) return null;
  const seen = new Set();
  const stack = [target];
  const IMPORT = /\bimport\s+(?:[^"';]*?\bfrom\s+)?["']([^"']+)["']/g;
  while (stack.length) {
    const file = stack.pop();
    if (seen.has(file)) continue;
    seen.add(file);
    const text = String(sources[file] || "").replace(/\/\*[\s\S]*?\*\//g, "").replace(/\/\/[^\n]*/g, "");
    for (const m of text.matchAll(IMPORT)) {
      const spec = m[1];
      const candidates = spec.startsWith(".")
        ? [path.posix.normalize(path.posix.join(path.posix.dirname(file), spec))]
        : [spec, path.posix.normalize(path.posix.join(path.posix.dirname(file), spec))];
      const hit = candidates.find((c) => Object.prototype.hasOwnProperty.call(sources, c))
        || Object.keys(sources).find((k) => k.endsWith("/" + spec.replace(/^(\.\.?\/)+/, "")));
      if (hit && !seen.has(hit)) stack.push(hit);
    }
  }
  return seen;
}

/**
 * Write the sources to a fresh folder and say which ones are the deployer's.
 * By default only the deployed contract's own file and its imports are kept;
 * `allSources` keeps everything the verification carried.
 * @returns {{dir: string, written: string[], dependencies: string[], outside: string[], target: string|null}}
 */
export function materialise(fetched, { includeDependencies = false, allSources = false, baseDir = os.tmpdir() } = {}) {
  const root = path.resolve(baseDir, "saferico-onchain", `${fetched.chainId}-${fetched.address.toLowerCase()}`);
  fs.rmSync(root, { recursive: true, force: true });
  fs.mkdirSync(root, { recursive: true });
  const written = [];
  const dependencies = [];
  const outside = [];
  const closure = allSources ? null : importClosure(fetched.sources, fetched.targetFile);
  for (const [p, content] of Object.entries(fetched.sources)) {
    if (!p.endsWith(".sol")) continue;
    if (closure && !closure.has(p)) { outside.push(p); continue; }
    const { abs, rel } = confine(root, p);
    if (!includeDependencies && DEPENDENCY.test(rel)) { dependencies.push(rel); continue; }
    fs.mkdirSync(path.dirname(abs), { recursive: true });
    fs.writeFileSync(abs, content);
    written.push(rel);
  }
  return { dir: root, written, dependencies, outside, target: closure ? fetched.targetFile : null };
}
