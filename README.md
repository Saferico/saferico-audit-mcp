# saferico-audit-mcp

**A free Solidity audit loop for AI coding agents.** Map the attack surface, scan a project or a deployed contract, get an ordered fix plan, fix it, prove the fix worked, record the false positives, and export SARIF for CI, without leaving Claude Code, Cursor or Codex. The 201-detector SaferICO engine runs on your machine: no API key, no account, no credits, nothing uploaded.

[![CI](https://github.com/Saferico/saferico-audit-mcp/actions/workflows/ci.yml/badge.svg)](https://github.com/Saferico/saferico-audit-mcp/actions/workflows/ci.yml)
[![license](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)
[![node](https://img.shields.io/badge/node-%3E%3D18-brightgreen.svg)](package.json)
[![audit](https://img.shields.io/badge/human%20audit-saferico.com-informational.svg)](https://saferico.com)

![A real scan and fix plan, from an MCP session](docs/screenshot-scan.png)

That screenshot is a real session: `node scripts/demo.mjs` against [`examples/token`](examples/token), a small ERC-20 with three critical findings. The transcript it was rendered from is committed at [docs/demo-output.txt](docs/demo-output.txt).

---

## Install

One command, no build step, no global install. The package is fetched from this repository:

```bash
npx -y github:Saferico/saferico-audit-mcp
```

Point your client at it.

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor, Claude Desktop, or any client that takes JSON** (`~/.cursor/mcp.json`, or the equivalent for your client):

```json
{
  "mcpServers": {
    "saferico-audit": {
      "command": "npx",
      "args": ["-y", "github:Saferico/saferico-audit-mcp"]
    }
  }
}
```

**Codex** (`~/.codex/config.toml`):

```toml
[mcp_servers.saferico-audit]
command = "npx"
args = ["-y", "github:Saferico/saferico-audit-mcp"]
```

Then ask your agent, in plain language:

> Scan `contracts/` for security issues, fix the critical ones, and tell me what is left.

Requirements: Node 18 or newer. The first scan downloads the detector engine from [saferico.com](https://saferico.com) once, verifies it against a published SHA-256, and keeps it for the rest of the process.

**Not yet proven, stated plainly:** the three snippets above are each client's documented configuration format, and the server speaks MCP over stdio as the protocol tests in `test/protocol.test.mjs` check. None of the three has been driven end to end inside a live Claude Code, Cursor or Codex session yet. If one of them does not connect for you, open an issue with the client and version and it gets fixed.

## The sixteen tools

| Tool | The question it answers |
| --- | --- |
| `saferico_scan` | Audit a directory or a `.sol` file. Returns counts, the gate verdict, a code score and a `scan_id`. Takes `exclude` globs, `slither: "on"` to run Slither as a second engine (see the note on Slither below), and `raw: true` to turn the precision pass off. |
| `saferico_scan_source` | Same, for a string of Solidity an agent is writing rather than a file on disk. |
| `saferico_scan_address` | Scan a **deployed** contract: fetches its verified source from [Sourcify](https://sourcify.dev) by chain and address, with no API key, and scans it like a folder. |
| `saferico_outline` | Who can call what? Contracts, inheritance, every function with visibility, mutability and modifiers, the call graph, and the state-changing entry points anyone can reach, unguarded privileged ones first. Pass `function` for its full source, callers and callees. Needs no engine and no compiler. |
| `saferico_triage` | What do I fix first? Groups findings by root cause and ranks them by risk removed per fix. |
| `saferico_finding` | Show me this one. The detector's reason and guidance, the enclosing function's access, and the code from the snapshot taken at scan time, so it still matches after you edit the file. |
| `saferico_findings` | Page through a large scan by severity, detector or file. |
| `saferico_dismiss` | This one is a false positive. Records it with a reason, takes it out of the gate, keeps it in every report, and prints the ignore-file entry to commit. |
| `saferico_verify_fix` | Did my edit work? Re-scans with the baseline's own engine version and options and answers: fixed, still present, introduced, and *suppressed rather than fixed*. |
| `saferico_export` | SARIF 2.1.0 for GitHub code scanning, a full Markdown findings report with code, or JSON. |
| `saferico_audit_brief` | Write the handoff. A markdown brief for a human reviewer, with what the team suppressed and the limits of the automated pass stated in it. |
| `saferico_detectors` | Browse the catalogue: 203 vulnerability classes with severity, category, SWC and CWE, a plain explanation, a fix written as code and a PoC sketch. |
| `saferico_detector` | One class in full, and how often it fired in a scan. |
| `saferico_scan_diff` | Audit only the files that changed: the working tree against HEAD, the index, or everything since a ref. Always says what it did not scan. |
| `saferico_sarif` | The SARIF 2.1.0 document for a scan, as an object, with a fingerprint per finding so code scanning tracks it across edits. |
| `saferico_engine_info` | Which engine versions exist, so a scan can be pinned and reproduced. |

Every tool, its inputs and a worked example: [docs/TOOLS.md](docs/TOOLS.md).

It also ships three MCP **prompts**, which most clients show as slash commands: `saferico-audit-loop` (scan, fix, verify, brief), `saferico-pre-deploy` (a go / no-go before deployment) and `saferico-review-deployed` (explain a deployed contract's risks to a token holder).

### Why the loop matters more than the scan

A raw scan is sorted worst first, which is right for reading and wrong for fixing: the same defect appears once per function, and nothing says which single change removes the most risk. `saferico_triage` groups by detector and ranks by severity weight times occurrences, so one fix that closes six sites comes first.

And a scan cannot tell you whether your edit helped. Line numbers move the moment you add a modifier, so a naive diff reports five fixes and five new findings for the same file. `saferico_verify_fix` matches on detector, file and function instead of line, and answers with three lists: what is gone, what is still there, and what the edit introduced.

### Every finding explains itself

![The attack surface, the catalogue, and one finding with its code](docs/screenshot-finding.png)

A finding is not a line number. It carries what the class is, why it fired here, a code example of the fix, a proof-of-concept sketch, the SWC and CWE identifiers, the enclosing function's access, and the exact code it landed on, read from the snapshot taken at scan time. `saferico_detectors` browses the same catalogue before anything is wrong, which is how you find out what the engine can and cannot see.

### Every finding says how sure it is, in the only sense that is honest

Each finding carries `confidence: located` (the detector named a function or a line, so there is a specific place to read) or `file-level` (it matched the file as a whole, so the pattern is somewhere in it and a reader has to find it).

That is a localisation grade, not a probability. The engine does not publish one and this server will not invent one. It matters: most of the false positives on careful code are `file-level`.

![Verifying the fix, and scanning only what changed](docs/screenshot-verify.png)

### Diff-aware scanning

`saferico_scan_diff` asks git what changed and audits only those files. Its result always carries the scope it diffed and a sentence about what it did not look at, so a pass on a diff is never mistaken for a clean repository.

## How it compares

Every number and every requirement below was read from that vendor's own page on 2026-12-21. Prices change, so follow the links.

| | Price | What you need to run it | Where your code goes |
| --- | --- | --- | --- |
| **saferico-audit-mcp** | Free, MIT | Node 18 or newer. No account, no key | Stays on your machine; the engine bundle is downloaded once from saferico.com |
| [Nethermind AuditAgent](https://docs.auditagent.nethermind.io/pricing/subscription-plans) | $149/month billed yearly, $199/month billed monthly (Pro), scanning paid in credits | A GitHub account, or a public repo URL, or a deployed contract address | Their service reads the repository |
| [SolidityScan](https://solidityscan.com/pricing) | Free tier for gas issues, unlimited lines. Paid audits from $30 | An account | Their cloud |
| [Slither](https://github.com/crytic/slither), and [slither-mcp](https://blog.trailofbits.com/2025/11/15/level-up-your-solidity-llm-tooling-with-slither-mcp/) on top of it | Free, AGPLv3 | A project that compiles with Foundry or Hardhat | Stays local |
| [Elytra MCP](https://github.com/ElytraSec/mcp) | Free public endpoints; 1¢ per scan and 2¢ per review above those limits | Nothing for the free endpoints | Sent to their endpoint |

What this repo adds that none of the rows above list on their pages: the same run can triage findings into an order, record a false positive with a reason, then scan again and show what was fixed, what is still there and what is new. That is the loop, and it is in the tool list above.

## Use it in CI

The same tools run from a terminal, and the process exits 1 when the gate fails:

```bash
npx -y github:Saferico/saferico-audit-mcp scan contracts/ --fail-on high --sarif saferico.sarif --markdown saferico.md
npx -y github:Saferico/saferico-audit-mcp scan 0x… --chain base     # a deployed contract
npx -y github:Saferico/saferico-audit-mcp outline src/              # the attack surface, offline
```

Or as a GitHub Action, which fails the job on the gate, writes the report to the job summary and uploads SARIF so findings show on pull requests and in the Security tab:

```yaml
permissions:
  contents: read
  security-events: write
steps:
  - uses: actions/checkout@v4
  - uses: Saferico/saferico-audit-mcp@main
    with:
      path: contracts
      fail-on: high
      exclude: "test/**,script/**"
      diff: "true"          # on a pull request, only the contracts it changed
```

![SARIF for code scanning, and the brief that hands off to a human audit](docs/screenshot-sarif.png)

`sarif` sets the report path, `slither: "on"` adds Slither as a second engine, and `base-ref` pins the comparison. Exit codes are 0 pass, 1 gate failed, 2 the scan could not run.

**Not yet proven:** the Slither path runs, and it degrades cleanly when Slither is absent (it reports that it did not run instead of failing the scan). The "both engines agree" marking on a finding has not yet been exercised against a real Slither install, so treat that label as untested until it is.

## Marking false positives

A suppressed finding leaves the gate and the fix plan and stays in every report, SARIF included, with the reason given for it. Three ways to record one:

```solidity
// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock
function setFee(uint256 bps) external onlyOwner { ... }
```

`saferico-disable-line` works as a trailing comment and `saferico-disable-file` covers a whole file. A function-level finding is reported on the `function` line, so the comment goes directly above it.

Or a `.saferico-ignore.json` in the scanned folder or any parent up to the repository root:

```json
{ "ignore": [ { "detector": "SAFE-0012", "file": "src/Fee.sol", "function": "setFee", "reason": "owner is a 48h timelock" } ] }
```

An entry without a reason, or one that names no detector, file or function, is refused with a warning. And `saferico_verify_fix` reports a finding that disappeared behind a new comment as *suppressed, not fixed*, so an agent cannot pass the gate by commenting the bug away.

## The benchmark, including the misses

[`bench/RESULTS.md`](bench/RESULTS.md) runs the engine over 15 contracts whose flaws were labelled by hand before the corpus was scanned: 12 with one flaw each, 3 with nothing wrong.

- **Flaws caught: 10 of 12** (83%)
- **Findings on the three clean contracts: 13** across 3 files
- Findings in total: 56, of which 44 are beyond the planted flaw

The two misses are named in the report, with what the engine reported instead. So is every finding on the clean code, because that is the triage work a person actually does. The labels are ours, not an independent dataset, and the report says that too. Reproduce with `npm run bench`.

## What it reports on code that was already audited

Recall is half the story. On 1,940 lines of OpenZeppelin v5.0.2 and Uniswap v2, the engine reports 79 findings and the precision pass removes 25 of them. What is left is 54: 31 false positives and 23 true observations about documented design, with no defect those audits missed. Every rule that fired is listed with the reason it is not a bug, so you can see exactly where the noise is before you run it on your own code.

That page is [`docs/PRECISION.md`](docs/PRECISION.md). Read it next to the benchmark: 10 of 12 planted flaws caught, and 31 false positives on 1,940 lines of audited code. It is a checklist that reads code for you, not a verdict.

## What the free scan does, and what it does not

This is an automated detector pass. It is genuinely useful, and it is not an audit. Both halves of that sentence are load-bearing, so the tool says so in its own output, not only here.

**It catches** known vulnerability shapes in Solidity: missing access control on privileged functions, reentrancy, `tx.origin` authentication, unprotected minting and burning, unchecked ERC-20 return values, fee-on-transfer accounting, unbounded loops, weak on-chain randomness, floating pragmas, missing events and zero-address checks, and around 190 more. Every finding names its detector, its line, and the reason it fired.

**It does not judge intent.** Not covered, in any number of green checkmarks:

- **Business logic.** Whether the rules the contract enforces are the rules it meant to. Code can be free of every known pattern and still pay out the wrong amount.
- **Economic and oracle design.** Price manipulation, incentives, liquidation thresholds, MEV exposure under real market conditions.
- **Key management and operations.** Who holds the upgrade key, the multisig threshold, the deployer's habits.
- **False positives.** A detector flags a shape, not a proven exploit. Read each finding before you act on it, including the ones this tool ranks first. Heuristic detectors are loud on purpose: a quiet scanner that misses a reentrancy is worse than a noisy one you learn to read.
- **Integrations and deployment.** How the contract behaves against the tokens, bridges and protocols it will actually meet, and whether the deployed bytecode is the code that was scanned.

Closing that gap is what a human-led audit is for: engineers read every line, model the threats, prove each finding with a working exploit, and publish a signed report you can hand to an exchange, an investor or a listing desk. That is the paid engagement at **[saferico.com](https://saferico.com)**; how it is scoped and priced is documented at [saferico.com/docs](https://saferico.com/docs).

`saferico_audit_brief` exists for exactly that handoff: it writes the scope, the findings by class, and the list above into a document you can send to a reviewer. The brief it produced for the example contract is committed at [examples/AUDIT-BRIEF-example.md](examples/AUDIT-BRIEF-example.md).

## Privacy

The detectors run in your process, on your files. The only network requests are the one that fetches the engine bundle from saferico.com, which is then checked against the SHA-256 in the published manifest, and, only when you call `saferico_scan_address`, a request to Sourcify carrying the chain id and the public address you asked about. Your source, your findings and your file names stay on the machine. There is no telemetry, no upload path, and no key to leak.

Pin an engine version when you need a reproducible result:

```bash
saferico-audit-mcp --engine-version 2026.12.17
```

## Built on saferico-cli

This server does not re-implement a single detector. The engine, the detector database and the scan pipeline come from **[saferico-cli](https://github.com/Saferico/saferico-cli)**, MIT licensed, installed here as a dependency. Credit for the analysis belongs there; this repository is the loop around it.

`saferico-cli` also ships its own local MCP server (`npx saferico mcp`) with `scan_path`, `scan_source` and `engine_info`. If a single scan from an agent is all you need, use that one. This server exists for everything around the scan: the code map, deployed contracts, triage, one finding with its code, verifying a fix, false positives, SARIF and CI, and the audit brief.

## Docs

- [docs/TOOLS.md](docs/TOOLS.md): every tool, its inputs, a worked example.
- [docs/CI.md](docs/CI.md): the GitHub Action, the CLI commands, exit codes, and how to turn the gate on in a repository that already has findings.
- [bench/RESULTS.md](bench/RESULTS.md): what it catches, what it misses, what it says about clean code.
- [docs/PRECISION.md](docs/PRECISION.md): 54 findings on OpenZeppelin and Uniswap after the precision pass, each classified, and what that says about the noise.

## Development

```bash
npm install
npm test              # 104 tests; the loop runs against a stand-in engine, the integration test needs network once
npm run bench         # the benchmark corpus, rewrites bench/RESULTS.md
node scripts/demo.mjs # a full session against examples/token, printed as text
node scripts/demo.mjs examples/vault   # a bigger sample: two contracts, 31 findings
node bin/server.mjs detectors reentrancy       # the catalogue, from a terminal
node bin/server.mjs diff --base origin/main    # the same diff scan, in CI
```

Regenerating the screenshots:

```bash
node scripts/demo.mjs > docs/demo-output.txt
node scripts/render-screenshots.mjs
google-chrome --headless --hide-scrollbars --window-size=1240,1520 \
  --screenshot=docs/screenshot-scan.png docs/screenshot-scan.html
```

`examples/token`, `examples/vault` and `bench/contracts` are deliberately vulnerable. They exist so the tests, the demo and the benchmark run against something real. Do not deploy them.

## License

MIT. See [LICENSE](LICENSE). The engine and detectors are MIT, from [saferico-cli](https://github.com/Saferico/saferico-cli).
