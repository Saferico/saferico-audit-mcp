# saferico-audit-mcp

**A Solidity audit loop for AI coding agents.** Scan a contract, get an ordered fix plan, fix it, and prove the fix worked, without leaving Claude Code, Cursor or Codex. The 201-detector SaferICO engine runs on your machine: no API key, no account, nothing uploaded.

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

## The eight tools

| Tool | The question it answers |
| --- | --- |
| `saferico_scan` | Audit a directory or a `.sol` file. Returns counts, the gate verdict, a code score and a `scan_id`. |
| `saferico_scan_source` | Same, for a string of Solidity an agent is writing rather than a file on disk. |
| `saferico_triage` | What do I fix first? Groups findings by root cause and ranks them by risk removed per fix. |
| `saferico_finding` | Show me this one. Returns the detector's reason and guidance, plus the code around the line, from the revision that was scanned. |
| `saferico_findings` | Page through a large scan by severity or file. |
| `saferico_verify_fix` | Did my edit work? Diffs the new scan against the baseline: fixed, still present, introduced. |
| `saferico_audit_brief` | Write the handoff. A markdown brief for a human reviewer, with the limits of the automated pass stated in it. |
| `saferico_engine_info` | Which engine versions exist, so a scan can be pinned and reproduced. |

### Why the loop matters more than the scan

A raw scan is sorted worst first, which is right for reading and wrong for fixing: the same defect appears once per function, and nothing says which single change removes the most risk. `saferico_triage` groups by detector and ranks by severity weight times occurrences, so one fix that closes six sites comes first.

And a scan cannot tell you whether your edit helped. Line numbers move the moment you add a modifier, so a naive diff reports five fixes and five new findings for the same file. `saferico_verify_fix` matches on detector, file and function instead of line, and answers with three lists: what is gone, what is still there, and what the edit introduced.

![One finding, with the code that triggered it](docs/screenshot-finding.png)

![Verifying the fix against the baseline scan](docs/screenshot-verify.png)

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

The detectors run in your process, on your files. The only network request is the one that fetches the engine bundle from saferico.com, which is then checked against the SHA-256 in the published manifest. Your source, your findings and your file names stay on the machine. There is no telemetry, no upload path, and no key to leak.

Pin an engine version when you need a reproducible result:

```bash
saferico-audit-mcp --engine-version 2026.12.17
```

## Built on saferico-cli

This server does not re-implement a single detector. The engine, the detector database and the scan pipeline come from **[saferico-cli](https://github.com/Saferico/saferico-cli)**, MIT licensed, installed here as a dependency. Credit for the analysis belongs there; this repository is the loop around it.

`saferico-cli` also ships its own local MCP server (`npx saferico mcp`) with `scan_path`, `scan_source` and `engine_info`. If a single scan from an agent is all you need, use that one. This server exists for the work after the scan: triage, one finding with its code, verifying a fix, and writing the audit brief.

## Development

```bash
npm install
npm test              # 48 tests; the integration test needs network once for the engine
node scripts/demo.mjs # a full session against examples/token, printed as text
node scripts/demo.mjs examples/vault   # a bigger sample: two contracts, 31 findings
```

Regenerating the screenshots:

```bash
node scripts/demo.mjs > docs/demo-output.txt
node scripts/render-screenshots.mjs
google-chrome --headless --hide-scrollbars --window-size=1240,1332 \
  --screenshot=docs/screenshot-scan.png docs/screenshot-scan.html
```

`examples/token` and `examples/vault` are deliberately vulnerable. They exist so the tests and the screenshots run against something real. Do not deploy them.

## License

MIT. See [LICENSE](LICENSE). The engine and detectors are MIT, from [saferico-cli](https://github.com/Saferico/saferico-cli).
