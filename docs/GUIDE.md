# Using saferico-audit-mcp

Quickstart, a worked example, the questions people actually ask, and what to do when something goes wrong. The README is the overview; this page is the hand.

- [Quickstart](#quickstart)
- [A worked example: fix a real finding, then prove it](#a-worked-example-fix-a-real-finding-then-prove-it)
- [FAQ](#faq)
- [Troubleshooting](#troubleshooting)

## Quickstart

```bash
npx -y github:Saferico/saferico-audit-mcp
```

That starts the server on stdio. A client has to launch it; run by hand it will sit waiting for JSON-RPC on stdin, which is correct and looks like nothing happening.

Register it with a client:

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

or, for any client that takes a JSON config:

```json
{ "mcpServers": { "saferico-audit": { "command": "npx", "args": ["-y", "github:Saferico/saferico-audit-mcp"] } } }
```

The first scan downloads the engine from saferico.com once and verifies it against the SHA-256 in the published manifest. After that it is local.

Without an agent, the CLI does the same work:

```bash
npx -y github:Saferico/saferico-audit-mcp outline contracts/          # the attack surface, no engine needed
npx -y github:Saferico/saferico-audit-mcp scan contracts/             # the scan
npx -y github:Saferico/saferico-audit-mcp scan contracts/ --fail-on high --sarif out.sarif --markdown out.md
```

## A worked example: fix a real finding, then prove it

The repository ships two deliberately vulnerable examples. `examples/token` is one ERC-20 with three critical findings; `examples/token-fixed` is the same contract after the obvious fixes.

**1. Map the surface before you read a single finding.**

```
saferico_outline {"path": "examples/token"}
```

The response names one contract, six functions, five entry points, and five of those callable by anyone. `GameToken.mint` and `GameToken.burnFrom` come back flagged `privileged-name-unguarded`: a function with a privileged name that nobody has to be privileged to call. That is the shape of the bug before any detector speaks.

**2. Scan.**

```
saferico_scan {"path": "examples/token"}
```

`critical 3 · high 2 · medium 0 · low 2`, score 8/100, gate `fail`. The `scan_id` in the response is what every later call refers to.

**3. Ask what to fix first.**

```
saferico_triage {"scan_id": "scan-1"}
```

Seven distinct causes across eight findings. Step 1 is `SAFE-0006` with two occurrences at `GameToken.sol:23` and `:28`: one modifier closes both critical sites. This is the step a raw, severity-sorted list does not give you.

**4. Read the one you are about to fix.**

```
saferico_finding {"scan_id": "scan-1", "finding": "F1"}
```

The response carries the detector's reason, the enclosing function's access, the fix written as code, and the code from the snapshot taken at scan time, so the line numbers still match after you edit the file.

**5. Fix it, then verify.**

```
saferico_verify_fix {"path": "examples/token-fixed", "baseline_scan_id": "scan-1"}
```

`verdict: IMPROVED — 6 finding(s) gone, nothing new`, with `fixed 6 · still present 2 · introduced 0` and the two that remain named. Matching is by detector, file and function, so adding a modifier and shifting every line number does not read as five fixes and five new findings.

**6. Hand it off.**

```
saferico_audit_brief {"scan_id": "scan-1"}
```

A Markdown document with the scope, the findings by class, and a paragraph on what the automated pass cannot see. Send that to a reviewer instead of a list of line numbers.

## FAQ

**Does my code leave the machine?**
No. The engine runs in your process. The only network requests are the one that fetches the engine bundle (verified against a published SHA-256) and, only if you call `saferico_scan_address`, a request to Sourcify with the chain id and the public address you asked about.

**Is this an audit?**
No, and it says so in every report it writes. It is a detector pass over known vulnerability shapes. Business logic, economic design, key management and deployment are not covered.

**What does `confidence: file-level` mean?**
The detector matched the file as a whole rather than naming a function or a line. There is no single place to read; you have to find the pattern. Most false positives on careful code are `file-level`.

**Can I make a finding go away?**
Yes, with a reason, in a comment (`// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`) or in `.saferico-ignore.json`. It leaves the gate and stays in every report. A finding that disappears behind a new comment is reported by `saferico_verify_fix` as *suppressed, not fixed*, so a comment cannot pass the gate for you.

**Which engine version ran?**
Every scan response carries `engine.version` and the detector count. Pin it with `--engine-version 2026.12.17` when you need a reproducible result, and pass the same pin to `saferico_verify_fix` via the baseline.

**Does it need a compiler or Foundry/Hardhat?**
No. `saferico_outline` parses Solidity; the scan reads source. There is no build step, and that also means no type information.

**Can I run it in CI?**
Yes: exit codes are 0 pass, 1 gate failed, 2 the scan could not run. `action.yml` does the same thing in a workflow, writes the report to the job summary and uploads SARIF.

## Troubleshooting

**`npx` cannot fetch the package.**
The package is not on npm; it is installed from this repository. `npx -y github:Saferico/saferico-audit-mcp` needs git and network access to GitHub. If your environment blocks that, clone the repository and run `node bin/server.mjs` directly.

**The first scan hangs for a while.**
It is downloading and verifying the engine bundle. That request is the slowest thing the tool does and it happens once per process. If it never finishes, the origin is unreachable: check that `https://saferico.com` answers, or point `--origin` at a mirror you trust.

**"unknown argument" from a tool.**
Argument names are strict on purpose; a typo is an error rather than a silent default. Ask the server for the schema: `node bin/server.mjs --print-tools`, or read [TOOLS.md](TOOLS.md).

**`saferico_verify_fix` says "mixed" when I expected "improved".**
The re-scan found something the edit introduced, or a finding moved to a different function. Read the three lists; `introduced` is the one that matters.

**The gate fails on a repository I inherited.**
Scan the diff instead (`saferico_scan_diff`), or set the gate above the worst existing severity, and bring it down as you fix. Do not dismiss findings you have not read: a dismissal is recorded with its reason in every report.

**Slither is installed but the second engine does not run.**
`slither: "on"` looks for the binary on `PATH`. When it is missing the scan says it did not run rather than failing. The "both engines agree" marking has not been exercised against a real Slither install, so treat it as untested.
