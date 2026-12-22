# saferico-audit-mcp

**English** · [العربية](README.ar.md) · [中文](README.zh-CN.md) · [Español](README.es.md) · [日本語](README.ja.md) · [한국어](README.ko.md) · [Português (BR)](README.pt-BR.md)

**A free Solidity audit loop for AI coding agents: map the attack surface, scan, triage, fix, verify the fix, record the false positives, export SARIF — with the detector engine running on your machine.**

[![version](https://img.shields.io/badge/version-0.4.0-2ea44f)](CHANGELOG.md)
![license](https://img.shields.io/badge/license-MIT-2ea44f)
![node](https://img.shields.io/badge/node-%E2%89%A518-339933)
![tests](https://img.shields.io/badge/tests-156%20passing-2ea44f)
![dependencies](https://img.shields.io/badge/runtime%20dependencies-1-2ea44f)
![MCP](https://img.shields.io/badge/MCP-2025--06--18-6e40c9)

![A live MCP session against this server: the client starts it on stdio, asks for the attack surface of examples/token, scans it, gets a triage plan, opens one finding with its code, then re-scans the fixed contract and gets the before and after counts](docs/hero.gif)

[▶ demo.mp4](docs/demo.mp4) · 21.5 s · 1100x700 · H.264 · no audio
[⚖ Comparison with the alternatives](docs/COMPARISON.md)

*Recorded from a live session, not mocked up: the client speaks MCP over stdio to `bin/server.mjs` in this repository and every value in the frames is a response it received.*

## Why this exists

An agent can already run a scanner. What it cannot do with one is finish the job: decide which of 30 findings to fix first, prove the edit helped, and record that a finding was wrong instead of quietly leaving it in the report.

Those three things are the difference between a scan and an audit loop, and they are what this server adds. A raw scan is sorted worst first, which is right for reading and wrong for fixing, because the same defect appears once per function. `saferico_verify_fix` answers whether an edit worked by matching detector, file and function instead of line numbers, so a fix does not read as five new findings. `saferico_dismiss` keeps a false positive out of the gate while leaving it in every report, with the reason attached.

The engine itself is [saferico-cli](https://github.com/Saferico/saferico-cli), MIT licensed, installed as a dependency: 201 detectors over 203 vulnerability classes. It runs in your process, on your files. Nothing is uploaded and there is no key to leak. The signed, human-led audit stays a separate engagement at [saferico.com](https://saferico.com); this server exists to make the automated pass honest and to write the handoff when a human is needed.

## Install

One command, no build step, no global install:

```bash
npx -y github:Saferico/saferico-audit-mcp
```

That starts the server on stdio, which is what an MCP client wants. Point your client at it.

**Claude Code**

```bash
claude mcp add saferico-audit -- npx -y github:Saferico/saferico-audit-mcp
```

**Cursor, Claude Desktop, or any client that takes JSON** (`~/.cursor/mcp.json`, or the equivalent):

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

Then ask your agent in plain language: *scan `contracts/` for security issues, fix the critical ones, and tell me what is left.*

Requirements: Node 18 or newer. The first scan downloads the detector engine from [saferico.com](https://saferico.com) once, checks it against the SHA-256 in the published manifest, and keeps it for the rest of the process. Pin a version when you need a reproducible result: `saferico-audit-mcp --engine-version 2026.12.17`.

**Not yet proven, stated plainly:** the three snippets above are each client's documented configuration format, and the server speaks MCP over stdio as `test/protocol.test.mjs` checks. None of the three has been driven end to end inside a live Claude Code, Cursor or Codex session yet. If one does not connect for you, open an issue with the client and its version.

## What it looks like

| Screenshot | What it shows |
| --- | --- |
| <img src="docs/scan.png" width="420" alt="A CLI scan of the vault example"> | **A scan from the terminal.** `saferico-audit-mcp scan examples/vault`: two contracts, 30 findings, every line naming the detector that fired, the gate verdict and the reminder that this is a detector pass and not an audit. Exit code 1 when the gate fails, so CI can use it. |
| <img src="docs/triage.png" width="420" alt="The triage plan ranked by risk removed per fix"> | **What to fix first.** `saferico_triage` groups the 30 findings into 25 causes and ranks them by risk removed per fix. One `onlyOwner` modifier closes three critical sites, so it is step 1; the reentrancy that appears twice is step 2. |
| <img src="docs/finding.png" width="420" alt="One finding with its code, its confidence and the fix as code"> | **One finding, in full.** The class, why it fired here, the code from the snapshot taken at scan time (so it still matches after you edit the file), the confidence grade `located`, the fix written as code, and the references. |
| <img src="docs/verify.png" width="420" alt="Verifying a fix, before and after"> | **Did the edit work.** `saferico_verify_fix` re-scans the fixed contract with the baseline's own engine version and options and answers with three lists: fixed, still present, introduced. The two that remain are named, not hidden. |
| <img src="docs/ci.png" width="420" alt="The CI gate failing and writing SARIF and a Markdown report"> | **The CI gate.** `--fail-on high --sarif --markdown` writes both reports and exits 1. Drop `action.yml` into a workflow and the same gate runs on every pull request, with findings in the Security tab. |
| <img src="docs/outline.png" width="420" alt="The attack surface map"> | **The attack surface, before any finding.** `saferico_outline` needs no engine and no compiler: contracts, inheritance, every function with its visibility, and the entry points anyone can call, unguarded privileged names first. |
| <img src="docs/brief.png" width="420" alt="The audit brief written for a human reviewer"> | **The handoff.** `saferico_audit_brief` writes the scope, the findings by class and the limits of the automated pass into one Markdown document you can send to a reviewer. |

## What is in it

| | What | Detail |
| --- | --- | --- |
| 🧭 | **20 tools** | Scan a directory, a string of Solidity, or a deployed contract; map the attack surface; triage; read one finding or page through many; dismiss with a reason; verify a fix; write an exploit test and prove findings with it; fix a finding and prove the fix; look up past scans; export; write the brief; browse the catalogue; diff a branch; produce SARIF. |
| 🧪 | **Findings proven, not just reported** | `saferico_prove` (or `prove <path>`) writes a Foundry exploit test for each finding, runs it, and marks the finding **proven** when the attack worked. Twelve attack classes are built from the source: reentrancy, tx.origin phishing, unchecked calls, delegatecall, weak randomness, selfdestruct, unbounded loops, spot-price oracles, signature replay, division before multiplication, pre-0.8 overflow and missing access control, with a working ERC-20 when the contract holds one. On the benchmark, all 12 planted flaws are proven and none of the 8 fixed copies is. An attack that does not work is reported as *not reproduced*, the strongest false-positive signal there is. Proofs show in SARIF, Markdown and HTML. `saferico_poc` writes one test to keep in your repository. Inside a Foundry project the proof uses its own remappings, libraries and compiler settings, so contracts that import OpenZeppelin compile as they do there. |
| 🩹 | **Fixes that are proven to work** | `saferico_fix` (or `fix <path> --finding F1`) writes the patch and checks it twice with Foundry: the attack must work on the original and fail on the patch, and a second test checks that the owner, or an honest user, can still use the function. Mechanical fixes cover missing access control (the contract's own `onlyOwner` when it has one), selfdestruct, delegatecall, tx.origin, unchecked calls, reentrancy, pre-0.8 overflow and division before multiplication; the rest get guidance, because the fix is a design decision. On the benchmark, 8 of 8 patches verify. It writes the file only with `--write`, and only when the fix verified. |
| 🔁 | **Proxies followed** | `saferico_scan_address` reads Sourcify's proxy resolution and scans the implementation behind a proxy, since that is the code that holds the money. It says which address it scanned. |
| 🗂️ | **Scans survive a restart** | Every scan is saved on your machine (`~/.cache/saferico-audit-mcp/scans`, owner-only permissions, the newest 100). `saferico_history` lists them, and a history id works anywhere a `scan_id` does, so `verify_fix` can compare against last week. `SAFERICO_HISTORY=off` turns it off. |
| 🎯 | **The loop, not just the scan** | Triage orders by risk removed per fix, verify answers fixed / still present / introduced, and a dismissed finding leaves the gate but stays in every report with its reason. |
| 🔍 | **201 detectors, 203 classes** | The SaferICO engine, MIT, run locally. `saferico_detectors` browses every class with its severity, SWC and CWE, a plain explanation, a fix written as code and a PoC sketch, before anything is wrong. |
| 🌐 | **Deployed contracts** | `saferico_scan_address` fetches the verified source from [Sourcify](https://sourcify.dev) by chain and address, with no API key, and scans it like a folder. |
| 🏷️ | **Confidence, honestly** | Every finding carries `located` (the detector named a function or a line) or `file-level` (the pattern is somewhere in the file). That is a localisation grade, not a probability, and the engine does not publish one to invent. |
| 🙈 | **False positives recorded** | `// saferico-disable-next-line SAFE-0012 -- owner is a 48h timelock`, or `.saferico-ignore.json` with a reason. An entry without a reason is refused, and verify reports a finding that vanished behind a new comment as *suppressed, not fixed*. |
| 📤 | **SARIF, HTML, Markdown, JSON** | SARIF 2.1.0 for GitHub code scanning, with a fingerprint per finding so the same issue is tracked across edits; a one-page HTML report with no script and no outside request, to send to a client; Markdown with the code; JSON for anything else. |
| 💬 | **A comment on the pull request** | `pr-comment: true` on the Action posts the findings as one comment that links each to its line, and updates the same comment on every push instead of adding a new one. |
| 📏 | **Gate only what is new** | `scan --write-baseline` records the findings a legacy codebase already has in `.saferico-baseline.json`. Later scans fail only on new ones, and the old ones stay in every report marked *pre-existing*. |
| 🔀 | **Diff-aware scanning** | `saferico_scan_diff` audits only the files that changed and always says what it did not look at, so a pass on a diff is never mistaken for a clean repository. |
| 🧩 | **Three MCP prompts** | `saferico-audit-loop`, `saferico-pre-deploy` and `saferico-review-deployed`, which most clients show as slash commands. |
| 🚦 | **A gate you can put in CI** | Exit codes 0 pass, 1 gate failed, 2 the scan could not run. `slither: "on"` adds Slither as a second engine and degrades cleanly when it is absent. |

Every tool, its inputs and a worked example: [docs/TOOLS.md](docs/TOOLS.md).

## Measured numbers

Every number below was measured on this tree, on the machine named under the table. Nothing here is an estimate.

| What | Number | How it was measured |
| --- | --- | --- |
| Cold start to ready | **52 ms** (median of 5) | spawned `node bin/server.mjs` and stopped the timer when its first stderr line (`ready: 20 tools…`) arrived |
| CLI start, engine already cached | **56 ms** (median of 5) | `node bin/server.mjs --version`, wall clock |
| Scan, `examples/vault` (2 contracts, 30 findings) | **397 ms** (median of 5) | `node bin/server.mjs scan examples/vault`, wall clock, engine cached |
| Scan, `examples/token` (1 contract, 8 findings) | **410 ms** (median of 5) | same command against the smaller example |
| Outline, no engine needed | **61 ms** (median of 5) | `node bin/server.mjs outline examples/vault` |
| Test suite | **156 tests** | `node --test`; 4 need the network and 3 need Foundry, and those skip without it |
| Exploit tests | **12 of 12 planted flaws proven**, **0 of 8 fixed copies** wrongly proven, **8 of 8 automatic fixes verified** | `npm run prove-bench` with Foundry 1.5.1: each test is generated from the source, compiled and run; the CI `live` job runs it on every change |
| Benchmark corpus (15 contracts) | **10 of 12 planted flaws caught**, 10 findings on the 3 clean contracts, 51 findings in total | `npm run bench`, which rewrites `bench/results.json`; the case-by-case table is [bench/RESULTS.md](bench/RESULTS.md) |
| Reports for the vault example | **47,465 bytes SARIF**, 24,983 bytes Markdown | `ls -l` after `scan examples/vault --sarif … --markdown …` |
| Code | **3,980 lines** in `lib/`, 84 in `bin/` and `server.mjs`, 1,605 of tests, 481 of scripts and benchmark | `wc -l` over each |
| Runtime dependencies | **1** (`saferico`, the engine) | `package.json`; there is no dev dependency |

Machine: one vCPU on an Intel Xeon 6975P-C, 2 GB RAM, Linux 7.3.4, Node 22.24.0. The first scan of a fresh process also downloads and verifies the engine bundle; that request is not in the numbers above, and it is the slowest thing the tool ever does.

## How it works

The diagram below is generated from the module tree by `docs/gen-architecture.mjs`: the nodes are the files in this repository and the arrows are the imports that actually exist between them. The same graph, with a line count per module, is in [docs/ARCHITECTURE.md](docs/ARCHITECTURE.md).

```mermaid
flowchart TD
  subgraph bin["bin"]
    bin_server_mjs["server.mjs"]
  end
  subgraph lib["lib"]
    lib_brief_mjs["brief.mjs"]
    lib_catalog_mjs["catalog.mjs"]
    lib_cli_mjs["cli.mjs"]
    lib_confidence_mjs["confidence.mjs"]
    lib_diff_mjs["diff.mjs"]
    lib_export_mjs["export.mjs"]
    lib_outline_mjs["outline.mjs"]
    lib_precision_mjs["precision.mjs"]
    lib_prompts_mjs["prompts.mjs"]
    lib_protocol_mjs["protocol.mjs"]
    lib_snippet_mjs["snippet.mjs"]
    lib_sourcify_mjs["sourcify.mjs"]
    lib_store_mjs["store.mjs"]
    lib_suppress_mjs["suppress.mjs"]
    lib_text_mjs["text.mjs"]
    lib_tools_mjs["tools.mjs"]
    lib_triage_mjs["triage.mjs"]
    lib_verify_mjs["verify.mjs"]
  end
  subgraph scripts["scripts"]
    scripts_demo_mjs["demo.mjs"]
    scripts_render_screenshots_mjs["render-screenshots.mjs"]
  end
  bin_server_mjs --> lib_protocol_mjs
  bin_server_mjs --> lib_tools_mjs
  bin_server_mjs --> lib_brief_mjs
  bin_server_mjs --> lib_cli_mjs
  lib_catalog_mjs --> lib_text_mjs
  lib_cli_mjs --> lib_tools_mjs
  lib_export_mjs --> lib_snippet_mjs
  lib_export_mjs --> lib_brief_mjs
  lib_prompts_mjs --> lib_brief_mjs
  lib_protocol_mjs --> lib_tools_mjs
  lib_protocol_mjs --> lib_brief_mjs
  lib_protocol_mjs --> lib_prompts_mjs
  lib_store_mjs --> lib_text_mjs
  lib_suppress_mjs --> lib_text_mjs
  lib_tools_mjs --> lib_text_mjs
  lib_tools_mjs --> lib_precision_mjs
  lib_tools_mjs --> lib_store_mjs
  lib_tools_mjs --> lib_snippet_mjs
  lib_tools_mjs --> lib_triage_mjs
  lib_tools_mjs --> lib_verify_mjs
  lib_tools_mjs --> lib_brief_mjs
  lib_tools_mjs --> lib_catalog_mjs
  lib_tools_mjs --> lib_confidence_mjs
  lib_tools_mjs --> lib_diff_mjs
  lib_tools_mjs --> lib_suppress_mjs
  lib_tools_mjs --> lib_outline_mjs
  lib_tools_mjs --> lib_export_mjs
  lib_tools_mjs --> lib_sourcify_mjs
```

## Architecture

One process, one dependency, no build step. The engine does the analysis; this repository is the loop around it.

```
bin/server.mjs        stdio MCP server, and the CLI entry point
lib/protocol.mjs      JSON-RPC framing, initialize, tools/list, tools/call, prompts
lib/tools.mjs         the 20 tools and their argument schemas
lib/engine.mjs        engine bundle fetch, SHA-256 verification, version pinning
lib/outline.mjs       the attack surface: contracts, functions, entry points, call graph
lib/triage.mjs        findings grouped by cause, ranked by risk removed per fix
lib/verify.mjs        baseline re-scan, matching by detector + file + function
lib/suppress.mjs      inline comments and .saferico-ignore.json, with reasons
lib/baseline.mjs      .saferico-baseline.json: gate only findings added since it was written
lib/confidence.mjs    located vs file-level, and what each one means
lib/export.mjs        SARIF 2.1.0, Markdown and JSON
lib/brief.mjs         the handoff document for a human reviewer
lib/diff.mjs          which files changed, and what was not scanned
lib/snippet.mjs       the code around a finding, from the scan-time snapshot
lib/catalog.mjs       the 203-class catalogue
lib/sourcify.mjs      verified source for a deployed address
test/                 156 tests; the loop runs against a stand-in engine
bench/                15 labelled contracts and the script that measures recall
```

Three rules hold it together:

1. **The tool answers the question an agent asked.** Every tool returns a shape an agent can act on without parsing prose: counts, a gate verdict, a ranked plan, three lists for a fix. The prose exists, but it is never the only thing returned.
2. **A number the tool states is a number it measured.** The benchmark, the confidence grade and the "what was not scanned" line are produced by the run, not written by hand into the output.
3. **The human audit is not simulated.** Every report says the automated pass is not an audit, and the brief says where the automated pass stops. That sentence is in the tool output, not only in this file.

## What this is not

- **Not an audit.** It is a detector pass. Business logic, economic and oracle design, key management and deployment are not covered, and a clean report is not a promise.
- **Not a judge of intent.** A detector flags a shape. Only a finding marked *proven* has been shown exploitable, and *not reproduced* means the generated attack failed, not that the code is safe. Read each finding, including the ones it ranks first.
- **Not a replacement for Slither.** `slither: "on"` runs it as a second engine when you have it installed; the "both engines agree" marking has not been exercised against a real Slither install, so treat that label as untested.
- **Not a hosted service.** There is no dashboard, no history across machines, no account. Scans are kept on the machine that made them.
- **Not a compiler.** `saferico_outline` parses Solidity; it does not type-check it, and it does not run a build.
- **Not proof about deployed bytecode.** Scanning an address reads the verified source from Sourcify. Whether the deployed bytecode is that source is a separate question this tool does not answer.

## Roadmap

Nothing below is claimed as done.

- [ ] Drive one real Claude Code, Cursor and Codex session end to end and record what happened
- [ ] Exercise the Slither cross-check against a real install and publish the agreement numbers (the `live` CI job now runs it on every pull request and writes the result to the job summary)
- [x] Keep a scan history on disk so a verify can compare against a scan from last week (0.5.0)
- [x] Prove findings with generated Foundry exploit tests (`saferico_prove`, 0.6.0)
- [x] Patch a finding and prove the patch stops the attack (`saferico_fix`, 0.7.0)
- [x] A baseline file in the repository so a legacy codebase can gate only new findings (`scan --write-baseline`, 0.4.0)
- [ ] Structured findings for the most common business-logic shapes, with the same honesty about confidence

A longer guide — quickstart, a worked example, the FAQ and troubleshooting — is in [docs/GUIDE.md](docs/GUIDE.md).

## Contributing

```bash
npm install
npm test        # 156 tests
npm run bench   # the corpus; rewrites bench/results.json
```

If you add a tool, add its test next to the others and keep the argument schema strict: an unknown argument is an error, not a silent default. If you change a number this README states, re-measure it in the same pull request. The full rules are in [CONTRIBUTING.md](CONTRIBUTING.md).

## Community

- **Issues:** <https://github.com/Saferico/saferico-audit-mcp/issues> is the only channel for bugs, questions and proposals. There is no Discord, no chat room and no mailing list: this project does not claim a community it does not have.
- **Security:** if you find a way to make the server do something it should not, open an issue that describes the impact without a working exploit, and a private channel will be arranged.

## License

MIT. See [LICENSE](LICENSE). The engine and the detector database are MIT, from [saferico-cli](https://github.com/Saferico/saferico-cli); see [NOTICE](NOTICE).

---

**A clean scan is not an audit.** [SaferICO](https://saferico.com) reviews contracts line by line, proves each finding with an exploit and publishes a signed report.
