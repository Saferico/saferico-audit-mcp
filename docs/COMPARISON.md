# How saferico-audit-mcp compares

saferico-audit-mcp is an MCP server: an assistant or an editor calls it, and it scans Solidity, ranks the findings
into causes, verifies a fix and writes the handoff when a human auditor is needed. It is not a hosted product.

Every cell about another tool comes from that tool's own documentation, fetched on 21 and 22 December 2026 and
linked under **Sources**. A cell that says "not stated" means the page linked does not say, not that the feature
cannot exist.

| | **saferico-audit-mcp** | Slither + Slither-MCP [1][4] | SolidityScan [2] | Nethermind AuditAgent [3][5][6] |
|---|---|---|---|---|
| Licence | MIT | AGPL-3.0 (dual licence for commercial use) | Proprietary, cloud service | Proprietary, cloud service |
| Runs on your machine, offline | Yes, no key, nothing uploaded | Yes, a local Python tool | No, "cloud-based" | No: contracts go up as a ZIP and are scanned remotely |
| Interface | MCP server over stdio (20 tools, 3 prompts), a CLI and a GitHub Action | CLI and Python API; Slither-MCP adds an MCP server | Web app, CI integrations and API | MCP server (8 tools), web app, CI and API |
| Account or payment | None | None | Account; "two free scans upon signing up" | Browser sign-in; credits or a card per scan |
| Price | Free | Free | From $29.99 on demand for 1,000 LOC | $0.05 per billable line ($100 for a 2,000-line contract), or $149 to $199 a month for Pro; $50 of credit on sign-up |
| Needs the project to compile | No | Yes | Not stated | Not stated |
| Detection engine | saferico-cli, 201 detectors over 203 classes, MIT, in-process | "a suite of vulnerability detectors" | Not published | An AI model; no detector list |
| Ranked fix order across findings | Yes, `saferico_triage` | Not described | Not described | Not described |
| Fix verification, before and after | Yes, `saferico_verify_fix`: fixed, still present, introduced, and suppressed rather than fixed | Not described | Scans after mitigation, as a new report | Not described |
| Only the files a change touched | Yes, `saferico_scan_diff` and `diff --base` | Not described | Not stated | CI pull-request scans, $2 minimum each |
| Gate only on new findings (baseline) | Yes, `.saferico-baseline.json` | Not described | Not stated | "The CI baseline" is free; how it gates is not described |
| False positives on the record | Inline comments, an ignore file, `saferico_dismiss`; all listed in every report | Triage mode to filter individual results | Not stated | "Finding exclusions" page |
| Scan a deployed contract | Yes, keyless, from Sourcify | Not described on its README | Not stated on the pages fetched | Not stated |
| SARIF for code scanning | Yes | Yes | Not stated | Not stated |
| Findings proven by running an exploit | Yes, `saferico_prove` generates and runs a Foundry test for 12 attack classes; 12 of 12 planted flaws proven, 0 of 8 fixed copies | Not described | Not described on the pages fetched | Not described on the pages fetched |
| Fixes checked by running the attack again | Yes, `saferico_fix`: the attack must fail on the patch and the function must still work; 8 of 8 on the benchmark | Not described | Not described on the pages fetched | Not described on the pages fetched |
| Follows a proxy to its implementation | Yes, from Sourcify's proxy resolution | Not described | Not stated | Not stated |
| Findings as a pull-request comment | Yes, one comment, updated in place | Not described | Not stated | CI pull-request scans; the comment format is not described |
| Client-ready report | One-page HTML, Markdown and JSON, free | Text and JSON output | Not stated on the pages fetched | Not stated on the pages fetched |
| Past scans kept | On your machine, the newest 100 | Not described | Not stated on the pages fetched | Not stated on the pages fetched |

## Where saferico-audit-mcp is worse

- **Depth of analysis.** Slither is a research-grade framework with a decade of detector work, printer plugins and
  a Python API you can extend. Ours is a fixed detector set behind an MCP interface; for deep manual work, Slither
  is the better instrument.
- **Team workflow.** SolidityScan is a product with accounts, dashboards and shared reports. We are a local process
  with files as output; history is kept on one machine, and there is no dashboard or shared team view.
- **Exploit tests.** The proofs are generated from the source text, for twelve known attack shapes. A finding
  outside those shapes, or a contract that needs roles, oracles or several contracts deployed first, gets a scaffold
  to finish by hand, and *not reproduced* can mean a setup the generator could not infer rather than safe code.
- **Report credibility.** Nethermind and SolidityScan sell audits and vetted reports. This server deliberately says
  it is a detector pass, not an audit, and stops at the handoff.
- **Rule of law for the numbers.** Our detector count is a claim about our own engine and is re-measured in CI; the
  competitors' counts are theirs and we do not restate them where their pages do not publish one.

## Sources

1. crytic/slither README, AGPL-3.0, "Static Analyzer for Solidity and Vyper", "a suite of vulnerability detectors":
   https://github.com/crytic/slither
2. SolidityScan docs, "cloud-based smart contract vulnerability scanner": https://docs.solidityscan.com/
   SolidityScan pricing, $29.99 on-demand for 1,000 LOC, two free scans on signup: https://solidityscan.com/pricing
3. Nethermind AuditAgent product page: https://auditagent.nethermind.io/
4. Trail of Bits, "Level up your Solidity LLM tooling with Slither-MCP", AGPLv3 with dual licensing:
   https://blog.trailofbits.com/2025/11/15/level-up-your-solidity-llm-tooling-with-slither-mcp/
5. AuditAgent scan pricing, $0.05 per billable line, $50 of credit for new accounts, CI scans with a 200-credit
   minimum and a free CI baseline: https://docs.auditagent.nethermind.io/pricing/scan-pricing
   AuditAgent plans, Pro $199 a month or $149 a month billed annually: https://docs.auditagent.nethermind.io/pricing/subscription-plans
6. AuditAgent MCP server, eight tools including `prepare_zip_upload`, `scan` (quotes a price first) and `scan_results`:
   https://claudemarketplaces.com/mcp/io.github.nethermindeth/auditagent
