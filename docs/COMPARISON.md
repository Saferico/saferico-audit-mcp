# How saferico-audit-mcp compares

saferico-audit-mcp is an MCP server: an assistant or an editor calls it, and it scans Solidity, ranks the findings
into causes, verifies a fix and writes the handoff when a human auditor is needed. It is not a hosted product.

Every cell about another tool comes from that tool's own documentation, fetched on 21 December 2026 and linked
under **Sources**.

| | **saferico-audit-mcp** | Slither [1] | SolidityScan [2] | Nethermind AuditAgent [3] |
|---|---|---|---|---|
| Licence | MIT | AGPL-3.0 | Proprietary, cloud service | Proprietary, cloud service |
| Runs on your machine, offline | Yes, no key, nothing uploaded | Yes, a local Python tool | No, "cloud-based" | No, a hosted scanner |
| Interface | MCP server over stdio (11 tools) plus a CLI | Command-line framework and Python API | Web app, CI integrations and API | Web app |
| Detection engine | saferico-cli, 201 detectors over 203 classes, MIT, in-process | "a suite of vulnerability detectors" (count not stated on its README) | "All Detectors" is a paid-plan line; the set is not published | An AI model; the page states no detector list |
| Ranked fix order across findings | Yes, `saferico_triage`: causes ranked by risk removed per fix | Not described on its README | Not described | Not described |
| Fix verification, before and after | Yes, `saferico_verify_fix`: fixed, still present, introduced | Not described on its README | Scans after mitigation, as a new report | Not described |
| SARIF for code scanning | Yes | Yes, Slither has SARIF output | Not stated on the pages fetched | Not stated on the page fetched |
| Price | Free | Free | "$29.99 / ondemand, 1,000 LOC", "two free scans upon signing up" | Not stated on the page fetched |
| Reachable from an assistant | Yes, that is the point | No MCP interface described | API, not an MCP server | No MCP interface described |

## Where saferico-audit-mcp is worse

- **Depth of analysis.** Slither is a research-grade framework with a decade of detector work, printer plugins and
  a Python API you can extend. Ours is a fixed detector set behind an MCP interface; for deep manual work, Slither
  is the better instrument.
- **Team workflow.** SolidityScan is a product with accounts, dashboards and shared reports. We are a local process
  with files as output; there is no dashboard and no team history.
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
