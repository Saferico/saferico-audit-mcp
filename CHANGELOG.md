# Changelog

All notable changes to saferico-audit-mcp. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version numbers match the badge in the README and the git tags.

## [0.3.0] - 2026-12-21

### Added

- `saferico_scan_diff`: audit only the files that changed, and always say what was not scanned.
- `saferico_verify_fix` matches by detector, file and function instead of line number, so a fix does not read as a set of new findings, and reports a finding that vanished behind a comment as *suppressed, not fixed*.
- `saferico_audit_brief`: the handoff document for a human reviewer, with the limits of the automated pass written into it.
- A benchmark corpus of 15 contracts (12 with one planted flaw, 3 clean) and `npm run bench`, which rewrites `bench/results.json`. Current numbers: 10 of 12 planted flaws caught, 10 findings on the clean contracts, 51 in total.
- `docs/PRECISION.md`: the engine's findings on 1,940 lines of audited OpenZeppelin and Uniswap code, each classified, so the noise rate is published rather than described.
- A README in seven languages, a recording of a live MCP session, a measured-numbers table with the method next to every figure, and an architecture page generated from the module tree.
- `CONTRIBUTING.md`.

### Changed

- The catalogue, the SARIF export and the Markdown report are produced by the same code path the tools use, so the numbers in a report and the numbers in a tool response cannot drift.
- The README's screenshots are captures of real runs rather than rendered HTML, and the stale benchmark pair in the old README (13 findings on clean contracts, 56 in total) is replaced with the measured 10 and 51.

### Fixed

- The precision pass no longer removes findings it cannot justify; every removal is listed with its reason.
- An unknown tool argument is an error instead of a silent default.

[0.3.0]: https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0
