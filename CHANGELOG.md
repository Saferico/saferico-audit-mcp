# Changelog

All notable changes to saferico-audit-mcp. The format follows [Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and the version numbers match the badge in the README and the git tags.

## [0.7.1] - 2026-12-23

### Changed

- The engine comes from npm again: `saferico@^1.5.1`, in place of the saferico-cli commit on GitHub that 0.5.0 pinned until the release was published. Every test, the exploit-test benchmark and the live checks pass on it.

## [0.7.0] - 2026-12-23

### Added

- `saferico_fix` and the `fix` command: a patch for one finding, checked twice with Foundry. The exploit test must pass on the original code and fail on the patched code, and a second, generated test checks that the legitimate use still works: the owner can still mint or destroy, an honest user can still deposit and withdraw, a payment to an ordinary account still arrives, the fee is exact. Verdicts: verified, verified for the attack only, the attack still works, the fix breaks the function, the patch does not compile, or not verifiable. Mechanical fixes: owner checks (the contract's own `onlyOwner` when it has one, an owner set to the deployer when it has none, and no patch when it uses role-based access, where the role is a decision), msg.sender for tx.origin, required call results, a reentrancy lock, a balance check before a pre-0.8 subtraction, and multiplication before division. Weak randomness, oracles, unbounded loops and signature replay get guidance instead. The result is a unified diff; `write: true` applies it only when it verified and the file is unchanged since the scan.
- Proofs inside a Foundry project: when the scanned folder sits under a `foundry.toml`, the throwaway project takes that project's resolved remappings, libraries, solc, EVM version and optimizer settings, copies its source tree and links its `lib/` and `node_modules/`, so contracts that import OpenZeppelin or anything else compile as they do there. The live CI job builds such a project with OpenZeppelin 5.1, proves an open `mint` and verifies its fix.
- `npm run prove-bench` also checks every automatic fix: 8 of 8 verify on the benchmark.
- Contracts that inherit ERC-20 or ERC-721 are recognised as having `balanceOf`, so an open mint on an OpenZeppelin token is proven, not left as a scaffold.

### Fixed

- The scan snapshot of every source file went through the punctuation clean-up meant for the engine's prose: dashes in comments were rewritten and spaces before `;`, `,`, `.` and `:` were removed. Findings, exploit tests and fixes read slightly different code from the file on disk. Sources, paths and file names are now stored exactly as read.

## [0.6.0] - 2026-12-22

### Added

- `saferico_prove` and the `prove` command: for each finding, generate a Foundry exploit test, run it in a throwaway project, and record the verdict on the scan: *proven* (the attack worked), *not reproduced* (it ran and the effect did not happen), *did not compile*, or *no attack* (none could be read from the source). Verdicts are saved with the scan history and shown in SARIF (`properties.proof`, and a prefix on the message), Markdown and HTML.
- The exploit-test generator now builds twelve attack classes from the source, each with setup and a real assertion: reentrancy (a re-entering contract against a funded bank), tx.origin (a phishing contract the owner calls), unchecked call (a recipient that refuses ether, with the payment recorded as made), delegatecall (attacker code writing the target's storage), weak randomness (choosing the block that wins), selfdestruct, unbounded loop (the list grown until a 30M-gas block cannot run it), spot-price oracle (reserves moved by one swap), signature replay (one signature used twice), division before multiplication (compared with exact arithmetic), pre-0.8 overflow (0 - 1 wrapping) and missing access control (minting, burning, setting owner or fees, taking ether or tokens). A contract that takes an ERC-20 gets a working token, funded into it.
- `poc-kit/forge-std/Test.sol`: a small stand-in for forge-std, so a proof needs nothing but Foundry: no clone and no network beyond solc. FFI and file access are off in the throwaway project, and the user's own Foundry settings are not read.
- `saferico_poc` takes `run: true` to run the test it writes.
- `bench/fixed/`: the planted flaws, fixed. `npm run prove-bench` checks that every planted flaw is proven and that no fixed copy is: today 12 of 12 and 0 of 8. The CI `live` job installs Foundry and runs it, the prove test suite, and `saferico_prove` over the real engine's findings on the benchmark.

### Fixed

- The stand-in engine in the tests used SAFE-0040 for tx.origin. In the real catalogue that id is locked ether (tx.origin is SAFE-0007), so the engine's own precision pass dropped it.

## [0.5.0] - 2026-12-22

### Added

- `saferico_poc` and the `poc` command: a Foundry test for a finding that deploys the contract and attacks it from an outside address. Access control, reentrancy (with a re-entering contract), tx.origin (with a phishing contract), selfdestruct and unchecked calls each get their own shape. An outsider minting to themselves, or taking ownership through `setOwner`, `transferOwnership`, `changeOwner` or `setAdmin`, is asserted outright; anything else leaves the assertion as a marked TODO rather than a test that passes without proving anything. The live CI job compiles and runs one with Foundry against the real engine.
- `saferico_scan_address` follows proxies. It asks Sourcify for its proxy resolution and scans the implementation, and reports the proxy, its type and the implementation address. `followProxy: false` scans the proxy itself.
- Scan history: every scan is written to the user cache folder with owner-only permissions and the newest 100 kept. `saferico_history` lists them, and a history id is accepted anywhere a `scan_id` is, including as the baseline of `saferico_verify_fix` after a restart. `SAFERICO_HISTORY_DIR` moves it and `SAFERICO_HISTORY=off` turns it off.
- An HTML report: `saferico_export` with `format: "html"`, or `--html <file>` on `scan` and `diff`. One self-contained page, every value escaped, no script and nothing loaded from outside.
- A pull-request comment from the Action: `pr-comment: true` posts the findings with a link to each line at the head commit, and edits the same comment on later pushes. It never fails the job.
- `--json-out <file>` on `scan` and `diff`, so JSON can sit next to SARIF and HTML in one run.

### Changed

- The engine is saferico-cli 1.3.0, pinned to its commit on GitHub until 1.3.0 is on npm. Its own precision pass now runs inside every scan, and the record of what was dropped says whether the engine or this server dropped it. On the Safe singleton that pass cut criticals from 36 to 2.
- The diff scan hands the changed files to the engine together with the rest of the project, so a changed contract is read with the contracts it inherits from.

## [0.4.0] - 2026-12-22

### Security

- `saferico_scan_diff` passed `base` to git as given. A base such as `--output=<file>` is read by git as an option, so it wrote a file wherever the caller pointed, and because the diff then listed nothing the scan answered "no .sol file changed, pass". A base must now look like a ref and resolve to a commit before anything is diffed; an unknown ref is an error, never an empty diff.
- Explicit `files` on `saferico_scan_diff` are confined to the scanned folder and must be `.sol`. A path such as `../../etc/passwd` was read and analysed.

### Fixed

- A diff scan ignored inline `saferico-disable` comments, `.saferico-ignore.json` and the precision pass, so the same file got a different answer from `saferico_scan_diff` than from `saferico_scan`, on exactly the pull requests CI gates. It now goes through the same steps.
- A diff scan stored its snapshot in the wrong shape, so `saferico_finding` on a diff scan read the edited file instead of the scanned one.
- A diff scan run from a folder inside the repository with `base` found the changed files but looked for them in the wrong place and refused to report ("none of the changed files could be analysed"). Paths are now relative to the folder you scan.
- `saferico_verify_fix` could not take a diff scan as its baseline. It now re-scans the same files with the same engine and options.
- `saferico_verify_fix` re-scanned a `raw` baseline with the precision pass on, so every finding the pass drops read as fixed. The baseline's `raw` setting is now kept.
- The precision pass downgraded an unbounded `unchecked` block when another block in the file was bounded, and dropped every assembly finding in a file when one block was annotated memory-safe. Both now require every block in the file to qualify.

### Added

- A baseline: `scan --write-baseline` (or `saferico_export` with `format: "baseline"`) records the findings that are open now in `.saferico-baseline.json`. Later scans and diffs fail only on new findings; the old ones stay in every report, SARIF included, marked *pre-existing*. `--no-baseline` / `useBaseline: false` turns it off.
- `saferico_scan_address` scans only the deployed contract's own file and what it imports. A verification carries every file the compiler saw, and on Uniswap's V3 Factory that was 357 files, tests and periphery included, so the scan reported findings in code that is not deployed at that address. `allSources: true` keeps the old behaviour.
- `useIgnoreFile`, `useBaseline` and `raw` on `saferico_scan_diff`, and `--no-ignore-file`, `--no-baseline`, `--raw` on the `diff` command.
- A `live` CI job that runs the real engine over `bench/`, scans five well-known verified mainnet contracts through Sourcify, and runs the Slither cross-check, with the results in the job summary.
- `docs/COMPARISON.md` corrected and extended: AuditAgent has an MCP server and per-line pricing, Slither has Slither-MCP, and the table now covers diff scans, baselines, false positives and deployed contracts.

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

[0.4.0]: https://github.com/Saferico/saferico-audit-mcp/compare/898a8f5...main
[0.3.0]: https://github.com/Saferico/saferico-audit-mcp/releases/tag/v0.3.0
