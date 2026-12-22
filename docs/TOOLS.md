# The tools, one by one

There are sixteen tools, served by `saferico-audit-mcp` over MCP stdio. Every one that scans runs the SaferICO detector engine on the machine the server runs on: nothing is uploaded, no key is needed, and the paid human audit stays a separate engagement at [saferico.com](https://saferico.com). `saferico_outline` needs no engine at all. The server also publishes three MCP prompts (`saferico-audit-loop`, `saferico-pre-deploy`, `saferico-review-deployed`), which most clients show as slash commands.

A client calls a tool with a JSON-RPC request:

```json
{"jsonrpc":"2.0","id":1,"method":"tools/call","params":{"name":"saferico_scan","arguments":{"path":"contracts/","failOn":"high"}}}
```

and gets the result twice: as JSON in `structuredContent`, and as a text block for models that do not read structured content. `saferico-audit-mcp --print-tools` prints the list from a terminal.

Every result ends with `human_audit` (the link to a paid review), and scan results carry `limits` (what an automated pass cannot see). Findings carry a `ref` (`F1`, `F2`, …) that the other tools accept.

---

## `saferico_scan`

Audit every `.sol` file under a path. The starting point.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `path` | string | yes | Directory or single `.sol` file. Relative paths resolve against the server's working directory. |
| `failOn` | enum | no | `critical`, `high`, `medium`, `low`, `info`, `none`. Default `high`. |
| `maxFiles` | integer | no | Stop after this many files. Default 400. |
| `engineVersion` | string | no | Pin the engine for a reproducible result. Default `latest`. |
| `useIgnoreFile` | boolean | no | Apply `.saferico-ignore.json` if one is in the scanned directory. Default `true`. |
| `raw` | boolean | no | Turn the precision pass off and report every finding the engine produced. Default `false`. |

Returns `scan_id`, `files_analysed`, `files_skipped`, `counts`, `total_findings`, `gate`, `score`, `engine`, a 15-row `findings` preview, `more_findings`, and, when the pass removed anything, a `precision` block listing how many findings it dropped, why, and which ones.

The precision pass removes findings whose mitigating evidence is in the scanned source, such as a zero-address check inside the function the finding names, or a `mint` that pulls its tokens in with `transferFrom`. It never deletes a finding that names no line: those are downgraded to `info` instead. [`docs/PRECISION.md`](PRECISION.md) has the rules and the measured effect on audited code.

```json
{"name":"saferico_scan","arguments":{"path":"examples/token","failOn":"high"}}
```

```text
1 file(s) analysed · engine 2026.12.17 · 201 detectors · score 8/100
counts: 3 critical, 2 high, 0 medium, 2 low, 1 info
gate: FAIL. 3 critical, 2 high, the gate is set at high and above.
scan_id: scan-1
```

An empty directory is an error, never a pass.

---

## `saferico_scan_source`

The same scan for Solidity that is not on disk yet: a contract an agent is writing, or a snippet from a chat.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `source` | string | yes | The Solidity source. |
| `label` | string | no | Name in the report. Default `source.sol`. |
| `failOn` | enum | no | As above. |
| `engineVersion` | string | no | As above. |

The source is kept with the `scan_id`, so `saferico_finding` can show the exact code that was scanned.

---

## `saferico_scan_address`

Scan a contract that is already deployed.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `address` | string | yes | The contract address. |
| `chain` | string | no | Chain name. Default `ethereum`. |
| `includeDependencies` | boolean | no | Also fetch and scan the imported files. |
| `followProxy` | boolean | no | Default `true`. When the address is a proxy that Sourcify resolves, scan the implementation behind it. `false` scans the proxy itself. |
| `failOn` | enum | no | As above. |
| `engineVersion` | string | no | As above. |

The verified source is fetched from [Sourcify](https://sourcify.dev) by chain and address, with no API key, and scanned exactly like a folder. If Sourcify has no verified source for it, the tool says so; it does not guess.

When the address is a proxy, `onchain.proxy` says so: the proxy address, its type as Sourcify reports it, the implementation, and which of the two was scanned. If the implementation has no verified source, the proxy is scanned and a warning says that the logic behind it was not.

---

## `saferico_outline`

Who can call what, before any finding.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `path` | string | one of | Directory to map. |
| `source` | string | one of | Solidity to map instead. |
| `label` | string | no | Name for a source string. |
| `contract` | string | no | Limit the detail to one contract. |
| `function` | string | no | Full source, callers and callees for one function. |

Returns contracts and inheritance, every function with visibility, mutability, modifiers and access, the call graph, and the state-changing entry points anyone can reach, unguarded privileged ones first. Needs no engine and no compiler, so it works offline and on code that does not build.

---

## `saferico_triage`

Turn a scan into an order of work.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool. |
| `top` | integer | no | Steps in the plan. Default 8. |

Findings are grouped by detector, because one detector that fired in six functions is one fix. Groups are ranked by risk removed per fix: a severity weight (40 critical, 20 high, 8 medium, 3 low) times the number of places it fired. Returns `plan` (structured) and `plan_text` (the same, readable).

```text
1. [CRITICAL ×2] Missing Access Control on Privileged Function (SAFE-0006)
   at GameToken.sol:23 (mint), GameToken.sol:28 (burnFrom)
   fix: A state-changing function that should be restricted … has no authorization modifier.
```

---

## `saferico_finding`

One finding, with its code.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool. |
| `finding` | string | yes | A ref (`F3`) or a detector id (`SAFE-0001`). |
| `context` | integer | no | Lines either side of the finding. Default 5, max 40. |

Returns `why_it_fired` (the detector's reason for this line), `what_the_class_is` (the catalogue's explanation), `fix_example` (code), `proof_of_concept`, `standards` (SWC and CWE), `confidence`, `code` (a numbered excerpt read from the revision that was scanned), and `same_detector_elsewhere`.

```text
> 23 |     function mint(address to, uint256 amount) external {
  24 |         totalSupply += amount;
```

---

## `saferico_findings`

Page through a large scan.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool. |
| `severity` | enum | no | Only this severity. |
| `file` | string | no | Only findings whose path contains this text. |
| `limit` | integer | no | Rows per call. Default 25. |
| `offset` | integer | no | Rows to skip. Default 0. |

Returns `rows` with `ref`, `severity`, `detector`, `title`, `location` and a 240-character `detail`.

---

## `saferico_dismiss`

Record that a finding is a false positive.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `findings` | string[] | yes | Finding refs, e.g. `["F3","F7"]`. |
| `reason` | string | yes | Why it is not a bug. Kept with the record. |

The finding leaves the gate, stays in every report and in the SARIF, and the tool prints the ignore-file entry to commit so the decision outlives the session. A dismissal without a reason is refused.

---

## `saferico_verify_fix`

Did the edit work?

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `baseline_scan_id` | string | yes | The scan taken before the edit. |
| `path` | string | one of | Directory or file to re-scan. |
| `source` | string | one of | Edited Solidity, when the baseline was a source string. |
| `label` | string | no | Name for a source re-scan. |
| `failOn` | enum | no | Gate for the new scan. Defaults to the baseline's. |

Matching is on detector, file and function, not line, because a fix that adds a modifier moves every line below it. Returns `verdict` (`improved`, `unchanged`, `mixed`, `worse`), `net_worse`, `fixed`, `still_present`, `introduced`, the counts before and after, and `evidence`: the code around each introduced finding, from the revision just scanned.

```text
verdict: IMPROVED. 6 finding(s) gone, nothing new.
before: 3 critical · 2 high · 1 medium · 3 low
after:  0 critical · 1 high · 1 medium · 1 low
fixed 6 · still present 3 · introduced 0
```

---

## `saferico_audit_brief`

The handoff document.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool. |
| `project` | string | no | Name in the title. |
| `notes` | string | no | Anything the reviewer should know, in markdown. |

Returns `markdown`: scope (target, files, lines, engine version, gate), findings by class with sites and files, the most severe findings, the team's notes, an explicit list of what the automated scan cannot judge, and the link to book a human review. Save it and send it; it states its own limits on purpose. A real one is committed at [examples/AUDIT-BRIEF-example.md](../examples/AUDIT-BRIEF-example.md).

---

## `saferico_detectors`

Browse the catalogue the engine reports against: 203 vulnerability classes with severity, category, SWC and CWE ids, a plain explanation, a fix written as code, and a proof-of-concept sketch.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `query` | string | no | Text matched against id, title, category, explanation, SWC and CWE. |
| `category` | string | no | Exact category, e.g. `Access Control`. |
| `severity` | enum | no | Only classes at this severity. |
| `limit` | integer | no | Rows. Default 25. |

```text
11 classes match "reentrancy" of 203 in the catalogue
CRITICAL SAFE-0001  Classic Single-Function Reentrancy  (Reentrancy · SWC-107)
```

**201 and 203 are different numbers on purpose.** 201 is how many checks the engine runs; 203 is how many vulnerability classes the catalogue documents. A class without a check is documented, not enforced.

---

## `saferico_detector`

One class, in full.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `detector_id` | string | yes | `SAFE-0001` … `SAFE-0310`. |
| `scan_id` | string | no | Count this class in that scan. |

Returns the whole catalogue entry plus `fired`: how many times it hit that scan and where.

---

## `saferico_scan_diff`

Audit only what changed.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `path` | string | no | Repository root, or any folder inside it. Paths are reported relative to it. Default the server's working directory. |
| `base` | string | no | Diff against this ref, e.g. `origin/main` (the pull-request question). It must resolve to a commit: an unknown ref is an error, never an empty diff, and anything that looks like a git option is refused. |
| `staged` | boolean | no | Only what is staged (the pre-commit question). Cannot be combined with `base`. |
| `files` | string[] | no | Explicit `.sol` paths relative to `path`, when git is not the source of truth. Paths outside `path` are refused. |
| `useIgnoreFile` | boolean | no | Apply `.saferico-ignore.json`. Default true. |
| `useBaseline` | boolean | no | Apply `.saferico-baseline.json`. Default true. |
| `raw` | boolean | no | Skip the precision pass. Default false. |
| `failOn` | enum | no | As above. |
| `maxFiles` | integer | no | Default 200. |
| `engineVersion` | string | no | As above. |

A changed file gets the same answer here as from `saferico_scan`: the same precision pass, inline `saferico-disable` comments, ignore file and baseline. A diff scan can be the baseline of `saferico_verify_fix`, which re-scans the same files.

Returns the same shape as `saferico_scan`, plus `scope` (what it diffed against and which files) and `covers`, a sentence that says the rest of the repository was not scanned. A diff scan never reports itself as a clean repository.

```text
changed: 1 file(s) · {"critical":3,"high":2,"medium":1,"low":3,"info":0}
Only these 1 changed file(s) were audited, against HEAD. The rest of the repository was not scanned in this run…
```

---

## `saferico_sarif`

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool. |

Returns SARIF 2.1.0: one run, a rule per detector with `security-severity` and SWC/CWE tags, and a result per finding with its file and line. This is what GitHub code scanning reads; `saferico-audit scan --sarif report.sarif` writes the same document in CI.

---

## `saferico_export`

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `format` | enum | no | `sarif` (default), `markdown`, `html`, `json` or `baseline`. |
| `output_path` | string | no | Write to this file. Without it the document comes back in the result; a `baseline` export defaults to `.saferico-baseline.json` in the scanned folder. |
| `overwrite` | boolean | no | Replace an existing file. |
| `project` | string | no | Project name in the markdown report. |

Markdown is the human report: every finding with its code, the classes, and what was suppressed. HTML is the same report as one page you can send to a client: every value is escaped, and it has no script and loads nothing from outside. SARIF is the same document GitHub code scanning reads, with a fingerprint per finding.

`baseline` records the findings that are open now. Commit the file and every later scan of that folder fails only on findings that are not in it; the ones in it stay listed as suppressed, marked *pre-existing*, with the date the baseline was written. Matching is by detector, file and function, and counts per function, so a second copy of an old finding in the same function is new.

---

## `saferico_poc`

Write a Foundry test that tries the exploit a finding describes.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool, or a history id. |
| `finding` | string | yes | `F1`, or a detector id such as `SAFE-0006`. |
| `output_path` | string | no | Write the test here. Must end in `.t.sol`. Without it the test comes back in the result. |
| `overwrite` | boolean | no | Replace an existing file. |
| `import_path` | string | no | How the test imports the contract. By default it is the path from the test to the scanned file. |
| `run` | boolean | no | Also compile and run the test with Foundry and record the verdict on the scan. |

The test deploys the contract from an `owner` address and attacks it from an `attacker` address that holds no role. Access control, reentrancy, tx.origin, selfdestruct and unchecked calls each get their own attack. When the effect is plain (an outsider minting to themselves, or taking ownership), the test asserts it and `asserts_effect` is `true`: a pass then proves the finding. Otherwise the assertion is a marked TODO, because a test that passes without checking the effect proves nothing. Arguments are filled from their names and types; constructor arguments the contract needs are placeholders to check.

---

## `saferico_prove`

Prove findings by attacking them.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool, or a history id. |
| `findings` | string[] | no | Only these refs or detector ids. |
| `min_severity` | enum | no | Default `low`. |
| `max` | number | no | Run at most this many tests. Default 10. |

For each finding it writes the exploit test `saferico_poc` would, and when the test asserts a real effect, runs it with Foundry in a throwaway project. Each finding comes back with a verdict:

| Verdict | Meaning |
| --- | --- |
| `proven` | The attack ran and its effect happened. The finding is real. |
| `not_reproduced` | The attack ran and nothing happened. Often a false positive, sometimes a setup the generator could not read, such as a role the contract needs first. |
| `compile_error` | The contract or the test did not compile on its own, usually an import the throwaway project cannot resolve. Run `saferico_poc` inside your Foundry project instead. |
| `no_attack` | No attack with a checked effect could be read from the source. Nothing was run. |

The project holds only the finding's file and what it imports, maps `forge-std` to the stand-in in `poc-kit/`, and runs with FFI and file access off. Verdicts are saved on the scan and appear in every export. Needs `forge` on PATH, or `SAFERICO_FORGE` set to it.

---

## `saferico_fix`

Patch a finding, and prove the patch.

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `scan_id` | string | yes | From any scan tool, or a history id. |
| `finding` | string | yes | `F1`, or a detector id. |
| `verify` | boolean | no | Default `true`: run the checks with Foundry. |
| `write` | boolean | no | Apply the patch to the file, only when it verified and the file is unchanged since the scan. |

Returns the patch as a unified diff, what it changes in plain words, and the verification:

| Verdict | Meaning |
| --- | --- |
| `verified` | The attack worked on the original, fails on the patch, and the legitimate use still works. |
| `verified_attack_only` | The attack is stopped; there was no legitimate-use test to run for this class. Run your own tests. |
| `attack_still_works` | The patch does not stop the attack. |
| `fix_breaks_function` | The patch stops the attack and the legitimate use with it. |
| `patch_does_not_compile` | The patched code does not compile. |
| `not_verifiable` | The attack could not be shown on the original, so the patch cannot be checked this way. |

Classes with a mechanical fix: missing access control, selfdestruct and delegatecall (restricted to the owner), tx.origin, unchecked calls, reentrancy, pre-0.8 overflow, division before multiplication. Weak randomness, spot-price oracles, unbounded loops and signature replay return guidance, because their fix is a design decision.

---

## `saferico_history`

| Input | Type | Required | Meaning |
| --- | --- | --- | --- |
| `path` | string | no | Only scans of this folder or file. |
| `limit` | number | no | How many, newest first. Default 20. |

Lists the scans saved on this machine with their history id, target, date, counts and gate. A history id works anywhere a `scan_id` does, after the server has restarted. Scans are kept in `~/.cache/saferico-audit-mcp/scans` (the user cache folder on Windows and macOS), readable only by you, the newest 100. `SAFERICO_HISTORY_DIR` moves them and `SAFERICO_HISTORY=off` stops saving.

---

## `saferico_engine_info`

No inputs. Lists the published engine versions and which one is current, so a scan can be pinned and reproduced.

---

## What `confidence` means here

Every finding carries:

```json
{"level":"located","basis":"the detector named function mint","meaning":"There is a specific place to read. Confirm the code there actually has the problem."}
```

`located` means the detector pointed at a function or a line. `file-level` means it matched the file as a whole and named no line, so the pattern exists somewhere in it and a reader has to find it.

This is a **localisation grade, not a probability**. The engine does not publish a probability and this server will not invent one. The benchmark shows why it matters: most of the false positives on careful code are `file-level`.

## What none of this does

Automated detectors find known vulnerability shapes. They cannot judge intent, business logic, economic design, key management, integrations or deployment, and they cannot prove a finding is exploitable. That is what a human-led audit is for: engineers read every line, model the threats and prove each finding with a working exploit. [saferico.com](https://saferico.com) · [how it works](https://saferico.com/docs)
