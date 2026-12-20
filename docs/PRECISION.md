# What the free scan reports on code that was already audited

The benchmark in [`bench/RESULTS.md`](../bench/RESULTS.md) measures what the scan catches. This page measures the other half, the part most scanners never publish: how much of what it reports on well-audited code is noise, and what the precision pass in this repo does about it.

Short version: on 1,940 lines of OpenZeppelin and Uniswap v2, the engine reports **79 findings**. The precision pass removes 25 of them and downgrades 4, leaving **54**. Of those, **31 are false positives and 23 are true observations about documented design. None is a defect those projects' audits missed.** Recall on the benchmark corpus is unchanged by the pass: still 10 of 12 planted flaws.

Read that next to the recall number. A scan that catches 10 of 12 planted flaws and still reports 31 false positives on 1,940 lines of audited code is a checklist, not an oracle. That is how this README tells you to use it.

## The corpus

| Project | Version | Files | Lines | Why this code |
| --- | --- | --- | --- | --- |
| OpenZeppelin Contracts | v5.0.2 | 7 | 1,596 | The most reviewed Solidity in existence: `ERC20`, `ERC721`, `ERC4626`, `AccessControl`, `Ownable`, `ReentrancyGuard`, `SafeERC20` |
| Uniswap v2 core | v1.0.1 | 3 | 344 | Battle-tested, heavily forked, written in an older compiler with different idioms |

Fetched from each project's tagged release on 2026-12-20, scanned as a directory with engine 2026.12.17 (201 detectors). The engine does not need the project to compile, so no build step was involved and no file was modified.

## The numbers

| | Engine output | After the precision pass |
| --- | --- | --- |
| Findings | 79 | **54** |
| False positives: the code does not have the problem the detector names | 49 (62%) | **31 (57%)** |
| True observation, documented design or accepted upstream trade-off | 30 (38%) | 23 (43%) |
| A defect the project's audits missed | 0 | 0 |
| Findings per 1,000 lines | 40.7 | 27.8 |
| False positives per 1,000 lines | 25.3 | 16.0 |

How the 79 break down by location: 31 name a line, 48 are file-level and report line 1 because the detector matched the file as a whole. Every finding was read against the source at the cited line; the classification is one reviewer's judgment, written down finding by finding, and it can be argued with.

## What the precision pass removes, and why

Every rule below needs evidence in the scanned text. Nothing is dropped on the strength of a function's name alone, and a finding that names no line is never deleted, only downgraded, because a file-level hit is a claim about a file rather than about a function.

| Detector | Removed | Evidence required |
| --- | --- | --- |
| SAFE-0138 Floating pragma | 7 | The file is a library or an abstract contract, which floats its pragma on purpose so its consumers choose the compiler |
| SAFE-0077 Dead code | 6 | The named function is declared `internal` or `public`: it is API for inheritors, not dead |
| SAFE-0304 Zero-value validation | 3 | The function is a standard entry point (`transfer`, `approve`, `deposit`, ...) where a zero amount is a legal no-op |
| SAFE-0006, SAFE-0053 Unprotected mint | 2 | The function is `mint` or `deposit` and pulls the tokens in with `transferFrom`, directly or one call deep: that is a deposit path |
| SAFE-0072, SAFE-0140 Missing zero check | 2 | The function, or the one function it delegates to, rejects `address(0)` |
| SAFE-0210 Token sent to itself | 1 | The file is a token and the function is `transfer` or `transferFrom`: the interface cannot refuse a recipient |
| SAFE-0107 Fee-on-transfer accounting | 1 | The file is a token implementation, so the amount credited is the amount this layer moved |
| SAFE-0042 Weak randomness | 1 | The file derives no randomness at all: no `blockhash`, no `prevrandao`, no keccak of block data |
| SAFE-0258 Ignored return value | 1 | The file makes no low-level call whose value could be ignored |
| SAFE-0235 Assembly not memory-safe | 1 | The assembly is already annotated `memory-safe` |

Four findings are kept but downgraded to `info`, so they stay in the report and stop failing a gate: three `SAFE-0109` approve-race hits, which are a property of the ERC20 interface rather than of an implementation, and one `SAFE-0121` unchecked-arithmetic hit in a file where the arithmetic is bounded but the finding names no block.

`raw: true` on `saferico_scan` turns the pass off. Every removal is listed in the result under `precision.dropped` with its reason, so nothing disappears without a trace.

## What is still noise, and why it stays

The 31 false positives that remain are mostly file-level findings on Uniswap v2: the sandwich and spot-price classes (`SAFE-0058`, `SAFE-0101`), the return-data and downcast classes (`SAFE-0125`, `SAFE-0237`, `SAFE-0122`), and five `SAFE-0072` zero-address hits on the pair's `mint`, `burn`, `swap` and `skim`. Each is a real pattern in the code. Each is also the pool doing exactly what a pool does, with the safety enforced by the router that calls it.

They stay because the pass refuses to delete a claim it cannot localise, and because several of them are the finding a real project would want to see. Suppressing them per project is what `saferico_dismiss` and the ignore file are for, and the entry it prints is meant to be committed.

## Where the remaining findings come from

| Detector | Findings after the pass | Verdict | Why it is not a bug here |
| --- | --- | --- | --- |
| SAFE-0072 Missing zero-address check | 6 | 5 design, 1 false | Uniswap v2 genuinely has no zero check on the recipient: sending LP or output tokens to zero burns them, accepted upstream since 2020 |
| SAFE-0058 Sandwich / missing slippage | 3 | false positive | Slippage limits are the caller's arguments; a pool cannot enforce them for the caller, and the router does |
| SAFE-0109 ERC20 approve race | 3 | design, info | A property of the ERC20 interface itself |
| SAFE-0079 Outdated compiler | 3 | design | Uniswap v2 pins 0.5.16 and is audited at that version |
| SAFE-0101 Spot price from reserves | 2 | false positive | Reserves are a public view; using them as an oracle is the integrator's decision |
| SAFE-0147 Reentrancy via token callback | 2 | false positive | The ERC721/ERC4626 receiver callback is the standard; the callee cannot corrupt the caller's state |
| SAFE-0121 `unchecked` block | 2 | design, info | Bounded arithmetic with the author's own justification next to it |
| SAFE-0122 Unsafe downcast | 2 | false positive | Guarded by a bound check on the value |
| SAFE-0125, SAFE-0237 Return data | 4 | false positive | Bounded and decoded defensively; that is the function's purpose |
| SAFE-0258 Ignored return value | 1 | false positive | The result is checked on the next line |
| SAFE-0210, SAFE-0304, SAFE-0006, SAFE-0053, SAFE-0107, SAFE-0140, SAFE-0235 | 8 | 1 false each | The same patterns at lower volume, for the same reasons |
| SAFE-0022, SAFE-0016, SAFE-0029, SAFE-0008, SAFE-0052, SAFE-0223, SAFE-0119, SAFE-0070, SAFE-0308, SAFE-0011, SAFE-0115, SAFE-0066, SAFE-0094, SAFE-0257, SAFE-0259, SAFE-0226, SAFE-0141 | 17 | design or false | One each. No price is read from a pool, the initializer is guarded by the factory, the call target comes from storage, the constant is a type hash, and the rest are documented defaults of the version scanned |

## The findings worth reading anyway

Four findings are worth a reviewer's time even though each is the project's own documented decision:

- `SAFE-0072` on `UniswapV2Pair.mint`, `burn`, `swap` and `skim`: a recipient of zero burns the tokens. Real, and the reason the router never passes zero.
- `SAFE-0094` on `UniswapV2Factory.createPair`: the pair address is predictable by design, through CREATE2 with a salt derived from the token pair.
- `SAFE-0115` on `UniswapV2ERC20.permit`: no high-s check. Harmless here because the signature is verified off-chain, fatal if you copy the pattern into an on-chain relayer.
- `SAFE-0011` on `Ownable`: single-step transfer. Copy this into a protocol with real value and a typo in the new owner address loses the contract.

That is the honest use of a scanner: those are the findings that matter when the code is *yours* rather than OpenZeppelin's.

## What this changes in the tool

The detectors are the engine's and this page exists because they over-report on code written to survive them. What this repo does about it:

- The precision pass above runs on every scan. It removed 25 of 79 findings here and cut the false-positive rate per line by 37%, with no change in recall on the benchmark.
- `saferico_dismiss` records a false positive with a reason, keeps it in every report and the SARIF, and prints the ignore-file entry to commit. A dismissed finding stops failing your gate.
- Triage ranks by distinct cause, so six hits of the same class read as one decision, not six.
- Severity is the engine's. On audited code, read critical and high as "look here", never as "this is broken".

## Reproducing this

```bash
node bench/run.mjs          # the recall side: 10 of 12 planted flaws, 10 findings on 3 clean contracts
# the precision side: the two clones above, then
npx -y github:Saferico/saferico-audit-mcp scan . --fail-on none --sarif findings.sarif
npx -y github:Saferico/saferico-audit-mcp scan . --fail-on none --raw     # what the engine said before the pass
```

Both numbers are honest about the same thing: this finds patterns, and a human decides. That is what the paid review at [saferico.com](https://saferico.com) is for, and it is why the free scan says so in every result it returns.
