# What the free scan reports on code that was already audited

The benchmark in [`bench/RESULTS.md`](../bench/RESULTS.md) measures what the scan catches. This page measures the other half, the part most scanners never publish: how much of what it reports on well-audited code is noise.

Short version: on 1,940 lines of OpenZeppelin and Uniswap v2, the scan reported **79 findings. 49 were false positives. 30 were true observations about the code that are its documented design. None was a defect those projects' audits missed.**

Read that together with the recall number. A scan that catches 10 of 12 planted flaws and also flags 79 things in clean, audited code is a checklist, not an oracle. That is exactly how this README tells you to use it.

## The corpus

| Project | Version | Files | Lines | Why this code |
| --- | --- | --- | --- | --- |
| OpenZeppelin Contracts | v5.0.2 | 7 | 1,596 | The most reviewed Solidity in existence. `ERC20`, `ERC721`, `ERC4626`, `AccessControl`, `Ownable`, `ReentrancyGuard`, `SafeERC20` |
| Uniswap v2 core | v1.0.1 | 3 | 344 | Battle-tested, heavily forked, and written in an older compiler with different idioms |

Files were fetched from each project's own tagged release on 2026-12-20 and scanned as a directory with the engine 2026.12.17 (201 detectors). The engine does not need the project to compile, so no build step was involved and no file was modified.

```bash
git clone --depth 1 --branch v5.0.2 https://github.com/OpenZeppelin/openzeppelin-contracts oz
git clone --depth 1 --branch v1.0.1 https://github.com/Uniswap/v2-core uni
npx -y github:Saferico/saferico-audit-mcp scan . --fail-on none --sarif findings.sarif
```

## The numbers

| | Findings | Share |
| --- | --- | --- |
| False positives: the code does not have the problem the detector names | 49 | 62% |
| True observation, documented design or accepted upstream trade-off | 30 | 38% |
| A defect the project's audits missed | 0 | 0% |
| **Total** | **79** | |

31 findings point at a line. 48 are file-level: the detector matched a pattern somewhere in the file and reports line 1, which is why the location is worth reading before the severity.

## Where the noise comes from

Every rule that fired at least twice, with the reason it is not a defect here. This is the table to read if you are deciding what to suppress in your own project.

| Detector | Findings | Verdict | Why it fired and why it is not a bug |
| --- | --- | --- | --- |
| SAFE-0138 Floating pragma | 7 | design | A library floats its pragma on purpose so its consumers pick the compiler |
| SAFE-0077 Dead code / unused symbol | 6 | false positive | The symbol is public API for inheritors (`_mint`, `_setRoleAdmin`, `_reentrancyGuardEntered`), or is used in a file the scan did not read |
| SAFE-0072 Missing zero-address check | 7 | 2 false, 5 design | In OpenZeppelin the check is a few lines below, or zero is the documented "off" setting. In Uniswap v2 the check genuinely is not there: sending LP or output tokens to the zero address burns them, accepted upstream since 2020 |
| SAFE-0058 Sandwich / missing slippage | 3 | false positive | Slippage limits are the caller's arguments. A pool cannot enforce them for the caller, and the router does |
| SAFE-0109 ERC20 approve race | 3 | design | A property of the ERC20 interface itself, not of these implementations |
| SAFE-0079 Outdated compiler | 3 | design | Uniswap v2 pins 0.5.16 and is audited at that version |
| SAFE-0210 Token sent to its own contract | 3 | false positive | Sending a token to its own address is not a lock in a plain ERC20 |
| SAFE-0304 Missing zero-value validation | 3 | false positive | A zero amount is a legal no-op in these interfaces |
| SAFE-0006 Missing access control | 2 | false positive | The function's name reads as privileged (`mint`, `deposit`) but it is the public deposit path |
| SAFE-0053 Unprotected minting | 2 | false positive | Same: minting is how a user deposits |
| SAFE-0107 Fee-on-transfer accounting | 2 | false positive | No balance is credited from a requested amount in these files |
| SAFE-0101 Spot price from reserves | 2 | false positive | Reserves are a public view. Using them as an oracle is the integrator's decision, and the protocol says so |
| SAFE-0147 Reentrancy via token callback | 2 | false positive | The ERC721/ERC4626 receiver callback is the standard; the callee cannot corrupt the caller's state |
| SAFE-0121 `unchecked` block | 2 | false positive | Bounded loops with a comment explaining why |
| SAFE-0122 Unsafe downcast | 2 | false positive | Guarded by a bound check on the value |
| SAFE-0125 Return-data bomb | 2 | false positive | Return data is bounded and decoded defensively; that is the function's purpose |
| SAFE-0237 Raw returndata decoded | 2 | false positive | A length check comes first |
| SAFE-0140 Missing zero check on setter | 2 | false positive | The setter checks below, or zero is meaningful |
| SAFE-0258 Return value ignored | 2 | false positive | There is no ignored low-level call, or its result is checked on the next line |
| SAFE-0065 Timestamp dependence | 2 | design | `block.timestamp` feeds the cumulative price accumulator on purpose |
| SAFE-0094 CREATE2 address predictability | 1 | design | The salt is derived from the token pair. Predictable pair addresses are the feature |
| SAFE-0141 No event on state change | 1 | design | `setFeeTo` emits nothing in Uniswap v2. A known upstream nit, accepted |
| SAFE-0011 Single-step ownership | 1 | design | `Ownable` is single-step on purpose. `Ownable2Step` exists for the other choice |
| SAFE-0223, SAFE-0115, SAFE-0119, SAFE-0226 | 4 | design | ERC4626 inflation offset, permit malleability checked off-chain, deployer as bootstrap admin, single-step role transfer: all documented defaults of the version scanned |
| SAFE-0235 Inline assembly | 2 | 1 false, 1 design | The OpenZeppelin assembly is already annotated memory-safe. Uniswap v2's is not, because its pinned 0.5.16 compiler has no such annotation |
| SAFE-0022, SAFE-0016, SAFE-0029, SAFE-0008, SAFE-0052, SAFE-0042, SAFE-0070, SAFE-0308, SAFE-0066, SAFE-0257, SAFE-0259 | 11 | false positive | One each. No price is read from a pool, the initializer is guarded by the factory, the call target comes from storage, the downcast is bounded, the constant is a type hash, and the rest are the same pattern at lower volume |

## The findings worth reading anyway

Four findings are worth a reviewer's time even though each is the project's own documented decision:

- `SAFE-0072` on `UniswapV2Pair.mint`, `burn`, `swap` and `skim`: a recipient of zero burns the tokens. Real, and the reason the router never passes zero.
- `SAFE-0094` on `UniswapV2Factory.createPair`: the pair address is predictable by design.
- `SAFE-0115` on `UniswapV2ERC20.permit`: no high-s check. Harmless here because the signature is verified off-chain, fatal if you copy the pattern into an on-chain relayer.
- `SAFE-0011` on `Ownable`: single-step transfer. Copy this into a protocol with real value and a typo in the new owner address loses the contract.

That is the honest use of a scanner: the three "design" findings above are the ones that matter when the code is *yours* rather than OpenZeppelin's.

## What this changes in the tool

Nothing about the detectors: they are the engine's, and this page exists because they over-report on code written to survive them. What changed here is that the noise is now measurable and written down:

- `saferico_dismiss` records a false positive with a reason, keeps it in every report and the SARIF, and prints the ignore-file entry to commit. A dismissed finding stops failing your gate, so the second scan is quieter than the first.
- The triage tool ranks by distinct cause, so the six `SAFE-0077` hits on one project read as one decision, not six.
- Severity is the engine's. On audited code, read critical and high as "look here", never as "this is broken".

## Reproducing this

```bash
node bench/run.mjs          # the recall side: 10 of 12 planted flaws, 13 findings on 3 clean contracts
# the precision side: the two clones above, then
npx -y github:Saferico/saferico-audit-mcp scan . --fail-on none --sarif findings.sarif
```

Both numbers are honest about the same thing: this finds patterns, and a human decides. That is what the paid review at [saferico.com](https://saferico.com) is for, and it is why the free scan says so in every result it returns.
