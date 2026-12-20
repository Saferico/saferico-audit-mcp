# Benchmark: what the free scan catches, and what it misses

Corpus: 15 contracts (12 with one flaw planted each, 3 with nothing planted). Engine 2026.12.17, 201 detectors. Run 2026-12-20.

## The numbers

- **Flaws caught: 10 of 12** (83%)
- **Findings on the clean contracts: 13** across 3 files
- Findings in total on the corpus: 56
- Findings beyond the planted flaw: 44 (31 on the vulnerable contracts, 13 on the clean ones)

Read the recall as a floor, not a ceiling, and read the clean-contract number as noise you will have to triage. Both are the point of publishing this.

## Case by case

| Contract | Planted flaw | Caught by | Result |
| --- | --- | --- | --- |
| `01-reentrancy.sol` | withdraw() sends ether before zeroing the balance | SAFE-0001 line 13 | caught |
| `02-txorigin.sol` | authorization checks tx.origin | SAFE-0007 line 11 | caught |
| `03-unchecked-call.sol` | low-level call return value ignored, payment marked done | none | **missed** |
| `04-delegatecall.sol` | delegatecall to a caller-supplied target with no access control | SAFE-0028 line 11 | caught |
| `05-weak-random.sol` | lottery winner from block.prevrandao and block.timestamp | SAFE-0065 line 1 | caught |
| `06-unprotected-mint.sol` | mint() with no access control | SAFE-0006 line 15, SAFE-0053 line 15 | caught |
| `07-unbounded-loop.sol` | payout loop over a list anyone can grow | SAFE-0038 line 14 | caught |
| `08-spot-oracle.sol` | price read from AMM reserves at call time | SAFE-0022 line 1, SAFE-0101 line 1 | caught |
| `09-selfdestruct.sol` | selfdestruct reachable by anyone | SAFE-0116 line 14 | caught |
| `10-signature-replay.sol` | ecrecover over a hash with no nonce and no chain id | SAFE-0044 line 1 | caught |
| `11-division-order.sol` | division before multiplication in the fee | none | **missed** |
| `12-pre08-overflow.sol` | pre-0.8 pragma with no SafeMath, balance wraps on underflow | SAFE-0016 line 1 | caught |
| `20-clean-erc20.sol` | nothing | none | 3 finding(s) on clean code |
| `21-clean-ownable.sol` | nothing | none | 2 finding(s) on clean code |
| `22-clean-vault.sol` | nothing | none | 8 finding(s) on clean code |

## What it misses

- **`03-unchecked-call.sol`**: low-level call return value ignored, payment marked done. Expected one of SAFE-0026; the engine reported SAFE-0001, SAFE-0029.
- **`11-division-order.sol`**: division before multiplication in the fee. Expected one of SAFE-0017; the engine reported nothing at all.

A miss is the most useful line in this document: it is a class of bug that will not appear in a scan report, so a reviewer who trusts the scan alone will not look for it.

## What it reports on code with nothing wrong

- `20-clean-erc20.sol`: 3 finding(s): SAFE-0107 (high, line 1, file-level), SAFE-0109 (medium, line 1, file-level), SAFE-0304 (low, line 27, located)
- `21-clean-ownable.sol`: 2 finding(s): SAFE-0067 (high, line 1, file-level), SAFE-0140 (low, line 42, located)
- `22-clean-vault.sol`: 8 finding(s): SAFE-0018 (high, line 1, file-level), SAFE-0027 (high, line 1, file-level), SAFE-0052 (high, line 1, file-level), SAFE-0107 (high, line 1, file-level), SAFE-0208 (high, line 1, file-level), SAFE-0220 (high, line 1, file-level), SAFE-0249 (high, line 65, located), SAFE-0304 (low, line 57, located)

These are the false positives a person has to triage. Most are file-level: the detector matched a pattern somewhere in the file and named no line, which is exactly what `confidence: file-level` warns about.

## Other findings on the vulnerable contracts

Not the planted flaw, but not necessarily wrong either: these are real patterns the detectors saw elsewhere in the same file.

- `01-reentrancy.sol`: SAFE-0249, SAFE-0075
- `02-txorigin.sol`: SAFE-0006, SAFE-0029, SAFE-0072
- `03-unchecked-call.sol`: SAFE-0001, SAFE-0029
- `04-delegatecall.sol`: SAFE-0033, SAFE-0029, SAFE-0117, SAFE-0062
- `05-weak-random.sol`: SAFE-0040, SAFE-0126, SAFE-0301
- `06-unprotected-mint.sol`: SAFE-0067, SAFE-0304
- `07-unbounded-loop.sol`: SAFE-0040, SAFE-0067, SAFE-0146, SAFE-0240, SAFE-0301, SAFE-0087, SAFE-0260
- `08-spot-oracle.sol`: SAFE-0084, SAFE-0221
- `09-selfdestruct.sol`: SAFE-0076
- `10-signature-replay.sol`: SAFE-0112, SAFE-0235
- `12-pre08-overflow.sol`: SAFE-0079, SAFE-0075, SAFE-0304

## How this corpus was labelled

Each contract was written with one flaw and its expected class was recorded in `bench/expected.json` before the corpus was scanned. `accept` lists the classes that would correctly describe the flaw; any one of them counts as a catch. The labels are the work of this repository's authors, not an independent dataset, so treat the recall figure as a self-assessment with a method attached.

Reproduce: `npm run bench`. Contracts: `bench/contracts/`. Labels: `bench/expected.json`.

A scan is not an audit: the flaws this corpus does not contain are business logic, economic design and key management. https://saferico.com
