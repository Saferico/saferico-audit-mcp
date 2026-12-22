# Running it in CI

Two ways in: the GitHub Action, or the CLI directly. Both run the same engine, produce the same findings and exit non-zero on the same gate.

## The Action

```yaml
name: audit
on: [push, pull_request]

permissions:
  contents: read
  security-events: write   # only needed for the SARIF upload

jobs:
  saferico:
    runs-on: ubuntu-latest
    steps:
      - uses: actions/checkout@v4
        with:
          fetch-depth: 0          # diff mode needs history
      - uses: Saferico/saferico-audit-mcp@main
        with:
          path: contracts
          fail-on: high
          diff: ${{ github.event_name == 'pull_request' }}
```

That writes `saferico.sarif` and uploads it, so findings appear in the repository's **Security → Code scanning** tab next to the diff, annotated on the lines that caused them.

| Input | Default | Meaning |
| --- | --- | --- |
| `path` | `.` | Directory or `.sol` file to audit. |
| `fail-on` | `high` | Worst severity still allowed to pass: `critical`, `high`, `medium`, `low`, `none`. |
| `sarif` | `saferico.sarif` | Where the SARIF report goes. |
| `upload-sarif` | `true` | Upload it to code scanning. Set `false` if the token has no `security-events` permission. |
| `exclude` | empty | Comma-separated paths or globs to skip, e.g. `test/**,script/**`. |
| `slither` | `off` | `on` runs Slither as a second engine and marks findings both engines agree on; `require` fails if it cannot run. The cross-engine marking is untested against a real Slither install so far; the scan itself is not affected. |
| `diff` | `false` | Audit only the files that changed. `true` on a pull request is the usual setting. |
| `base-ref` | empty | With `diff`, the ref to compare against. Defaults to the pull request base, or the previous commit on a push. |
| `engine-version` | `latest` | Pin the engine for a reproducible result. |
| `pr-comment` | `false` | `true` posts the findings on the pull request as one comment, with a link to each line, and edits that comment on later pushes. Needs `pull-requests: write`. It never fails the job; on a fork, where the token cannot write, it says so in the log and moves on. |
| `github-token` | `${{ github.token }}` | The token the comment is posted with. |

Every run also writes `saferico-report.md` and `saferico-report.json` next to the SARIF file, for a later step or an artifact upload.

## The CLI

```bash
npx -y github:Saferico/saferico-audit-mcp scan contracts --fail-on high --sarif saferico.sarif
npx -y github:Saferico/saferico-audit-mcp diff --base origin/main --fail-on high
npx -y github:Saferico/saferico-audit-mcp brief contracts --out AUDIT-BRIEF.md
npx -y github:Saferico/saferico-audit-mcp detectors reentrancy
npx -y github:Saferico/saferico-audit-mcp outline contracts
```

| Command | What it does |
| --- | --- |
| `scan [path]` | Audit every `.sol` under the path. Takes `--exclude`, `--slither`, `--max-files`, `--engine-version`, `--write-baseline`, `--no-baseline`, `--no-ignore-file`, `--raw`. |
| `diff` | Audit only the `.sol` files that changed (`--base <ref>`, or `--staged`). |
| `brief [path]` | Write the audit brief as markdown (`--out`, default `AUDIT-BRIEF.md`). |
| `outline [path]` | Map the attack surface: entry points, access, call graph. |
| `detectors [query]` | Browse the vulnerability catalogue. |
| `poc [path]` | Write a Foundry exploit test for one finding (`--finding`, `--out`, `--run`). |
| `fix [path]` | Patch one finding and check the patch with Foundry (`--finding`, `--write`, `--no-verify`). Exits 1 when the patch did not verify. |
| `prove [path]` | Run an exploit test for each finding and report which are proven (`--max`, `--min-severity`). Exits 1 if any finding is proven. |

`--sarif <file>`, `--markdown <file>`, `--html <file>`, `--json-out <file>` and `--json` work on `scan` and `diff`.

`poc <path> --finding F1 --out test/F1.t.sol` scans the path and writes a Foundry test for that finding; `forge test --match-test <name>` runs it.

Exit codes: **0** the gate passed, **1** the gate failed, **2** the command could not run (bad path, engine unreachable, not a git repository).

## Turning it on in a repository that already has findings

The default gate is `high`, and a real repository usually has some. A first pull request that fails on day one gets the tool switched off, which is worse than starting loose. Start where the repository actually is and tighten as you go:

```bash
npx -y github:Saferico/saferico-audit-mcp scan contracts --fail-on critical   # first week: block only the worst
npx -y github:Saferico/saferico-audit-mcp scan contracts --fail-on high       # once the criticals are gone
```

Or keep the gate at `high` from day one and gate only on what is new. Write a baseline once and commit it:

```bash
npx -y github:Saferico/saferico-audit-mcp scan contracts --write-baseline   # writes contracts/.saferico-baseline.json
git add contracts/.saferico-baseline.json
```

From then on `scan` and `diff` fail only on findings that are not in the baseline. The old ones are still in every report, SARIF included, marked *pre-existing*, until someone fixes them and deletes the line. `--no-baseline` shows the full picture again.

## What the SARIF contains

One run. A rule per detector, with `security-severity` mapped from the severity (critical 9.5, high 7.5, medium 5.0, low 3.0) and `SWC`/`CWE` tags, so the code scanning tab can filter and sort the way it does for any other analyser. A result per finding, with the file and line the engine reported.

Findings that are file-level (no line) land on line 1 of the file, which is honest: the detector matched the file, not a place in it.

## Cost and privacy

No account, no key, no per-scan fee. The engine is fetched once per job from saferico.com and verified against its published SHA-256; the contracts themselves never leave the runner.

A scan is not an audit. The gate stops known vulnerability patterns from merging; business logic, economic design and key management still need a human. [saferico.com](https://saferico.com)
