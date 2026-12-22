import test from "node:test";
import assert from "node:assert/strict";
import { execFileSync } from "node:child_process";
import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { changedFiles, isRepo, headCommit, checkBase, confineFiles } from "../lib/diff.mjs";

function makeRepo() {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-diff-"));
  const run = (args) => execFileSync("git", ["-C", dir, ...args], { encoding: "utf8", stdio: ["ignore", "pipe", "pipe"] });
  run(["init", "-q"]);
  run(["config", "user.email", "t@example.com"]);
  run(["config", "user.name", "t"]);
  run(["config", "commit.gpgsign", "false"]);
  fs.mkdirSync(path.join(dir, "contracts"));
  fs.writeFileSync(path.join(dir, "contracts", "A.sol"), "pragma solidity 0.8.24;\ncontract A {}\n");
  fs.writeFileSync(path.join(dir, "contracts", "B.sol"), "pragma solidity 0.8.24;\ncontract B {}\n");
  fs.writeFileSync(path.join(dir, "README.md"), "# x\n");
  run(["add", "-A"]);
  run(["commit", "-qm", "init"]);
  return { dir, run };
}

test("isRepo tells a git tree from a plain directory", () => {
  const { dir } = makeRepo();
  assert.equal(isRepo(dir), true);
  assert.equal(isRepo(path.join(os.tmpdir(), "definitely-not-a-repo")), false);
  assert.ok(/^[0-9a-f]{40}$/.test(headCommit(dir)));
});

test("a modified contract is in the working-tree diff, and nothing else is", () => {
  const { dir } = makeRepo();
  fs.appendFileSync(path.join(dir, "contracts", "A.sol"), "// change\n");
  fs.writeFileSync(path.join(dir, "README.md"), "# changed\n");
  assert.deepEqual(changedFiles(dir), ["contracts/A.sol"]);
});

test("an untracked contract counts as changed; a new README does not", () => {
  const { dir } = makeRepo();
  fs.writeFileSync(path.join(dir, "contracts", "C.sol"), "pragma solidity 0.8.24;\ncontract C {}\n");
  fs.writeFileSync(path.join(dir, "NOTES.md"), "x\n");
  assert.deepEqual(changedFiles(dir), ["contracts/C.sol"]);
});

test("staged asks only about the index", () => {
  const { dir, run } = makeRepo();
  fs.appendFileSync(path.join(dir, "contracts", "A.sol"), "// staged\n");
  run(["add", "contracts/A.sol"]);
  fs.appendFileSync(path.join(dir, "contracts", "B.sol"), "// unstaged\n");
  assert.deepEqual(changedFiles(dir, { staged: true }), ["contracts/A.sol"]);
});

test("base compares a branch to where it forked, not to a moved tip", () => {
  const { dir, run } = makeRepo();
  const trunk = run(["rev-parse", "--abbrev-ref", "HEAD"]).trim();
  run(["checkout", "-q", "-b", "feature"]);
  fs.appendFileSync(path.join(dir, "contracts", "B.sol"), "// feature work\n");
  run(["commit", "-qam", "feature"]);
  run(["checkout", "-q", "-"]);
  fs.appendFileSync(path.join(dir, "contracts", "A.sol"), "// trunk moved on\n");
  run(["commit", "-qam", "trunk moves"]);
  /* The question is asked on the PR branch, which is where CI runs. */
  run(["checkout", "-q", "feature"]);
  assert.deepEqual(changedFiles(dir, { base: trunk }), ["contracts/B.sol"]);
});

test("vendored and fixture contracts are skipped", () => {
  const { dir } = makeRepo();
  fs.mkdirSync(path.join(dir, "contracts", "mocks"), { recursive: true });
  fs.writeFileSync(path.join(dir, "contracts", "mocks", "M.sol"), "pragma solidity 0.8.24;\ncontract M {}\n");
  fs.writeFileSync(path.join(dir, "contracts", "Real.sol"), "pragma solidity 0.8.24;\ncontract Real {}\n");
  assert.deepEqual(changedFiles(dir), ["contracts/Real.sol"]);
});

test("a non-repo directory is refused rather than answered with an empty diff", () => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), "saferico-norepo-"));
  assert.throws(() => changedFiles(dir), /not a git repository|fatal/i);
});

test("a subdirectory root gets paths relative to itself, so the files are found", async () => {
  const { dir, run } = makeRepo();
  fs.appendFileSync(path.join(dir, "contracts", "A.sol"), "// change\n");
  run(["commit", "-qam", "change"]);
  assert.deepEqual(changedFiles(path.join(dir, "contracts"), { base: "HEAD~1" }), ["A.sol"]);
  fs.writeFileSync(path.join(dir, "contracts", "New.sol"), "contract N {}\n");
  assert.deepEqual(changedFiles(path.join(dir, "contracts")).sort(), ["New.sol"]);
});

test("a base that looks like an option is refused before git sees it", () => {
  const { dir } = makeRepo();
  const target = path.join(dir, "written-by-git.txt");
  for (const bad of [`--output=${target}`, "-p", "a b", "main..dev", "x:y"]) {
    assert.throws(() => changedFiles(dir, { base: bad }), /is not a git ref/, bad);
  }
  assert.equal(fs.existsSync(target), false);
  assert.equal(fs.readdirSync(dir).some((f) => f.startsWith("written-by-git")), false);
});

test("an unknown base is an error, never an empty diff that passes", () => {
  const { dir } = makeRepo();
  assert.throws(() => changedFiles(dir, { base: "origin/does-not-exist" }), /does not know the ref/);
  assert.deepEqual(changedFiles(dir, { base: "HEAD" }), []);
  assert.equal(checkBase(dir, "HEAD"), "HEAD");
});

test("explicit files are confined to the root and must be Solidity", () => {
  const { keep, refused } = confineFiles("/repo/contracts", ["A.sol", "./b/B.sol", "../secret.sol", "/etc/x.sol", "notes.txt", "A.sol"]);
  assert.deepEqual(keep, ["A.sol", "b/B.sol"]);
  assert.deepEqual(refused, ["../secret.sol", "/etc/x.sol", "notes.txt"]);
});
