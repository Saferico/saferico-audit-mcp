#!/usr/bin/env node
/**
 * Post or update the SaferICO comment on the current pull request.
 *
 *   node scripts/pr-comment.mjs <report.json> [<path-prefix>]
 *
 * Reads GITHUB_TOKEN, GITHUB_REPOSITORY, GITHUB_EVENT_PATH and GITHUB_API_URL
 * as GitHub Actions sets them. Outside a pull request it does nothing. A
 * failure to comment is reported and never fails the job: the gate decides
 * that, not the comment.
 */
import fs from "node:fs";
import { commentBody, MARKER } from "../lib/prcomment.mjs";

const [reportPath, prefix = ""] = process.argv.slice(2);
const token = process.env.GITHUB_TOKEN;
const repo = process.env.GITHUB_REPOSITORY;
const api = process.env.GITHUB_API_URL || "https://api.github.com";
const server = process.env.GITHUB_SERVER_URL || "https://github.com";

function done(msg) { process.stdout.write(`pr-comment: ${msg}\n`); process.exit(0); }

if (!reportPath || !fs.existsSync(reportPath)) done("no report to post");
if (!token || !repo || !process.env.GITHUB_EVENT_PATH) done("not running in GitHub Actions with a token");
const event = JSON.parse(fs.readFileSync(process.env.GITHUB_EVENT_PATH, "utf8"));
const pr = event.pull_request;
if (!pr || !pr.number) done("not a pull request");

const report = JSON.parse(fs.readFileSync(reportPath, "utf8"));
const body = commentBody(report, { repoUrl: `${server}/${repo}`, sha: pr.head && pr.head.sha, prefix: prefix === "." ? "" : prefix });
const headers = { Authorization: `Bearer ${token}`, Accept: "application/vnd.github+json", "User-Agent": "saferico-audit-mcp", "Content-Type": "application/json" };

try {
  let existing = null;
  for (let page = 1; page <= 10 && !existing; page++) {
    const res = await fetch(`${api}/repos/${repo}/issues/${pr.number}/comments?per_page=100&page=${page}`, { headers });
    if (!res.ok) done(`could not list comments (HTTP ${res.status}); does the job have pull-requests: write?`);
    const list = await res.json();
    existing = list.find((c) => typeof c.body === "string" && c.body.includes(MARKER)) || null;
    if (list.length < 100) break;
  }
  const res = existing
    ? await fetch(`${api}/repos/${repo}/issues/comments/${existing.id}`, { method: "PATCH", headers, body: JSON.stringify({ body }) })
    : await fetch(`${api}/repos/${repo}/issues/${pr.number}/comments`, { method: "POST", headers, body: JSON.stringify({ body }) });
  done(res.ok ? `${existing ? "updated" : "posted"} the comment on #${pr.number}` : `could not post (HTTP ${res.status}); does the job have pull-requests: write?`);
} catch (e) {
  done(`could not reach the GitHub API: ${(e && e.message) || e}`);
}
