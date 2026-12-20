#!/usr/bin/env node
/**
 * A real MCP session, start to finish, printed as text.
 *
 * This exists so the README can show what the server actually does without
 * asking the reader to configure an agent first — and so the screenshots in
 * docs/ are a transcript of a run, not a mock-up. It speaks the same
 * newline-delimited JSON-RPC a client does; nothing here is special-cased
 * inside the server.
 *
 *   node scripts/demo.mjs            the default example (examples/vault)
 *   node scripts/demo.mjs <dir>      any directory of .sol files
 */
import { spawn } from "node:child_process";
import path from "node:path";
import { fileURLToPath } from "node:url";

const root = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
const target = path.resolve(process.argv[2] || path.join(root, "examples", "token"));
const fixed = path.resolve(path.join(root, "examples", "token-fixed"));

const rule = (t) => `\n${"─".repeat(72)}\n${t}\n${"─".repeat(72)}`;

const child = spawn(process.execPath, [path.join(root, "bin", "server.mjs")], {
  cwd: root,
  stdio: ["pipe", "pipe", "inherit"],
});

let nextId = 1;
const pending = new Map();
let buffer = "";
child.stdout.setEncoding("utf8");
child.stdout.on("data", (chunk) => {
  buffer += chunk;
  let nl;
  while ((nl = buffer.indexOf("\n")) >= 0) {
    const line = buffer.slice(0, nl).trim();
    buffer = buffer.slice(nl + 1);
    if (!line) continue;
    const msg = JSON.parse(line);
    const waiter = pending.get(msg.id);
    if (waiter) {
      pending.delete(msg.id);
      msg.error ? waiter.reject(new Error(msg.error.message)) : waiter.resolve(msg.result);
    }
  }
});

function send(method, params) {
  const id = nextId++;
  const payload = { jsonrpc: "2.0", id, method, params };
  return new Promise((resolve, reject) => {
    pending.set(id, { resolve, reject });
    child.stdin.write(JSON.stringify(payload) + "\n");
  });
}

async function call(name, args) {
  const res = await send("tools/call", { name, arguments: args });
  if (res.isError) throw new Error(res.content?.[0]?.text || "tool failed");
  return res.structuredContent;
}

const bar = (n, width = 40) => "#".repeat(Math.min(width, Math.round((n / 12) * width)));

try {
  const init = await send("initialize", {
    protocolVersion: "2025-06-18",
    capabilities: {},
    clientInfo: { name: "saferico-audit-mcp demo", version: "1" },
  });
  child.stdin.write(JSON.stringify({ jsonrpc: "2.0", method: "notifications/initialized" }) + "\n");
  console.log(rule(`connected · ${init.serverInfo.name} ${init.serverInfo.version} · protocol ${init.protocolVersion}`));

  const tools = (await send("tools/list", {})).tools;
  console.log(`\ntools the agent sees (${tools.length}):\n  ${tools.map((t) => t.name).join("\n  ")}`);

  console.log(rule("saferico_outline · the attack surface, before any finding"));
  const outline = await call("saferico_outline", { path: target });
  console.log(`\n${outline.stats.contracts} contract(s) · ${outline.stats.functions} function(s) · ${outline.stats.entry_points} entry point(s) · ${outline.stats.callable_by_anyone} callable by anyone\n`);
  for (const l of outline.look_first.slice(0, 4)) {
    console.log(`  ${l.contract}.${l.function}  ${l.location}  [${l.flags.join(", ")}]`);
  }

  console.log(rule("saferico_detectors · what the engine can see"));
  const catalogue = await call("saferico_detectors", { query: "reentrancy", limit: 3 });
  console.log(`\n${catalogue.total_matching} classes match "reentrancy" of ${catalogue.classes} in the catalogue\n`);
  for (const row of catalogue.rows) {
    console.log(`  ${String(row.severity).toUpperCase().padEnd(8)} ${row.id}  ${row.title}  (${row.category}${row.swc ? ` · ${row.swc}` : ""})`);
    console.log(`           ${row.explanation.slice(0, 120)}…`);
  }

  console.log(rule(`saferico_scan · ${path.relative(root, target)}`));
  const scan = await call("saferico_scan", { path: target, failOn: "high" });
  console.log(
    `\n${scan.files_analysed} file(s) · engine ${scan.engine.version} · ${scan.engine.detectors} detectors · score ${scan.score}/100`
  );
  console.log(
    `\n  critical ${scan.counts.critical}  high ${scan.counts.high}  medium ${scan.counts.medium}  low ${scan.counts.low}  info ${scan.counts.info}`
  );
  for (const sev of ["critical", "high", "medium", "low"]) {
    console.log(`  ${sev.padEnd(8)} ${bar(scan.counts[sev])}`);
  }
  console.log(`\n  gate: ${scan.gate.verdict.toUpperCase()} — ${scan.gate.reason}`);
  console.log(`\n  scan_id: ${scan.scan_id}`);

  console.log(rule("saferico_triage · what to fix, in order"));
  const plan = await call("saferico_triage", { scan_id: scan.scan_id, top: 5 });
  console.log(`\n${plan.distinct_causes} distinct causes across ${plan.findings} findings\n`);
  console.log(plan.plan_text);

  console.log(rule("saferico_finding · one finding, with its code"));
  const one = await call("saferico_finding", { scan_id: scan.scan_id, finding: "F1", context: 4 });
  console.log(`\n${one.ref} · ${one.severity.toUpperCase()} · ${one.detector} · ${one.title}`);
  console.log(`   at ${one.location.file}:${one.location.line}${one.location.function ? ` (${one.location.function})` : ""}`);
  console.log(`\n   why: ${one.why_it_fired}`);
  console.log(`\n${one.code.text.split("\n").map((l) => "   " + l).join("\n")}`);
  console.log(`\n   guidance: ${String(one.detector_guidance).slice(0, 200)}`);

  console.log(rule("saferico_detector · one class in full"));
  const card = await call("saferico_detector", { detector_id: one.detector, scan_id: scan.scan_id });
  console.log(`\n${card.id} · ${card.title} · ${card.severity} · ${card.category} · ${card.swc} · ${card.cwe}`);
  console.log(`\n  ${card.explanation}`);
  console.log(`\n  fix, as code:\n${card.fix.split("\n").map((l) => "    " + l).join("\n")}`);
  console.log(`\n  fired ${card.fired.count}x in ${card.fired.scan_id}: ${card.fired.at.map((a) => a.location).join(", ")}`);

  console.log(rule("saferico_verify_fix · the same contract after the fix"));
  const diff = await call("saferico_verify_fix", { baseline_scan_id: scan.scan_id, path: fixed });
  console.log(`\n  verdict: ${diff.verdict.toUpperCase()} — ${diff.reason}`);
  console.log(
    `  before: ${["critical", "high", "medium", "low"].map((s) => `${diff.counts.before[s]} ${s}`).join(" · ")}` +
    `\n  after:  ${["critical", "high", "medium", "low"].map((s) => `${diff.counts.after[s]} ${s}`).join(" · ")}`
  );
  console.log(`\n  fixed ${diff.fixed_total} · still present ${diff.still_present_total} · introduced ${diff.introduced_total}`);
  for (const f of diff.still_present.slice(0, 4)) console.log(`  still: ${f.severity.padEnd(8)} ${f.detector} ${f.title} (${f.location})`);

  console.log(rule("saferico_scan_diff · only the files that changed"));
  const diffScan = await call("saferico_scan_diff", { path: root, files: ["examples/token/GameToken.sol"], failOn: "high" });
  console.log(`\n  changed: ${diffScan.changed_files} file(s) · ${JSON.stringify(diffScan.counts)}`);
  console.log(`  ${diffScan.covers}`);

  console.log(rule("saferico_sarif · for GitHub code scanning"));
  const sarif = await call("saferico_sarif", { scan_id: scan.scan_id });
  console.log(`\n  SARIF ${sarif.version} · ${sarif.rules} rules · ${sarif.results} results`);
  const firstResult = sarif.sarif.runs[0].results[0];
  console.log(`  first result: ${firstResult.ruleId} ${firstResult.level} at ${firstResult.locations[0].physicalLocation.artifactLocation.uri}:${firstResult.locations[0].physicalLocation.region.startLine}`);

  console.log(rule("saferico_audit_brief · the handoff to a human audit"));
  const brief = await call("saferico_audit_brief", { scan_id: scan.scan_id, project: "GameToken" });
  const briefLines = brief.markdown.split("\n");
  console.log(briefLines.slice(0, 12).map((l) => "  " + l).join("\n"));
  console.log(`  … ${briefLines.length} lines total`);
  console.log(`\n  human audit: ${brief.human_audit}`);
} catch (e) {
  console.error(`\ndemo failed: ${(e && e.message) || e}`);
  process.exitCode = 1;
} finally {
  child.stdin.end();
  await new Promise((r) => child.on("exit", r));
}
