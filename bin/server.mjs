#!/usr/bin/env node
/**
 * saferico-audit-mcp: the MCP server an AI coding agent starts.
 *
 *   npx -y github:Saferico/saferico-audit-mcp          start on stdio
 *   saferico-audit-mcp --print-tools                   what the agent will see
 *   saferico-audit-mcp --engine-version 2026.09.01     pin the engine
 *   saferico-audit-mcp scan contracts/ --sarif x.sarif  the same loop in CI
 *   saferico-audit-mcp outline src/                    the attack surface
 *
 * stdout belongs to the protocol. Everything a human should read goes to
 * stderr, and --print-tools is the one exception because its whole job is to
 * be read by a person or piped into a config check.
 */
import { serve, VERSION, PROTOCOL_VERSIONS } from "../lib/protocol.mjs";
import { TOOLS } from "../lib/tools.mjs";
import { AUDIT_URL } from "../lib/brief.mjs";

const argv = process.argv.slice(2);

/* Subcommands run the same tools from a terminal or a CI job, then exit with
   the gate's verdict. They write to stdout freely: no protocol is running. */
if (["scan", "diff", "brief", "outline", "detectors", "poc", "prove", "fix"].includes(argv[0])) {
  const { runCli } = await import("../lib/cli.mjs");
  try {
    process.exitCode = await runCli(argv[0], argv.slice(1));
  } catch (e) {
    process.stderr.write(`saferico-audit-mcp: ${(e && e.message) || e}\n`);
    process.exitCode = 2;
  }
} else {

const has = (name) => argv.includes(`--${name}`);
const value = (name) => {
  const i = argv.indexOf(`--${name}`);
  if (i < 0) return null;
  const next = argv[i + 1];
  if (!next || next.startsWith("--")) {
    process.stderr.write(`--${name} needs a value, e.g. --${name} <value>\n`);
    process.exit(2);
  }
  return next;
};

if (has("help") || has("h")) {
  process.stdout.write(
    `saferico-audit-mcp ${VERSION}\n\n` +
    `An MCP server that gives an AI coding agent a Solidity audit loop, using the\n` +
    `SaferICO detector engine on this machine. Nothing is uploaded and no key is needed.\n\n` +
    `Usage:\n` +
    `  saferico-audit-mcp                 start the server on stdio (what a client runs)\n` +
    `  saferico-audit-mcp scan <path|0xaddress> [--fail-on high] [--sarif out.sarif] [--markdown out.md] [--html out.html]\n` +
    `                     [--exclude "test/**,script/**"] [--slither on] [--chain base] [--json]\n` +
    `                     [--write-baseline] [--no-baseline] [--no-ignore-file] [--raw]\n` +
    `                                     scan from a terminal or CI; exits 1 when the gate fails\n` +
    `  saferico-audit-mcp diff [path] [--base origin/main | --staged] [--sarif out.sarif]\n` +
    `                                     scan only the .sol files a change touched\n` +
    `  saferico-audit-mcp brief <path> [--out AUDIT-BRIEF.md]   write the handoff for a human reviewer\n` +
    `  saferico-audit-mcp detectors [query]  search the vulnerability catalogue\n` +
    `  saferico-audit-mcp poc <path> --finding F1 [--out test/F1.t.sol] [--run]   a Foundry exploit test for one finding
  saferico-audit-mcp prove <path> [--max 10] [--min-severity low] [--html out.html]
                                     run an exploit test per finding with Foundry; exits 1 if any is proven
  saferico-audit-mcp fix <path> --finding F1 [--write]   patch a finding and prove the attack no longer works\n` +
    `  saferico-audit-mcp outline <path>  map contracts and the entry points anyone can call\n` +
    `  saferico-audit-mcp --print-tools   print the tool names and schemas as JSON\n` +
    `  saferico-audit-mcp --version       print the version\n\n` +
    `Options:\n` +
    `  --engine-version <v>   pin the detector engine (default: latest)\n` +
    `  --origin <url>         engine origin (default: ${AUDIT_URL})\n\n` +
    `Tools: ${TOOLS.map((t) => t.name).join(", ")}\n` +
    `The signed, human-reviewed audit is a separate engagement at ${AUDIT_URL}.\n`
  );
  process.exit(0);
}

if (has("version") || has("v")) {
  process.stdout.write(`${VERSION}\n`);
  process.exit(0);
}

if (has("print-tools")) {
  process.stdout.write(JSON.stringify({ version: VERSION, protocols: PROTOCOL_VERSIONS, tools: TOOLS }, null, 2) + "\n");
  process.exit(0);
}

const unknown = argv.filter((a) => a.startsWith("--") && !["engine-version", "origin"].includes(a.slice(2)));
if (unknown.length) {
  process.stderr.write(`Unknown option${unknown.length > 1 ? "s" : ""}: ${unknown.join(", ")}. Try --help.\n`);
  process.exit(2);
}

await serve({ engineVersion: value("engine-version") || undefined, origin: value("origin") || undefined });
}
