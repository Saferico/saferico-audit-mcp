#!/usr/bin/env node
/**
 * saferico-audit-mcp — the MCP server an AI coding agent starts.
 *
 *   npx -y github:Saferico/saferico-audit-mcp          start on stdio
 *   saferico-audit-mcp --print-tools                   what the agent will see
 *   saferico-audit-mcp --engine-version 2026.09.01     pin the engine
 *
 * stdout belongs to the protocol. Everything a human should read goes to
 * stderr, and --print-tools is the one exception because its whole job is to
 * be read by a person or piped into a config check.
 */
import { serve, VERSION, PROTOCOL_VERSIONS } from "../lib/protocol.mjs";
import { TOOLS } from "../lib/tools.mjs";
import { AUDIT_URL } from "../lib/brief.mjs";

const argv = process.argv.slice(2);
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
