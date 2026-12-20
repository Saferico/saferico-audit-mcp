/**
 * The MCP transport: newline-delimited JSON-RPC 2.0 on stdin/stdout.
 *
 * Written by hand rather than pulled from an SDK for the same reason the
 * engine is: this package is installed on the machine whose contracts are being
 * audited, and a dependency tree there is an argument against itself. The
 * surface an agent actually uses is small — initialize, tools/list, tools/call,
 * ping — and it is fully covered by the tests in test/protocol.test.mjs.
 *
 * ⚠️ stdout carries protocol messages and nothing else. One stray console.log
 * corrupts the stream and the client disconnects with a parse error that points
 * at the wrong thing. Diagnostics go to stderr.
 */
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { TOOLS, callTool } from "./tools.mjs";
import { AUDIT_URL } from "./brief.mjs";
import { PROMPTS, getPrompt } from "./prompts.mjs";

/* Read the version from package.json rather than repeating it: a literal here
   drifts, and a client that logs "server 0.1.0" while talking to 0.2.0 sends
   the next bug report to the wrong release. */
export const VERSION = (() => {
  try {
    const here = path.dirname(fileURLToPath(import.meta.url));
    return JSON.parse(fs.readFileSync(path.join(here, "..", "package.json"), "utf8")).version || "0.0.0";
  } catch {
    return "0.0.0";
  }
})();

/* Same list as saferico-cli's own local server. Two servers from one company
   announcing different protocol eras is a bug waiting to happen, so this list
   is deliberately identical; the client's requested version is echoed when it
   is one of these, and the newest is offered otherwise. */
export const PROTOCOL_VERSIONS = ["2026-07-28", "2025-11-25", "2025-06-18", "2025-03-26"];
export const LATEST_PROTOCOL = PROTOCOL_VERSIONS[0];

const SERVER_INFO = { name: "saferico-audit-mcp", title: "SaferICO audit loop", version: VERSION };

const INSTRUCTIONS =
  "Runs the SaferICO Solidity audit on this machine — 201 detectors, no API key, nothing uploaded, free. " +
  "Start with saferico_scan (a directory or .sol file), saferico_scan_source (a string of Solidity) or saferico_scan_address (a deployed, verified contract). " +
  "saferico_outline maps contracts, functions, modifiers and the unguarded entry points without compiling. " +
  "Then saferico_triage for an ordered fix plan, saferico_finding for one finding with its code, and " +
  "saferico_verify_fix after the edit to see what it fixed, what it broke and what was only suppressed. " +
  "saferico_dismiss records a reviewed false positive with a reason; saferico_export writes SARIF for CI or a Markdown report. " +
  "The scan is automated and local: it finds known vulnerability patterns, not business-logic or economic flaws. " +
  `A signed, human-reviewed audit is a separate engagement at ${AUDIT_URL}.`;

/** One JSON-RPC exchange, or a batch of them. Returns the reply, or null. */
export async function handleMessage(msg, ctx = {}) {
  /* A JSON-RPC batch (MCP 2025-03-26 allows them). Before this, an array was
     read as an envelope with no id and dropped without a word, so a client
     that batched waited forever. */
  if (Array.isArray(msg)) {
    if (!msg.length) return { jsonrpc: "2.0", id: null, error: { code: -32600, message: "Invalid Request: empty batch." } };
    const replies = (await Promise.all(msg.map((m) => handleOne(m, ctx)))).filter(Boolean);
    return replies.length ? replies : null;
  }
  return handleOne(msg, ctx);
}

async function handleOne(msg, ctx = {}) {
  const envelope = msg && typeof msg === "object" && !Array.isArray(msg) ? msg : {};
  const id = Object.prototype.hasOwnProperty.call(envelope, "id") ? envelope.id : undefined;
  const method = envelope.method;
  const params = envelope.params && typeof envelope.params === "object" ? envelope.params : {};

  // A notification gets no reply at all — answering one is a protocol violation.
  if (id === undefined) return null;

  const ok = (result) => ({ jsonrpc: "2.0", id, result });
  const fail = (code, message) => ({ jsonrpc: "2.0", id, error: { code, message } });

  /* A message with no `method` is a malformed request, not a request for a
     method that happens to be missing. -32600 says "your envelope is wrong";
     -32601 would send the client looking for a method it never sent. */
  if (typeof method !== "string" || !method) return fail(-32600, "Invalid Request: `method` must be a string.");
  if (Object.prototype.hasOwnProperty.call(envelope, "jsonrpc") && envelope.jsonrpc !== "2.0") {
    return fail(-32600, 'Invalid Request: jsonrpc must be "2.0".');
  }

  switch (method) {
    case "initialize": {
      const asked = params.protocolVersion;
      return ok({
        protocolVersion: PROTOCOL_VERSIONS.includes(asked) ? asked : LATEST_PROTOCOL,
        capabilities: { tools: { listChanged: false }, prompts: { listChanged: false } },
        serverInfo: SERVER_INFO,
        instructions: INSTRUCTIONS,
      });
    }
    case "ping":
      return ok({});
    case "tools/list":
      return ok({ tools: TOOLS });
    case "logging/setLevel":
      /* Clients send this on connect whether or not a server advertises
         logging. Refusing it makes some of them log a failed handshake. */
      return ok({});
    case "prompts/list":
      return ok({ prompts: PROMPTS.map(({ build, ...p }) => p) });
    case "prompts/get": {
      try {
        return ok(getPrompt(params.name, params.arguments || {}));
      } catch (e) {
        return fail(-32602, (e && e.message) || String(e));
      }
    }
    case "resources/list":
    case "resources/templates/list":
      return fail(-32601, `This server offers tools and prompts only (${method} is not implemented).`);
    case "tools/call": {
      const name = params.name;
      if (!TOOLS.some((t) => t.name === name)) {
        return fail(-32602, `Unknown tool: ${String(name).slice(0, 64)}. Available: ${TOOLS.map((t) => t.name).join(", ")}.`);
      }
      try {
        const result = await callTool(name, params.arguments, ctx);
        return ok({
          content: [{ type: "text", text: JSON.stringify(result, null, 2) }],
          structuredContent: result,
          isError: false,
        });
      } catch (e) {
        /* A tool that could not run is reported to the model, not to the
           transport: the agent has to be able to read the reason and try
           something else. */
        const message = (e && e.message) || String(e);
        return ok({
          content: [{ type: "text", text: message }],
          structuredContent: { ok: false, error: "tool-failed", detail: message },
          isError: true,
        });
      }
    }
    default:
      return fail(-32601, `Unknown method: ${String(method).slice(0, 64)}`);
  }
}

/** Read newline-delimited JSON-RPC from stdin and write replies to stdout. */
export async function serve(ctx = {}) {
  const context = { origin: ctx.origin, engineVersion: ctx.engineVersion, version: VERSION };
  process.stderr.write(
    `[saferico-audit-mcp] ready — ${TOOLS.length} tools, engine runs locally, nothing is uploaded\n`
  );

  let buffer = "";
  let inflight = 0;
  let writes = Promise.resolve();
  process.stdin.setEncoding("utf8");

  for await (const chunk of process.stdin) {
    buffer += chunk;
    let nl;
    while ((nl = buffer.indexOf("\n")) >= 0) {
      const line = buffer.slice(0, nl).trim();
      buffer = buffer.slice(nl + 1);
      if (!line) continue;

      let msg;
      try {
        msg = JSON.parse(line);
      } catch {
        process.stdout.write(JSON.stringify({ jsonrpc: "2.0", id: null, error: { code: -32700, message: "Parse error" } }) + "\n");
        continue;
      }

      /* Dispatched, not awaited. Awaiting here stops stdin being drained, so a
         ping queued behind a scan of a 300-file repo is not even parsed until
         the scan finishes — and clients that ping on a timer conclude the
         server is dead and tear the connection down. JSON-RPC carries the id on
         every reply, so replies may return in any order; what must stay
         ordered is the WRITES, so two concurrent replies never interleave on
         one stdout. */
      inflight++;
      handleMessage(msg, context)
        .catch((e) => {
          process.stderr.write(`[saferico-audit-mcp] ${(e && e.stack) || e}\n`);
          return {
            jsonrpc: "2.0",
            id: msg && msg.id !== undefined ? msg.id : null,
            error: { code: -32603, message: "Internal error" },
          };
        })
        .then((reply) => {
          if (reply) {
            writes = writes.then(
              () => new Promise((res) => process.stdout.write(JSON.stringify(reply) + "\n", () => res()))
            );
          }
        })
        .finally(() => {
          inflight--;
        });
    }
  }

  /* stdin closed. Anything still running has a caller waiting for an answer. */
  while (inflight > 0) await new Promise((r) => setTimeout(r, 25));
  await writes;
}
