import test from "node:test";
import assert from "node:assert/strict";
import { handleMessage, PROTOCOL_VERSIONS, LATEST_PROTOCOL, VERSION } from "../lib/protocol.mjs";

const req = (id, method, params) => ({ jsonrpc: "2.0", id, method, params });

test("initialize echoes the client's protocol version when it is supported", async () => {
  for (const v of PROTOCOL_VERSIONS) {
    const res = await handleMessage(req(1, "initialize", { protocolVersion: v, capabilities: {} }));
    assert.equal(res.result.protocolVersion, v);
    assert.equal(res.result.serverInfo.name, "saferico-audit-mcp");
    assert.equal(res.result.serverInfo.version, VERSION);
    assert.ok(res.result.capabilities.tools);
    assert.match(res.result.instructions, /saferico\.com/);
  }
});

test("initialize answers an unknown protocol version with the newest it speaks", async () => {
  const res = await handleMessage(req(1, "initialize", { protocolVersion: "1999-01-01" }));
  assert.equal(res.result.protocolVersion, LATEST_PROTOCOL);
});

test("a notification gets no reply at all", async () => {
  assert.equal(await handleMessage({ jsonrpc: "2.0", method: "notifications/initialized" }), null);
  assert.equal(await handleMessage({ jsonrpc: "2.0", method: "notifications/cancelled", params: { requestId: 3 } }), null);
});

test("ping is answered", async () => {
  const res = await handleMessage(req(2, "ping"));
  assert.deepEqual(res.result, {});
});

test("tools/list publishes every tool with a schema and a description", async () => {
  const res = await handleMessage(req(3, "tools/list"));
  const tools = res.result.tools;
  assert.equal(tools.length, 20);
  /* Two tools change something: dismiss records a decision in the session,
     export may write a file. Every other tool must say it changes nothing,
     and none of them may claim to be destructive. */
  const writers = new Set(["saferico_dismiss", "saferico_export", "saferico_poc", "saferico_fix"]);
  for (const t of tools) {
    assert.equal(typeof t.name, "string");
    assert.ok(t.description.length > 40, `${t.name} needs a description an agent can choose from`);
    assert.equal(t.inputSchema.type, "object");
    assert.equal(t.annotations.readOnlyHint, !writers.has(t.name), `${t.name} readOnlyHint is wrong`);
    assert.equal(t.annotations.destructiveHint, false, `${t.name} must not be destructive`);
  }
  const names = tools.map((t) => t.name);
  for (const expected of ["saferico_scan", "saferico_scan_source", "saferico_scan_address", "saferico_outline", "saferico_triage", "saferico_finding", "saferico_findings", "saferico_dismiss", "saferico_verify_fix", "saferico_export", "saferico_audit_brief", "saferico_engine_info", "saferico_detectors", "saferico_detector", "saferico_scan_diff", "saferico_sarif"]) {
    assert.ok(names.includes(expected), `missing ${expected}`);
  }
});

test("an unknown tool is a JSON-RPC error that names what exists", async () => {
  const res = await handleMessage(req(4, "tools/call", { name: "scan_everything", arguments: {} }));
  assert.equal(res.error.code, -32602);
  assert.match(res.error.message, /saferico_scan/);
});

test("a tool that fails is reported to the model, not the transport", async () => {
  const res = await handleMessage(req(5, "tools/call", { name: "saferico_scan", arguments: {} }));
  assert.equal(res.error, undefined);
  assert.equal(res.result.isError, true);
  assert.match(res.result.content[0].text, /"path" is required/);
  assert.equal(res.result.structuredContent.error, "tool-failed");
});

test("a message with no method is a malformed request, not an unknown one", async () => {
  const res = await handleMessage({ jsonrpc: "2.0", id: 6 });
  assert.equal(res.error.code, -32600);
});

test("a wrong jsonrpc field is refused", async () => {
  const res = await handleMessage({ jsonrpc: "1.0", id: 7, method: "ping" });
  assert.equal(res.error.code, -32600);
});

test("prompts are listed and rendered with their arguments", async () => {
  const init = await handleMessage(req(1, "initialize", { protocolVersion: LATEST_PROTOCOL }));
  assert.ok(init.result.capabilities.prompts);
  const list = await handleMessage(req(10, "prompts/list"));
  const names = list.result.prompts.map((p) => p.name);
  assert.deepEqual(names, ["saferico-audit-loop", "saferico-pre-deploy", "saferico-review-deployed"]);
  assert.ok(list.result.prompts.every((p) => !("build" in p)));
  const got = await handleMessage(req(11, "prompts/get", { name: "saferico-audit-loop", arguments: { path: "src/" } }));
  assert.match(got.result.messages[0].content.text, /saferico_scan on `src\/`/);
  const missing = await handleMessage(req(12, "prompts/get", { name: "saferico-audit-loop", arguments: {} }));
  assert.equal(missing.error.code, -32602);
  const unknown = await handleMessage(req(13, "prompts/get", { name: "nope" }));
  assert.match(unknown.error.message, /Unknown prompt/);
});

test("a JSON-RPC batch gets a batch of replies, notifications left out", async () => {
  const res = await handleMessage([req(20, "ping"), { jsonrpc: "2.0", method: "notifications/initialized" }, req(21, "ping")]);
  assert.ok(Array.isArray(res));
  assert.deepEqual(res.map((r) => r.id), [20, 21]);
  assert.equal(await handleMessage([{ jsonrpc: "2.0", method: "notifications/initialized" }]), null);
  assert.equal((await handleMessage([])).error.code, -32600);
});

test("unimplemented namespaces say so instead of pretending", async () => {
  for (const method of ["resources/list", "resources/templates/list"]) {
    const res = await handleMessage(req(8, method));
    assert.equal(res.error.code, -32601);
  }
});

test("logging/setLevel is accepted, because clients send it uninvited", async () => {
  const res = await handleMessage(req(9, "logging/setLevel", { level: "info" }));
  assert.deepEqual(res.result, {});
});
