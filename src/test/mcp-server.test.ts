import assert from "node:assert/strict";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createLogDebuggerServer } from "../server.js";

describe("Log Debugger MCP Server (end-to-end protocol)", () => {
  const server = createLogDebuggerServer();
  const client = new Client({ name: "test-client", version: "1.0.0" });

  before(async () => {
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  });

  after(async () => {
    await client.close();
    await server.close();
  });

  it("advertises all expected tools, resources, and prompts", async () => {
    const { tools } = await client.listTools();
    const toolNames = tools.map((t) => t.name).sort();
    assert.deepEqual(toolNames, [
      "analyze_log_text",
      "check_environment",
      "debug_docker_container",
      "debug_github_actions",
      "debug_local_logs",
      "list_failed_containers",
      "list_github_workflow_runs",
    ]);

    const { resources } = await client.listResources();
    const uris = resources.map((r) => r.uri).sort();
    assert.deepEqual(uris, ["log-debugger://patterns", "log-debugger://status"]);

    const { prompts } = await client.listPrompts();
    const promptNames = prompts.map((p) => p.name).sort();
    assert.deepEqual(promptNames, ["postmortem_report", "triage_failure"]);
  });

  it("executes analyze_log_text and proposes fixes for Docker entrypoint CRLF errors", async () => {
    const res = await client.callTool({
      name: "analyze_log_text",
      arguments: {
        sourceLabel: "backend-container",
        exitCode: 127,
        logText: "exec /usr/local/bin/entrypoint.sh: no such file or directory\n/bin/sh^M: bad interpreter",
      },
    });

    assert.equal(res.isError, undefined);
    const text = (res.content as Array<{ type: string; text: string }>)[0].text;
    assert.ok(text.includes("container-entrypoint-crlf-or-missing"));
    assert.ok(text.includes("sed -i"));
  });

  it("executes debug_local_logs against the bundled sample logs", async () => {
    const sampleLog = path.resolve(process.cwd(), "examples", "sample-logs", "docker-api-crash.log");
    const res = await client.callTool({
      name: "debug_local_logs",
      arguments: {
        logPath: sampleLog,
        includeJson: true,
      },
    });

    assert.equal(res.isError, undefined);
    const content = res.content as Array<{ type: string; text: string }>;
    assert.equal(content.length, 2);
    assert.ok(content[0].text.includes("network-connection-refused"));
    assert.ok(content[0].text.includes("Docker Compose service name"));
    assert.ok(!content[0].text.includes("supersecretpass"));
  });

  it("reads the diagnostic patterns resource and triage_failure prompt", async () => {
    const resource = await client.readResource({ uri: "log-debugger://patterns" });
    const parsed = JSON.parse((resource.contents[0] as { text: string }).text) as {
      rules: Array<{ id: string }>;
    };
    assert.ok(parsed.rules.length >= 15);

    const prompt = await client.getPrompt({
      name: "triage_failure",
      arguments: { source: "docker", target: "api-server" },
    });
    assert.equal(prompt.messages.length, 1);
  });
});
