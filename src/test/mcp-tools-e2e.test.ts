import assert from "node:assert/strict";
import fs from "node:fs/promises";
import http from "node:http";
import type { AddressInfo } from "node:net";
import path from "node:path";
import { after, before, describe, it } from "node:test";
import { Client } from "@modelcontextprotocol/sdk/client/index.js";
import { InMemoryTransport } from "@modelcontextprotocol/sdk/inMemory.js";
import { createLogDebuggerServer } from "../server.js";

const FIXTURES_DIR = path.resolve(process.cwd(), "tests", "fixtures");
const MOCK_APP_DIR = path.join(FIXTURES_DIR, "mock_app");

function encodeDockerMuxFrame(streamType: 1 | 2, text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  const header = Buffer.alloc(8);
  header[0] = streamType;
  header.writeUInt32BE(payload.length, 4);
  return Buffer.concat([header, payload]);
}

function getToolText(res: Awaited<ReturnType<Client["callTool"]>>, index = 0): string {
  const content = res.content as Array<{ type: string; text: string }>;
  assert.ok(content.length > index, `Expected at least ${index + 1} content block(s)`);
  return content[index].text;
}

describe("MCP Tools End-to-End Suite (fixtures + mock Docker & GitHub APIs)", () => {
  const server = createLogDebuggerServer();
  const client = new Client({ name: "e2e-test-client", version: "1.0.0" });

  let dockerMockServer: http.Server;
  let githubMockServer: http.Server;

  const savedEnv = {
    DOCKER_HOST: process.env.DOCKER_HOST,
    GITHUB_API_URL: process.env.GITHUB_API_URL,
    GITHUB_TOKEN: process.env.GITHUB_TOKEN,
  };

  before(async () => {
    const dockerCrashLog = await fs.readFile(path.join(FIXTURES_DIR, "docker_container_crash.log"), "utf8");
    const ghaFailureLog = await fs.readFile(path.join(FIXTURES_DIR, "github_actions_failure.log"), "utf8");

    // 1. Ephemeral local mock Docker Engine HTTP API server
    dockerMockServer = http.createServer((req, res) => {
      const url = req.url ?? "/";

      if (url === "/version") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(JSON.stringify({ Version: "27.3.1-mock" }));
        return;
      }

      if (url.startsWith("/containers/json")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify([
            {
              Id: "aaa111222333444555",
              Names: ["/healthy-nginx"],
              Image: "nginx:alpine",
              State: "running",
              Status: "Up 2 hours (healthy)",
            },
            {
              Id: "fff999888777666555",
              Names: ["/payments-worker"],
              Image: "acme/payments-worker:3.2.0",
              State: "exited",
              Status: "Exited (137) 10 seconds ago",
            },
          ]),
        );
        return;
      }

      if (url === "/containers/aaa111222333444555/json") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            Id: "aaa111222333444555",
            Name: "/healthy-nginx",
            Config: { Image: "nginx:alpine", Cmd: ["nginx", "-g", "daemon off;"] },
            State: {
              Status: "running",
              ExitCode: 0,
              OOMKilled: false,
              Health: { Status: "healthy" },
            },
            RestartCount: 0,
          }),
        );
        return;
      }

      if (url === "/containers/fff999888777666555/json" || url === "/containers/payments-worker/json") {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            Id: "fff999888777666555",
            Name: "/payments-worker",
            Config: { Image: "acme/payments-worker:3.2.0", Cmd: ["node", "dist/worker.js"] },
            State: {
              Status: "exited",
              ExitCode: 137,
              OOMKilled: true,
              StartedAt: "2026-11-19T09:05:10Z",
              FinishedAt: "2026-11-19T09:05:16Z",
            },
            RestartCount: 4,
          }),
        );
        return;
      }

      if (url.startsWith("/containers/fff999888777666555/logs")) {
        const lines = dockerCrashLog.split(/\r?\n/).filter(Boolean);
        const muxed = Buffer.concat(
          lines.map((line, idx) => encodeDockerMuxFrame(idx < 2 ? 1 : 2, `${line}\n`)),
        );
        res.writeHead(200, { "content-type": "application/vnd.docker.raw-stream" });
        res.end(muxed);
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: "Not Found" }));
    });

    await new Promise<void>((resolve) => dockerMockServer.listen(0, "127.0.0.1", resolve));
    const dockerPort = (dockerMockServer.address() as AddressInfo).port;
    process.env.DOCKER_HOST = `http://127.0.0.1:${dockerPort}`;

    // 2. Ephemeral local mock GitHub REST API server
    githubMockServer = http.createServer((req, res) => {
      const url = req.url ?? "/";

      if (url.startsWith("/repos/acme/billing-api/actions/runs?")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            workflow_runs: [
              {
                id: 77001,
                name: "CI Build & Deploy",
                display_title: "feat: add stripe webhook verification",
                status: "completed",
                conclusion: "failure",
                head_branch: "main",
                event: "push",
                run_number: 108,
                html_url: "https://github.com/acme/billing-api/actions/runs/77001",
                created_at: "2026-11-19T08:59:00Z",
                updated_at: "2026-11-19T09:00:10Z",
                head_sha: "deadbeef1234",
                head_commit: { message: "feat: add stripe webhook verification" },
              },
            ],
          }),
        );
        return;
      }

      if (url.startsWith("/repos/acme/billing-api/actions/runs/77001/jobs")) {
        res.writeHead(200, { "content-type": "application/json" });
        res.end(
          JSON.stringify({
            jobs: [
              {
                id: 88001,
                name: "build-and-release",
                status: "completed",
                conclusion: "failure",
                html_url: "https://github.com/acme/billing-api/actions/runs/77001/job/88001",
                steps: [
                  { name: "Checkout", status: "completed", conclusion: "success", number: 1 },
                  { name: "Install & Build", status: "completed", conclusion: "failure", number: 2 },
                ],
              },
            ],
          }),
        );
        return;
      }

      if (url === "/repos/acme/billing-api/actions/jobs/88001/logs") {
        res.writeHead(200, { "content-type": "text/plain" });
        res.end(ghaFailureLog);
        return;
      }

      res.writeHead(404, { "content-type": "application/json" });
      res.end(JSON.stringify({ message: `Unmocked path: ${url}` }));
    });

    await new Promise<void>((resolve) => githubMockServer.listen(0, "127.0.0.1", resolve));
    const githubPort = (githubMockServer.address() as AddressInfo).port;
    process.env.GITHUB_API_URL = `http://127.0.0.1:${githubPort}`;
    process.env.GITHUB_TOKEN = "ghp_mock_test_token_for_e2e_suite";

    // 3. Connect MCP Client <-> Server via InMemoryTransport
    const [clientTransport, serverTransport] = InMemoryTransport.createLinkedPair();
    await Promise.all([server.connect(serverTransport), client.connect(clientTransport)]);
  });

  after(async () => {
    await client.close();
    await server.close();
    await new Promise<void>((resolve) => dockerMockServer.close(() => resolve()));
    await new Promise<void>((resolve) => githubMockServer.close(() => resolve()));

    if (savedEnv.DOCKER_HOST === undefined) delete process.env.DOCKER_HOST;
    else process.env.DOCKER_HOST = savedEnv.DOCKER_HOST;

    if (savedEnv.GITHUB_API_URL === undefined) delete process.env.GITHUB_API_URL;
    else process.env.GITHUB_API_URL = savedEnv.GITHUB_API_URL;

    if (savedEnv.GITHUB_TOKEN === undefined) delete process.env.GITHUB_TOKEN;
    else process.env.GITHUB_TOKEN = savedEnv.GITHUB_TOKEN;
  });

  it("check_environment reports connected mock Docker, GitHub token, and fixture logs", async () => {
    const res = await client.callTool({
      name: "check_environment",
      arguments: { workspacePath: FIXTURES_DIR },
    });

    assert.equal(res.isError, undefined);
    const data = JSON.parse(getToolText(res)) as {
      docker: { available: boolean; transport: string; version: string };
      github: { tokenConfigured: boolean; apiBaseUrl: string };
      localLogPreview: Array<{ relativePath: string }>;
    };

    assert.equal(data.docker.available, true);
    assert.equal(data.docker.transport, "engine-api");
    assert.equal(data.docker.version, "27.3.1-mock");
    assert.equal(data.github.tokenConfigured, true);
    assert.ok(data.localLogPreview.some((f) => f.relativePath.includes("sample_error.log")));
  });

  it("debug_local_logs analyzes tests/fixtures/sample_error.log and correlates local source code", async () => {
    const samplePath = path.join(FIXTURES_DIR, "sample_error.log");
    const res = await client.callTool({
      name: "debug_local_logs",
      arguments: {
        logPath: samplePath,
        workspacePath: MOCK_APP_DIR,
        includeJson: true,
      },
    });

    assert.equal(res.isError, undefined);
    const markdown = getToolText(res, 0);
    const jsonBlock = getToolText(res, 1);

    assert.ok(markdown.includes("docker-build-copy-or-context"));
    assert.ok(markdown.includes("runtime-null-or-type-error"));
    assert.ok(markdown.includes("Local Source Context"));
    assert.ok(markdown.includes("const secret = config.stripe!.signingSecret;"));

    const match = jsonBlock.match(/```json\n([\s\S]+)\n```/);
    assert.ok(match, "Expected JSON block when includeJson=true");
    const report = JSON.parse(match[1]) as {
      traces: Array<{ language: string; errorType: string }>;
      codeContexts: Array<{ targetLine: number; resolvedPath: string }>;
    };
    assert.ok(report.traces.some((t) => t.language === "docker" && t.errorType === "DockerBuildError"));
    assert.ok(report.traces.some((t) => t.language === "nodejs" && t.errorType === "TypeError"));
    assert.equal(report.codeContexts.length, 1);
    assert.equal(report.codeContexts[0].targetLine, 31);
  });

  it("debug_local_logs auto-discovers fixture logs in a directory (discoverOnly & auto-select)", async () => {
    const discoverRes = await client.callTool({
      name: "debug_local_logs",
      arguments: { directory: FIXTURES_DIR, discoverOnly: true },
    });
    assert.equal(discoverRes.isError, undefined);
    const discovered = JSON.parse(getToolText(discoverRes)) as {
      count: number;
      candidates: Array<{ relativePath: string }>;
    };
    assert.ok(discovered.count >= 3);
    assert.ok(discovered.candidates.some((c) => c.relativePath.includes("sample_error.log")));

    // Auto-select mode (no logPath provided)
    const autoRes = await client.callTool({
      name: "debug_local_logs",
      arguments: { directory: FIXTURES_DIR },
    });
    assert.equal(autoRes.isError, undefined);
    assert.ok(getToolText(autoRes).includes("# Log Debugger Analysis:"));
  });

  it("list_failed_containers returns only failed containers by default and all when onlyFailed=false", async () => {
    const failedRes = await client.callTool({
      name: "list_failed_containers",
      arguments: { onlyFailed: true },
    });
    assert.equal(failedRes.isError, undefined);
    const failedData = JSON.parse(getToolText(failedRes)) as {
      count: number;
      containers: Array<{ name: string; exitCode: number; oomKilled: boolean }>;
    };
    assert.equal(failedData.count, 1);
    assert.equal(failedData.containers[0].name, "payments-worker");
    assert.equal(failedData.containers[0].exitCode, 137);
    assert.equal(failedData.containers[0].oomKilled, true);

    const allRes = await client.callTool({
      name: "list_failed_containers",
      arguments: { onlyFailed: false },
    });
    const allData = JSON.parse(getToolText(allRes)) as { count: number };
    assert.equal(allData.count, 2);
  });

  it("debug_docker_container pulls multiplexed logs, redacts credentials, and diagnoses OOM + ECONNREFUSED", async () => {
    const res = await client.callTool({
      name: "debug_docker_container",
      arguments: { tail: 200 },
    });

    assert.equal(res.isError, undefined);
    const md = getToolText(res);
    assert.ok(md.includes("payments-worker"));
    assert.ok(md.includes("docker-oom-killed"));
    assert.ok(md.includes("network-connection-refused"));
    assert.ok(!md.includes("s3cr3t_pw_99"), "Database password must be redacted");
  });

  it("list_github_workflow_runs lists failed runs from the GitHub Actions API", async () => {
    const res = await client.callTool({
      name: "list_github_workflow_runs",
      arguments: { repo: "acme/billing-api", status: "failure", limit: 5 },
    });

    assert.equal(res.isError, undefined);
    const data = JSON.parse(getToolText(res)) as {
      repository: string;
      count: number;
      runs: Array<{ id: number; conclusion: string }>;
    };
    assert.equal(data.repository, "acme/billing-api");
    assert.equal(data.count, 1);
    assert.equal(data.runs[0].id, 77001);
    assert.equal(data.runs[0].conclusion, "failure");
  });

  it("debug_github_actions pulls failing job logs and diagnoses lockfile drift, TS2322, and 403 permissions", async () => {
    const res = await client.callTool({
      name: "debug_github_actions",
      arguments: { repo: "acme/billing-api", branch: "main" },
    });

    assert.equal(res.isError, undefined);
    const md = getToolText(res);
    assert.ok(md.includes("acme/billing-api"));
    assert.ok(md.includes("npm-lockfile-or-eresolve"));
    assert.ok(md.includes("typescript-compile-error"));
    assert.ok(md.includes("gha-permissions-or-token"));
  });

  it("analyze_log_text diagnoses raw Node.js + Docker + GitHub Actions log text directly", async () => {
    const sampleLog = await fs.readFile(path.join(FIXTURES_DIR, "sample_error.log"), "utf8");
    const res = await client.callTool({
      name: "analyze_log_text",
      arguments: {
        sourceLabel: "inline-ci-snippet",
        logText: sampleLog,
        exitCode: 1,
      },
    });

    assert.equal(res.isError, undefined);
    const md = getToolText(res);
    assert.ok(md.includes("docker-build-copy-or-context"));
    assert.ok(md.includes("runtime-null-or-type-error"));
  });
});
