import assert from "node:assert/strict";
import path from "node:path";
import { describe, it } from "node:test";
import { demuxDockerStream, isFailedContainer } from "../connectors/docker.js";
import { fetchFailedGitHubRunLogs, parseGitHubRemoteUrl } from "../connectors/github.js";
import { discoverLocalLogFiles, readLogTail } from "../connectors/local.js";

function makeDockerFrame(streamType: number, text: string): Buffer {
  const payload = Buffer.from(text, "utf8");
  const header = Buffer.alloc(8);
  header[0] = streamType;
  header.writeUInt32BE(payload.length, 4);
  return Buffer.concat([header, payload]);
}

describe("Docker connector utilities", () => {
  it("demultiplexes Docker Engine API 8-byte stdout/stderr stream frames", () => {
    const stream = Buffer.concat([
      makeDockerFrame(1, "Starting server...\n"),
      makeDockerFrame(2, "Error: EADDRINUSE 0.0.0.0:3000\n"),
    ]);
    const text = demuxDockerStream(stream);
    assert.equal(text, "Starting server...\nError: EADDRINUSE 0.0.0.0:3000\n");
  });

  it("handles raw TTY Docker logs without 8-byte headers", () => {
    const raw = Buffer.from("plain tty output\nsecond line\n", "utf8");
    assert.equal(demuxDockerStream(raw), "plain tty output\nsecond line\n");
  });

  it("identifies failed, OOMKilled, restarting, and unhealthy containers", () => {
    assert.equal(
      isFailedContainer({
        id: "1",
        shortId: "1",
        name: "ok",
        image: "node:22",
        state: "running",
        status: "Up 2 hours (healthy)",
        exitCode: 0,
        oomKilled: false,
        restartCount: 0,
        healthStatus: "healthy",
      }),
      false,
    );

    assert.equal(
      isFailedContainer({
        id: "2",
        shortId: "2",
        name: "oom",
        image: "node:22",
        state: "exited",
        status: "Exited (137)",
        exitCode: 137,
        oomKilled: true,
        restartCount: 3,
      }),
      true,
    );

    assert.equal(
      isFailedContainer({
        id: "3",
        shortId: "3",
        name: "bad-health",
        image: "nginx",
        state: "running",
        status: "Up 5 minutes (unhealthy)",
        exitCode: 0,
        oomKilled: false,
        restartCount: 0,
        healthStatus: "unhealthy",
      }),
      true,
    );
  });
});

describe("GitHub Actions connector", () => {
  it("parses HTTPS, SSH, and slug GitHub remote URLs", () => {
    assert.deepEqual(parseGitHubRemoteUrl("octocat/hello-world"), {
      owner: "octocat",
      repo: "hello-world",
    });
    assert.deepEqual(parseGitHubRemoteUrl("https://github.com/octocat/hello-world.git"), {
      owner: "octocat",
      repo: "hello-world",
    });
    assert.deepEqual(parseGitHubRemoteUrl("git@github.com:octocat/hello-world.git"), {
      owner: "octocat",
      repo: "hello-world",
    });
    assert.deepEqual(parseGitHubRemoteUrl("ssh://git@github.com/my-org/api-service.git"), {
      owner: "my-org",
      repo: "api-service",
    });
  });

  it("fetches the latest failed workflow run, failing jobs, and logs via GitHub REST API", async () => {
    const mockFetch: typeof fetch = async (input) => {
      const url = String(input);
      if (url.includes("/actions/runs?")) {
        return new Response(
          JSON.stringify({
            workflow_runs: [
              {
                id: 9001,
                name: "CI",
                display_title: "Fix build pipeline",
                status: "completed",
                conclusion: "failure",
                head_branch: "main",
                event: "push",
                run_number: 42,
                html_url: "https://github.com/acme/webapp/actions/runs/9001",
                created_at: "2026-11-19T08:00:00Z",
                updated_at: "2026-11-19T08:05:00Z",
                head_sha: "abc1234",
                head_commit: { message: "Fix build pipeline" },
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/actions/runs/9001/jobs")) {
        return new Response(
          JSON.stringify({
            jobs: [
              {
                id: 501,
                name: "build-and-test",
                status: "completed",
                conclusion: "failure",
                html_url: "https://github.com/acme/webapp/actions/runs/9001/job/501",
                steps: [
                  { name: "Checkout", status: "completed", conclusion: "success", number: 1 },
                  { name: "Run tests", status: "completed", conclusion: "failure", number: 2 },
                ],
              },
            ],
          }),
          { status: 200, headers: { "content-type": "application/json" } },
        );
      }
      if (url.includes("/actions/jobs/501/logs")) {
        return new Response(
          "2026-11-19T08:04:00Z ##[error]Process completed with exit code 1.\nError: Cannot find module 'zod'\n",
          { status: 200, headers: { "content-type": "text/plain" } },
        );
      }
      return new Response("Not Found", { status: 404 });
    };

    const result = await fetchFailedGitHubRunLogs({
      repoSlug: "acme/webapp",
      token: "ghp_dummy_token_for_unit_test",
      fetchFn: mockFetch,
    });

    assert.equal(result.repo.owner, "acme");
    assert.equal(result.repo.repo, "webapp");
    assert.equal(result.run.id, 9001);
    assert.equal(result.failedJobs.length, 1);
    assert.deepEqual(result.failedJobs[0].failedSteps, ["#2 Run tests"]);
    assert.ok(result.failedJobs[0].logs.includes("Cannot find module 'zod'"));
  });
});

describe("Local build log connector", () => {
  it("discovers and reads sample failure log files", async () => {
    const sampleDir = path.resolve(process.cwd(), "examples", "sample-logs");
    const candidates = await discoverLocalLogFiles(sampleDir);

    assert.ok(candidates.length >= 3);
    assert.ok(candidates.some((c) => c.relativePath.includes("docker-api-crash.log")));

    const { content } = await readLogTail(candidates[0].path, { tailLines: 200 });
    assert.ok(content.length > 0);
  });
});
