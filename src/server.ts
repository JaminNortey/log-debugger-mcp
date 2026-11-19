import { McpServer } from "@modelcontextprotocol/sdk/server/mcp.js";
import path from "node:path";
import { z } from "zod";
import {
  analyzeLogs,
  DIAGNOSTIC_RULES,
  formatAnalysisReportMarkdown,
} from "./analyzer/diagnoser.js";
import {
  checkDockerStatus,
  getDockerContainerDetailsAndLogs,
  listDockerContainers,
} from "./connectors/docker.js";
import {
  checkGitHubStatus,
  fetchFailedGitHubRunLogs,
  listGitHubWorkflowRuns,
} from "./connectors/github.js";
import { discoverLocalLogFiles, readLogTail } from "./connectors/local.js";
import type { AnalysisReport } from "./types.js";

export const SERVER_NAME = "log-debugger-mcp";
export const SERVER_VERSION = "1.0.0";

function formatReportResponse(report: AnalysisReport, includeJson: boolean) {
  const markdown = formatAnalysisReportMarkdown(report);
  const content: Array<{ type: "text"; text: string }> = [{ type: "text", text: markdown }];
  if (includeJson) {
    content.push({
      type: "text",
      text: `\n---\n### Structured JSON Report\n\`\`\`json\n${JSON.stringify(report, null, 2)}\n\`\`\``,
    });
  }
  return { content };
}

export function createLogDebuggerServer(): McpServer {
  const server = new McpServer({
    name: SERVER_NAME,
    version: SERVER_VERSION,
  });

  // =========================================================================
  // TOOLS
  // =========================================================================

  server.tool(
    "check_environment",
    "Check connectivity and readiness of Docker (Engine API / CLI), GitHub Actions (token / git remote auto-detection), and local workspace.",
    {
      workspacePath: z
        .string()
        .optional()
        .describe("Optional local project directory to inspect for git remotes and build logs."),
    },
    async ({ workspacePath }) => {
      const [docker, github] = await Promise.all([
        checkDockerStatus(),
        checkGitHubStatus(workspacePath),
      ]);

      const localLogs = workspacePath
        ? await discoverLocalLogFiles(workspacePath, { maxFiles: 5 })
        : [];

      const summary = {
        server: { name: SERVER_NAME, version: SERVER_VERSION },
        docker,
        github,
        localLogPreview: localLogs.map((f) => ({
          relativePath: f.relativePath,
          sizeBytes: f.sizeBytes,
          errorScore: f.errorScore,
        })),
      };

      return {
        content: [
          {
            type: "text",
            text: JSON.stringify(summary, null, 2),
          },
        ],
      };
    },
  );

  server.tool(
    "list_failed_containers",
    "List failed, exited (non-zero), restarting, OOMKilled, or unhealthy Docker containers (or all containers when onlyFailed=false).",
    {
      onlyFailed: z
        .boolean()
        .default(true)
        .describe("When true, return only failed/exited/restarting/unhealthy/OOMKilled containers."),
      limit: z
        .number()
        .int()
        .min(1)
        .max(100)
        .default(20)
        .describe("Maximum number of containers to return."),
    },
    async ({ onlyFailed, limit }) => {
      try {
        const containers = await listDockerContainers({ onlyFailed, limit });
        if (containers.length === 0) {
          return {
            content: [
              {
                type: "text",
                text: onlyFailed
                  ? "No failed, restarting, OOMKilled, or unhealthy Docker containers were found."
                  : "No Docker containers were found.",
              },
            ],
          };
        }
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify({ count: containers.length, containers }, null, 2),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Failed to list Docker containers: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
        };
      }
    },
  );

  server.tool(
    "debug_docker_container",
    "Pull logs and container inspect metadata from a failed (or specified) Docker container, extract stack traces, correlate with local source code, and propose fixes.",
    {
      container: z
        .string()
        .optional()
        .describe("Container name or ID. If omitted, automatically selects the most recent failed container."),
      tail: z
        .number()
        .int()
        .min(10)
        .max(5000)
        .default(600)
        .describe("Number of trailing log lines to pull from the container."),
      since: z
        .string()
        .optional()
        .describe("Optional Docker `--since` filter (e.g. '30m', '2h', or RFC3339 timestamp)."),
      workspacePath: z
        .string()
        .optional()
        .describe("Optional local repo path used to map container stack frames (e.g. /app/src/...) to local source files."),
      includeJson: z
        .boolean()
        .default(false)
        .describe("When true, also append the raw structured JSON report."),
    },
    async ({ container, tail, since, workspacePath, includeJson }) => {
      try {
        const { container: info, logs } = await getDockerContainerDetailsAndLogs({
          container,
          tail,
          since,
        });

        const report = await analyzeLogs(
          logs,
          {
            sourceType: "docker",
            sourceLabel: `Docker container ${info.name} (${info.shortId} | ${info.image})`,
            exitCode: info.exitCode,
            oomKilled: info.oomKilled,
            status: info.status,
            timestamp: info.finishedAt || info.startedAt,
            extra: {
              containerId: info.id,
              image: info.image,
              restartCount: info.restartCount,
              healthStatus: info.healthStatus,
              command: info.command,
            },
          },
          { workspacePath },
        );

        return formatReportResponse(report, includeJson);
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Docker debugging failed: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
        };
      }
    },
  );

  server.tool(
    "list_github_workflow_runs",
    "List recent GitHub Actions workflow runs for a repository (auto-detecting owner/repo from local git remote if omitted).",
    {
      repo: z
        .string()
        .optional()
        .describe("GitHub repository in 'owner/repo' format or GitHub URL. Auto-detected from workspacePath if omitted."),
      branch: z.string().optional().describe("Filter runs by git branch name."),
      status: z
        .string()
        .optional()
        .describe("Filter runs by status/conclusion (e.g. 'failure', 'completed', 'in_progress')."),
      limit: z.number().int().min(1).max(50).default(10).describe("Maximum workflow runs to return."),
      workspacePath: z
        .string()
        .optional()
        .describe("Optional local git workspace path for auto-detecting owner/repo."),
    },
    async ({ repo, branch, status, limit, workspacePath }) => {
      try {
        const result = await listGitHubWorkflowRuns({
          repoSlug: repo,
          branch,
          status,
          limit,
          workspacePath,
        });
        return {
          content: [
            {
              type: "text",
              text: JSON.stringify(
                {
                  repository: `${result.repo.owner}/${result.repo.repo}`,
                  count: result.runs.length,
                  runs: result.runs,
                },
                null,
                2,
              ),
            },
          ],
        };
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Failed to list GitHub Actions runs: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
        };
      }
    },
  );

  server.tool(
    "debug_github_actions",
    "Pull failed job logs from the latest failed GitHub Actions workflow run (or a specific runId), extract stack traces, correlate with local source code, and propose fixes.",
    {
      repo: z
        .string()
        .optional()
        .describe("GitHub repository in 'owner/repo' format or GitHub URL. Auto-detected from workspacePath if omitted."),
      runId: z
        .number()
        .int()
        .positive()
        .optional()
        .describe("Specific GitHub Actions workflow run ID. If omitted, selects the latest failed run."),
      jobName: z
        .string()
        .optional()
        .describe("Optional substring filter to target a specific job name within the run."),
      branch: z.string().optional().describe("Optional branch filter when selecting the latest failed run."),
      maxTailLines: z
        .number()
        .int()
        .min(50)
        .max(5000)
        .default(1500)
        .describe("Maximum trailing log lines to analyze per failed job."),
      workspacePath: z
        .string()
        .optional()
        .describe("Local repository path used to auto-detect owner/repo and correlate stack traces with source files."),
      includeJson: z
        .boolean()
        .default(false)
        .describe("When true, also append the raw structured JSON report."),
    },
    async ({ repo, runId, jobName, branch, maxTailLines, workspacePath, includeJson }) => {
      try {
        const fetched = await fetchFailedGitHubRunLogs({
          repoSlug: repo,
          runId,
          jobName,
          branch,
          maxTailLines,
          workspacePath,
        });

        const combinedLogs = fetched.failedJobs
          .map(
            (fj) =>
              `=== GitHub Job: ${fj.job.name} (conclusion: ${fj.job.conclusion ?? "unknown"}, failed steps: ${fj.failedSteps.join(", ") || "unknown"}) ===\n${fj.logs}`,
          )
          .join("\n\n");

        const report = await analyzeLogs(
          combinedLogs,
          {
            sourceType: "github_actions",
            sourceLabel: `GitHub Actions ${fetched.repo.owner}/${fetched.repo.repo} — Run #${fetched.run.runNumber} (${fetched.run.name})`,
            status: `${fetched.run.status}/${fetched.run.conclusion ?? "unknown"}`,
            timestamp: fetched.run.updatedAt,
            extra: {
              runId: fetched.run.id,
              branch: fetched.run.branch,
              headSha: fetched.run.headSha,
              htmlUrl: fetched.run.htmlUrl,
              failedJobs: fetched.failedJobs.map((fj) => ({
                id: fj.job.id,
                name: fj.job.name,
                conclusion: fj.job.conclusion,
                failedSteps: fj.failedSteps,
                htmlUrl: fj.job.htmlUrl,
              })),
            },
          },
          { workspacePath },
        );

        return formatReportResponse(report, includeJson);
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `GitHub Actions debugging failed: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
        };
      }
    },
  );

  server.tool(
    "debug_local_logs",
    "Analyze a local build/deployment log file OR automatically scan a directory to discover and diagnose the highest-error log file.",
    {
      logPath: z
        .string()
        .optional()
        .describe("Absolute or relative path to a specific log file to analyze."),
      directory: z
        .string()
        .optional()
        .describe("Directory to scan for build/error logs when logPath is omitted (defaults to current working directory)."),
      discoverOnly: z
        .boolean()
        .default(false)
        .describe("When true, list discovered local log candidates with error scores without running full diagnosis."),
      tailLines: z
        .number()
        .int()
        .min(20)
        .max(5000)
        .default(1500)
        .describe("Maximum trailing lines to read from the log file."),
      workspacePath: z
        .string()
        .optional()
        .describe("Local project root for correlating stack frames to source code (defaults to directory or logPath parent)."),
      includeJson: z
        .boolean()
        .default(false)
        .describe("When true, also append the raw structured JSON report."),
    },
    async ({ logPath, directory, discoverOnly, tailLines, workspacePath, includeJson }) => {
      try {
        const searchDir = path.resolve(directory || process.cwd());

        if (discoverOnly || !logPath) {
          const candidates = await discoverLocalLogFiles(searchDir);
          if (discoverOnly) {
            return {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(
                    {
                      directory: searchDir,
                      count: candidates.length,
                      candidates,
                    },
                    null,
                    2,
                  ),
                },
              ],
            };
          }
          if (candidates.length === 0) {
            return {
              content: [
                {
                  type: "text",
                  text: `No local log files (*.log, *.out, *.err, build/error logs) were discovered under '${searchDir}'. Pass an explicit 'logPath' or use 'analyze_log_text'.`,
                },
              ],
            };
          }
          logPath = candidates[0].path;
        }

        const resolvedFile = path.resolve(logPath);
        const { content, totalBytes, truncatedByBytes } = await readLogTail(resolvedFile, {
          tailLines,
        });

        const effectiveWorkspace = workspacePath || directory || path.dirname(resolvedFile);
        const report = await analyzeLogs(
          content,
          {
            sourceType: "local_file",
            sourceLabel: resolvedFile,
            extra: {
              totalBytes,
              truncatedByBytes,
            },
          },
          { workspacePath: effectiveWorkspace },
        );

        return formatReportResponse(report, includeJson);
      } catch (err) {
        return {
          isError: true,
          content: [
            {
              type: "text",
              text: `Local log debugging failed: ${err instanceof Error ? err.message : String(err)}`,
            },
          ],
        };
      }
    },
  );

  server.tool(
    "analyze_log_text",
    "Directly parse stack traces and propose root-cause fixes for any raw build, CI/CD, container, or runtime log text.",
    {
      logText: z.string().min(1).describe("Raw log text or stack trace output to analyze."),
      sourceLabel: z
        .string()
        .default("Pasted log snippet")
        .describe("Optional descriptive label for the log source (e.g. 'webpack build' or 'api-service container')."),
      exitCode: z.number().int().optional().describe("Optional process/container exit code if known."),
      oomKilled: z.boolean().optional().describe("Optional flag indicating container OOMKilled status."),
      workspacePath: z
        .string()
        .optional()
        .describe("Optional local project root to correlate stack frame paths with source files."),
      includeJson: z
        .boolean()
        .default(false)
        .describe("When true, also append the raw structured JSON report."),
    },
    async ({ logText, sourceLabel, exitCode, oomKilled, workspacePath, includeJson }) => {
      const report = await analyzeLogs(
        logText,
        {
          sourceType: "raw_text",
          sourceLabel,
          exitCode: exitCode ?? null,
          oomKilled,
        },
        { workspacePath },
      );

      return formatReportResponse(report, includeJson);
    },
  );

  // =========================================================================
  // RESOURCES
  // =========================================================================

  server.resource(
    "environment-status",
    "log-debugger://status",
    async (uri) => {
      const [docker, github] = await Promise.all([checkDockerStatus(), checkGitHubStatus()]);
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify(
              {
                server: { name: SERVER_NAME, version: SERVER_VERSION },
                docker,
                github,
                diagnosticRuleCount: DIAGNOSTIC_RULES.length,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  server.resource(
    "diagnostic-patterns",
    "log-debugger://patterns",
    async (uri) => {
      const catalog = DIAGNOSTIC_RULES.map((r) => ({
        id: r.id,
        name: r.name,
        category: r.category,
        severity: r.severity,
        confidence: r.confidence,
      }));
      return {
        contents: [
          {
            uri: uri.href,
            mimeType: "application/json",
            text: JSON.stringify(
              {
                supportedParsers: [
                  "nodejs/typescript (V8 stack traces, tsc TSxxxx, npm errors)",
                  "python (tracebacks, chained exceptions, pytest)",
                  "go (panics, goroutine dumps, build errors)",
                  "java/jvm (exceptions, Caused by chains)",
                  "rust (panics, rustc error[E0xxx] diagnostics)",
                  "docker/buildkit (BuildKit stage errors, OOM, entrypoint failures)",
                  "github_actions (##[error], step exit codes)",
                  "generic/shell (OS errno, networking, permissions, disk space)",
                ],
                rules: catalog,
              },
              null,
              2,
            ),
          },
        ],
      };
    },
  );

  // =========================================================================
  // PROMPTS
  // =========================================================================

  server.prompt(
    "triage_failure",
    "Guided DevOps & CI/CD failure triage workflow using Docker, GitHub Actions, or local build logs.",
    {
      source: z
        .enum(["docker", "github_actions", "local", "auto"])
        .optional()
        .describe("Where the failure occurred: docker, github_actions, local, or auto."),
      target: z
        .string()
        .optional()
        .describe("Optional container name, repo/runId, or log file path."),
      workspacePath: z
        .string()
        .optional()
        .describe("Optional local project root path."),
    },
    ({ source, target, workspacePath }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `You are debugging a DevOps / CI/CD failure (source: ${source ?? "auto"}${target ? `, target: ${target}` : ""}${workspacePath ? `, workspace: ${workspacePath}` : ""}).`,
              "",
              "Follow this structured workflow:",
              "1. Call `check_environment` if the source is 'auto' to inspect Docker, GitHub Actions, and local logs.",
              "2. Pull and diagnose the failure using `debug_docker_container`, `debug_github_actions`, or `debug_local_logs` (passing `workspacePath` so stack frames map to local source files).",
              "3. Review the extracted stack traces, correlated source snippets, and proposed fixes.",
              "4. Present: (a) a crisp root-cause explanation backed by exact log evidence, (b) the minimal concrete code/Dockerfile/YAML fix, and (c) exact verification commands.",
            ].join("\n"),
          },
        },
      ],
    }),
  );

  server.prompt(
    "postmortem_report",
    "Generate a concise blameless incident postmortem from a failed container or CI/CD deployment.",
    {
      incidentTitle: z.string().describe("Short title describing the failed deployment or outage."),
      sourceDetails: z
        .string()
        .optional()
        .describe("Optional container name, GitHub Actions run ID, or log path to inspect."),
    },
    ({ incidentTitle, sourceDetails }) => ({
      messages: [
        {
          role: "user",
          content: {
            type: "text",
            text: [
              `Draft a concise, blameless engineering postmortem for: "${incidentTitle}".`,
              sourceDetails ? `First inspect the failure logs using the log-debugger tools for: ${sourceDetails}.` : "First use the log-debugger tools to gather the stack traces and root-cause diagnosis.",
              "",
              "Include sections for: Executive Summary, Timeline & Detection, Root Cause (with exact error signatures), Immediate Remediation, and Preventive Action Items (CI checks, alerts, resource limits, tests).",
            ].join("\n"),
          },
        },
      ],
    }),
  );

  return server;
}
