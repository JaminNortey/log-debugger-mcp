import { execFile } from "node:child_process";
import fs from "node:fs/promises";
import path from "node:path";
import { promisify } from "node:util";
import type { GitHubWorkflowJob, GitHubWorkflowRun } from "../types.js";

const execFileAsync = promisify(execFile);

export interface GitHubRepoRef {
  owner: string;
  repo: string;
}

export interface GitHubConnectionStatus {
  tokenConfigured: boolean;
  tokenSource: "env:GITHUB_TOKEN" | "env:GH_TOKEN" | "gh-cli" | "none";
  detectedRepo: GitHubRepoRef | null;
  apiBaseUrl: string;
}

export interface GitHubRequestOptions {
  owner?: string;
  repo?: string;
  repoSlug?: string;
  workspacePath?: string;
  token?: string;
  apiBaseUrl?: string;
  fetchFn?: typeof fetch;
}

/**
 * Parse GitHub `owner/repo` from HTTPS, SSH, or slug strings:
 * - `owner/repo`
 * - `https://github.com/owner/repo.git`
 * - `git@github.com:owner/repo.git`
 * - `ssh://git@github.com/owner/repo.git`
 */
export function parseGitHubRemoteUrl(input: string): GitHubRepoRef | null {
  const trimmed = input.trim();
  if (!trimmed) return null;

  // Direct owner/repo slug
  const slugMatch = trimmed.match(/^([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?$/);
  if (slugMatch) {
    return { owner: slugMatch[1], repo: slugMatch[2] };
  }

  // SSH format: git@github.com:owner/repo.git
  const sshMatch = trimmed.match(/^git@[^:]+:([A-Za-z0-9_.-]+)\/([A-Za-z0-9_.-]+?)(?:\.git)?\/?$/);
  if (sshMatch) {
    return { owner: sshMatch[1], repo: sshMatch[2] };
  }

  // HTTPS / SSH URL format
  try {
    const parsed = new URL(trimmed);
    const segments = parsed.pathname.replace(/^\/+|\/+$/g, "").split("/");
    if (segments.length >= 2) {
      return {
        owner: segments[0],
        repo: segments[1].replace(/\.git$/, ""),
      };
    }
  } catch {
    // not a URL
  }

  return null;
}

export async function detectGitHubRepoFromWorkspace(workspacePath?: string): Promise<GitHubRepoRef | null> {
  const cwd = workspacePath ? path.resolve(workspacePath) : process.cwd();

  // 1. Try `git remote get-url origin`
  try {
    const { stdout } = await execFileAsync("git", ["remote", "get-url", "origin"], {
      cwd,
      timeout: 3000,
    });
    const parsed = parseGitHubRemoteUrl(stdout);
    if (parsed) return parsed;
  } catch {
    // Fallback to reading .git/config directly
  }

  // 2. Fallback: walk up looking for .git/config
  let dir = cwd;
  for (let depth = 0; depth < 6; depth++) {
    try {
      const configPath = path.join(dir, ".git", "config");
      const content = await fs.readFile(configPath, "utf8");
      const urlMatch = content.match(/\[remote "origin"\][\s\S]*?url\s*=\s*(.+)/);
      if (urlMatch) {
        const parsed = parseGitHubRemoteUrl(urlMatch[1]);
        if (parsed) return parsed;
      }
    } catch {
      // keep walking up
    }
    const parent = path.dirname(dir);
    if (parent === dir) break;
    dir = parent;
  }

  return null;
}

async function resolveGitHubToken(explicitToken?: string): Promise<{
  token?: string;
  source: GitHubConnectionStatus["tokenSource"];
}> {
  if (explicitToken?.trim()) {
    return { token: explicitToken.trim(), source: "env:GITHUB_TOKEN" };
  }
  if (process.env.GITHUB_TOKEN?.trim()) {
    return { token: process.env.GITHUB_TOKEN.trim(), source: "env:GITHUB_TOKEN" };
  }
  if (process.env.GH_TOKEN?.trim()) {
    return { token: process.env.GH_TOKEN.trim(), source: "env:GH_TOKEN" };
  }
  try {
    const { stdout } = await execFileAsync("gh", ["auth", "token"], { timeout: 3000 });
    const tok = stdout.trim();
    if (tok) return { token: tok, source: "gh-cli" };
  } catch {
    // gh not installed or not authenticated
  }
  return { token: undefined, source: "none" };
}

export async function checkGitHubStatus(workspacePath?: string): Promise<GitHubConnectionStatus> {
  const { token, source } = await resolveGitHubToken();
  const detectedRepo = await detectGitHubRepoFromWorkspace(workspacePath);
  return {
    tokenConfigured: Boolean(token),
    tokenSource: source,
    detectedRepo,
    apiBaseUrl: process.env.GITHUB_API_URL || "https://api.github.com",
  };
}

export async function resolveRepoRef(opts: GitHubRequestOptions): Promise<GitHubRepoRef> {
  if (opts.owner && opts.repo) {
    return { owner: opts.owner.trim(), repo: opts.repo.trim() };
  }
  if (opts.repoSlug) {
    const parsed = parseGitHubRemoteUrl(opts.repoSlug);
    if (parsed) return parsed;
  }
  const detected = await detectGitHubRepoFromWorkspace(opts.workspacePath);
  if (detected) return detected;

  throw new Error(
    "Could not determine GitHub repository. Provide `repo` (e.g. 'owner/repo') or `owner` + `repo`, or pass a `workspacePath` containing a git repo with a GitHub origin remote.",
  );
}

async function ghFetch(
  urlPath: string,
  opts: { token?: string; apiBaseUrl?: string; fetchFn?: typeof fetch; accept?: string } = {},
): Promise<Response> {
  const baseUrl = (opts.apiBaseUrl ?? process.env.GITHUB_API_URL ?? "https://api.github.com").replace(/\/+$/, "");
  const url = `${baseUrl}${urlPath}`;
  const headers: Record<string, string> = {
    Accept: opts.accept ?? "application/vnd.github+json",
    "User-Agent": "log-debugger-mcp/1.0.0",
    "X-GitHub-Api-Version": "2022-11-28",
  };
  if (opts.token) {
    headers.Authorization = `Bearer ${opts.token}`;
  }
  const fn = opts.fetchFn ?? fetch;
  const res = await fn(url, { headers, redirect: "follow" });

  if (!res.ok) {
    let detail = "";
    try {
      const body = (await res.json()) as { message?: string };
      detail = body.message ? `: ${body.message}` : "";
    } catch {
      // ignore non-json error body
    }
    if (res.status === 401 || res.status === 403) {
      throw new Error(
        `GitHub API returned HTTP ${res.status}${detail}. Set GITHUB_TOKEN (or GH_TOKEN / authenticate via 'gh auth login') with 'actions:read' (and 'repo' for private repos).`,
      );
    }
    throw new Error(`GitHub API request to ${urlPath} failed with HTTP ${res.status}${detail}`);
  }

  return res;
}

export async function listGitHubWorkflowRuns(
  opts: GitHubRequestOptions & {
    branch?: string;
    status?: string;
    limit?: number;
  } = {},
): Promise<{ repo: GitHubRepoRef; runs: GitHubWorkflowRun[] }> {
  const repo = await resolveRepoRef(opts);
  const { token } = await resolveGitHubToken(opts.token);
  const perPage = Math.min(Math.max(opts.limit ?? 10, 1), 50);

  const qs = new URLSearchParams({ per_page: String(perPage) });
  if (opts.branch) qs.set("branch", opts.branch);
  if (opts.status) qs.set("status", opts.status);

  const res = await ghFetch(`/repos/${repo.owner}/${repo.repo}/actions/runs?${qs.toString()}`, {
    token,
    apiBaseUrl: opts.apiBaseUrl,
    fetchFn: opts.fetchFn,
  });

  const data = (await res.json()) as {
    workflow_runs?: Array<{
      id: number;
      name: string;
      display_title?: string;
      status: string;
      conclusion: string | null;
      head_branch: string;
      event: string;
      run_number: number;
      html_url: string;
      created_at: string;
      updated_at: string;
      head_sha: string;
      head_commit?: { message?: string };
    }>;
  };

  const runs: GitHubWorkflowRun[] = (data.workflow_runs ?? []).map((r) => ({
    id: r.id,
    name: r.display_title || r.name,
    workflowName: r.name,
    status: r.status,
    conclusion: r.conclusion,
    branch: r.head_branch,
    event: r.event,
    runNumber: r.run_number,
    htmlUrl: r.html_url,
    createdAt: r.created_at,
    updatedAt: r.updated_at,
    headSha: r.head_sha,
    headCommitMessage: r.head_commit?.message?.split("\n")[0],
  }));

  return { repo, runs };
}

export async function listGitHubRunJobs(
  runId: number,
  opts: GitHubRequestOptions = {},
): Promise<{ repo: GitHubRepoRef; jobs: GitHubWorkflowJob[] }> {
  const repo = await resolveRepoRef(opts);
  const { token } = await resolveGitHubToken(opts.token);

  const res = await ghFetch(`/repos/${repo.owner}/${repo.repo}/actions/runs/${runId}/jobs?per_page=50`, {
    token,
    apiBaseUrl: opts.apiBaseUrl,
    fetchFn: opts.fetchFn,
  });

  const data = (await res.json()) as {
    jobs?: Array<{
      id: number;
      name: string;
      status: string;
      conclusion: string | null;
      html_url: string;
      started_at?: string;
      completed_at?: string;
      steps?: Array<{
        name: string;
        status: string;
        conclusion: string | null;
        number: number;
      }>;
    }>;
  };

  const jobs: GitHubWorkflowJob[] = (data.jobs ?? []).map((j) => ({
    id: j.id,
    name: j.name,
    status: j.status,
    conclusion: j.conclusion,
    htmlUrl: j.html_url,
    startedAt: j.started_at,
    completedAt: j.completed_at,
    steps: (j.steps ?? []).map((s) => ({
      name: s.name,
      status: s.status,
      conclusion: s.conclusion,
      number: s.number,
    })),
  }));

  return { repo, jobs };
}

export async function getGitHubJobLogs(
  jobId: number,
  opts: GitHubRequestOptions & { maxTailLines?: number } = {},
): Promise<string> {
  const repo = await resolveRepoRef(opts);
  const { token } = await resolveGitHubToken(opts.token);

  const res = await ghFetch(`/repos/${repo.owner}/${repo.repo}/actions/jobs/${jobId}/logs`, {
    token,
    apiBaseUrl: opts.apiBaseUrl,
    fetchFn: opts.fetchFn,
    accept: "*/*",
  });

  const text = await res.text();
  const maxLines = opts.maxTailLines ?? 1500;
  const lines = text.split(/\r?\n/);
  if (lines.length <= maxLines) {
    return text;
  }
  return lines.slice(-maxLines).join("\n");
}

export async function fetchFailedGitHubRunLogs(
  opts: GitHubRequestOptions & {
    runId?: number;
    jobName?: string;
    branch?: string;
    maxTailLines?: number;
  } = {},
): Promise<{
  repo: GitHubRepoRef;
  run: GitHubWorkflowRun;
  failedJobs: Array<{ job: GitHubWorkflowJob; failedSteps: string[]; logs: string }>;
}> {
  const { repo, runs } = await listGitHubWorkflowRuns({
    ...opts,
    status: opts.runId ? undefined : "failure",
    limit: opts.runId ? 30 : 10,
  });

  let targetRun: GitHubWorkflowRun | undefined;
  if (opts.runId) {
    targetRun = runs.find((r) => r.id === opts.runId);
    if (!targetRun) {
      // Fetch specific run directly by ID
      const { token } = await resolveGitHubToken(opts.token);
      const res = await ghFetch(`/repos/${repo.owner}/${repo.repo}/actions/runs/${opts.runId}`, {
        token,
        apiBaseUrl: opts.apiBaseUrl,
        fetchFn: opts.fetchFn,
      });
      const r = (await res.json()) as {
        id: number;
        name: string;
        display_title?: string;
        status: string;
        conclusion: string | null;
        head_branch: string;
        event: string;
        run_number: number;
        html_url: string;
        created_at: string;
        updated_at: string;
        head_sha: string;
      };
      targetRun = {
        id: r.id,
        name: r.display_title || r.name,
        workflowName: r.name,
        status: r.status,
        conclusion: r.conclusion,
        branch: r.head_branch,
        event: r.event,
        runNumber: r.run_number,
        htmlUrl: r.html_url,
        createdAt: r.created_at,
        updatedAt: r.updated_at,
        headSha: r.head_sha,
      };
    }
  } else {
    targetRun = runs[0];
  }

  if (!targetRun) {
    throw new Error(
      `No failed GitHub Actions workflow runs found for ${repo.owner}/${repo.repo}${opts.branch ? ` on branch '${opts.branch}'` : ""}.`,
    );
  }

  const { jobs } = await listGitHubRunJobs(targetRun.id, { ...opts, owner: repo.owner, repo: repo.repo });

  let selectedJobs = jobs.filter(
    (j) => j.conclusion === "failure" || j.conclusion === "timed_out" || j.conclusion === "cancelled",
  );
  if (opts.jobName) {
    const q = opts.jobName.toLowerCase();
    const matched = jobs.filter((j) => j.name.toLowerCase().includes(q));
    if (matched.length > 0) selectedJobs = matched;
  }
  if (selectedJobs.length === 0) {
    selectedJobs = jobs.slice(0, 2);
  }

  // Pull logs for up to 3 failing jobs to keep latency & response focused
  const failedJobs = await Promise.all(
    selectedJobs.slice(0, 3).map(async (job) => {
      const failedSteps = job.steps
        .filter((s) => s.conclusion === "failure" || s.conclusion === "timed_out")
        .map((s) => `#${s.number} ${s.name}`);
      let logs = "";
      try {
        logs = await getGitHubJobLogs(job.id, {
          ...opts,
          owner: repo.owner,
          repo: repo.repo,
        });
      } catch (err) {
        logs = `[Could not download logs for job '${job.name}' (id=${job.id}): ${err instanceof Error ? err.message : String(err)}]`;
      }
      return { job, failedSteps, logs };
    }),
  );

  return { repo, run: targetRun, failedJobs };
}
