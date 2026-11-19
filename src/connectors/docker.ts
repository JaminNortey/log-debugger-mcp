import { execFile } from "node:child_process";
import http from "node:http";
import { promisify } from "node:util";
import type { DockerContainerInfo } from "../types.js";

const execFileAsync = promisify(execFile);

export interface DockerConnectionStatus {
  available: boolean;
  transport: "engine-api" | "cli" | "none";
  endpoint?: string;
  version?: string;
  error?: string;
}

/**
 * Demultiplexes Docker Engine HTTP API container log stream frames.
 * Each frame has an 8-byte header: [streamType (1 byte: 1=stdout, 2=stderr), 0, 0, 0, payloadSize (uint32 BE)].
 * Falls back gracefully to plain UTF-8 text when TTY mode is enabled (no 8-byte headers).
 */
export function demuxDockerStream(buf: Buffer): string {
  if (buf.length === 0) return "";

  // Heuristic check: verify first frame header looks like a valid Docker mux header
  if (buf.length >= 8) {
    const streamType = buf[0];
    const zeroPad = buf[1] === 0 && buf[2] === 0 && buf[3] === 0;
    const payloadSize = buf.readUInt32BE(4);

    if ((streamType === 1 || streamType === 2 || streamType === 0) && zeroPad && payloadSize <= buf.length - 8) {
      const chunks: string[] = [];
      let offset = 0;
      let valid = true;

      while (offset + 8 <= buf.length) {
        const sType = buf[offset];
        const padOk = buf[offset + 1] === 0 && buf[offset + 2] === 0 && buf[offset + 3] === 0;
        const size = buf.readUInt32BE(offset + 4);
        if ((sType !== 0 && sType !== 1 && sType !== 2) || !padOk || offset + 8 + size > buf.length) {
          valid = false;
          break;
        }
        chunks.push(buf.subarray(offset + 8, offset + 8 + size).toString("utf8"));
        offset += 8 + size;
      }

      if (valid && offset === buf.length) {
        return chunks.join("");
      }
    }
  }

  // Raw TTY log output
  return buf.toString("utf8");
}

function getEngineTarget(): { socketPath?: string; hostname?: string; port?: number; label: string } {
  const envHost = process.env.DOCKER_HOST?.trim();
  if (envHost) {
    if (envHost.startsWith("unix://")) {
      const sp = envHost.slice("unix://".length);
      return { socketPath: sp, label: envHost };
    }
    if (envHost.startsWith("npipe://")) {
      const sp = envHost.slice("npipe://".length).replace(/\//g, "\\");
      return { socketPath: sp, label: envHost };
    }
    if (envHost.startsWith("tcp://") || envHost.startsWith("http://")) {
      const url = new URL(envHost.replace(/^tcp:\/\//, "http://"));
      return {
        hostname: url.hostname,
        port: Number(url.port || 2375),
        label: envHost,
      };
    }
  }

  if (process.platform === "win32") {
    return { socketPath: "\\\\.\\pipe\\docker_engine", label: "npipe:////./pipe/docker_engine" };
  }
  return { socketPath: "/var/run/docker.sock", label: "unix:///var/run/docker.sock" };
}

function dockerApiRequest(apiPath: string, timeoutMs = 8000): Promise<{ statusCode: number; body: Buffer }> {
  const target = getEngineTarget();
  return new Promise((resolve, reject) => {
    const req = http.request(
      {
        socketPath: target.socketPath,
        hostname: target.hostname,
        port: target.port,
        path: apiPath,
        method: "GET",
        timeout: timeoutMs,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({ statusCode: res.statusCode ?? 0, body: Buffer.concat(chunks) });
        });
      },
    );
    req.on("timeout", () => {
      req.destroy(new Error(`Docker Engine API request timed out (${target.label})`));
    });
    req.on("error", reject);
    req.end();
  });
}

async function runDockerCli(args: string[], timeoutMs = 15000): Promise<string> {
  const { stdout } = await execFileAsync("docker", args, {
    timeout: timeoutMs,
    maxBuffer: 15 * 1024 * 1024,
  });
  return stdout;
}

export async function checkDockerStatus(): Promise<DockerConnectionStatus> {
  const target = getEngineTarget();

  // 1. Try Docker Engine API directly (fast, zero-dependency, works even if docker CLI isn't in PATH)
  try {
    const res = await dockerApiRequest("/version", 3000);
    if (res.statusCode >= 200 && res.statusCode < 300) {
      const parsed = JSON.parse(res.body.toString("utf8")) as { Version?: string };
      return {
        available: true,
        transport: "engine-api",
        endpoint: target.label,
        version: parsed.Version,
      };
    }
  } catch {
    // Fall through to CLI check
  }

  // 2. Try Docker CLI
  try {
    const version = (await runDockerCli(["version", "--format", "{{.Server.Version}}"], 4000)).trim();
    return {
      available: true,
      transport: "cli",
      endpoint: "docker CLI",
      version: version || "unknown",
    };
  } catch (err) {
    const msg = err instanceof Error ? err.message : String(err);
    return {
      available: false,
      transport: "none",
      endpoint: target.label,
      error: `Docker daemon is unreachable (${msg}). Ensure Docker Desktop / dockerd is running.`,
    };
  }
}

interface RawDockerInspect {
  Id: string;
  Name: string;
  Config?: { Image?: string; Cmd?: string[] };
  State?: {
    Status?: string;
    ExitCode?: number;
    OOMKilled?: boolean;
    StartedAt?: string;
    FinishedAt?: string;
    Health?: { Status?: string };
  };
  RestartCount?: number;
}

function mapInspectToInfo(item: RawDockerInspect, fallbackStatus?: string): DockerContainerInfo {
  const name = (item.Name ?? "").replace(/^\//, "");
  const state = item.State?.Status ?? "unknown";
  return {
    id: item.Id,
    shortId: item.Id.slice(0, 12),
    name,
    image: item.Config?.Image ?? "unknown",
    state,
    status: fallbackStatus ?? state,
    exitCode: typeof item.State?.ExitCode === "number" ? item.State.ExitCode : null,
    oomKilled: Boolean(item.State?.OOMKilled),
    restartCount: item.RestartCount ?? 0,
    startedAt: item.State?.StartedAt,
    finishedAt: item.State?.FinishedAt,
    healthStatus: item.State?.Health?.Status,
    command: item.Config?.Cmd?.join(" "),
  };
}

export function isFailedContainer(c: DockerContainerInfo): boolean {
  if (c.oomKilled) return true;
  if (c.state === "dead" || c.state === "restarting") return true;
  if (c.state === "exited" && c.exitCode !== null && c.exitCode !== 0) return true;
  if (c.healthStatus === "unhealthy") return true;
  if (c.status.toLowerCase().includes("unhealthy")) return true;
  return false;
}

export async function listDockerContainers(options: {
  onlyFailed?: boolean;
  limit?: number;
} = {}): Promise<DockerContainerInfo[]> {
  const onlyFailed = options.onlyFailed ?? true;
  const limit = options.limit ?? 30;
  const status = await checkDockerStatus();

  if (!status.available) {
    throw new Error(status.error ?? "Docker is not available");
  }

  let containers: DockerContainerInfo[] = [];

  if (status.transport === "engine-api") {
    const res = await dockerApiRequest("/containers/json?all=true");
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`Docker API /containers/json returned HTTP ${res.statusCode}`);
    }
    const rawList = JSON.parse(res.body.toString("utf8")) as Array<{
      Id: string;
      Names?: string[];
      Image: string;
      State: string;
      Status: string;
      Command?: string;
    }>;

    // Inspect each container to accurately retrieve ExitCode, OOMKilled, RestartCount, and Health
    const inspected = await Promise.all(
      rawList.slice(0, 60).map(async (entry) => {
        try {
          const ins = await dockerApiRequest(`/containers/${encodeURIComponent(entry.Id)}/json`);
          if (ins.statusCode >= 200 && ins.statusCode < 300) {
            return mapInspectToInfo(JSON.parse(ins.body.toString("utf8")) as RawDockerInspect, entry.Status);
          }
        } catch {
          // fallback to summary
        }
        return {
          id: entry.Id,
          shortId: entry.Id.slice(0, 12),
          name: (entry.Names?.[0] ?? entry.Id).replace(/^\//, ""),
          image: entry.Image,
          state: entry.State,
          status: entry.Status,
          exitCode: null,
          oomKilled: false,
          restartCount: 0,
          command: entry.Command,
        };
      }),
    );
    containers = inspected;
  } else {
    const idsRaw = await runDockerCli(["ps", "-a", "-q", "--no-trunc"]);
    const ids = idsRaw
      .split(/\r?\n/)
      .map((s) => s.trim())
      .filter(Boolean)
      .slice(0, 60);

    if (ids.length > 0) {
      const inspectRaw = await runDockerCli(["inspect", ...ids]);
      const parsed = JSON.parse(inspectRaw) as RawDockerInspect[];
      containers = parsed.map((item) => mapInspectToInfo(item));
    }
  }

  if (onlyFailed) {
    containers = containers.filter(isFailedContainer);
  }

  return containers.slice(0, limit);
}

export async function getDockerContainerDetailsAndLogs(options: {
  container?: string;
  tail?: number;
  since?: string;
}): Promise<{ container: DockerContainerInfo; logs: string }> {
  const tail = Math.min(Math.max(options.tail ?? 500, 10), 5000);
  const status = await checkDockerStatus();
  if (!status.available) {
    throw new Error(status.error ?? "Docker is not available");
  }

  let targetRef = options.container?.trim();
  if (!targetRef) {
    const failed = await listDockerContainers({ onlyFailed: true, limit: 1 });
    if (failed.length === 0) {
      throw new Error(
        "No failed, exited (non-zero), restarting, or unhealthy Docker containers were found. Pass an explicit `container` name/ID to inspect a running or exited-0 container.",
      );
    }
    targetRef = failed[0].id;
  }

  if (status.transport === "engine-api") {
    const insRes = await dockerApiRequest(`/containers/${encodeURIComponent(targetRef)}/json`);
    if (insRes.statusCode === 404) {
      throw new Error(`Docker container '${targetRef}' was not found.`);
    }
    if (insRes.statusCode < 200 || insRes.statusCode >= 300) {
      throw new Error(`Docker API inspect failed with HTTP ${insRes.statusCode}`);
    }
    const container = mapInspectToInfo(JSON.parse(insRes.body.toString("utf8")) as RawDockerInspect);

    const qs = new URLSearchParams({
      stdout: "true",
      stderr: "true",
      timestamps: "true",
      tail: String(tail),
    });
    if (options.since) {
      qs.set("since", options.since);
    }

    const logRes = await dockerApiRequest(`/containers/${encodeURIComponent(container.id)}/logs?${qs.toString()}`, 15000);
    if (logRes.statusCode < 200 || logRes.statusCode >= 300) {
      throw new Error(`Docker API logs failed with HTTP ${logRes.statusCode}`);
    }
    return {
      container,
      logs: demuxDockerStream(logRes.body),
    };
  }

  // CLI path
  const inspectRaw = await runDockerCli(["inspect", targetRef]);
  const parsed = JSON.parse(inspectRaw) as RawDockerInspect[];
  if (!parsed[0]) {
    throw new Error(`Docker container '${targetRef}' was not found.`);
  }
  const container = mapInspectToInfo(parsed[0]);

  const logArgs = ["logs", "--timestamps", "--tail", String(tail)];
  if (options.since) {
    logArgs.push("--since", options.since);
  }
  logArgs.push(container.id);

  // `docker logs` sends container stderr to child stderr; merge both cleanly
  const { stdout, stderr } = await execFileAsync("docker", logArgs, {
    timeout: 15000,
    maxBuffer: 15 * 1024 * 1024,
  });
  const combined = [stdout, stderr].filter(Boolean).join("\n");
  return { container, logs: combined };
}
