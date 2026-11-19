import { createHash } from "node:crypto";
import fs from "node:fs/promises";
import path from "node:path";
import type { CodeContext, StackFrame } from "../types.js";

// eslint-disable-next-line no-control-regex
const ANSI_REGEX = /\u001b\[[0-9;?]*[ -/]*[@-~]|\u001b\][^\u0007\u001b]*(?:\u0007|\u001b\\)/g;

const GHA_TIMESTAMP_PREFIX = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(?:\.\d+)?Z\s/;
const DOCKER_COMPOSE_PREFIX = /^[a-zA-Z0-9_.-]+\s+\|\s?/;

const KEY_VALUE_SECRET_REGEX =
  /((?:password|passwd|secret|token|api[_-]?key|access[_-]?key|auth)\s*[:=]\s*)(["']?)([^\s"',;}{]+)\2/gi;

const CODE_REF_VALUE =
  /^(?:process\.env\.|import\.meta\.env\.|os\.environ|config\.|this\.|req\.|ctx\.|env\.|args\.|opts\.|options\.|params\.|undefined$|null$|true$|false$|string$|number$)/;

const SECRET_PATTERNS: Array<{ regex: RegExp; replacement: string }> = [
  { regex: /\b(ghp|gho|ghu|ghs|ghr)_[A-Za-z0-9_]{20,}\b/g, replacement: "$1_[REDACTED]" },
  { regex: /\bgithub_pat_[A-Za-z0-9_]{20,}\b/g, replacement: "github_pat_[REDACTED]" },
  { regex: /\b(sk-[A-Za-z0-9_-]{20,})\b/g, replacement: "sk-[REDACTED]" },
  { regex: /\b(AKIA[0-9A-Z]{16})\b/g, replacement: "AKIA[REDACTED]" },
  {
    regex: /(Bearer\s+)[A-Za-z0-9._~+/=-]{12,}/gi,
    replacement: "$1[REDACTED]",
  },
  {
    regex: /([a-zA-Z][a-zA-Z0-9+.-]*:\/\/[^:\s/@]+:)([^@\s/]+)(@)/g,
    replacement: "$1[REDACTED]$3",
  },
];

export function stripAnsi(input: string): string {
  return input.replace(ANSI_REGEX, "");
}

export function redactSecrets(input: string): string {
  let out = input;
  for (const { regex, replacement } of SECRET_PATTERNS) {
    out = out.replace(regex, replacement);
  }
  out = out.replace(KEY_VALUE_SECRET_REGEX, (full, prefix: string, quote: string, val: string) => {
    if (!quote && CODE_REF_VALUE.test(val)) {
      return full;
    }
    return `${prefix}${quote}[REDACTED]${quote}`;
  });
  return out;
}

export function normalizeLogLine(rawLine: string): string {
  let line = stripAnsi(rawLine).replace(/\r$/, "");
  line = line.replace(GHA_TIMESTAMP_PREFIX, "");
  // Keep docker compose prefix out of stack trace parsing if present
  line = line.replace(DOCKER_COMPOSE_PREFIX, "");
  return line;
}

export function splitAndCleanLines(rawLog: string): string[] {
  const cleaned = stripAnsi(rawLog).replace(/\r\n/g, "\n").replace(/\r/g, "\n");
  return cleaned.split("\n");
}

export function shortHash(value: string): string {
  return createHash("sha256").update(value).digest("hex").slice(0, 10);
}

const CONTAINER_PREFIXES = [
  "/usr/src/app/",
  "/usr/app/",
  "/app/",
  "/workspace/",
  "/workspaces/",
  "/src/",
  "/code/",
  "/srv/app/",
  "/opt/app/",
  "/home/runner/work/",
  "/github/workspace/",
];

/**
 * Attempt to map a stack frame file path (which might be a container path like /app/src/index.ts
 * or a GitHub runner path like /home/runner/work/repo/repo/src/index.ts) to a real file inside workspacePath.
 */
export async function resolveFramePathToWorkspace(
  framePath: string,
  workspacePath: string,
): Promise<string | null> {
  if (!framePath || !workspacePath) return null;

  const cleaned = framePath
    .replace(/^file:\/\//, "")
    .replace(/^webpack:\/\/[^/]*\//, "")
    .replace(/\\/g, "/");

  // Ignore obvious stdlib / node_modules / internal frames
  if (
    cleaned.startsWith("node:") ||
    cleaned.includes("/node_modules/") ||
    cleaned.includes("site-packages/") ||
    cleaned.startsWith("<")
  ) {
    return null;
  }

  const resolvedWorkspace = path.resolve(workspacePath);
  const candidates: string[] = [];

  // 1. Direct path if absolute and within workspace
  if (path.isAbsolute(framePath)) {
    const abs = path.resolve(framePath);
    if (abs.toLowerCase().startsWith(resolvedWorkspace.toLowerCase())) {
      candidates.push(abs);
    }
  } else {
    // 2. Relative to workspace
    candidates.push(path.resolve(resolvedWorkspace, cleaned));
  }

  // 3. Strip common container / CI prefixes
  for (const prefix of CONTAINER_PREFIXES) {
    const idx = cleaned.indexOf(prefix);
    if (idx !== -1) {
      let rest = cleaned.slice(idx + prefix.length);
      // GitHub runner pattern: /home/runner/work/<repo>/<repo>/<path>
      if (prefix === "/home/runner/work/") {
        const parts = rest.split("/");
        if (parts.length > 2) {
          rest = parts.slice(2).join("/");
        }
      }
      candidates.push(path.resolve(resolvedWorkspace, rest));
    }
  }

  // 4. Try progressive suffix stripping (e.g. /custom/dir/src/app.ts -> src/app.ts)
  const segments = cleaned.split("/").filter(Boolean);
  for (let i = 1; i < Math.min(segments.length, 5); i++) {
    const sub = segments.slice(i).join("/");
    candidates.push(path.resolve(resolvedWorkspace, sub));
  }

  const seen = new Set<string>();
  for (const candidate of candidates) {
    const normalized = path.resolve(candidate);
    if (seen.has(normalized)) continue;
    seen.add(normalized);

    // Security check: never escape workspacePath
    const rel = path.relative(resolvedWorkspace, normalized);
    if (rel.startsWith("..") || path.isAbsolute(rel)) {
      continue;
    }

    try {
      const stat = await fs.stat(normalized);
      if (stat.isFile()) {
        return normalized;
      }
    } catch {
      // keep trying
    }
  }

  return null;
}

export async function extractCodeContexts(
  frames: StackFrame[],
  workspacePath?: string,
  maxContexts = 4,
  radius = 6,
): Promise<CodeContext[]> {
  if (!workspacePath) return [];

  const contexts: CodeContext[] = [];
  const seenKeys = new Set<string>();

  for (const frame of frames) {
    if (contexts.length >= maxContexts) break;
    if (!frame.file || !frame.line || frame.line < 1) continue;

    const resolved = await resolveFramePathToWorkspace(frame.file, workspacePath);
    if (!resolved) continue;

    const key = `${resolved}:${frame.line}`;
    if (seenKeys.has(key)) continue;
    seenKeys.add(key);

    try {
      const content = await fs.readFile(resolved, "utf8");
      const lines = content.split(/\r?\n/);
      const start = Math.max(1, frame.line - radius);
      const end = Math.min(lines.length, frame.line + radius);
      const snippetLines: string[] = [];

      for (let ln = start; ln <= end; ln++) {
        const marker = ln === frame.line ? ">" : " ";
        const num = String(ln).padStart(4, " ");
        snippetLines.push(`${marker} ${num} | ${redactSecrets(lines[ln - 1] ?? "")}`);
      }

      contexts.push({
        originalPath: frame.file,
        resolvedPath: resolved,
        targetLine: frame.line,
        snippet: snippetLines.join("\n"),
      });
    } catch {
      // unreadable file
    }
  }

  return contexts;
}
