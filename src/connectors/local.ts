import fs from "node:fs/promises";
import path from "node:path";
import type { LocalLogCandidate } from "../types.js";

const IGNORED_DIRS = new Set([
  ".git",
  "node_modules",
  ".venv",
  "venv",
  "__pycache__",
  ".mypy_cache",
  ".pytest_cache",
  "target",
  ".next",
  ".nuxt",
  "coverage",
]);

const LOG_FILE_PATTERN =
  /(?:\.(?:log|out|err)$|(?:^|[._-])(?:error|errors|debug|build|deploy|ci|crash|panic|stderr|stdout|traceback)[._-]?.*\.(?:txt|log)$|^(?:npm-debug|yarn-error|pnpm-debug)\.log)/i;

const ERROR_SIGNAL_REGEX =
  /\b(error|exception|traceback|fatal|panic|failed|oomkilled|econnrefused|eaddrinuse|enoent|eacces|err_module_not_found|modulenotfounderror)\b/gi;

const MAX_TAIL_READ_BYTES = 512 * 1024; // 512 KB cap per file read

export async function readLogTail(
  filePath: string,
  options: { tailLines?: number; maxBytes?: number } = {},
): Promise<{ content: string; totalBytes: number; truncatedByBytes: boolean }> {
  const maxBytes = options.maxBytes ?? MAX_TAIL_READ_BYTES;
  const tailLines = options.tailLines ?? 1500;
  const resolved = path.resolve(filePath);
  const stat = await fs.stat(resolved);

  if (!stat.isFile()) {
    throw new Error(`Path '${resolved}' is not a regular file.`);
  }

  let content: string;
  let truncatedByBytes = false;

  if (stat.size <= maxBytes) {
    content = await fs.readFile(resolved, "utf8");
  } else {
    truncatedByBytes = true;
    const handle = await fs.open(resolved, "r");
    try {
      const buffer = Buffer.allocUnsafe(maxBytes);
      const startOffset = stat.size - maxBytes;
      const { bytesRead } = await handle.read(buffer, 0, maxBytes, startOffset);
      content = buffer.subarray(0, bytesRead).toString("utf8");
      // Drop partial first line when reading mid-file
      const firstNewline = content.indexOf("\n");
      if (firstNewline !== -1) {
        content = content.slice(firstNewline + 1);
      }
    } finally {
      await handle.close();
    }
  }

  const lines = content.split(/\r?\n/);
  if (lines.length > tailLines) {
    content = lines.slice(-tailLines).join("\n");
  }

  return {
    content,
    totalBytes: stat.size,
    truncatedByBytes,
  };
}

export async function discoverLocalLogFiles(
  rootDir: string,
  options: { maxDepth?: number; maxFiles?: number } = {},
): Promise<LocalLogCandidate[]> {
  const maxDepth = options.maxDepth ?? 4;
  const maxFiles = options.maxFiles ?? 25;
  const resolvedRoot = path.resolve(rootDir);

  const discoveredPaths: Array<{ fullPath: string; sizeBytes: number; mtimeMs: number }> = [];

  async function walk(dir: string, depth: number): Promise<void> {
    if (depth > maxDepth || discoveredPaths.length >= 200) return;

    let entries;
    try {
      entries = await fs.readdir(dir, { withFileTypes: true });
    } catch {
      return;
    }

    for (const entry of entries) {
      if (entry.isDirectory()) {
        if (IGNORED_DIRS.has(entry.name)) continue;
        await walk(path.join(dir, entry.name), depth + 1);
      } else if (entry.isFile() && LOG_FILE_PATTERN.test(entry.name)) {
        const fullPath = path.join(dir, entry.name);
        try {
          const stat = await fs.stat(fullPath);
          if (stat.size > 0) {
            discoveredPaths.push({ fullPath, sizeBytes: stat.size, mtimeMs: stat.mtimeMs });
          }
        } catch {
          // skip unreadable file
        }
      }
    }
  }

  await walk(resolvedRoot, 0);

  // Score most recently modified files first
  discoveredPaths.sort((a, b) => b.mtimeMs - a.mtimeMs);
  const topCandidates = discoveredPaths.slice(0, 40);

  const scored: LocalLogCandidate[] = [];
  for (const item of topCandidates) {
    try {
      const { content } = await readLogTail(item.fullPath, { tailLines: 300, maxBytes: 64 * 1024 });
      const lines = content.split(/\r?\n/);
      let errorHits = 0;
      const sampleErrors: string[] = [];

      for (const line of lines) {
        const matches = line.match(ERROR_SIGNAL_REGEX);
        if (matches) {
          errorHits += matches.length;
          if (sampleErrors.length < 3 && line.trim().length > 0) {
            sampleErrors.push(line.trim().slice(0, 180));
          }
        }
      }

      // Weight error density + mild recency preference
      const ageHours = Math.max(0, (Date.now() - item.mtimeMs) / 3_600_000);
      const recencyBonus = Math.max(0, 10 - Math.log2(ageHours + 1));
      const errorScore = Math.round((errorHits * 2 + recencyBonus) * 10) / 10;

      scored.push({
        path: item.fullPath,
        relativePath: path.relative(resolvedRoot, item.fullPath),
        sizeBytes: item.sizeBytes,
        modifiedAt: new Date(item.mtimeMs).toISOString(),
        errorScore,
        sampleErrors,
      });
    } catch {
      // skip
    }
  }

  scored.sort((a, b) => b.errorScore - a.errorScore);
  return scored.slice(0, maxFiles);
}
