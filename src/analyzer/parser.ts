import type { ExtractedTrace, FailureSeverity, StackFrame, TraceLanguage } from "../types.js";
import { normalizeLogLine, redactSecrets, shortHash, splitAndCleanLines } from "../utils/text.js";

export interface ParseOptions {
  contextLines?: number;
  maxTraces?: number;
}

export interface ParseResult {
  traces: ExtractedTrace[];
  totalTracesRaw: number;
  totalLinesScanned: number;
  truncated: boolean;
}

// --- Frame & Header Regexes ---

const PY_TRACEBACK_START = /^Traceback \(most recent call last\):/;
const PY_FRAME = /^\s*File "([^"]+)", line (\d+)(?:, in (.+))?/;
const PY_CHAIN = /^(?:During handling of the above exception|The above exception was the direct cause)/;
const PY_EXCEPTION_LINE = /^([A-Za-z_][A-Za-z0-9_.]*(?:Error|Exception|Warning|Exit|Interrupt))(?::\s*(.*))?$/;

const NODE_ERROR_HEADER =
  /^(?:Uncaught\s+)?((?:[A-Za-z_$][A-Za-z0-9_$.]*)?(?:Error|Exception)|AssertionError|AggregateError)(?:\s*\[([A-Z0-9_]+)\])?:\s*(.*)$/;
const NODE_FRAME_WITH_FN = /^\s+at\s+(?:async\s+)?(.+?)\s+\((.+?):(\d+):(\d+)\)\s*$/;
const NODE_FRAME_BARE = /^\s+at\s+(?:async\s+)?((?:file:\/\/|\/|[A-Za-z]:\\|\.{0,2}\/).+?):(\d+):(\d+)\s*$/;
const NODE_FRAME_GENERIC = /^\s+at\s+.+$/;

const JAVA_HEADER =
  /^(?:Exception in thread "[^"]+"\s+|Caused by:\s+)?([a-zA-Z0-9_$.]+(?:Exception|Error|Throwable))(?::\s*(.*))?$/;
const JAVA_FRAME = /^\s+at\s+([a-zA-Z0-9_$.<>]+)\(([^:()]+):(\d+)\)\s*$/;
const JAVA_MORE = /^\s+\.\.\.\s+\d+\s+more\s*$/;

const GO_PANIC = /^(?:panic:\s+(.+)|fatal error:\s+(.+))$/;
const GO_GOROUTINE = /^goroutine \d+ \[[^\]]+\]:/;
const GO_FILE_LINE = /^\s+([^\s:]+\.go):(\d+)(?:\s+\+0x[0-9a-f]+)?/;
const GO_BUILD_ERR = /^(\.?\.?\/?[^\s:]+\.go):(\d+):(\d+):\s+(.+)$/;

const RUST_PANIC = /^thread '([^']+)' panicked at\s+(.*)$/;
const RUST_COMPILER_ERR = /^error(?:\[(E\d+)\])?:\s+(.+)$/;
const RUST_ARROW = /^\s*-->\s+([^:]+):(\d+):(\d+)\s*$/;

const TSC_PAREN_ERR = /^([^\s(]+\.[tj]sx?)\((\d+),(\d+)\):\s+error\s+(TS\d+):\s+(.+)$/;
const TSC_COLON_ERR = /^([^\s:]+\.[tj]sx?):(\d+):(\d+)\s+-\s+error\s+(TS\d+):\s+(.+)$/;

const PYTEST_FAILED = /^FAILED\s+([^\s:]+)(?:::([^\s]+))?\s*(?:-\s*(.+))?$/;

const DOCKER_BUILD_ERR = /^(?:ERROR:\s*failed to solve:|#\d+\s+ERROR:|ERROR\s+\[[^\]]+\]|failed to solve:)\s*(.*)$/i;
const GHA_ERROR_CMD = /^##\[error\](.+)$/;
const GHA_EXIT_CODE = /^Process completed with exit code (\d+)\.?$/i;
const NPM_ERR_LINE = /^npm\s+(?:ERR!|error)\s+(?:code\s+)?(.+)$/;
const CRITICAL_SINGLE_LINE =
  /\b(OOMKilled|Out of memory|Killed process \d+|FATAL:|CRITICAL:|EADDRINUSE|ECONNREFUSED|ENOSPC|No space left on device|exec format error|Cannot find module|ERR_MODULE_NOT_FOUND|ModuleNotFoundError|Permission denied|EACCES|EPERM|Segmentation fault|SIGSEGV|Resource not accessible by integration|pull access denied|toomanyrequests)\b/i;

function getContextWindow(lines: string[], start: number, end: number, radius: number) {
  const beforeStart = Math.max(0, start - radius);
  const afterEnd = Math.min(lines.length - 1, end + radius);
  const contextBefore = lines.slice(beforeStart, start).map((l) => redactSecrets(l));
  const contextAfter = lines.slice(end + 1, afterEnd + 1).map((l) => redactSecrets(l));
  return { contextBefore, contextAfter };
}

function classifySeverity(errorType: string, message: string): FailureSeverity {
  const combined = `${errorType} ${message}`.toLowerCase();
  if (
    combined.includes("oom") ||
    combined.includes("fatal") ||
    combined.includes("panic") ||
    combined.includes("sigsegv") ||
    combined.includes("segmentation fault") ||
    combined.includes("out of memory") ||
    combined.includes("no space left")
  ) {
    return "critical";
  }
  if (combined.includes("warning") && !combined.includes("error")) {
    return "warning";
  }
  return "error";
}

function parseNodeFrame(line: string): StackFrame | null {
  const m1 = line.match(NODE_FRAME_WITH_FN);
  if (m1) {
    return {
      functionName: m1[1].trim(),
      file: m1[2].trim(),
      line: Number.parseInt(m1[3], 10),
      column: Number.parseInt(m1[4], 10),
      raw: line.trim(),
    };
  }
  const m2 = line.match(NODE_FRAME_BARE);
  if (m2) {
    return {
      file: m2[1].trim(),
      line: Number.parseInt(m2[2], 10),
      column: Number.parseInt(m2[3], 10),
      raw: line.trim(),
    };
  }
  if (NODE_FRAME_GENERIC.test(line)) {
    return { raw: line.trim() };
  }
  return null;
}

function makeTraceSignature(language: TraceLanguage, errorType: string, message: string, frames: StackFrame[]): string {
  // Normalize volatile numbers like timestamps, PIDs, memory addresses, container IDs
  const normMsg = message
    .replace(/\b0x[0-9a-f]+\b/gi, "0xADDR")
    .replace(/\b[0-9a-f]{12,64}\b/gi, "HEXID")
    .replace(/\b\d{4,}\b/g, "NUM")
    .trim()
    .slice(0, 160);
  const topFrame = frames[0]
    ? `${frames[0].file ?? ""}:${frames[0].line ?? ""}:${frames[0].functionName ?? ""}`
    : "";
  return shortHash(`${language}|${errorType}|${normMsg}|${topFrame}`);
}

export function parseLogsForTraces(rawLog: string, options: ParseOptions = {}): ParseResult {
  const contextLines = options.contextLines ?? 3;
  const maxTraces = options.maxTraces ?? 30;
  const rawLines = splitAndCleanLines(rawLog);
  const lines = rawLines.map(normalizeLogLine);

  const extracted: ExtractedTrace[] = [];
  let i = 0;

  while (i < lines.length) {
    const line = lines[i];
    const trimmed = line.trim();

    if (!trimmed) {
      i++;
      continue;
    }

    // 1. Python Traceback
    if (PY_TRACEBACK_START.test(trimmed)) {
      const start = i;
      const frames: StackFrame[] = [];
      let errorType = "PythonException";
      let message = "";
      let j = i + 1;

      while (j < lines.length) {
        const cur = lines[j];
        const curTrim = cur.trim();
        if (!curTrim) {
          // Chained tracebacks can have a blank line before "During handling..."
          if (j + 1 < lines.length && PY_CHAIN.test(lines[j + 1].trim())) {
            j++;
            continue;
          }
          break;
        }
        const fm = cur.match(PY_FRAME);
        if (fm) {
          frames.push({
            file: fm[1],
            line: Number.parseInt(fm[2], 10),
            functionName: fm[3]?.trim(),
            raw: curTrim,
          });
          j++;
          continue;
        }
        if (PY_CHAIN.test(curTrim) || PY_TRACEBACK_START.test(curTrim)) {
          j++;
          continue;
        }
        if (/^\s+/.test(cur)) {
          // Source snippet or caret line inside traceback
          j++;
          continue;
        }
        const exc = curTrim.match(PY_EXCEPTION_LINE);
        if (exc) {
          errorType = exc[1];
          message = (exc[2] ?? "").trim();
          j++;
          // Check if followed by chained exception
          if (j + 1 < lines.length && (PY_CHAIN.test(lines[j].trim()) || PY_CHAIN.test(lines[j + 1].trim()))) {
            continue;
          }
          break;
        }
        break;
      }

      const end = Math.max(start, j - 1);
      const rawTrace = redactSecrets(lines.slice(start, end + 1).join("\n"));
      const ctx = getContextWindow(lines, start, end, contextLines);
      extracted.push({
        id: makeTraceSignature("python", errorType, message, frames),
        language: "python",
        severity: classifySeverity(errorType, message),
        errorType,
        message: redactSecrets(message || errorType),
        rawTrace,
        frames: frames.reverse(), // Python prints outermost first; put crash site first
        lineStart: start + 1,
        lineEnd: end + 1,
        occurrences: 1,
        ...ctx,
      });
      i = end + 1;
      continue;
    }

    // 2. Go panic / fatal error
    const goPanicMatch = trimmed.match(GO_PANIC);
    if (goPanicMatch) {
      const start = i;
      const message = (goPanicMatch[1] ?? goPanicMatch[2] ?? "").trim();
      const frames: StackFrame[] = [];
      let j = i + 1;
      while (j < lines.length && j - start < 80) {
        const cur = lines[j];
        const curTrim = cur.trim();
        if (!curTrim) {
          if (j + 1 < lines.length && GO_GOROUTINE.test(lines[j + 1].trim())) {
            j++;
            continue;
          }
          break;
        }
        const gf = cur.match(GO_FILE_LINE);
        if (gf) {
          const prevLine = j > start ? lines[j - 1].trim() : undefined;
          frames.push({
            file: gf[1],
            line: Number.parseInt(gf[2], 10),
            functionName: prevLine && !GO_GOROUTINE.test(prevLine) ? prevLine : undefined,
            raw: curTrim,
          });
        }
        j++;
      }
      const end = Math.max(start, j - 1);
      const ctx = getContextWindow(lines, start, end, contextLines);
      extracted.push({
        id: makeTraceSignature("go", "GoPanic", message, frames),
        language: "go",
        severity: "critical",
        errorType: "GoPanic",
        message: redactSecrets(message),
        rawTrace: redactSecrets(lines.slice(start, end + 1).join("\n")),
        frames,
        lineStart: start + 1,
        lineEnd: end + 1,
        occurrences: 1,
        ...ctx,
      });
      i = end + 1;
      continue;
    }

    // 3. Rust panic or compiler error
    const rustPanicMatch = trimmed.match(RUST_PANIC);
    const rustErrMatch = !rustPanicMatch ? trimmed.match(RUST_COMPILER_ERR) : null;
    if (rustPanicMatch || rustErrMatch) {
      const start = i;
      const errorType = rustPanicMatch ? "RustPanic" : `RustCompilerError${rustErrMatch?.[1] ? `[${rustErrMatch[1]}]` : ""}`;
      const message = rustPanicMatch ? rustPanicMatch[2] : (rustErrMatch?.[2] ?? "");
      const frames: StackFrame[] = [];
      let j = i + 1;

      // Capture compiler diagnostic block or backtrace
      while (j < lines.length && j - start < 40) {
        const cur = lines[j];
        const curTrim = cur.trim();
        const arrow = cur.match(RUST_ARROW);
        if (arrow) {
          frames.push({
            file: arrow[1],
            line: Number.parseInt(arrow[2], 10),
            column: Number.parseInt(arrow[3], 10),
            raw: curTrim,
          });
          j++;
          continue;
        }
        if (/^\s*\d*\s*\|/.test(cur) || /^note:|^help:|^stack backtrace:|^\s+\d+:|^\s+at\s+/.test(curTrim)) {
          j++;
          continue;
        }
        break;
      }

      const end = Math.max(start, j - 1);
      const ctx = getContextWindow(lines, start, end, contextLines);
      extracted.push({
        id: makeTraceSignature("rust", errorType, message, frames),
        language: "rust",
        severity: rustPanicMatch ? "critical" : "error",
        errorType,
        message: redactSecrets(message),
        rawTrace: redactSecrets(lines.slice(start, end + 1).join("\n")),
        frames,
        lineStart: start + 1,
        lineEnd: end + 1,
        occurrences: 1,
        ...ctx,
      });
      i = end + 1;
      continue;
    }

    // 4. Java / JVM Exception (check lookahead for Java stack frames `\tat pkg.Class(File.java:12)`)
    const javaMatch = trimmed.match(JAVA_HEADER);
    if (javaMatch && i + 1 < lines.length && JAVA_FRAME.test(lines[i + 1])) {
      const start = i;
      const errorType = javaMatch[1];
      const message = (javaMatch[2] ?? "").trim();
      const frames: StackFrame[] = [];
      let j = i + 1;
      while (j < lines.length && j - start < 100) {
        const cur = lines[j];
        const jf = cur.match(JAVA_FRAME);
        if (jf) {
          frames.push({
            functionName: jf[1],
            file: jf[2],
            line: Number.parseInt(jf[3], 10),
            raw: cur.trim(),
          });
          j++;
          continue;
        }
        if (JAVA_MORE.test(cur) || /^Caused by:/.test(cur.trim())) {
          j++;
          continue;
        }
        break;
      }
      const end = Math.max(start, j - 1);
      const ctx = getContextWindow(lines, start, end, contextLines);
      extracted.push({
        id: makeTraceSignature("java", errorType, message, frames),
        language: "java",
        severity: classifySeverity(errorType, message),
        errorType,
        message: redactSecrets(message || errorType),
        rawTrace: redactSecrets(lines.slice(start, end + 1).join("\n")),
        frames,
        lineStart: start + 1,
        lineEnd: end + 1,
        occurrences: 1,
        ...ctx,
      });
      i = end + 1;
      continue;
    }

    // 5. Node.js / JS / TS Stack Trace
    const nodeMatch = trimmed.match(NODE_ERROR_HEADER);
    if (nodeMatch) {
      const start = i;
      const errorType = nodeMatch[2] ? `${nodeMatch[1]}[${nodeMatch[2]}]` : nodeMatch[1];
      const message = nodeMatch[3].trim();
      const frames: StackFrame[] = [];
      let j = i + 1;
      let sawFrames = false;

      while (j < lines.length && j - start < 80) {
        const cur = lines[j];
        const curTrim = cur.trim();
        const frame = parseNodeFrame(cur);
        if (frame) {
          sawFrames = true;
          frames.push(frame);
          j++;
          continue;
        }
        // Node often prints metadata properties (`code: 'ENOENT'`, `errno: -2`, `  [cause]: ...`)
        if (
          sawFrames &&
          (/^\s+(?:code|errno|syscall|path|address|port|requireStack|\[cause\]):/.test(cur) ||
            /^\s*['"]- /.test(cur) ||
            /^\s*[\]{}],?$/.test(curTrim))
        ) {
          j++;
          continue;
        }
        // Multi-line error message before frames start (e.g. Prisma, Zod, Express)
        if (!sawFrames && curTrim && j - start <= 4 && !NODE_ERROR_HEADER.test(curTrim)) {
          // Only peek ahead to see if frames appear within 4 lines
          const upcomingHasFrame = lines
            .slice(j + 1, Math.min(lines.length, j + 5))
            .some((l) => parseNodeFrame(l) !== null);
          if (upcomingHasFrame) {
            j++;
            continue;
          }
        }
        break;
      }

      if (sawFrames || message.length > 0) {
        const end = Math.max(start, j - 1);
        const ctx = getContextWindow(lines, start, end, contextLines);
        extracted.push({
          id: makeTraceSignature("nodejs", errorType, message, frames),
          language: "nodejs",
          severity: classifySeverity(errorType, message),
          errorType,
          message: redactSecrets(message || errorType),
          rawTrace: redactSecrets(lines.slice(start, end + 1).join("\n")),
          frames,
          lineStart: start + 1,
          lineEnd: end + 1,
          occurrences: 1,
          ...ctx,
        });
        i = end + 1;
        continue;
      }
    }

    // 6. TypeScript compiler errors
    const tscMatch = trimmed.match(TSC_PAREN_ERR) ?? trimmed.match(TSC_COLON_ERR);
    if (tscMatch) {
      const file = tscMatch[1];
      const lineNum = Number.parseInt(tscMatch[2], 10);
      const colNum = Number.parseInt(tscMatch[3], 10);
      const code = tscMatch[4];
      const message = tscMatch[5];
      const frames: StackFrame[] = [{ file, line: lineNum, column: colNum, raw: trimmed }];
      const ctx = getContextWindow(lines, i, i, contextLines);
      extracted.push({
        id: makeTraceSignature("nodejs", code, message, frames),
        language: "nodejs",
        severity: "error",
        errorType: code,
        message: redactSecrets(message),
        rawTrace: redactSecrets(trimmed),
        frames,
        lineStart: i + 1,
        lineEnd: i + 1,
        occurrences: 1,
        ...ctx,
      });
      i++;
      continue;
    }

    // 7. Go compiler errors
    const goBuildMatch = trimmed.match(GO_BUILD_ERR);
    if (goBuildMatch) {
      const frames: StackFrame[] = [
        {
          file: goBuildMatch[1],
          line: Number.parseInt(goBuildMatch[2], 10),
          column: Number.parseInt(goBuildMatch[3], 10),
          raw: trimmed,
        },
      ];
      const ctx = getContextWindow(lines, i, i, contextLines);
      extracted.push({
        id: makeTraceSignature("go", "GoBuildError", goBuildMatch[4], frames),
        language: "go",
        severity: "error",
        errorType: "GoBuildError",
        message: redactSecrets(goBuildMatch[4]),
        rawTrace: redactSecrets(trimmed),
        frames,
        lineStart: i + 1,
        lineEnd: i + 1,
        occurrences: 1,
        ...ctx,
      });
      i++;
      continue;
    }

    // 8. Pytest failure summary line
    const pytestMatch = trimmed.match(PYTEST_FAILED);
    if (pytestMatch) {
      const frames: StackFrame[] = [
        {
          file: pytestMatch[1],
          functionName: pytestMatch[2],
          raw: trimmed,
        },
      ];
      const msg = pytestMatch[3] ?? `${pytestMatch[1]}${pytestMatch[2] ? `::${pytestMatch[2]}` : ""}`;
      const ctx = getContextWindow(lines, i, i, contextLines);
      extracted.push({
        id: makeTraceSignature("python", "PytestFailure", msg, frames),
        language: "python",
        severity: "error",
        errorType: "PytestFailure",
        message: redactSecrets(msg),
        rawTrace: redactSecrets(trimmed),
        frames,
        lineStart: i + 1,
        lineEnd: i + 1,
        occurrences: 1,
        ...ctx,
      });
      i++;
      continue;
    }

    // 9. Docker / BuildKit failures
    const dockerErrMatch = trimmed.match(DOCKER_BUILD_ERR);
    if (dockerErrMatch) {
      const start = i;
      let j = i + 1;
      // Grab contiguous Docker BuildKit context lines (e.g. `------`, `> [stage]:`, `Dockerfile:12`)
      while (j < lines.length && j - start < 15) {
        const curTrim = lines[j].trim();
        if (
          curTrim.startsWith("------") ||
          curTrim.startsWith(">") ||
          curTrim.startsWith("#") ||
          /^\d+\s*\|/.test(curTrim) ||
          /^Dockerfile:\d+/.test(curTrim) ||
          /^(?:ERROR:|failed to)/.test(curTrim)
        ) {
          j++;
          continue;
        }
        break;
      }
      const end = Math.max(start, j - 1);
      const rawTrace = redactSecrets(lines.slice(start, end + 1).join("\n"));
      const msg = (dockerErrMatch[1] || trimmed).trim();
      const ctx = getContextWindow(lines, start, end, contextLines);
      extracted.push({
        id: makeTraceSignature("docker", "DockerBuildError", msg, []),
        language: "docker",
        severity: "error",
        errorType: "DockerBuildError",
        message: redactSecrets(msg),
        rawTrace,
        frames: [],
        lineStart: start + 1,
        lineEnd: end + 1,
        occurrences: 1,
        ...ctx,
      });
      i = end + 1;
      continue;
    }

    // 10. GitHub Actions explicit error markers
    const ghaErrMatch = trimmed.match(GHA_ERROR_CMD);
    const ghaExitMatch = !ghaErrMatch ? trimmed.match(GHA_EXIT_CODE) : null;
    if (ghaErrMatch || ghaExitMatch) {
      const errorType = ghaErrMatch ? "GitHubActionsError" : "StepExitError";
      const message = ghaErrMatch ? ghaErrMatch[1].trim() : trimmed;
      const ctx = getContextWindow(lines, i, i, contextLines);
      extracted.push({
        id: makeTraceSignature("github_actions", errorType, message, []),
        language: "github_actions",
        severity: "error",
        errorType,
        message: redactSecrets(message),
        rawTrace: redactSecrets(trimmed),
        frames: [],
        lineStart: i + 1,
        lineEnd: i + 1,
        occurrences: 1,
        ...ctx,
      });
      i++;
      continue;
    }

    // 11. npm error blocks
    const npmErrMatch = trimmed.match(NPM_ERR_LINE);
    if (npmErrMatch) {
      const start = i;
      let j = i + 1;
      while (j < lines.length && j - start < 20 && NPM_ERR_LINE.test(lines[j].trim())) {
        j++;
      }
      const end = Math.max(start, j - 1);
      const block = lines.slice(start, end + 1);
      const message = block.map((l) => l.replace(NPM_ERR_LINE, "$1")).slice(0, 3).join(" | ");
      const ctx = getContextWindow(lines, start, end, contextLines);
      extracted.push({
        id: makeTraceSignature("nodejs", "NpmError", message, []),
        language: "nodejs",
        severity: "error",
        errorType: "NpmError",
        message: redactSecrets(message),
        rawTrace: redactSecrets(block.join("\n")),
        frames: [],
        lineStart: start + 1,
        lineEnd: end + 1,
        occurrences: 1,
        ...ctx,
      });
      i = end + 1;
      continue;
    }

    // 12. High-signal single-line DevOps/OS/runtime errors
    if (CRITICAL_SINGLE_LINE.test(trimmed)) {
      const ctx = getContextWindow(lines, i, i, contextLines);
      const sev = classifySeverity("SystemError", trimmed);
      extracted.push({
        id: makeTraceSignature("generic", "SystemError", trimmed, []),
        language: "generic",
        severity: sev,
        errorType: "SystemError",
        message: redactSecrets(trimmed.slice(0, 300)),
        rawTrace: redactSecrets(trimmed),
        frames: [],
        lineStart: i + 1,
        lineEnd: i + 1,
        occurrences: 1,
        ...ctx,
      });
    }

    i++;
  }

  // Deduplicate traces by signature ID while preserving first appearance order
  const dedupedMap = new Map<string, ExtractedTrace>();
  for (const trace of extracted) {
    const existing = dedupedMap.get(trace.id);
    if (existing) {
      existing.occurrences += 1;
      existing.lineEnd = Math.max(existing.lineEnd, trace.lineEnd);
    } else {
      dedupedMap.set(trace.id, { ...trace });
    }
  }

  const deduped = Array.from(dedupedMap.values());
  const truncated = deduped.length > maxTraces;

  return {
    traces: deduped.slice(0, maxTraces),
    totalTracesRaw: extracted.length,
    totalLinesScanned: lines.length,
    truncated,
  };
}
