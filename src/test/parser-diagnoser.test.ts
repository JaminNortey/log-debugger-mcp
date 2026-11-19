import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";
import { describe, it } from "node:test";
import { analyzeLogs, formatAnalysisReportMarkdown } from "../analyzer/diagnoser.js";
import { parseLogsForTraces } from "../analyzer/parser.js";
import { redactSecrets } from "../utils/text.js";

describe("parseLogsForTraces", () => {
  it("extracts and deduplicates Node.js stack traces while stripping ANSI and timestamps", () => {
    const log = [
      "\u001b[31m2026-11-19T08:10:01.455Z api | Error: connect ECONNREFUSED 127.0.0.1:5432\u001b[0m",
      "2026-11-19T08:10:01.455Z api |     at connectPool (/app/src/db/pool.ts:28:11)",
      "2026-11-19T08:10:01.455Z api |     at startServer (/app/src/server.ts:44:5)",
      "2026-11-19T08:10:02.000Z api | Retrying...",
      "2026-11-19T08:10:04.470Z api | Error: connect ECONNREFUSED 127.0.0.1:5432",
      "2026-11-19T08:10:04.470Z api |     at connectPool (/app/src/db/pool.ts:28:11)",
      "2026-11-19T08:10:04.470Z api |     at startServer (/app/src/server.ts:44:5)",
    ].join("\n");

    const result = parseLogsForTraces(log);
    assert.equal(result.totalTracesRaw, 2);
    assert.equal(result.traces.length, 1);
    assert.equal(result.traces[0].occurrences, 2);
    assert.equal(result.traces[0].language, "nodejs");
    assert.equal(result.traces[0].frames.length, 2);
    assert.equal(result.traces[0].frames[0].file, "/app/src/db/pool.ts");
    assert.equal(result.traces[0].frames[0].line, 28);
  });

  it("extracts Python tracebacks with crash site frame first", () => {
    const log = [
      "Traceback (most recent call last):",
      '  File "/app/main.py", line 10, in run',
      "    process()",
      '  File "/app/worker.py", line 42, in process',
      "    import missing_pkg",
      "ModuleNotFoundError: No module named 'missing_pkg'",
    ].join("\n");

    const result = parseLogsForTraces(log);
    assert.equal(result.traces.length, 1);
    assert.equal(result.traces[0].language, "python");
    assert.equal(result.traces[0].errorType, "ModuleNotFoundError");
    assert.equal(result.traces[0].frames[0].file, "/app/worker.py");
    assert.equal(result.traces[0].frames[0].line, 42);
  });

  it("extracts Go panics, Java exceptions, Rust compiler errors, and TypeScript errors", () => {
    const log = [
      "panic: runtime error: invalid memory address or nil pointer dereference",
      "goroutine 1 [running]:",
      "main.handleRequest(0x0)",
      "\t/workspace/cmd/server/main.go:77 +0x24",
      "",
      "Exception in thread \"main\" java.lang.NullPointerException: Cannot invoke method",
      "\tat com.example.App.run(App.java:31)",
      "",
      "error[E0308]: mismatched types",
      " --> src/lib.rs:14:9",
      "  |",
      "14 |     return \"wrong\";",
      "",
      "src/index.ts(19,4): error TS2322: Type 'number' is not assignable to type 'string'.",
    ].join("\n");

    const result = parseLogsForTraces(log);
    const langs = result.traces.map((t) => t.language);
    assert.ok(langs.includes("go"));
    assert.ok(langs.includes("java"));
    assert.ok(langs.includes("rust"));
    assert.ok(result.traces.some((t) => t.errorType === "TS2322"));
  });

  it("redacts secrets in parsed logs", () => {
    const input = "Connecting with token=ghp_1234567890abcdefghijklmnop and postgres://user:topsecret@db:5432/app";
    const redacted = redactSecrets(input);
    assert.ok(!redacted.includes("topsecret"));
    assert.ok(!redacted.includes("1234567890abcdefghijklmnop"));
    assert.ok(redacted.includes("[REDACTED]"));
  });
});

describe("analyzeLogs & diagnoser", () => {
  it("diagnoses Docker OOMKilled + MemoryError and proposes concrete fixes", async () => {
    const log = "MemoryError: Unable to allocate 50.0 MiB\nKilled process 421 (python3)";
    const report = await analyzeLogs(log, {
      sourceType: "docker",
      sourceLabel: "worker-1",
      exitCode: 137,
      oomKilled: true,
    });

    assert.equal(report.summary.highestSeverity, "critical");
    assert.ok(report.diagnoses.some((d) => d.ruleId === "docker-oom-killed"));
    const md = formatAnalysisReportMarkdown(report);
    assert.ok(md.includes("OOMKilled"));
    assert.ok(md.includes("Proposed Fixes"));
  });

  it("maps container stack frame paths to local workspace files and extracts source snippets", async () => {
    const tmpDir = await fs.mkdtemp(path.join(os.tmpdir(), "log-debugger-test-"));
    try {
      const srcDir = path.join(tmpDir, "src");
      await fs.mkdir(srcDir, { recursive: true });
      const targetFile = path.join(srcDir, "handler.ts");
      await fs.writeFile(
        targetFile,
        [
          "export function getUserEmail(user: any) {",
          "  const profile = user.profile;",
          "  return profile.email.toLowerCase();",
          "}",
        ].join("\n"),
        "utf8",
      );

      const log = [
        "TypeError: Cannot read properties of undefined (reading 'email')",
        "    at getUserEmail (/app/src/handler.ts:3:18)",
      ].join("\n");

      const report = await analyzeLogs(
        log,
        { sourceType: "docker", sourceLabel: "web-api" },
        { workspacePath: tmpDir },
      );

      assert.ok(report.diagnoses.some((d) => d.ruleId === "runtime-null-or-type-error"));
      assert.equal(report.codeContexts.length, 1);
      assert.equal(report.codeContexts[0].targetLine, 3);
      assert.ok(report.codeContexts[0].snippet.includes("return profile.email.toLowerCase();"));
    } finally {
      await fs.rm(tmpDir, { recursive: true, force: true });
    }
  });
});
