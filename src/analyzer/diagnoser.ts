import type {
  AnalysisReport,
  Diagnosis,
  DiagnosisCategory,
  ExtractedTrace,
  FailureSeverity,
  ProposedFix,
  SourceMetadata,
  StackFrame,
} from "../types.js";
import { extractCodeContexts } from "../utils/text.js";
import { parseLogsForTraces, type ParseOptions } from "./parser.js";

export interface DiagnosticRule {
  id: string;
  name: string;
  category: DiagnosisCategory;
  severity: FailureSeverity;
  confidence: "high" | "medium" | "low";
  match: (ctx: RuleMatchContext) => string[] | null;
  buildDiagnosis: (evidence: string[], ctx: RuleMatchContext) => Omit<Diagnosis, "ruleId" | "category" | "severity" | "confidence" | "relatedTraceIds">;
}

interface RuleMatchContext {
  rawLog: string;
  traces: ExtractedTrace[];
  source: SourceMetadata;
}

function findMatchingLines(rawLog: string, regex: RegExp, max = 3): string[] {
  const hits: string[] = [];
  for (const line of rawLog.split(/\r?\n/)) {
    if (regex.test(line)) {
      hits.push(line.trim().slice(0, 240));
      if (hits.length >= max) break;
    }
  }
  return hits;
}

export const DIAGNOSTIC_RULES: DiagnosticRule[] = [
  {
    id: "docker-oom-killed",
    name: "Container Out-of-Memory (OOMKilled / Exit 137)",
    category: "container-oom",
    severity: "critical",
    confidence: "high",
    match: ({ rawLog, source }) => {
      const evidence: string[] = [];
      if (source.oomKilled) evidence.push("Container metadata reports OOMKilled=true");
      if (source.exitCode === 137) evidence.push("Container exited with code 137 (SIGKILL — typically OOM killer)");
      const hits = findMatchingLines(
        rawLog,
        /\b(OOMKilled|JavaScript heap out of memory|FATAL ERROR:.*heap limit|MemoryError|Killed process \d+|exit code 137|Cannot allocate memory)\b/i,
      );
      evidence.push(...hits);
      return evidence.length > 0 ? evidence : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Process or container exceeded its available memory limit and was terminated by the Linux OOM killer or runtime heap limit.",
      evidence,
      proposedFixes: [
        {
          title: "Increase container memory limit",
          description:
            "Raise memory limits in docker-compose.yml / Kubernetes / docker run to give the workload enough headroom.",
          confidence: "high",
          codeOrConfigSuggestion:
            "# docker-compose.yml\nservices:\n  app:\n    deploy:\n      resources:\n        limits:\n          memory: 2G",
          verificationSteps: ["Re-run container and monitor usage with `docker stats`."],
        },
        {
          title: "Configure runtime heap limits (Node.js / JVM)",
          description:
            "Set heap size below container memory limit (~75%) so GC runs before the kernel OOM-kills the container.",
          confidence: "high",
          codeOrConfigSuggestion:
            "# For Node.js:\nENV NODE_OPTIONS=\"--max-old-space-size=1536\"\n# For Java:\nENV JAVA_OPTS=\"-XX:MaxRAMPercentage=75.0\"",
        },
        {
          title: "Profile memory usage for leaks or unbounded buffering",
          description:
            "Check for large in-memory arrays, unclosed streams, or loading full files/datasets into memory instead of streaming.",
          confidence: "medium",
          commands: ["node --inspect dist/index.js"],
        },
      ],
    }),
  },
  {
    id: "container-entrypoint-crlf-or-missing",
    name: "Entrypoint Missing / CRLF Line Endings / Exec Format Error",
    category: "container-entrypoint",
    severity: "critical",
    confidence: "high",
    match: ({ rawLog, source }) => {
      const evidence: string[] = [];
      if (source.exitCode === 127) evidence.push("Process exited with code 127 (command not found)");
      if (source.exitCode === 126) evidence.push("Process exited with code 126 (command invoked cannot execute / permission denied)");
      const hits = findMatchingLines(
        rawLog,
        /(exec format error|standard_init_linux\.go.*no such file or directory|\/bin\/sh\^M|env:.*\\r|entrypoint\.sh.*not found|cannot execute binary file|\/bin\/bash: no such file)/i,
      );
      evidence.push(...hits);
      return evidence.length > 0 ? evidence : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Container entrypoint or shell script could not be executed — commonly caused by Windows CRLF (`\\r\\n`) line endings in shell scripts, missing `+x` permission, missing `/bin/bash` on Alpine images, or CPU architecture mismatch (`arm64` vs `amd64`).",
      evidence,
      proposedFixes: [
        {
          title: "Strip CRLF line endings and ensure executable bit in Dockerfile",
          description:
            "Convert script line endings to LF (`\\n`) and mark the script executable during image build (also add `.gitattributes` to enforce LF for `*.sh`).",
          confidence: "high",
          codeOrConfigSuggestion:
            "# Dockerfile\nCOPY entrypoint.sh /usr/local/bin/entrypoint.sh\nRUN sed -i 's/\\r$//' /usr/local/bin/entrypoint.sh && chmod +x /usr/local/bin/entrypoint.sh",
        },
        {
          title: "Verify target platform architecture (if exec format error)",
          description:
            "Ensure the container image matches your host or deployment CPU architecture (`linux/amd64` vs `linux/arm64`).",
          confidence: "high",
          commands: ["docker buildx build --platform linux/amd64 -t myapp:latest ."],
        },
        {
          title: "Use POSIX `/bin/sh` on Alpine base images",
          description:
            "Alpine Linux does not include `/bin/bash` by default. Change shebang to `#!/bin/sh` or install bash (`apk add --no-cache bash`).",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "network-port-in-use",
    name: "Port Already in Use (EADDRINUSE)",
    category: "networking",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /\b(EADDRINUSE|address already in use|port is already allocated|Bind for .* failed: port is already allocated)\b/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The application or container tried to bind to a TCP/UDP port that is already occupied by another process or container.",
      evidence,
      proposedFixes: [
        {
          title: "Identify and stop the conflicting process or container",
          description: "Check which local process or Docker container owns the port and stop it or remap the host port.",
          confidence: "high",
          commands: [
            "docker ps --format \"table {{.ID}}\\t{{.Names}}\\t{{.Ports}}\"",
            "# Windows PowerShell: Get-NetTCPConnection -LocalPort <PORT> | Select-Object OwningProcess",
            "# Linux/macOS: lsof -i :<PORT>",
          ],
        },
        {
          title: "Remap the host port in Docker / environment config",
          description: "Bind a different host port while keeping the internal container port unchanged.",
          confidence: "high",
          codeOrConfigSuggestion: "ports:\n  - \"8081:8080\" # host:container",
        },
      ],
    }),
  },
  {
    id: "network-connection-refused",
    name: "Connection Refused / Host Unreachable (ECONNREFUSED / ENOTFOUND)",
    category: "networking",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /\b(ECONNREFUSED|ConnectionRefusedError|connection refused|getaddrinfo ENOTFOUND|getaddrinfo EAI_AGAIN|Name or service not known|dial tcp .*: connect: connection refused)\b/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The service failed to connect to a downstream dependency (database, Redis, API). Inside Docker containers, connecting to `localhost` or `127.0.0.1` targets the container itself rather than sibling services or the host machine.",
      evidence,
      proposedFixes: [
        {
          title: "Use Docker Compose service name instead of localhost",
          description:
            "Replace `localhost` / `127.0.0.1` in connection strings with the Docker Compose service name (e.g., `postgres`, `redis`) or `host.docker.internal` to reach the host.",
          confidence: "high",
          codeOrConfigSuggestion:
            "# Instead of: DATABASE_URL=postgres://user:pass@localhost:5432/db\nDATABASE_URL=postgres://user:pass@postgres:5432/db",
        },
        {
          title: "Add healthcheck and `depends_on: condition: service_healthy`",
          description:
            "Prevent startup race conditions where the app boots before the database finishes initializing.",
          confidence: "high",
          codeOrConfigSuggestion:
            "depends_on:\n  postgres:\n    condition: service_healthy",
        },
        {
          title: "Verify target server binds to `0.0.0.0`",
          description:
            "Services listening only on `127.0.0.1` inside another container refuse external connections. Configure them to listen on `0.0.0.0`.",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "node-missing-module",
    name: "Node.js Missing Module or ESM Resolution Error",
    category: "dependency",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /\b(Cannot find module|ERR_MODULE_NOT_FOUND|Cannot find package|Module not found: Error: Can't resolve)\b/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Node.js or the bundler could not resolve an imported package or relative file path. This commonly happens when dependencies are missing in production builds (`devDependencies` pruned), ESM `.js` extensions are omitted under `NodeNext`, or an anonymous Docker volume masks `node_modules`.",
      evidence,
      proposedFixes: [
        {
          title: "Install missing dependencies & verify package.json placement",
          description:
            "Ensure runtime imports are listed in `dependencies` (not `devDependencies`) and lockfiles are up to date.",
          confidence: "high",
          commands: ["npm ci", "npm run build"],
        },
        {
          title: "Check relative import extensions for ESM (`\"type\": \"module\"`)",
          description:
            "Under Node ESM / TypeScript `NodeNext`, relative imports must include the `.js` extension (e.g., `import { foo } from './foo.js'`).",
          confidence: "high",
        },
        {
          title: "Check Docker bind mount shadowing `node_modules`",
          description:
            "If mounting `.:/app` in Docker Compose, add an anonymous volume `- /app/node_modules` so host files don't overwrite container-installed binaries.",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "npm-lockfile-or-eresolve",
    name: "npm/pnpm/yarn Lockfile Drift or Peer Dependency Conflict",
    category: "dependency",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(ERESOLVE|npm ci.*can only install packages when your package\.json and package-lock\.json|Missing: .* from lock file|ERR_PNPM_OUTDATED_LOCKFILE|Your lockfile needs to be updated|frozen-lockfile)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Package installation failed because `package.json` and the lockfile are out of sync, or peer dependency version ranges conflict.",
      evidence,
      proposedFixes: [
        {
          title: "Regenerate and commit the lockfile locally",
          description: "Run your package manager install locally and commit the updated lockfile so CI `npm ci` / `--frozen-lockfile` succeeds.",
          confidence: "high",
          commands: ["npm install", "git add package-lock.json && git commit -m \"chore: sync package-lock.json\""],
        },
        {
          title: "Resolve conflicting peer dependencies",
          description:
            "Align conflicting package versions in `package.json` or add an `overrides` / `resolutions` entry rather than permanently ignoring peer conflicts.",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "python-missing-module",
    name: "Python ModuleNotFoundError / ImportError",
    category: "dependency",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(rawLog, /\b(ModuleNotFoundError|ImportError):\s+No module named/i);
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Python could not import a required third-party or local module — typically because it is missing from `requirements.txt` / `pyproject.toml`, the virtual environment is not activated, or `PYTHONPATH` does not include the source root.",
      evidence,
      proposedFixes: [
        {
          title: "Add the missing package to requirements.txt / pyproject.toml",
          description: "Install the dependency in the same Python environment / Docker build stage that runs the app.",
          confidence: "high",
          commands: ["pip install -r requirements.txt"],
        },
        {
          title: "Set PYTHONPATH or install local package in editable mode",
          description: "For local `src/` layouts, set `ENV PYTHONPATH=/app/src` or run `pip install -e .`.",
          confidence: "high",
          codeOrConfigSuggestion: "# Dockerfile\nENV PYTHONPATH=/app",
        },
      ],
    }),
  },
  {
    id: "typescript-compile-error",
    name: "TypeScript Compilation Error",
    category: "build-error",
    severity: "error",
    confidence: "high",
    match: ({ rawLog, traces }) => {
      const tsTraces = traces.filter((t) => /^TS\d+$/.test(t.errorType));
      if (tsTraces.length > 0) {
        return tsTraces.slice(0, 3).map((t) => `${t.errorType}: ${t.message}`);
      }
      const hits = findMatchingLines(rawLog, /error TS\d{4}:/);
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "TypeScript type-checking failed during build/CI due to type mismatches, missing type definitions (`@types/*`), or strict null checks.",
      evidence,
      proposedFixes: [
        {
          title: "Fix the reported type error at the exact file and line",
          description:
            "Inspect the extracted source snippet and align types, add null guards, or install missing `@types/<pkg>` packages.",
          confidence: "high",
          commands: ["npx tsc --noEmit"],
        },
      ],
    }),
  },
  {
    id: "docker-build-copy-or-context",
    name: "Docker BuildKit COPY/ADD File Not Found or Build Stage Failure",
    category: "build-error",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(failed to compute cache key.*not found|COPY failed:.*no such file|lstat .*: no such file or directory|failed to solve:.*not found)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Docker build failed to locate a file referenced in `COPY`/`ADD` — usually because it is excluded by `.dockerignore`, the Docker build context directory is wrong, or an earlier multi-stage build step did not produce the expected output path.",
      evidence,
      proposedFixes: [
        {
          title: "Check `.dockerignore` and build context path",
          description:
            "Verify the file isn't excluded by `.dockerignore` and that `docker build` is invoked from the repository root (or matches `context:` in `docker-compose.yml`).",
          confidence: "high",
          commands: ["docker build -f Dockerfile ."],
        },
        {
          title: "Verify multi-stage `--from=builder` output paths",
          description:
            "Confirm the builder stage outputs artifacts to the exact path referenced in the final stage `COPY --from=builder` instruction.",
          confidence: "high",
        },
      ],
    }),
  },
  {
    id: "docker-registry-auth-or-ratelimit",
    name: "Docker Registry Authentication or Pull Rate Limit Error",
    category: "auth-secrets",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(pull access denied|toomanyrequests|You have reached your pull rate limit|unauthorized: authentication required|manifest unknown)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Docker failed to pull or push a container image due to missing registry credentials, an invalid image tag, or Docker Hub anonymous pull rate limits.",
      evidence,
      proposedFixes: [
        {
          title: "Authenticate with the container registry",
          description: "Log in locally or add `docker/login-action@v3` in GitHub Actions with registry credentials.",
          confidence: "high",
          commands: ["docker login"],
        },
        {
          title: "Verify image name and tag exist",
          description: "Check for typos in the `FROM` image tag or switch to a pinned digest / mirror (e.g., `ghcr.io` or `public.ecr.aws`).",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "filesystem-permissions",
    name: "File / Directory Permission Denied (EACCES / EPERM)",
    category: "permissions",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(rawLog, /\b(EACCES|EPERM|PermissionError|Permission denied)\b/i);
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The running user lacks read/write/execute permissions on a file, directory, or mounted volume. In Docker, this frequently happens when running as a non-root `USER` against host-mounted volumes owned by root or a different UID.",
      evidence,
      proposedFixes: [
        {
          title: "Fix ownership in Dockerfile with `COPY --chown` or `chown`",
          description: "Ensure application and writable directories (e.g., cache/tmp/uploads) are owned by the runtime container user.",
          confidence: "high",
          codeOrConfigSuggestion:
            "# Dockerfile\nCOPY --chown=node:node . /app\nUSER node",
        },
        {
          title: "Verify executable permissions on scripts",
          description: "Run `chmod +x` on CLI scripts or entrypoint files.",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "disk-space-exhausted",
    name: "Disk Space Exhausted (ENOSPC / No space left on device)",
    category: "resource-exhaustion",
    severity: "critical",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(rawLog, /\b(ENOSPC|No space left on device|disk full)\b/i);
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The host, container overlay filesystem, or GitHub Actions runner ran out of disk space (or inotify watchers for `ENOSPC: System limit for number of file watchers reached`).",
      evidence,
      proposedFixes: [
        {
          title: "Prune unused Docker images, containers, and build cache",
          description: "Reclaim gigabytes of stale Docker layers locally.",
          confidence: "high",
          commands: ["docker system df", "docker system prune -af --volumes"],
        },
        {
          title: "Free runner disk space in GitHub Actions",
          description:
            "Remove pre-installed unused SDKs on `ubuntu-latest` runners before heavy Docker builds or use `jlumbroso/free-disk-space`.",
          confidence: "high",
        },
      ],
    }),
  },
  {
    id: "gha-permissions-or-token",
    name: "GitHub Actions Token / Permissions Error",
    category: "ci-config",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(Resource not accessible by integration|HttpError: 403|Bad credentials|remote: Permission to .* denied|The requested URL returned error: 403)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The GitHub Actions workflow token (`GITHUB_TOKEN`) or PAT lacks the required permissions for the API or git push action.",
      evidence,
      proposedFixes: [
        {
          title: "Declare explicit `permissions:` in the workflow YAML",
          description:
            "Grant least-privilege scopes needed by the job (e.g., `contents: write`, `packages: write`, `pull-requests: write`).",
          confidence: "high",
          codeOrConfigSuggestion:
            "permissions:\n  contents: write\n  packages: write\n  pull-requests: write",
        },
        {
          title: "Check repository Actions settings and secrets for fork PRs",
          description:
            "Note that pull requests from forks receive read-only `GITHUB_TOKEN` and do not have access to repository secrets.",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "missing-env-or-config",
    name: "Missing Environment Variable or Configuration Secret",
    category: "auth-secrets",
    severity: "error",
    confidence: "medium",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(environment variable .* is (?:not set|required|missing)|Missing required env|KeyError: ['"][A-Z0-9_]{3,}['"]|Invalid environment variables|ENOENT:.*\.env|SECRET.*not defined|API_KEY.*missing)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Application startup or deployment failed because a required environment variable or secret was missing or empty.",
      evidence,
      proposedFixes: [
        {
          title: "Pass required environment variables to Docker / CI",
          description:
            "Verify `.env` / `env_file:` in `docker-compose.yml`, `-e` flags in `docker run`, or repository secrets in GitHub Actions (`secrets.*`).",
          confidence: "high",
          codeOrConfigSuggestion:
            "# GitHub Actions step\nenv:\n  DATABASE_URL: ${{ secrets.DATABASE_URL }}",
        },
      ],
    }),
  },
  {
    id: "database-connection-or-auth",
    name: "Database Authentication, Migration, or Schema Error",
    category: "database",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(password authentication failed for user|FATAL:\s+database .* does not exist|relation ".*" does not exist|Access denied for user|PrismaClientInitializationError|OperationalError:.*(?:could not connect|no such table)|P1001|P2021)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The service connected to or queried the database but failed due to invalid credentials, a missing database, or unapplied schema migrations.",
      evidence,
      proposedFixes: [
        {
          title: "Run pending database migrations before starting the app",
          description: "Execute your migration tool (Prisma, Alembic, Flyway, Knex, Django) as an init step or release command.",
          confidence: "high",
          commands: ["npx prisma migrate deploy", "# or: alembic upgrade head"],
        },
        {
          title: "Verify database credentials and volume state",
          description:
            "Remember that Postgres/MySQL Docker images only apply `POSTGRES_PASSWORD`/`POSTGRES_DB` on initial empty volume creation; changing them later requires recreating the volume or running `ALTER USER`.",
          confidence: "high",
        },
      ],
    }),
  },
  {
    id: "tls-certificate-error",
    name: "TLS / SSL Certificate Verification Failure",
    category: "networking",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(UNABLE_TO_VERIFY_LEAF_SIGNATURE|CERT_HAS_EXPIRED|DEPTH_ZERO_SELF_SIGNED_CERT|SELF_SIGNED_CERT_IN_CHAIN|SSL: CERTIFICATE_VERIFY_FAILED|x509: certificate signed by unknown authority)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "TLS handshake failed because the container lacks root CA certificates (`ca-certificates`), is behind a corporate proxy with a custom CA, or the remote certificate is self-signed/expired.",
      evidence,
      proposedFixes: [
        {
          title: "Install `ca-certificates` in minimal container images",
          description: "Slim/Alpine/scratch images may lack up-to-date root CA bundles.",
          confidence: "high",
          codeOrConfigSuggestion:
            "# Alpine:\nRUN apk add --no-cache ca-certificates\n# Debian/Ubuntu:\nRUN apt-get update && apt-get install -y --no-install-recommends ca-certificates",
        },
        {
          title: "Provide custom CA bundle via `NODE_EXTRA_CA_CERTS` / `SSL_CERT_FILE`",
          description: "If behind a corporate TLS proxy, mount the trusted root CA certificate instead of disabling TLS verification.",
          confidence: "medium",
        },
      ],
    }),
  },
  {
    id: "native-build-tools-missing",
    name: "Native Addon Compilation Failed (node-gyp / gcc / Python / musl)",
    category: "build-error",
    severity: "error",
    confidence: "high",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(gyp ERR!|node-gyp rebuild|error: command 'gcc' failed|Failed building wheel for|Could not find any Python installation to use|musl.*not supported)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "A dependency attempted to compile native C/C++/Rust extensions during install, but compiler toolchains (`build-base`, `python3`, `make`, `g++`) or glibc compatibility are missing in the container.",
      evidence,
      proposedFixes: [
        {
          title: "Switch from Alpine to Debian slim or install build toolchain in builder stage",
          description:
            "Debian `-slim` images use glibc and download prebuilt wheels/binaries automatically, avoiding slow native builds.",
          confidence: "high",
          codeOrConfigSuggestion:
            "# Option A (recommended): use glibc slim image\nFROM node:22-slim\n\n# Option B (Alpine builder stage):\nRUN apk add --no-cache python3 make g++",
        },
      ],
    }),
  },
  {
    id: "test-suite-failure",
    name: "Automated Test Failure (Jest / Vitest / Pytest / Go test)",
    category: "test-failure",
    severity: "error",
    confidence: "high",
    match: ({ rawLog, traces }) => {
      const pyFailed = traces.filter((t) => t.errorType === "PytestFailure");
      if (pyFailed.length > 0) {
        return pyFailed.slice(0, 3).map((t) => t.message);
      }
      const hits = findMatchingLines(
        rawLog,
        /(AssertionError|FAIL\s+[^\s]+\.(?:test|spec)\.[tj]sx?|--- FAIL: Test|Tests:\s+\d+ failed|FAILED .*::test_)/,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause: "One or more automated tests failed with assertion or runtime errors during CI/local test execution.",
      evidence,
      proposedFixes: [
        {
          title: "Re-run the single failing test locally in verbose mode",
          description: "Isolate the failing spec to inspect expected vs. actual values and verify whether code or test fixtures drifted.",
          confidence: "high",
          commands: ["npx vitest run <failing-test>", "# or: pytest -vv <failing-test>"],
        },
      ],
    }),
  },
  {
    id: "runtime-null-or-type-error",
    name: "Runtime Null/Undefined Dereference or Type Error",
    category: "runtime-exception",
    severity: "error",
    confidence: "medium",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /(TypeError: Cannot read propert(?:y|ies) of (?:undefined|null)|NullPointerException|AttributeError: 'NoneType' object|invalid memory address or nil pointer dereference|called `Option::unwrap\(\)` on a `None` value)/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "Application code dereferenced a null/undefined/None/nil value at runtime — often triggered by unexpected API payloads, missing config values, or uninitialized state.",
      evidence,
      proposedFixes: [
        {
          title: "Add null/undefined validation at the crash site",
          description:
            "Inspect the top application stack frame and add defensive checks, optional chaining, or schema validation (e.g. Zod/Pydantic) at input boundaries.",
          confidence: "high",
        },
      ],
    }),
  },
  {
    id: "filesystem-missing-file",
    name: "Missing File or Directory at Runtime (ENOENT / FileNotFoundError)",
    category: "filesystem",
    severity: "error",
    confidence: "medium",
    match: ({ rawLog }) => {
      const hits = findMatchingLines(
        rawLog,
        /\b(ENOENT: no such file or directory|FileNotFoundError: \[Errno 2\])\b/i,
      );
      return hits.length > 0 ? hits : null;
    },
    buildDiagnosis: (evidence) => ({
      rootCause:
        "The application tried to read or spawn a file/path that does not exist in the current working directory or container filesystem.",
      evidence,
      proposedFixes: [
        {
          title: "Check `WORKDIR` and relative file paths",
          description:
            "Verify the file is copied into the container image (`COPY`), exists in the expected `WORKDIR`, and resolve paths relative to the module/project root instead of `process.cwd()`.",
          confidence: "high",
        },
      ],
    }),
  },
];

function computeHighestSeverity(
  traces: ExtractedTrace[],
  diagnoses: Diagnosis[],
): FailureSeverity | "none" {
  const all = [...traces.map((t) => t.severity), ...diagnoses.map((d) => d.severity)];
  if (all.includes("critical")) return "critical";
  if (all.includes("error")) return "error";
  if (all.includes("warning")) return "warning";
  return "none";
}

export interface AnalyzeOptions extends ParseOptions {
  workspacePath?: string;
}

export async function analyzeLogs(
  rawLog: string,
  source: SourceMetadata,
  options: AnalyzeOptions = {},
): Promise<AnalysisReport> {
  const parsed = parseLogsForTraces(rawLog, options);
  const ctx: RuleMatchContext = {
    rawLog,
    traces: parsed.traces,
    source,
  };

  const diagnoses: Diagnosis[] = [];

  for (const rule of DIAGNOSTIC_RULES) {
    const evidence = rule.match(ctx);
    if (evidence && evidence.length > 0) {
      const body = rule.buildDiagnosis(evidence, ctx);
      // Link traces whose raw content overlaps with any evidence snippet
      const relatedTraceIds = parsed.traces
        .filter((t) =>
          evidence.some(
            (ev) =>
              t.rawTrace.includes(ev.slice(0, 40)) ||
              ev.includes(t.errorType) ||
              (t.message && ev.includes(t.message.slice(0, 40))),
          ),
        )
        .map((t) => t.id);

      diagnoses.push({
        ruleId: rule.id,
        category: rule.category,
        severity: rule.severity,
        confidence: rule.confidence,
        relatedTraceIds,
        ...body,
      });
    }
  }

  // Fallback diagnosis if traces were found (or non-zero exit code) but no specific heuristic matched
  if (diagnoses.length === 0 && (parsed.traces.length > 0 || (source.exitCode && source.exitCode !== 0))) {
    const primary = parsed.traces[0];
    const topFrame = primary?.frames[0];
    const fixes: ProposedFix[] = [
      {
        title: topFrame?.file
          ? `Inspect failure site at ${topFrame.file}${topFrame.line ? `:${topFrame.line}` : ""}`
          : "Inspect the primary error trace and surrounding logs",
        description: primary
          ? `The failure originated with ${primary.errorType}: ${primary.message}. Review the stack frames and recent changes touching this path.`
          : `Process exited with non-zero code ${source.exitCode}. Re-run with verbose/debug logging enabled to capture more context.`,
        confidence: "medium",
      },
    ];

    diagnoses.push({
      ruleId: "generic-failure-triage",
      category: "unknown",
      severity: primary?.severity ?? "error",
      confidence: "low",
      rootCause: primary
        ? `${primary.errorType}: ${primary.message}`
        : `Non-zero exit code (${source.exitCode}) without a known failure signature in the captured log window.`,
      evidence: primary ? [primary.rawTrace.split("\n")[0]] : [`Exit code: ${source.exitCode}`],
      proposedFixes: fixes,
      relatedTraceIds: primary ? [primary.id] : [],
    });
  }

  // Gather candidate stack frames for local source context extraction
  const allFrames: StackFrame[] = parsed.traces.flatMap((t) => t.frames);
  const codeContexts = await extractCodeContexts(allFrames, options.workspacePath);

  return {
    source,
    summary: {
      totalLinesScanned: parsed.totalLinesScanned,
      tracesFound: parsed.totalTracesRaw,
      uniqueTraces: parsed.traces.length,
      diagnosesFound: diagnoses.length,
      highestSeverity: computeHighestSeverity(parsed.traces, diagnoses),
    },
    traces: parsed.traces,
    diagnoses,
    codeContexts,
    truncated: parsed.truncated,
  };
}

export function formatAnalysisReportMarkdown(report: AnalysisReport): string {
  const lines: string[] = [];

  lines.push(`# Log Debugger Analysis: ${report.source.sourceLabel}`);
  lines.push("");
  lines.push(`- **Source**: \`${report.source.sourceType}\``);
  if (report.source.status) lines.push(`- **Status**: ${report.source.status}`);
  if (report.source.exitCode !== undefined && report.source.exitCode !== null) {
    lines.push(`- **Exit Code**: \`${report.source.exitCode}\`${report.source.oomKilled ? " (**OOMKilled**)" : ""}`);
  }
  lines.push(
    `- **Summary**: Scanned ${report.summary.totalLinesScanned} lines | Found ${report.summary.tracesFound} error(s) (${report.summary.uniqueTraces} unique) | ${report.summary.diagnosesFound} diagnosis(es) | Highest Severity: **${report.summary.highestSeverity.toUpperCase()}**`,
  );
  lines.push("");

  if (report.diagnoses.length === 0 && report.traces.length === 0) {
    lines.push("No stack traces or failure signatures were detected in the inspected log window.");
    return lines.join("\n");
  }

  if (report.diagnoses.length > 0) {
    lines.push("## Root-Cause Diagnoses & Proposed Fixes");
    lines.push("");
    for (const [idx, diag] of report.diagnoses.entries()) {
      lines.push(
        `### ${idx + 1}. [${diag.severity.toUpperCase()} | ${diag.category} | confidence: ${diag.confidence}] ${diag.ruleId}`,
      );
      lines.push(`**Root Cause**: ${diag.rootCause}`);
      if (diag.evidence.length > 0) {
        lines.push("");
        lines.push("**Evidence**:");
        for (const ev of diag.evidence) {
          lines.push(`- \`${ev}\``);
        }
      }
      lines.push("");
      lines.push("**Proposed Fixes**:");
      for (const fix of diag.proposedFixes) {
        lines.push(`1. **${fix.title}** _(confidence: ${fix.confidence})_ — ${fix.description}`);
        if (fix.commands && fix.commands.length > 0) {
          lines.push("   ```bash");
          for (const cmd of fix.commands) lines.push(`   ${cmd}`);
          lines.push("   ```");
        }
        if (fix.codeOrConfigSuggestion) {
          lines.push("   ```yaml");
          for (const sLine of fix.codeOrConfigSuggestion.split("\n")) lines.push(`   ${sLine}`);
          lines.push("   ```");
        }
        if (fix.verificationSteps && fix.verificationSteps.length > 0) {
          for (const step of fix.verificationSteps) {
            lines.push(`   - _Verify_: ${step}`);
          }
        }
      }
      lines.push("");
    }
  }

  if (report.codeContexts.length > 0) {
    lines.push("## Local Source Context (Correlated from Stack Frames)");
    lines.push("");
    for (const ctx of report.codeContexts) {
      lines.push(`### ${ctx.resolvedPath} (line ${ctx.targetLine})`);
      if (ctx.originalPath !== ctx.resolvedPath) {
        lines.push(`_Mapped from trace path: \`${ctx.originalPath}\`_`);
      }
      lines.push("```");
      lines.push(ctx.snippet);
      lines.push("```");
      lines.push("");
    }
  }

  if (report.traces.length > 0) {
    lines.push("## Extracted Stack Traces & Errors");
    lines.push("");
    for (const trace of report.traces) {
      const occ = trace.occurrences > 1 ? ` (repeated ${trace.occurrences}x)` : "";
      lines.push(
        `### [${trace.language}] ${trace.errorType} — lines ${trace.lineStart}-${trace.lineEnd}${occ}`,
      );
      lines.push("```");
      lines.push(trace.rawTrace);
      lines.push("```");
      lines.push("");
    }
  }

  return lines.join("\n");
}
