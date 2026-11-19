#!/usr/bin/env node
import { StdioServerTransport } from "@modelcontextprotocol/sdk/server/stdio.js";
import { createLogDebuggerServer, SERVER_NAME, SERVER_VERSION } from "./server.js";

async function main() {
  const args = process.argv.slice(2);
  if (args.includes("--version") || args.includes("-v")) {
    process.stdout.write(`${SERVER_NAME} v${SERVER_VERSION}\n`);
    return;
  }
  if (args.includes("--help") || args.includes("-h")) {
    process.stdout.write(
      [
        `${SERVER_NAME} v${SERVER_VERSION}`,
        "Local DevOps & CI/CD Log Debugger MCP Server (stdio transport)",
        "",
        "Environment variables:",
        "  DOCKER_HOST      Optional Docker daemon address (unix://, npipe://, tcp://)",
        "  GITHUB_TOKEN     GitHub Personal Access Token (or GH_TOKEN / gh CLI) for Actions logs",
        "  GITHUB_API_URL   Optional GitHub Enterprise API base URL",
        "",
        "Usage:",
        "  node dist/index.js          Start MCP server over stdio",
        "  node dist/index.js --help   Show this help message",
      ].join("\n") + "\n",
    );
    return;
  }

  const server = createLogDebuggerServer();
  const transport = new StdioServerTransport();

  await server.connect(transport);
  process.stderr.write(`[${SERVER_NAME}] v${SERVER_VERSION} running on stdio\n`);

  const shutdown = async () => {
    await server.close();
    process.exit(0);
  };

  process.on("SIGINT", shutdown);
  process.on("SIGTERM", shutdown);
}

main().catch((err) => {
  process.stderr.write(`[${SERVER_NAME}] Fatal startup error: ${err instanceof Error ? err.stack ?? err.message : String(err)}\n`);
  process.exit(1);
});
