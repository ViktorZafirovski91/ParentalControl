// PostToolUse hook: appends one JSON line per file write/edit to docs/devlog/activity.jsonl.
// Logs metadata only (time, tool, path, agent) — never file contents.
import { appendFileSync, mkdirSync } from "node:fs";
import { dirname, relative, join } from "node:path";

let raw = "";
for await (const chunk of process.stdin) raw += chunk;

try {
  const input = JSON.parse(raw || "{}");
  const root = process.env.CLAUDE_PROJECT_DIR || input.cwd || process.cwd();
  const file = input.tool_input?.file_path;
  if (!file) process.exit(0);

  const entry = {
    time: new Date().toISOString(),
    tool: input.tool_name,
    file: relative(root, file).replaceAll("\\", "/"),
    agent: input.agent_type ?? "main",
    session: input.session_id,
  };
  if (entry.file.startsWith("docs/devlog/")) process.exit(0); // don't log the log

  const log = join(root, "docs", "devlog", "activity.jsonl");
  mkdirSync(dirname(log), { recursive: true });
  appendFileSync(log, JSON.stringify(entry) + "\n");
} catch {
  // Logging must never block development.
}
process.exit(0);
