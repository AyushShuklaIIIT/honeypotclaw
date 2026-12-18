---
trigger: glob
globs:
  - "src/**/*.ts"
  - "openclaw.plugin.json"
  - "package.json"
description: Enforces OpenClaw plugin manifest, tool registration, and hook conventions for HoneypotClaw.
---

# OpenClaw Plugin Contract

- Keep plugin ID strictly `"honeypotclaw"` across `openclaw.plugin.json`, `package.json`, and `src/index.ts`.
- Register tools cleanly with clear TypeBox/JSON schemas: `triage_ticket`, `get_threat_radar_html`, and `run_honeypot_demo`.
- Keep the `before_tool_call` hook fast, non-blocking for normal tools, and fail-safe (log errors cleanly rather than crashing the Gateway).
- Always compile cleanly with `npm run build` and `npm run typecheck` before telling the user to link or restart OpenClaw.
- Never hardcode absolute Windows paths (`C:\...`); always use POSIX-compatible paths, `import.meta.url` / `fileURLToPath`, or `path.resolve(workspaceDir, ...)` for WSL2 compatibility.
