---
name: openclaw-plugin-linker
description: Builds HoneypotClaw TypeScript, validates openclaw.plugin.json, links the plugin into the local OpenClaw Gateway, and inspects registration. Use when ready to test HoneypotClaw inside OpenClaw.
---

# OpenClaw Plugin Linker

## Goal
Compile, link, and verify the `honeypotclaw` plugin in the local OpenClaw Gateway.

## Steps
1. Run `npm run build` and `npm run typecheck` and fix any TypeScript errors before continuing.
2. Validate `openclaw.plugin.json` is valid JSON (`id: "honeypotclaw"`) and `package.json` `openclaw.runtimeExtensions` points to `./dist/index.js`.
3. Run:
   - `openclaw plugins install --link ~/projects/honeypotclaw`
   - `openclaw plugins inspect honeypotclaw`
4. Remind the user to restart `openclaw gateway` in their Gateway terminal tab so the newly linked tools (`triage_ticket`, `get_threat_radar_html`, `run_honeypot_demo`) and `before_tool_call` hook load into the Control UI.

## Constraints
- Never edit `~/.openclaw/openclaw.json` directly to inject secrets.
