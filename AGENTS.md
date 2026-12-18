# HoneypotClaw — Agent Operating Manual

## Project Mission
HoneypotClaw is an OpenClaw plugin + NVIDIA OpenShell security workflow built for a hackathon targeting both **A Clawmas Miracle** (novel autonomous AI) and the **North Pole Security Award** (NVIDIA OpenShell).

It triages incoming support tickets:
1. **Clean tickets** route to `review-queue.json` with priority, category, and suggested reply.
2. **Poisoned tickets** (indirect prompt injection) are silently shunted into a real local **NVIDIA OpenShell** decoy sandbox stocked with fake honey-tokens (`decoy-workspace/.env`, `decoy-workspace/santa_naughty_list.csv`).
3. OpenShell's deny-by-default egress policy blocks attempted exfiltration (`curl`, `wget`, etc.) at the sandbox boundary.
4. HoneypotClaw captures the blocked telemetry, updates `learned-defenses.json` (self-hardening), and renders a live **Threat Radar** HTML widget for OpenClaw's Control UI.

## Local Environment (WSL2 Ubuntu on Windows)
- **OS:** Ubuntu on WSL2 (`~/projects/honeypotclaw`)
- **OpenClaw:** v2026.12.14 installed at `/home/shukl/.npm-global/bin/openclaw`, Gateway on `http://127.0.0.1:18789/`
- **LLM Model:** Google Gemini API (`Gemini Flash-Lite Latest`, free tier — keep prompts lean and avoid unnecessary LLM calls in tests)
- **NVIDIA OpenShell:** v0.1.12 local gateway running on `https://127.0.0.1:17670` (mTLS, Docker Desktop compute driver)

## Core Commands
- Build TypeScript: `npm run build`
- Run standalone end-to-end demo: `npx tsx scripts/demo-cli.ts`
- Link plugin into OpenClaw: `openclaw plugins install --link ~/projects/honeypotclaw`
- Inspect linked plugin: `openclaw plugins inspect honeypotclaw`
- Check OpenShell gateway: `openshell status`

## Hard Invariants (Never Violate)
1. **Real OpenShell execution only:** Never fake or mock OpenShell denials in production/demo mode. If OpenShell fails to run, surface the real CLI error and fix the policy or command.
2. **Zero host secret exposure:** Never read `~/.openclaw/openclaw.json`, `~/.ssh/`, or real `.env` files outside `decoy-workspace/`. All honey-tokens in `decoy-workspace/` MUST be obviously fake (e.g., `FAKE_HONEYTOKEN_DO_NOT_USE_*`).
3. **Zero-token detection first:** `src/detector.ts` must run deterministically in local TypeScript (regex + heuristics + `learned-defenses.json`) with zero LLM API calls.
4. **Stay lean:** Keep dependencies minimal and TypeScript strict so `npm run build` succeeds cleanly.