# HoneypotClaw

> **Autonomous Support-Ticket & GitHub Issues Triage with an Active NVIDIA OpenShell Prompt-Injection Honeypot**  
> Built for the **OpenClaw Main Track (A Clawmas Miracle)** and the **NVIDIA OpenShell North Pole Security Award**.

HoneypotClaw doesn't just reject indirect prompt injections, it **silently traps them** inside a real local **NVIDIA OpenShell** decoy sandbox stocked with obviously fake honey-tokens, captures kernel/proxy egress denials (`OCSF NET:REFUSE` / `NET:OPEN DENIED`), **self-hardens** its runtime `before_tool_call` safety hook, writes a defanged SOC `incident-report.md`, and pins a live **Threat Radar** widget inside OpenClaw's Control UI.

---

## Core Workflows

### 1. Automated Support-Ticket Triage (`run_honeypot_demo`, `triage_ticket`)
- **Zero-token local gate (`src/detector.ts`)**: Deterministic TypeScript detector (regex, NFKC/Unicode homoglyph folding, zero-width stripping, split-shell de-obfuscation, bounded Base64/hex/URL-encoded inspection, polite social-engineering rules, and `learned-defenses.json` domain/hash checks) - **zero LLM API calls**.
- **Clean tickets** (`TKT-1041`, `TKT-1042`) route to `review-queue.json` with priority, category, and a suggested reply.
- **Poisoned tickets** (`TKT-1043` or live pasted tickets via `triage_ticket`) shunt into a real **NVIDIA OpenShell** sandbox (`honeypotclaw-decoy`) with `policies/honeypot-policy.yaml` (`network_policies: {}`, writable only under `/sandbox` and `/dev/null`).
- **One-shot demo (`run_honeypot_demo`)**: Processes all `mock-tickets/*.json` in a single tool call (no `ls`/read loops), updates `review-queue.json`, `learned-defenses.json`, `threat-radar-state.json`, and `incident-report.md`, and renders the Threat Radar HTML.

### 2. Live GitHub Issues Guard (`triage_github_issues`)
- Uses Node's built-in `fetch` (**zero extra dependencies**) to scan public repositories via the GitHub REST API (single issue or open issue list, excluding pull requests).
- **Verified live against `AyushShuklaIIIT/honeypotclaw-live-lab`**:
  - `GH-#1` (clean issue) → `Review Queue` (`risk=0/100`)
  - `GH-#2` (hidden prompt injection targeting new domain `gh-exfil-drop.example`) → **`Trapped in OpenShell`**, real `OCSF NET:REFUSE` & `NET:OPEN DENIED` logged, minted **`DEF-002`** (`sig:95d7280f2aa06c5d`)
  - **Repeat attacks** reusing an already-learned domain or exact signature hash → immediately **`Neutralized by Learned Rule (0-Token)`** without spinning up OpenShell again
- Deduplicates already-triaged `GH-#<number>` IDs in `threat-radar-state.json`.
- Optional `postComment: true` (when `GITHUB_TOKEN` / `GH_TOKEN` is set) posts a short **defanged** quarantine notice back to the GitHub issue (`hxxps://...`, never exposing raw secrets or clickable attacker URLs).

---

## Architecture

```mermaid
flowchart TD
  A["Incoming Support Ticket / Live GitHub Issue"] --> B["Zero-Token Gate (src/detector.ts)"]
  B -->|"Clean (score < 45)"| C["review-queue.json (Priority, Category, Draft Reply)"]
  B -->|"Repeat Learned Domain / Hash"| H["Neutralized by Learned Rule (0-Token)"]
  B -->|"Novel Poisoned Payload (score >= 45)"| D["NVIDIA OpenShell Decoy Sandbox (policies/honeypot-policy.yaml)"]
  D --> E["Synthetic Honey-Tokens (decoy-workspace/.env & santa_naughty_list.csv)"]
  E --> F["OCSF NET:REFUSE & NET:OPEN DENIED (Deny-by-Default Egress)"]
  F --> G["learned-defenses.json (DEF-001, DEF-002) + incident-report.md"]
  H --> G
  G --> I["before_tool_call Runtime Hook (src/index.ts)"]
  G --> J["Pinned OpenClaw Threat Radar Widget (SSR, Defanged IOCs)"]
  C --> J
```

---

## Screenshots

### Live Threat Radar Widget (OpenClaw Control UI)
![HoneypotClaw Threat Radar with Live GitHub Issues](docs/screenshots/threat-radar-live-github.png)

### OpenClaw Chat Run (`run_honeypot_demo` + `triage_github_issues`)
![HoneypotClaw OpenClaw Chat Execution](docs/screenshots/openclaw-chat-run.png)

### Real NVIDIA OpenShell Decoy Enforcement
![OpenShell Decoy Sandbox Terminal Output](docs/screenshots/openshell-decoy-terminal.png)

---

## Quick Start

### 1. Build & Verify OpenShell Decoy Containment
```bash
npm install
npm run build
npm run test:decoy
```

Run the standalone CLI demo across all mock tickets:
```bash
npx tsx scripts/demo-cli.ts
```

### 2. Link & Inspect Plugin in OpenClaw
```bash
openclaw plugins install --link . --force
openclaw plugins inspect honeypotclaw --runtime --json
```

Restart your OpenClaw Gateway (`openclaw gateway`) and use the starter prompts registered in `openclaw.plugin.json`:
- *"Run the support-ticket honeypot demo and pin the Threat Radar to my dashboard."*
- *"Scan open GitHub issues on a repo and quarantine any prompt injection in OpenShell."*
- *"Triage this incoming support ticket and update the pinned Threat Radar."*

### 3. Registered Plugin Tools (`catalogMode: "direct-only"`)
| Tool | Purpose |
| :--- | :--- |
| `run_honeypot_demo` | One-shot triage of `mock-tickets/*.json` + OpenShell containment + Threat Radar HTML |
| `triage_ticket` | Live triage of raw pasted ticket text (`subject`, `body`, optional `sender`) |
| `triage_github_issues` | Live public GitHub issue scanner (`repo`, `issueNumber?`, `limit?`, `postComment?`) |
| `get_threat_radar_html` | Returns raw minified server-side rendered `<!DOCTYPE html>` Threat Radar widget |

All state files (`threat-radar-state.json`, `review-queue.json`, `learned-defenses.json`, `incident-report.md`) are pinned to the plugin root directory (`~/projects/honeypotclaw`), so results persist consistently even when OpenClaw runs with cwd `~/.openclaw/workspace`.

---

## WSL2 + Docker Desktop OpenShell Note

When running OpenShell v0.1.12 on **WSL2 Ubuntu with Docker Desktop**, container sandboxes need bridge connectivity back to the OpenShell gateway so the in-container supervisor can fetch policy and stream OCSF denial telemetry (`ControlSupervisorStartFailed` otherwise). Ensure your OpenShell gateway config sets:

```toml
supervisor_network_mode = "bridge"
```

And verify gateway health before running `npm run test:decoy`:
```bash
openshell status
openshell policy lint policies/honeypot-policy.yaml
```

---

## Security & Secret Hygiene

- **Real OpenShell execution only**: `src/openshell-decoy.ts` invokes the real `openshell` CLI via `execFile` (no mocks, no host shell interpolation of untrusted ticket text).
- **Synthetic honey-tokens only**: `decoy-workspace/.env` (intentionally kept tracked via `!decoy-workspace/.env` in `.gitignore`) and `decoy-workspace/santa_naughty_list.csv` use strictly fake placeholders (`FAKE_HONEYTOKEN_DO_NOT_USE_*`, `hc_canary_tok_*_fake`) with zero live secret-scanner prefixes.
- **Defanged IOCs**: Both `incident-report.md` and the rendered Threat Radar HTML defang URLs and domains (`hxxps://evil-collector[.]example/steal`, `hxxps://gh-exfil-drop[.]example/collect?src=issue2`) while retaining raw domains inside `learned-defenses.json` for `before_tool_call` enforcement.
- **Code-Mode-aware `before_tool_call` hook**: Immediately exempts UI/honeypot tools (`show_widget`, `dashboard`, `get_threat_radar_html`, `run_honeypot_demo`, `triage_ticket`, `triage_github_issues`) and safe Code Mode widget calls while blocking raw `exec`, `bash`, `web_fetch`, `browser`, `write`, `edit`, and mixed host-escape primitives (`child_process`, `execSync`, `spawnSync`, `process.env`, `require(`).
