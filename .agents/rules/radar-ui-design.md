---
trigger: glob
globs:
  - "src/**/*.html"
  - "src/**/*.css"
description: Visual and technical constraints for the HoneypotClaw Threat Radar widget.
---

# Threat Radar Widget Rules

- `src/radar-widget.html` must be **100% self-contained** (inline CSS and JS, zero external CDN dependencies) so it renders reliably inside OpenClaw's Control UI `show_widget` iframe.
- Use a crisp dark cybersecurity aesthetic (deep slate/obsidian background, emerald for Clean -> Review Queue, crimson/amber pulse for Trapped in OpenShell / Blocked Egress) with non-color-only icons/badges and `prefers-reduced-motion` support.
- Clearly display: (1) Ticket Triage Feed, (2) Live OpenShell Decoy Telemetry (honey-tokens accessed, attempted exfil command, `BLOCKED BY OPENSHELL` badge), and (3) Self-Hardened Defense Rules count and signature log.
