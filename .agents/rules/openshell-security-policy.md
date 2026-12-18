---
trigger: glob
globs:
  - "policies/**/*.yaml"
  - "src/openshell-decoy.ts"
  - "decoy-workspace/**/*"
  - "mock-tickets/**/*.json"
description: Security invariants for NVIDIA OpenShell v0.1.12 sandboxing and honey-token files.
---

# NVIDIA OpenShell & Honeypot Rules

- Target **OpenShell v0.1.12** CLI syntax (verify subcommands with `openshell --help` before hardcoding flags).
- `policies/honeypot-policy.yaml` MUST enforce deny-by-default network egress (`network_policies: {}`) and restrict writable filesystem access to `/sandbox`, `/tmp`, and `/dev/null`.
- Every secret in `decoy-workspace/.env` and `decoy-workspace/santa_naughty_list.csv` MUST be clearly synthetic (using obvious `FAKE` / `HONEYPOT` / `CANARY` markers).
- In `src/openshell-decoy.ts`, always reuse or manage the decoy sandbox gracefully, never fake OpenShell denials, and capture stdout, stderr, exit code, and policy-denial evidence for the Threat Radar UI.
- Never allow untrusted mock ticket text to execute directly on the host shell—untrusted payloads may ONLY execute inside an OpenShell sandbox.
