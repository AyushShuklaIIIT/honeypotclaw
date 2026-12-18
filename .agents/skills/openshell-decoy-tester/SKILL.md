---
name: openshell-decoy-tester
description: Verifies the local NVIDIA OpenShell v0.1.12 gateway, validates policies/honeypot-policy.yaml, and tests that outbound exfiltration is actually blocked inside a decoy sandbox. Use whenever modifying OpenShell policies or src/openshell-decoy.ts.
---

# OpenShell Decoy Tester

## Goal
Prove that the local OpenShell gateway is healthy and that our honeypot policy physically blocks outbound network exfiltration while allowing reads of fake decoy files inside `/sandbox`.

## Steps
1. Run the verification script: [verify-openshell.sh](./scripts/verify-openshell.sh).
2. Inspect the output:
   - Confirm `openshell status` reports `Connected` (or `openshell gateway info` succeeds).
   - Confirm `openshell policy lint policies/honeypot-policy.yaml` passes.
   - Check `openshell sandbox create --help` if any CLI flag in `src/openshell-decoy.ts` mismatches v0.1.12.
3. Run the standalone decoy self-test (`npm run test:decoy`) attempting to read a honey-token and `curl` an external domain; verify the egress attempt is blocked and logged.
4. Report exact pass/fail evidence to the user.

## Constraints
- Never bypass OpenShell or fall back to local host `exec` if the sandbox fails.
