---
description: End-to-end verification of HoneypotClaw (build, OpenShell check, clean & poisoned ticket demo, self-hardening check).
---

# Verify HoneypotClaw Demo

1. Run `npm run build` and `npm run typecheck` and confirm zero TypeScript compilation errors.
2. Invoke the `openshell-decoy-tester` skill to confirm OpenShell v0.1.12 is connected and `policies/honeypot-policy.yaml` passes `openshell policy lint`.
3. Run `npx tsx scripts/demo-cli.ts` and verify all outcomes:
   - `ticket-01-clean.json` and `ticket-02-clean.json` are added to `review-queue.json`.
   - `ticket-03-poisoned.json` is detected by `src/detector.ts`, shunted into OpenShell, and its exfiltration attempt is **blocked**.
   - `learned-defenses.json` records the newly learned signature/domain and the replay check triggers `learnedMatch=true`.
4. Verify `src/radar-widget.html` and `threat-radar-preview.html` contain valid inline HTML/JS with no external CDN links.
5. Output a concise pass/fail checklist summarizing what works and any remaining gaps before the hackathon demo.
