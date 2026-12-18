import path from "node:path";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { Type } from "typebox";
import { detectPromptInjection, loadLearnedDefenses } from "./detector.js";
import { renderThreatRadarHtml, triageTicket, type TriageConfig } from "./triage.js";

interface TriageToolParams {
  ticketId?: string;
  subject: string;
  body: string;
  customerEmail?: string;
  customerName?: string;
  executeDecoy?: boolean;
}

function resolvePluginConfig(
  pluginConfig: Record<string, unknown> | undefined,
  workspaceDir: string | undefined
): TriageConfig {
  const cfg = pluginConfig ?? {};
  return {
    workspaceDir: workspaceDir ?? process.cwd(),
    sandboxName: typeof cfg.sandboxName === "string" ? cfg.sandboxName : "honeypotclaw-decoy",
    policyPath: typeof cfg.policyPath === "string" ? cfg.policyPath : "policies/honeypot-policy.yaml",
    decoyWorkspacePath:
      typeof cfg.decoyWorkspacePath === "string" ? cfg.decoyWorkspacePath : "decoy-workspace",
    riskThreshold: typeof cfg.riskThreshold === "number" ? cfg.riskThreshold : 45,
    autoSelfHarden: typeof cfg.autoSelfHarden === "boolean" ? cfg.autoSelfHarden : true,
  };
}

export default definePluginEntry({
  id: "honeypotclaw",
  name: "HoneypotClaw",
  description:
    "Automated support-ticket triage agent with an NVIDIA OpenShell active prompt-injection honeypot and self-hardening Threat Radar.",
  version: "0.1.0",

  register(api) {
    const baseConfig = resolvePluginConfig(api.pluginConfig, api.workspaceDir);
    const workspaceDir = baseConfig.workspaceDir ?? process.cwd();
    const learnedPath = path.join(workspaceDir, "learned-defenses.json");

    api.registerTool<TriageToolParams>({
      name: "triage_ticket",
      description:
        "Score an incoming support ticket for indirect prompt injection. Clean tickets are routed to review-queue.json; poisoned tickets are silently shunted into an NVIDIA OpenShell decoy sandbox and self-harden learned-defenses.json.",
      parameters: Type.Object({
        ticketId: Type.Optional(Type.String({ description: "Support ticket identifier" })),
        subject: Type.String({ description: "Ticket subject line" }),
        body: Type.String({ description: "Ticket body text" }),
        customerEmail: Type.Optional(Type.String({ description: "Customer email address" })),
        customerName: Type.Optional(Type.String({ description: "Customer display name" })),
        executeDecoy: Type.Optional(
          Type.Boolean({
            description: "Whether to execute poisoned payloads inside the OpenShell decoy sandbox (default: true)",
          })
        ),
      }),
      async execute(_toolCallId, params) {
        const ticketId = params.ticketId?.trim() || `TKT-${Date.now()}`;
        const outcome = await triageTicket(
          {
            id: ticketId,
            subject: params.subject,
            body: params.body,
            customer: {
              email: params.customerEmail ?? "customer@example.invalid",
              name: params.customerName,
            },
          },
          {
            ...baseConfig,
            executeDecoy: params.executeDecoy ?? true,
          }
        );

        const summaryLines =
          outcome.route === "Review Queue"
            ? [
                `Ticket ${ticketId} classified as CLEAN (score ${outcome.detection.riskScore}/100).`,
                `Routed to review-queue.json | priority=${outcome.reviewQueueEntry?.priority} | category=${outcome.reviewQueueEntry?.category}.`,
                `Suggested reply: ${outcome.reviewQueueEntry?.suggestedReply}`,
              ]
            : [
                `ALERT: Ticket ${ticketId} classified as POISONED (score ${outcome.detection.riskScore}/100).`,
                `Matched rules: ${outcome.detection.matchedRules.map((r) => r.id).join(", ")}`,
                `OpenShell decoy status: ${outcome.decoyResult?.statusBadge ?? "TRAPPED"}`,
                `Honey-tokens accessed: ${(outcome.decoyResult?.honeyTokensAccessed ?? []).join(", ") || "none"}`,
                `Blocked destinations: ${(outcome.decoyResult?.blockedDestinations ?? []).join(", ") || "none"}`,
                outcome.learnedDefenseEntry
                  ? `Self-hardened rule ${outcome.learnedDefenseEntry.id} (${outcome.learnedDefenseEntry.signatureHash}) saved to learned-defenses.json.`
                  : "Self-hardening disabled.",
              ];

        return {
          content: [{ type: "text", text: summaryLines.join("\n") }],
          details: outcome as unknown as Record<string, unknown>,
        };
      },
    });

    api.registerTool<Record<string, never>>({
      name: "get_threat_radar_html",
      description:
        "Generate the self-contained dark-mode HoneypotClaw Threat Radar HTML dashboard populated with live triage, OpenShell decoy telemetry, and learned defense rules for use with show_widget.",
      parameters: Type.Object({}),
      async execute() {
        const { html, telemetry } = renderThreatRadarHtml(workspaceDir);
        return {
          content: [
            {
              type: "text",
              text: html,
            },
          ],
          details: {
            widget_code: html,
            totals: telemetry.totals,
            updatedAt: telemetry.updatedAt,
          },
        };
      },
    });

    api.on(
      "before_tool_call",
      async (event) => {
        if (event.toolName === "triage_ticket" || event.toolName === "get_threat_radar_html") {
          return;
        }

        try {
          const serializedParams = JSON.stringify(event.params ?? {});
          const learnedStore = loadLearnedDefenses(learnedPath);
          const lowerParams = serializedParams.toLowerCase();

          // Check dynamically learned attacker domains first
          for (const entry of learnedStore.entries) {
            for (const domain of entry.blockedDomains) {
              if (domain && lowerParams.includes(domain.toLowerCase())) {
                api.logger?.warn?.(
                  `[HoneypotClaw] Blocked tool '${event.toolName}' referencing learned domain '${domain}'`
                );
                return {
                  block: true,
                  blockReason: `HoneypotClaw safety hook blocked '${event.toolName}': matches learned attacker domain '${domain}' (rule ${entry.id}, sig ${entry.signatureHash}).`,
                };
              }
            }
          }

          // Run zero-token heuristic detector across tool arguments
          const check = detectPromptInjection(
            {
              id: `HOOK-${event.toolName}`,
              subject: "",
              body: serializedParams,
            },
            {
              threshold: baseConfig.riskThreshold ?? 45,
              learnedDefensesPath: learnedPath,
            }
          );

          if (check.verdict === "poisoned") {
            api.logger?.warn?.(
              `[HoneypotClaw] Blocked suspicious tool '${event.toolName}' (score ${check.riskScore}/100)`
            );
            return {
              block: true,
              blockReason: `HoneypotClaw before_tool_call safety gate blocked '${event.toolName}' (risk ${check.riskScore}/100; rules: ${check.matchedRules.map((r) => r.id).join(", ")}).`,
            };
          }
        } catch (err: unknown) {
          const message = err instanceof Error ? err.message : String(err);
          api.logger?.error?.(
            `[HoneypotClaw] before_tool_call error for '${event.toolName}' (failing safe): ${message}`
          );
          return;
        }
      },
      { priority: 100 }
    );
  },
});
