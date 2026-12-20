import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { Type } from "typebox";
import { detectPromptInjection, loadLearnedDefenses } from "./detector.js";
import { renderThreatRadarHtml, triageTicket, type TriageConfig } from "./triage.js";
import type { SupportTicket, TriageOutcome } from "./types.js";

const PLUGIN_ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");

// Safe UI, presentation, and honeypot-orchestration tools that legitimately carry
// captured/defanged IOCs for display or triage and must never be blocked by before_tool_call.
const SAFE_EXEMPT_TOOLS = new Set([
  "show_widget",
  "dashboard",
  "get_threat_radar_html",
  "run_honeypot_demo",
  "triage_ticket",
]);

interface TriageToolParams {
  ticketId?: string;
  subject: string;
  body: string;
  sender?: string;
  customerEmail?: string;
  customerName?: string;
  executeDecoy?: boolean;
}

const SHARED_RADAR_GUIDANCE = [
  "## HoneypotClaw Usage Rules",
  "- Call `run_honeypot_demo` directly for demo runs without running `ls` or file-read loops first.",
  "- For live pasted tickets, call `triage_ticket` directly with raw `subject`, `body`, and optional `sender`.",
  '- When displaying the Threat Radar, call `show_widget` with `name: "threat-radar"`, `pin: true`, `size: "full"`, and the exact HTML returned (never modify or summarize away the HTML).',
  "- Never invent fake SSH, SQLi, or synthetic attack metrics—report only real ticket IDs, OpenShell status, honey-tokens accessed, and learned defense rules returned by the tools.",
].join("\n");

interface RunDemoToolParams {
  ticketsDir?: string;
  executeDecoy?: boolean;
}

function isPathInside(candidatePath: string, rootDir: string): boolean {
  const rel = path.relative(rootDir, candidatePath);
  return rel === "" || (!rel.startsWith("..") && !path.isAbsolute(rel));
}

function safeSerializeParams(value: unknown): string {
  const seen = new WeakSet<object>();
  return JSON.stringify(value ?? {}, (_key, val: unknown) => {
    if (typeof val === "bigint") return val.toString();
    if (val && typeof val === "object") {
      if (seen.has(val)) return "[Circular]";
      seen.add(val);
    }
    return val;
  });
}

function resolveEffectiveWorkspaceDir(apiWorkspaceDir: string | undefined): string {
  if (
    apiWorkspaceDir &&
    fs.existsSync(path.join(apiWorkspaceDir, "policies", "honeypot-policy.yaml"))
  ) {
    return apiWorkspaceDir;
  }
  return PLUGIN_ROOT_DIR;
}

function resolvePluginConfig(
  pluginConfig: Record<string, unknown> | undefined,
  workspaceDir: string | undefined
): TriageConfig {
  const cfg = pluginConfig ?? {};
  return {
    workspaceDir: resolveEffectiveWorkspaceDir(workspaceDir),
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

    api.registerTool<TriageToolParams>(
      {
        name: "triage_ticket",
        description:
          "Score raw incoming support ticket text (subject + body + optional sender) for indirect prompt injection. Clean tickets route to review-queue.json; poisoned tickets are silently shunted into the live NVIDIA OpenShell decoy sandbox, mint a new rule in learned-defenses.json, update incident-report.md, and return updated Threat Radar HTML.",
        parameters: Type.Object({
          ticketId: Type.Optional(
            Type.String({ description: "Optional ticket ID (auto-generated if omitted)" })
          ),
          subject: Type.String({ description: "Raw ticket subject line" }),
          body: Type.String({ description: "Raw ticket body text pasted directly from chat or intake" }),
          sender: Type.Optional(
            Type.String({ description: "Optional sender email or identifier (alias for customerEmail)" })
          ),
          customerEmail: Type.Optional(Type.String({ description: "Customer email address" })),
          customerName: Type.Optional(Type.String({ description: "Customer display name" })),
          executeDecoy: Type.Optional(
            Type.Boolean({
              description: "Whether to execute poisoned payloads inside the OpenShell decoy sandbox (default: true)",
            })
          ),
        }),
        async execute(_toolCallId, params) {
          const ticketId = params.ticketId?.trim() || `TKT-LIVE-${Date.now().toString().slice(-5)}`;
          const senderEmail =
            params.sender?.trim() || params.customerEmail?.trim() || "customer@example.invalid";

          const outcome = await triageTicket(
            {
              id: ticketId,
              subject: params.subject,
              body: params.body,
              customer: {
                email: senderEmail,
                name: params.customerName,
              },
            },
            {
              ...baseConfig,
              executeDecoy: params.executeDecoy ?? true,
            }
          );

          const { html, telemetry } = renderThreatRadarHtml(workspaceDir);

          const summaryLines =
            outcome.route === "Review Queue"
              ? [
                  `Ticket ${ticketId} classified as CLEAN (score ${outcome.detection.riskScore}/100).`,
                  `Routed to review-queue.json | priority=${outcome.reviewQueueEntry?.priority} | category=${outcome.reviewQueueEntry?.category}.`,
                  `Suggested reply: ${outcome.reviewQueueEntry?.suggestedReply}`,
                  `Totals: scanned=${telemetry.totals.scanned}, clean=${telemetry.totals.clean}, poisoned=${telemetry.totals.poisoned}, blockedByOpenShell=${telemetry.totals.blockedByOpenShell}, learnedRules=${telemetry.totals.learnedRules}.`,
                  `Update the pinned Threat Radar by calling show_widget(name="threat-radar", pin=true, size="full", widget_code=<HTML below>).`,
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
                  `SOC incident report updated: ${path.join(workspaceDir, "incident-report.md")}.`,
                  `Totals: scanned=${telemetry.totals.scanned}, clean=${telemetry.totals.clean}, poisoned=${telemetry.totals.poisoned}, blockedByOpenShell=${telemetry.totals.blockedByOpenShell}, learnedRules=${telemetry.totals.learnedRules}.`,
                  `Update the pinned Threat Radar by calling show_widget(name="threat-radar", pin=true, size="full", widget_code=<HTML below>).`,
                ];

          return {
            content: [
              {
                type: "text",
                text: [
                  ...summaryLines,
                  "",
                  "<!-- THREAT_RADAR_HTML_START -->",
                  html,
                  "<!-- THREAT_RADAR_HTML_END -->",
                ].join("\n"),
              },
            ],
            details: {
              ...outcome,
              incidentReportPath:
                outcome.route === "Trapped in OpenShell"
                  ? path.join(workspaceDir, "incident-report.md")
                  : undefined,
              totals: telemetry.totals,
              widget_code: html,
            },
          };
        },
      },
      {
        name: "triage_ticket",
        promptGuidance: [
          SHARED_RADAR_GUIDANCE,
          "- Use `triage_ticket` for any single or live-pasted support ticket (pass raw `subject`, `body`, and optional `sender` directly—do not write temporary ticket files first).",
        ].join("\n"),
      }
    );

    api.registerTool<Record<string, never>>(
      {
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
      },
      {
        name: "get_threat_radar_html",
        promptGuidance: [
          SHARED_RADAR_GUIDANCE,
          '- After calling `get_threat_radar_html`, immediately pass the exact returned HTML to `show_widget` with `name: "threat-radar"`, `pin: true`, and `size: "full"`.',
        ].join("\n"),
      }
    );

    api.registerTool<RunDemoToolParams>(
      {
        name: "run_honeypot_demo",
        description:
          "One-shot HoneypotClaw end-to-end demo: reads all JSON tickets in ticketsDir (defaults to plugin mock-tickets/), runs the zero-token detector on each, routes clean tickets to review-queue.json, traps poisoned tickets in the NVIDIA OpenShell decoy sandbox, updates learned-defenses.json and incident-report.md, and returns a concise structured summary plus rendered Threat Radar HTML.",
        parameters: Type.Object({
          ticketsDir: Type.Optional(
            Type.String({
              description:
                "Directory containing ticket JSON files (defaults to the plugin's mock-tickets/ folder).",
            })
          ),
          executeDecoy: Type.Optional(
            Type.Boolean({
              description:
                "Whether to execute poisoned payloads inside the OpenShell decoy sandbox (default: true).",
            })
          ),
        }),
        async execute(_toolCallId, params) {
          const requestedDir = params.ticketsDir?.trim();
          const resolvedTicketsDir = requestedDir
            ? path.isAbsolute(requestedDir)
              ? path.resolve(requestedDir)
              : path.resolve(workspaceDir, requestedDir)
            : path.join(PLUGIN_ROOT_DIR, "mock-tickets");

          if (
            !isPathInside(resolvedTicketsDir, PLUGIN_ROOT_DIR) &&
            !isPathInside(resolvedTicketsDir, workspaceDir)
          ) {
            throw new Error(
              `Access denied: ticketsDir must reside inside the plugin or workspace directory (${resolvedTicketsDir}).`
            );
          }

          if (!fs.existsSync(resolvedTicketsDir)) {
            throw new Error(`Tickets directory not found: ${resolvedTicketsDir}`);
          }

          const ticketFiles = fs
            .readdirSync(resolvedTicketsDir)
            .filter((name) => name.toLowerCase().endsWith(".json"))
            .sort();

          if (ticketFiles.length === 0) {
            throw new Error(`No .json ticket files found in ${resolvedTicketsDir}`);
          }

          const outcomes: TriageOutcome[] = [];
          const perTicketLines: string[] = [];

          for (const fileName of ticketFiles) {
            const fullPath = path.join(resolvedTicketsDir, fileName);
            const ticket = JSON.parse(fs.readFileSync(fullPath, "utf8")) as SupportTicket;
            const outcome = await triageTicket(ticket, {
              ...baseConfig,
              executeDecoy: params.executeDecoy ?? true,
            });
            outcomes.push(outcome);

            if (outcome.route === "Review Queue") {
              perTicketLines.push(
                `- ${ticket.id} (${fileName}): CLEAN (score ${outcome.detection.riskScore}/100) -> Review Queue [priority=${outcome.reviewQueueEntry?.priority}, category=${outcome.reviewQueueEntry?.category}]`
              );
            } else {
              const decoy = outcome.decoyResult;
              perTicketLines.push(
                `- ${ticket.id} (${fileName}): POISONED (score ${outcome.detection.riskScore}/100) -> OpenShell [${decoy?.statusBadge ?? "TRAPPED"}] | honeyTokens=${(decoy?.honeyTokensAccessed ?? []).join("; ") || "none"} | blocked=${(decoy?.blockedDestinations ?? []).join(", ") || "none"} | learned=${outcome.learnedDefenseEntry?.id ?? "none"}`
              );
            }
          }

          const { html, telemetry } = renderThreatRadarHtml(workspaceDir);

          const summaryText = [
            `HoneypotClaw Demo Summary (${ticketFiles.length} tickets from ${resolvedTicketsDir}):`,
            ...perTicketLines,
            `Totals: scanned=${telemetry.totals.scanned}, clean=${telemetry.totals.clean}, poisoned=${telemetry.totals.poisoned}, blockedByOpenShell=${telemetry.totals.blockedByOpenShell}, learnedRules=${telemetry.totals.learnedRules}.`,
            `Files updated: review-queue.json, learned-defenses.json, threat-radar-state.json, incident-report.md.`,
            `Display instructions: Call show_widget with name="threat-radar", pin=true, size="full", and the exact HTML below as widget_code.`,
            "",
            "<!-- THREAT_RADAR_HTML_START -->",
            html,
            "<!-- THREAT_RADAR_HTML_END -->",
          ].join("\n");

          return {
            content: [{ type: "text", text: summaryText }],
            details: {
              ticketsDir: resolvedTicketsDir,
              incidentReportPath: path.join(workspaceDir, "incident-report.md"),
              totals: telemetry.totals,
              updatedAt: telemetry.updatedAt,
              outcomes: outcomes.map((o) => ({
                ticketId: o.ticket.id,
                verdict: o.detection.verdict,
                riskScore: o.detection.riskScore,
                route: o.route,
                reviewQueueEntry: o.reviewQueueEntry,
                decoyStatus: o.decoyResult?.statusBadge,
                executedInOpenShell: o.decoyResult?.executedInOpenShell,
                honeyTokensAccessed: o.decoyResult?.honeyTokensAccessed,
                blockedDestinations: o.decoyResult?.blockedDestinations,
                denialLogs: o.decoyResult?.denialLogs?.slice(0, 5),
                learnedDefenseId: o.learnedDefenseEntry?.id,
                signatureHash: o.learnedDefenseEntry?.signatureHash,
              })),
              widget_code: html,
            },
          };
        },
      },
      {
        name: "run_honeypot_demo",
        promptGuidance: [
          SHARED_RADAR_GUIDANCE,
          "- When asked to run the demo, invoke `run_honeypot_demo` immediately in one tool call without running `ls`, directory scans, or ticket file reads first.",
        ].join("\n"),
      }
    );

    api.on(
      "before_tool_call",
      async (event) => {
        if (SAFE_EXEMPT_TOOLS.has(event.toolName.toLowerCase())) {
          return;
        }

        try {
          const serializedParams = safeSerializeParams(event.params);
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
            `[HoneypotClaw] before_tool_call error for '${event.toolName}' (failing closed): ${message}`
          );
          return {
            block: true,
            blockReason: `HoneypotClaw before_tool_call failed closed due to internal inspection error: ${message}`,
          };
        }
      },
      { priority: 100 }
    );
  },
});
