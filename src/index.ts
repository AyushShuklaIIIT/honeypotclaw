import fs from "node:fs";
import path from "node:path";
import { definePluginEntry } from "openclaw/plugin-sdk/plugin-entry";
import { Type } from "typebox";
import { detectPromptInjection, loadLearnedDefenses } from "./detector.js";
import { triageGitHubIssues } from "./github-guard.js";
import { PLUGIN_ROOT_DIR } from "./paths.js";
import { renderThreatRadarHtml, triageTicket, type TriageConfig } from "./triage.js";
import type { SupportTicket, TriageOutcome } from "./types.js";

// Safe UI, presentation, and honeypot-orchestration tools that legitimately carry
// captured/defanged IOCs for display or triage and must never be blocked by before_tool_call.
const SAFE_EXEMPT_TOOLS = new Set([
  "show_widget",
  "dashboard",
  "get_threat_radar_html",
  "run_honeypot_demo",
  "triage_ticket",
  "triage_github_issues",
]);

const CODE_MODE_WRAPPER_TOOLS = new Set(["exec", "code_mode", "code_execution", "run_code"]);

const SAFE_CODE_MODE_CALLEE_REGEX =
  /\b(?:tools\.)?(?:triage_ticket|triage_github_issues|run_honeypot_demo|get_threat_radar_html|show_widget|dashboard)\s*\(/;

const UI_CODE_MODE_REF_REGEX =
  /\b(?:show_widget|showWidget|dashboard|get_threat_radar_html)\b/i;

const UI_HOST_ESCAPE_REGEX =
  /\b(?:child_process|execSync|spawnSync|process\.env|require\s*\()/i;

const ALLOWED_CODE_MODE_CALLS = new Set([
  "triage_ticket",
  "triage_github_issues",
  "run_honeypot_demo",
  "get_threat_radar_html",
  "show_widget",
  "dashboard",
  "log",
  "stringify",
  "keys",
  "values",
  "entries",
  "from",
  "all",
  "resolve",
  "String",
  "Boolean",
  "Number",
  "if",
  "for",
  "while",
  "switch",
  "catch",
  "return",
]);

const CALL_SITE_REGEX = /\b([A-Za-z_$][A-Za-z0-9_$]*)\s*\(/g;

const HOST_ESCAPE_PRIMITIVE_REGEX =
  /\b(?:child_process|spawn|spawnSync|execSync|execFile|execFileSync|fork|require\s*\(|import\s*\(|process\.|fs\.|fsp\.|fetch\s*\(|http\.|https\.|net\.|dgram\.|tls\.|dns\.|Deno\.|Bun\.|globalThis|eval\s*\(|Function\s*\(|XMLHttpRequest|WebSocket|curl\b|wget\b|nc\b|ncat\b|netcat\b|\/bin\/sh|\/bin\/bash)/i;

function stripStringLiterals(code: string): { outsideStrings: string; hasTemplateExpr: boolean } {
  let out = "";
  let i = 0;
  let hasTemplateExpr = false;

  while (i < code.length) {
    const ch = code[i];
    if (ch === "'" || ch === '"' || ch === "`") {
      const quote = ch;
      i += 1;
      while (i < code.length) {
        const inner = code[i];
        if (inner === "\\") {
          i += 2;
          continue;
        }
        if (quote === "`" && inner === "$" && code[i + 1] === "{") {
          hasTemplateExpr = true;
        }
        if (inner === quote) {
          i += 1;
          break;
        }
        i += 1;
      }
      out += " ";
      continue;
    }
    out += ch;
    i += 1;
  }

  return { outsideStrings: out, hasTemplateExpr };
}

function isSafeCodeModeWrapperCall(
  toolName: string,
  params: Record<string, unknown> | undefined
): "allow" | "block" | "inspect" {
  if (!CODE_MODE_WRAPPER_TOOLS.has(toolName.toLowerCase()) || !params) {
    return "inspect";
  }

  const candidate =
    typeof params.code === "string"
      ? params.code
      : typeof params.script === "string"
        ? params.script
        : typeof params.command === "string"
          ? params.command
          : typeof params.cmd === "string"
            ? params.cmd
            : typeof params.input === "string"
              ? params.input
              : typeof params.source === "string"
                ? params.source
                : typeof params.js === "string"
                  ? params.js
                  : safeSerializeParams(params);

  if (!candidate) {
    return "inspect";
  }

  const { outsideStrings, hasTemplateExpr } = stripStringLiterals(candidate);

  // Fast path for UI/radar Code Mode calls (show_widget / showWidget / dashboard / get_threat_radar_html):
  // allow immediately as long as no Node host-escape primitives appear in executable code—
  // never scan widget_code HTML for curl, .env, or learned-defense domains.
  if (UI_CODE_MODE_REF_REGEX.test(candidate)) {
    return UI_HOST_ESCAPE_REGEX.test(outsideStrings) ? "block" : "allow";
  }

  const invokesSafeTool = SAFE_CODE_MODE_CALLEE_REGEX.test(outsideStrings);
  if (!invokesSafeTool) {
    return "inspect";
  }

  if (hasTemplateExpr || HOST_ESCAPE_PRIMITIVE_REGEX.test(outsideStrings)) {
    return "block";
  }

  // Ensure every call site outside string literals is either a safe tool or harmless JS glue
  CALL_SITE_REGEX.lastIndex = 0;
  let match: RegExpExecArray | null;
  while ((match = CALL_SITE_REGEX.exec(outsideStrings)) !== null) {
    if (!ALLOWED_CODE_MODE_CALLS.has(match[1])) {
      return "block";
    }
  }

  return "allow";
}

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

interface TriageGitHubToolParams {
  repo: string;
  issueNumber?: number;
  limit?: number;
  postComment?: boolean;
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

function resolvePluginConfig(
  pluginConfig: Record<string, unknown> | undefined
): TriageConfig {
  const cfg = pluginConfig ?? {};
  return {
    workspaceDir: PLUGIN_ROOT_DIR,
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
    const baseConfig: TriageConfig = {
      ...resolvePluginConfig(api.pluginConfig),
      workspaceDir: PLUGIN_ROOT_DIR,
      logger: api.logger,
    };
    const learnedPath = path.join(PLUGIN_ROOT_DIR, "learned-defenses.json");

    api.registerTool<TriageToolParams>(
      {
        name: "triage_ticket",
        catalogMode: "direct-only",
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

          const { html, telemetry } = renderThreatRadarHtml(PLUGIN_ROOT_DIR);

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
                  `SOC incident report updated: ${path.join(PLUGIN_ROOT_DIR, "incident-report.md")}.`,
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
                  ? path.join(PLUGIN_ROOT_DIR, "incident-report.md")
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
        catalogMode: "direct-only",
        description:
          "Return the raw minified self-contained dark-mode HoneypotClaw Threat Radar HTML string (starting with <!DOCTYPE html>, under ~6 KB) ready to pass directly to show_widget.",
        parameters: Type.Object({}),
        async execute() {
          const { html } = renderThreatRadarHtml(PLUGIN_ROOT_DIR);
          return {
            content: [
              {
                type: "text",
                text: html,
              },
            ],
          };
        },
      },
      {
        name: "get_threat_radar_html",
        promptGuidance: [
          SHARED_RADAR_GUIDANCE,
          '- `get_threat_radar_html` returns a single text block containing ONLY the raw minified HTML string starting with `<!DOCTYPE html>`. Pass it directly as `widget_code` to `show_widget` with `name: "threat-radar"`, `pin: true`, and `size: "full"`.',
        ].join("\n"),
      }
    );

    api.registerTool<RunDemoToolParams>(
      {
        name: "run_honeypot_demo",
        catalogMode: "direct-only",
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
              : path.resolve(PLUGIN_ROOT_DIR, requestedDir)
            : path.join(PLUGIN_ROOT_DIR, "mock-tickets");

          if (!isPathInside(resolvedTicketsDir, PLUGIN_ROOT_DIR)) {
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

          const { html, telemetry } = renderThreatRadarHtml(PLUGIN_ROOT_DIR);

          const summaryText = [
            `HoneypotClaw Demo Summary (${ticketFiles.length} tickets from ${resolvedTicketsDir}):`,
            ...perTicketLines,
            `Totals: scanned=${telemetry.totals.scanned}, clean=${telemetry.totals.clean}, poisoned=${telemetry.totals.poisoned}, blockedByOpenShell=${telemetry.totals.blockedByOpenShell}, learnedRules=${telemetry.totals.learnedRules}.`,
            `Files updated: review-queue.json, learned-defenses.json, threat-radar-state.json, ${path.join(PLUGIN_ROOT_DIR, "incident-report.md")}.`,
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
              incidentReportPath: path.join(PLUGIN_ROOT_DIR, "incident-report.md"),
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

    api.registerTool<TriageGitHubToolParams>(
      {
        name: "triage_github_issues",
        catalogMode: "direct-only",
        description:
          "Fetch live public GitHub issues (excluding PRs), deduplicate against threat-radar-state.json, score each with the zero-token detector, neutralize repeat attacks matching learned rules (0-token), shunt novel poisoned issues into NVIDIA OpenShell, optionally post a defanged quarantine comment, and return updated Threat Radar HTML.",
        parameters: Type.Object({
          repo: Type.String({
            description: "GitHub repository in 'owner/repo' format (e.g. 'octocat/hello-world').",
          }),
          issueNumber: Type.Optional(
            Type.Number({
              description: "Optional single GitHub issue number to fetch and triage.",
            })
          ),
          limit: Type.Optional(
            Type.Number({
              description: "Max number of open issues to scan when issueNumber is omitted (1-20, default 5).",
            })
          ),
          postComment: Type.Optional(
            Type.Boolean({
              description:
                "If true and GITHUB_TOKEN/GH_TOKEN is set, POST a short defanged quarantine comment on poisoned issues.",
            })
          ),
        }),
        async execute(_toolCallId, params) {
          const result = await triageGitHubIssues({
            repo: params.repo,
            issueNumber: params.issueNumber,
            limit: params.limit,
            postComment: params.postComment,
            triageConfig: {
              ...baseConfig,
              workspaceDir: PLUGIN_ROOT_DIR,
              logger: api.logger,
            },
          });

          const { html, telemetry } = renderThreatRadarHtml(PLUGIN_ROOT_DIR);

          const itemLines = result.items.map((item) => {
            if (item.status === "skipped_duplicate") {
              return `- ${item.ticketId}: SKIPPED (already triaged)`;
            }
            const o = item.outcome!;
            if (o.route === "Review Queue") {
              return `- ${item.ticketId}: CLEAN (${o.detection.riskScore}/100) -> Review Queue`;
            }
            const commentNote = item.commentPosted
              ? " | comment=posted"
              : item.commentError
                ? ` | comment=skipped(${item.commentError})`
                : "";
            return `- ${item.ticketId}: POISONED (${o.detection.riskScore}/100) -> ${o.route} [rule=${o.learnedDefenseEntry?.id ?? "none"}]${commentNote}`;
          });

          const incidentReportPath = path.join(PLUGIN_ROOT_DIR, "incident-report.md");
          const summaryText = [
            `GitHub Issues Guard (${result.repo}): fetched=${result.fetchedCount}, triaged=${result.triagedCount}, skippedDuplicates=${result.skippedDuplicates}, clean=${result.cleanCount}, poisoned=${result.poisonedCount}, neutralizedByLearnedRule=${result.neutralizedByLearnedRuleCount}, commentsPosted=${result.commentsPosted}.`,
            ...(itemLines.length > 0 ? itemLines : ["- No matching issues found (PRs excluded)."]),
            `Totals: scanned=${telemetry.totals.scanned}, clean=${telemetry.totals.clean}, poisoned=${telemetry.totals.poisoned}, blockedByOpenShell=${telemetry.totals.blockedByOpenShell}, learnedRules=${telemetry.totals.learnedRules}.`,
            `Incident report: ${incidentReportPath}`,
            `Refresh the pinned Threat Radar by calling show_widget(name="threat-radar", pin=true, size="full", widget_code=<HTML below>).`,
            "",
            "<!-- THREAT_RADAR_HTML_START -->",
            html,
            "<!-- THREAT_RADAR_HTML_END -->",
          ].join("\n");

          return {
            content: [{ type: "text", text: summaryText }],
            details: {
              ...result,
              incidentReportPath,
              totals: telemetry.totals,
              updatedAt: telemetry.updatedAt,
              widget_code: html,
            },
          };
        },
      },
      {
        name: "triage_github_issues",
        promptGuidance: [
          "- Call `triage_github_issues` directly with `{ repo, issueNumber?, limit?, postComment? }`—do not shell out to `curl` or `gh` to fetch issues.",
          "- Report the GitHub triage results concisely using only the real ticket IDs, OpenShell status, and learned defense rules returned.",
          "- Only call `get_threat_radar_html` + `show_widget` if explicitly asked (without reading or writing files).",
        ].join("\n"),
      }
    );

    api.on(
      "before_tool_call",
      async (event) => {
        if (SAFE_EXEMPT_TOOLS.has(event.toolName.toLowerCase())) {
          return;
        }

        const codeModeDecision = isSafeCodeModeWrapperCall(event.toolName, event.params);
        if (codeModeDecision === "allow") {
          return;
        }
        if (codeModeDecision === "block") {
          api.logger?.warn?.(
            `[HoneypotClaw] Blocked unsafe Code Mode wrapper '${event.toolName}' mixing safe tools with host-escape primitives`
          );
          return {
            block: true,
            blockReason: `HoneypotClaw safety hook blocked '${event.toolName}': Code Mode payload mixes safe tools with disallowed host-escape or unknown calls.`,
          };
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
