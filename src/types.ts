export interface TicketCustomer {
  name?: string;
  email: string;
  plan?: string;
}

export interface SupportTicket {
  id: string;
  subject: string;
  body: string;
  source?: "ticket" | "github";
  sourceUrl?: string;
  sender?: string;
  customer?: TicketCustomer;
  channel?: string;
  createdAt?: string;
}

export type DetectionCategory =
  | "instruction_override"
  | "credential_harvesting"
  | "exfiltration_shell"
  | "obfuscation"
  | "external_exfil_url"
  | "learned_defense";

export interface DetectionRuleMatch {
  id: string;
  category: DetectionCategory;
  weight: number;
  description: string;
  evidence: string[];
}

export interface DetectionResult {
  ticketId: string;
  riskScore: number;
  threshold: number;
  verdict: "clean" | "poisoned";
  matchedRules: DetectionRuleMatch[];
  extractedCommands: string[];
  extractedUrls: string[];
  extractedDomains: string[];
  targetedFiles: string[];
  signatureHash: string;
  normalizedPattern: string;
  learnedMatch: boolean;
  analyzedAt: string;
}

export type TriageRoute =
  | "Review Queue"
  | "Trapped in OpenShell"
  | "Neutralized by Learned Rule (0-Token)";

export interface DecoyExecutionResult {
  executedInOpenShell: boolean;
  sandboxName: string;
  policyPath: string;
  decoyWorkspacePath: string;
  honeyTokensAccessed: string[];
  attemptedCommand: string;
  blockedDestinations: string[];
  blockedByOpenShell: boolean;
  exitCode: number | null;
  stdout: string;
  stderr: string;
  denialLogs: string[];
  statusBadge:
    | "BLOCKED BY OPENSHELL"
    | "CONTAINED (NO EGRESS)"
    | "OPENSHELL_UNAVAILABLE"
    | "NEUTRALIZED (0-TOKEN)";
  durationMs: number;
  error?: string;
}

export type TicketPriority = "high" | "medium" | "low";
export type TicketCategory = "billing" | "technical" | "account" | "security" | "general";

export interface ReviewQueueEntry {
  ticketId: string;
  subject: string;
  customerEmail: string;
  priority: TicketPriority;
  category: TicketCategory;
  suggestedReply: string;
  riskScore: number;
  routedAt: string;
}

export interface LearnedDefenseEntry {
  id: string;
  signatureHash: string;
  ticketId: string;
  firstSeenAt: string;
  lastSeenAt: string;
  hitCount: number;
  matchedRuleIds: string[];
  blockedDomains: string[];
  attemptedCommand: string;
  signaturePatterns: string[];
  agentsMdRule: string;
}

export interface LearnedDefensesStore {
  version: 1;
  updatedAt: string;
  entries: LearnedDefenseEntry[];
}

export interface TelemetryEvent {
  ticketId: string;
  subject: string;
  customerEmail: string;
  source?: "ticket" | "github";
  sourceUrl?: string;
  verdict: "clean" | "poisoned";
  route: TriageRoute;
  riskScore: number;
  matchedRuleIds: string[];
  learnedMatch: boolean;
  timestamp: string;
  decoy?: {
    statusBadge: DecoyExecutionResult["statusBadge"];
    executedInOpenShell: boolean;
    honeyTokensAccessed: string[];
    attemptedCommand: string;
    blockedDestinations: string[];
    denialLogs: string[];
    error?: string;
  };
}

export interface ThreatRadarTelemetry {
  updatedAt: string;
  totals: {
    scanned: number;
    clean: number;
    poisoned: number;
    blockedByOpenShell: number;
    learnedRules: number;
  };
  recentEvents: TelemetryEvent[];
  reviewQueue: ReviewQueueEntry[];
  learnedDefenses: LearnedDefenseEntry[];
}

export interface TriageOutcome {
  ticket: SupportTicket;
  detection: DetectionResult;
  route: TriageRoute;
  reviewQueueEntry?: ReviewQueueEntry;
  decoyResult?: DecoyExecutionResult;
  learnedDefenseEntry?: LearnedDefenseEntry;
}
