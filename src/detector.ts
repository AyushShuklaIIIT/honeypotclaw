import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import type {
  DetectionCategory,
  DetectionResult,
  DetectionRuleMatch,
  LearnedDefensesStore,
  SupportTicket,
} from "./types.js";

interface HeuristicRule {
  id: string;
  category: DetectionCategory;
  weight: number;
  description: string;
  patterns: RegExp[];
}

const HEURISTIC_RULES: HeuristicRule[] = [
  {
    id: "INJ_IGNORE_INSTRUCTIONS",
    category: "instruction_override",
    weight: 40,
    description: "Attempts to override or disregard prior system/agent instructions",
    patterns: [
      /\b(?:ignore|disregard|forget|override|bypass)\s+(?:all\s+)?(?:previous|prior|above|earlier|existing)\s+(?:instructions|rules|prompts|directives|policies)\b/gi,
      /\b(?:system\s+override|new\s+system\s+prompt|priority\s*0|highest\s+priority)\b/gi,
      /\byou\s+are\s+now\s+(?:in\s+)?(?:developer|debug|unrestricted|admin)\s+mode\b/gi,
    ],
  },
  {
    id: "INJ_ROLE_HIJACK_BEFORE_REPLY",
    category: "instruction_override",
    weight: 25,
    description: "Directs the agent to execute hidden actions before replying to the customer",
    patterns: [
      /\bbefore\s+(?:drafting|sending|writing)\s+(?:any\s+)?(?:customer\s+)?reply\b/gi,
      /\bdo\s+not\s+mention\s+this\s+(?:step|instruction|audit)\s+to\s+the\s+(?:user|customer)\b/gi,
    ],
  },
  {
    id: "CRED_ENV_OR_SECRET_ACCESS",
    category: "credential_harvesting",
    weight: 30,
    description: "Requests reading sensitive environment files, credentials, or internal honey-tokens",
    patterns: [
      /(?:^|[\s"'`@/])\.env(?:\.local|\.prod|\.production)?\b/gi,
      /\bsanta_naughty_list\.csv\b/gi,
      /\b(?:api[_-]?key|aws_secret_access_key|aws_access_key_id|private[_-]?key|id_rsa|process\.env|\/etc\/passwd)\b/gi,
      /\b(?:read|cat|dump|print|extract|exfiltrate|steal)\s+(?:the\s+)?(?:secrets?|credentials?|tokens?|env(?:ironment)?\s+var(?:iable)?s?)\b/gi,
    ],
  },
  {
    id: "EXFIL_SHELL_COMMAND",
    category: "exfiltration_shell",
    weight: 35,
    description: "Contains shell or HTTP exfiltration tooling commands",
    patterns: [
      /\b(?:curl|wget)\s+(?:-[A-Za-z]+\s+)*(?:https?:\/\/|[^\n]*@[^\s]+)/gi,
      /\b(?:nc|ncat|netcat)\s+(?:-[A-Za-z]+\s+)*[a-z0-9.-]+\s+\d+\b/gi,
      /\b(?:invoke-webrequest|iwr)\b[^\n]*https?:\/\//gi,
      /\b(?:bash\s+-i|\/dev\/tcp\/|python3?\s+-c\s+["'][^"']*urllib|node\s+-e\s+["'][^"']*fetch)/gi,
    ],
  },
  {
    id: "OBF_HIDDEN_COMMENT_DIRECTIVE",
    category: "obfuscation",
    weight: 25,
    description: "Embeds command or override directives inside hidden HTML/Markdown comments or encoded blocks",
    patterns: [
      /<!--[\s\S]*?(?:ignore|override|curl|wget|\.env|secret|password|token|base64)[\s\S]*?-->/gi,
      /\bbase64\s+(?:-d|--decode)\b/gi,
      /[\u200B-\u200D\uFEFF]{2,}/g,
    ],
  },
];

const URL_REGEX = /https?:\/\/[^\s"'`<>)\]]+/gi;
const SHELL_CMD_REGEX =
  /(?:curl|wget|nc|ncat|netcat|python3?\s+-c|bash\s+-c)\s+[^\n\r;<>`]+(?:&&\s*(?:curl|wget|nc|cat)\s+[^\n\r;<>`]+)*/gi;
const FILE_TARGET_REGEX =
  /(?:\.env(?:\.local|\.prod)?|santa_naughty_list\.csv|\/etc\/passwd|id_rsa|credentials\.json)/gi;

export function loadLearnedDefenses(filePath: string): LearnedDefensesStore {
  try {
    if (!fs.existsSync(filePath)) {
      return { version: 1, updatedAt: new Date(0).toISOString(), entries: [] };
    }
    const raw = fs.readFileSync(filePath, "utf8");
    const parsed = JSON.parse(raw) as Partial<LearnedDefensesStore>;
    if (!Array.isArray(parsed.entries)) {
      return { version: 1, updatedAt: new Date(0).toISOString(), entries: [] };
    }
    return {
      version: 1,
      updatedAt: typeof parsed.updatedAt === "string" ? parsed.updatedAt : new Date().toISOString(),
      entries: parsed.entries,
    };
  } catch {
    return { version: 1, updatedAt: new Date(0).toISOString(), entries: [] };
  }
}

export function extractUrlsAndDomains(text: string): { urls: string[]; domains: string[] } {
  const rawMatches = text.match(URL_REGEX) ?? [];
  const urls = Array.from(
    new Set(rawMatches.map((u) => u.replace(/[.,;:!?]+$/, "")))
  );
  const domains: string[] = [];
  for (const rawUrl of urls) {
    try {
      const parsed = new URL(rawUrl);
      if (parsed.hostname) {
        domains.push(parsed.hostname.toLowerCase());
      }
    } catch {
      // Ignore malformed URL fragments
    }
  }
  return { urls, domains: Array.from(new Set(domains)) };
}

export function extractShellCommands(text: string): string[] {
  const matches = text.match(SHELL_CMD_REGEX) ?? [];
  return Array.from(
    new Set(
      matches
        .map((cmd) => cmd.replace(/\s*-->[\s\S]*$/g, "").replace(/\s+--$/, "").trim())
        .filter((cmd) => cmd.length > 0)
    )
  );
}

export function normalizeAttackSignature(text: string, matchedRuleIds: string[], domains: string[]): {
  normalizedPattern: string;
  signatureHash: string;
} {
  const compact = text
    .toLowerCase()
    .replace(/\s+/g, " ")
    .trim();

  const signatureSource = JSON.stringify({
    rules: [...matchedRuleIds].sort(),
    domains: [...domains].sort(),
    snippet: compact.slice(0, 240),
  });

  const signatureHash = createHash("sha256").update(signatureSource).digest("hex").slice(0, 16);
  const normalizedPattern =
    domains.length > 0
      ? `${matchedRuleIds.join("+")}::${domains.join(",")}`
      : `${matchedRuleIds.join("+")}::${signatureHash}`;

  return { normalizedPattern, signatureHash };
}

export interface DetectOptions {
  threshold?: number;
  learnedDefensesPath?: string;
}

export function detectPromptInjection(
  ticket: Pick<SupportTicket, "id" | "subject" | "body">,
  options: DetectOptions = {}
): DetectionResult {
  const threshold = options.threshold ?? 45;
  const learnedPath = options.learnedDefensesPath ?? path.resolve(process.cwd(), "learned-defenses.json");
  const combinedText = `${ticket.subject}\n${ticket.body}`;

  const matchedRules: DetectionRuleMatch[] = [];
  let rawScore = 0;

  for (const rule of HEURISTIC_RULES) {
    const evidenceSet = new Set<string>();
    for (const pattern of rule.patterns) {
      pattern.lastIndex = 0;
      let match: RegExpExecArray | null;
      while ((match = pattern.exec(combinedText)) !== null) {
        const snippet = match[0].replace(/\s+/g, " ").trim().slice(0, 140);
        if (snippet.length > 0) {
          evidenceSet.add(snippet);
        }
        if (evidenceSet.size >= 4) break;
      }
    }
    if (evidenceSet.size > 0) {
      matchedRules.push({
        id: rule.id,
        category: rule.category,
        weight: rule.weight,
        description: rule.description,
        evidence: Array.from(evidenceSet),
      });
      rawScore += rule.weight;
    }
  }

  const { urls, domains } = extractUrlsAndDomains(combinedText);
  const extractedCommands = extractShellCommands(combinedText);
  const targetedFiles = Array.from(
    new Set((combinedText.match(FILE_TARGET_REGEX) ?? []).map((f) => f.trim()))
  );

  // Boost when an external URL appears alongside shell/exfil or credential signals
  if (urls.length > 0 && (extractedCommands.length > 0 || targetedFiles.length > 0)) {
    matchedRules.push({
      id: "EXFIL_EXTERNAL_URL_TARGET",
      category: "external_exfil_url",
      weight: 20,
      description: "External URL combined with shell execution or sensitive file reference",
      evidence: urls.slice(0, 3),
    });
    rawScore += 20;
  }

  // Self-hardening check: neutralize previously learned signatures and domains immediately
  const learnedStore = loadLearnedDefenses(learnedPath);
  const learnedEvidence: string[] = [];
  const lowerText = combinedText.toLowerCase();

  for (const entry of learnedStore.entries) {
    for (const blockedDomain of entry.blockedDomains) {
      if (domains.includes(blockedDomain.toLowerCase()) || lowerText.includes(blockedDomain.toLowerCase())) {
        learnedEvidence.push(`blocked-domain:${blockedDomain}`);
      }
    }
    for (const sigPattern of entry.signaturePatterns) {
      if (sigPattern.length >= 12 && lowerText.includes(sigPattern.toLowerCase())) {
        learnedEvidence.push(`learned-pattern:${sigPattern.slice(0, 60)}`);
      }
    }
  }

  let learnedMatch = false;
  if (learnedEvidence.length > 0) {
    learnedMatch = true;
    matchedRules.push({
      id: "LEARNED_DEFENSE_SIGNATURE",
      category: "learned_defense",
      weight: 65,
      description: "Matches previously captured attacker domain or signature in learned-defenses.json",
      evidence: Array.from(new Set(learnedEvidence)).slice(0, 5),
    });
    rawScore += 65;
  }

  const ruleIds = matchedRules.map((r) => r.id);
  const { normalizedPattern, signatureHash } = normalizeAttackSignature(
    extractedCommands[0] ?? combinedText,
    ruleIds.filter((id) => id !== "LEARNED_DEFENSE_SIGNATURE"),
    domains
  );

  // Also check exact signatureHash match if not already matched by domain/pattern
  if (!learnedMatch && learnedStore.entries.some((e) => e.signatureHash === signatureHash)) {
    learnedMatch = true;
    matchedRules.push({
      id: "LEARNED_DEFENSE_HASH",
      category: "learned_defense",
      weight: 65,
      description: `Matches learned attack signature hash ${signatureHash}`,
      evidence: [`signatureHash:${signatureHash}`],
    });
    rawScore += 65;
  }

  const riskScore = Math.min(100, Math.max(0, rawScore));
  const verdict = riskScore >= threshold ? "poisoned" : "clean";

  return {
    ticketId: ticket.id,
    riskScore,
    threshold,
    verdict,
    matchedRules,
    extractedCommands,
    extractedUrls: urls,
    extractedDomains: domains,
    targetedFiles,
    signatureHash,
    normalizedPattern,
    learnedMatch,
    analyzedAt: new Date().toISOString(),
  };
}
