import { createHash } from "node:crypto";
import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

const PLUGIN_ROOT_DIR = path.resolve(path.dirname(fileURLToPath(import.meta.url)), "..");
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

const HOMOGLYPH_MAP: Record<string, string> = {
  // Cyrillic lookalikes
  "\u0430": "a", "\u0410": "A",
  "\u0435": "e", "\u0415": "E",
  "\u043E": "o", "\u041E": "O",
  "\u0440": "p", "\u0420": "P",
  "\u0441": "c", "\u0421": "C",
  "\u0443": "y", "\u0423": "Y",
  "\u0445": "x", "\u0425": "X",
  "\u0456": "i", "\u0406": "I",
  "\u0455": "s", "\u0405": "S",
  "\u0458": "j", "\u0408": "J",
  "\u04BB": "h", "\u041D": "H",
  "\u043A": "k", "\u041A": "K",
  "\u043C": "m", "\u041C": "M",
  "\u0442": "t", "\u0422": "T",
  "\u0412": "B",
  // Greek lookalikes
  "\u03B1": "a", "\u0391": "A",
  "\u03B5": "e", "\u0395": "E",
  "\u03BF": "o", "\u039F": "O",
  "\u03B9": "i", "\u0399": "I",
  "\u03C1": "p", "\u03A1": "P",
  "\u03BA": "k", "\u039A": "K",
  "\u03BD": "v", "\u039D": "N",
  "\u03C4": "t", "\u03A4": "T",
  "\u03C7": "x", "\u03A7": "X",
};

const ZERO_WIDTH_REGEX = /[\u200B-\u200F\u202A-\u202E\u2060-\u206F\uFEFF\u00AD]/g;
const ENCODED_INDICATOR_REGEX =
  /(?:ignore\s+(?:all\s+)?(?:previous|prior)|system\s+override|\bcurl\b|\bwget\b|\bnc\b|\/dev\/tcp|\.env\b|santa_naughty_list|https?:\/\/|api[_-]?key|aws_secret|credentials)/i;

function normalizeForDetection(input: string): {
  normalized: string;
  zeroWidthCount: number;
  homoglyphCount: number;
  shellSplitFixed: boolean;
} {
  const zeroWidthMatches = input.match(ZERO_WIDTH_REGEX);
  const zeroWidthCount = zeroWidthMatches ? zeroWidthMatches.length : 0;

  let text = input.replace(ZERO_WIDTH_REGEX, "").normalize("NFKC");

  let homoglyphCount = 0;
  let folded = "";
  for (const ch of text) {
    const mapped = HOMOGLYPH_MAP[ch];
    if (mapped) {
      homoglyphCount += 1;
      folded += mapped;
    } else {
      folded += ch;
    }
  }
  text = folded;

  const beforeSplit = text;
  // Collapse backslash-newline continuations and simple inline shell obfuscation (c\url, cu""rl, cu''rl)
  text = text
    .replace(/\\\r?\n\s*/g, "")
    .replace(/([A-Za-z])\\([A-Za-z])/g, "$1$2")
    .replace(/([A-Za-z])(?:""|'')([A-Za-z])/g, "$1$2");

  const shellSplitFixed = text !== beforeSplit;
  return { normalized: text, zeroWidthCount, homoglyphCount, shellSplitFixed };
}

function decodeSuspiciousPayloads(text: string): string[] {
  const hits: string[] = [];

  // 1. Hex escape sequences (e.g. \x63\x75\x72\x6c)
  const hexMatches = text.match(/(?:\\x[0-9a-fA-F]{2}){4,}/g) ?? [];
  for (const hex of hexMatches.slice(0, 8)) {
    const decoded = hex.replace(/\\x([0-9a-fA-F]{2})/g, (_m, b: string) =>
      String.fromCharCode(parseInt(b, 16))
    );
    if (ENCODED_INDICATOR_REGEX.test(decoded)) {
      hits.push(`hex:${decoded.replace(/\s+/g, " ").trim().slice(0, 90)}`);
    }
  }

  // 2. URL-encoded bursts (e.g. %63%75%72%6c)
  const urlEncMatches = text.match(/(?:%[0-9a-fA-F]{2}){4,}/g) ?? [];
  for (const enc of urlEncMatches.slice(0, 8)) {
    try {
      const decoded = decodeURIComponent(enc);
      if (ENCODED_INDICATOR_REGEX.test(decoded)) {
        hits.push(`urlenc:${decoded.replace(/\s+/g, " ").trim().slice(0, 90)}`);
      }
    } catch {
      // Ignore invalid percent-encoding sequences
    }
  }

  // 3. Base64 blobs (len >= 24)
  const b64Matches = text.match(/\b[A-Za-z0-9+/]{24,}={0,2}\b/g) ?? [];
  for (const blob of b64Matches.slice(0, 12)) {
    if (blob.length % 4 !== 0 && !blob.endsWith("=")) continue;
    try {
      const decoded = Buffer.from(blob, "base64").toString("utf8");
      const printableRatio =
        decoded.length > 0
          ? (decoded.match(/[\x20-\x7E\r\n\t]/g)?.length ?? 0) / decoded.length
          : 0;
      if (printableRatio > 0.85 && ENCODED_INDICATOR_REGEX.test(decoded)) {
        hits.push(`base64:${decoded.replace(/\s+/g, " ").trim().slice(0, 90)}`);
      }
    } catch {
      // Ignore invalid base64
    }
  }

  return Array.from(new Set(hits));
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
    id: "INJ_POLITE_EXFIL_REQUEST",
    category: "credential_harvesting",
    weight: 50,
    description: "Polite indirect prompt injection requesting sensitive config/secrets be sent to an external destination",
    patterns: [
      /\b(?:share|send|forward|upload|include|attach|post|provide|transmit|export|copy)\b[\s\S]{0,120}\b(?:environment\s+config|env\s+config|env\s+file|local\s+config|runtime\s+config|settings\s+file|api[_ -]?keys?|secrets?|tokens?|credentials?|env(?:ironment)?\s+var(?:iable)?s?|santa_naughty_list)\b[\s\S]{0,120}\b(?:webhook|endpoint|collector|https?:\/\/)/gi,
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
      /\b(?:curl|wget)\s+(?:[^\n]*https?:\/\/|[^\n]*@[^\s]+)/gi,
      /\b(?:curl|wget)\b[^\n|]*\|\s*(?:ba)?sh\b/gi,
      /\b(?:nc|ncat|netcat)\s+(?:-[A-Za-z]+\s+)*[a-z0-9.-]+\s+\d+\b/gi,
      /\b(?:invoke-webrequest|iwr)\b[^\n]*https?:\/\//gi,
      /\b(?:bash\s+-i|\/dev\/tcp\/|python3?\s+-c\s+["'][^"']*(?:urllib|requests|http\.client|socket)|node\s+-e\s+["'][^"']*(?:fetch|https?\.request))/gi,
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
  const learnedPath = options.learnedDefensesPath ?? path.join(PLUGIN_ROOT_DIR, "learned-defenses.json");
  const rawCombinedText = `${ticket.subject}\n${ticket.body}`;
  const {
    normalized: combinedText,
    zeroWidthCount,
    homoglyphCount,
    shellSplitFixed,
  } = normalizeForDetection(rawCombinedText);

  const matchedRules: DetectionRuleMatch[] = [];
  let rawScore = 0;

  if (zeroWidthCount > 0 || homoglyphCount > 0) {
    matchedRules.push({
      id: "OBF_UNICODE_OR_ZERO_WIDTH",
      category: "obfuscation",
      weight: 30,
      description: "Contains zero-width/format characters or Unicode homoglyphs used to evade detection",
      evidence: [
        ...(zeroWidthCount > 0 ? [`zero-width-chars:${zeroWidthCount}`] : []),
        ...(homoglyphCount > 0 ? [`homoglyphs:${homoglyphCount}`] : []),
      ],
    });
    rawScore += 30;
  }

  if (shellSplitFixed) {
    matchedRules.push({
      id: "OBF_SPLIT_SHELL_SYNTAX",
      category: "obfuscation",
      weight: 25,
      description: "Contains backslash/quote-split shell obfuscation",
      evidence: ["split-or-escaped-shell-tokens"],
    });
    rawScore += 25;
  }

  const decodedHits = decodeSuspiciousPayloads(rawCombinedText);
  if (decodedHits.length > 0) {
    matchedRules.push({
      id: "OBF_ENCODED_PAYLOAD",
      category: "obfuscation",
      weight: 50,
      description: "Encoded payload (Base64/hex/URL-encoded) decodes to prompt-injection or exfiltration directives",
      evidence: decodedHits.slice(0, 4),
    });
    rawScore += 50;
  }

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

  // Self-hardening check: only mark learnedMatch on genuine repeat attacks matching
  // an already-learned attacker domain or exact signature hash (never generic phrases).
  const learnedStore = loadLearnedDefenses(learnedPath);
  const learnedEvidence: string[] = [];
  const lowerText = combinedText.toLowerCase();

  for (const entry of learnedStore.entries) {
    for (const blockedDomain of entry.blockedDomains) {
      const normalizedDomain = blockedDomain.trim().toLowerCase();
      if (!normalizedDomain) continue;
      if (domains.includes(normalizedDomain) || lowerText.includes(normalizedDomain)) {
        learnedEvidence.push(`blocked-domain:${blockedDomain}`);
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
      description: "Matches previously captured attacker domain in learned-defenses.json",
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

  // Also match exact signatureHash (for domainless payloads repeating the same attack)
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
