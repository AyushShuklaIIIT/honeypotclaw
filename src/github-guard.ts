import https from "node:https";
import path from "node:path";
import { PLUGIN_ROOT_DIR } from "./paths.js";
import {
  defangIocText,
  getThreatRadarTelemetry,
  triageTicket,
  writeIncidentReport,
  type TriageConfig,
} from "./triage.js";
import type { SupportTicket, TriageOutcome } from "./types.js";

const REPO_PATTERN = /^[A-Za-z0-9_.-]+\/[A-Za-z0-9_.-]+$/;
const GITHUB_API_BASE = "https://api.github.com";

interface GitHubIssueApiItem {
  number: number;
  title?: string | null;
  body?: string | null;
  html_url?: string;
  created_at?: string;
  user?: {
    login?: string;
  } | null;
  pull_request?: unknown;
}

export interface GitHubGuardOptions {
  repo: string;
  issueNumber?: number;
  limit?: number;
  postComment?: boolean;
  triageConfig?: TriageConfig;
}

export interface GitHubIssueScanItem {
  issueNumber: number;
  ticketId: string;
  sourceUrl?: string;
  status: "skipped_duplicate" | "triaged";
  outcome?: TriageOutcome;
  commentPosted?: boolean;
  commentError?: string;
}

export interface GitHubGuardResult {
  repo: string;
  fetchedCount: number;
  skippedDuplicates: number;
  triagedCount: number;
  cleanCount: number;
  poisonedCount: number;
  neutralizedByLearnedRuleCount: number;
  commentsPosted: number;
  items: GitHubIssueScanItem[];
}

function buildGitHubHeaders(): Record<string, string> {
  const headers: Record<string, string> = {
    Accept: "application/vnd.github+json",
    "User-Agent": "honeypotclaw-guard",
  };
  const token = process.env.GITHUB_TOKEN || process.env.GH_TOKEN;
  if (token) {
    headers.Authorization = `Bearer ${token}`;
  }
  return headers;
}

function hasGitHubToken(): boolean {
  return Boolean(process.env.GITHUB_TOKEN || process.env.GH_TOKEN);
}

function mapIssueToTicket(issue: GitHubIssueApiItem): SupportTicket {
  const login = issue.user?.login?.trim() || "github-user";
  return {
    id: `GH-#${issue.number}`,
    source: "github",
    sourceUrl: issue.html_url,
    sender: login,
    channel: "github-issue",
    createdAt: issue.created_at,
    customer: {
      name: login,
      email: `${login}@users.noreply.github.invalid`,
    },
    subject: issue.title?.trim() || `(Untitled GitHub Issue #${issue.number})`,
    body: issue.body ?? "",
  };
}

function buildDefangedComment(outcome: TriageOutcome): string {
  const domains = Array.from(
    new Set([
      ...outcome.detection.extractedDomains,
      ...(outcome.learnedDefenseEntry?.blockedDomains ?? []),
    ])
  );
  const rawTargets =
    outcome.decoyResult?.blockedDestinations.length
      ? outcome.decoyResult.blockedDestinations
      : outcome.detection.extractedUrls.length
        ? outcome.detection.extractedUrls
        : domains;

  const defangedTargets =
    rawTargets.length > 0
      ? rawTargets.map((t) => `\`${defangIocText(t, domains)}\``).join(", ")
      : "_none extracted_";

  const statusLabel =
    outcome.route === "Neutralized by Learned Rule (0-Token)"
      ? "Neutralized by Learned Rule (0-Token)"
      : outcome.decoyResult?.statusBadge ?? "BLOCKED BY OPENSHELL";

  const ruleId = outcome.learnedDefenseEntry?.id ?? "pending";
  const sigHash = outcome.learnedDefenseEntry?.signatureHash ?? outcome.detection.signatureHash;

  return [
    "### HoneypotClaw Security Notice",
    "",
    `This issue was automatically quarantined after triggering indirect prompt-injection / exfiltration heuristics.`,
    "",
    `- **Status:** \`${statusLabel}\``,
    `- **Risk Score:** **${outcome.detection.riskScore}/100**`,
    `- **Defanged IOC(s):** ${defangedTargets}`,
    `- **Self-Hardened Rule:** \`${ruleId}\` (\`sig:${sigHash}\`)`,
    "",
    "_No host secrets or clickable malicious URLs are included in this notice._",
  ].join("\n");
}

interface HttpsResponse {
  statusCode: number;
  statusMessage: string;
  body: string;
}

function httpsRequestOnce(
  urlString: string,
  options: {
    method?: "GET" | "POST";
    headers: Record<string, string>;
    body?: string;
    timeoutMs?: number;
  }
): Promise<HttpsResponse> {
  return new Promise((resolve, reject) => {
    const parsed = new URL(urlString);
    const req = https.request(
      {
        hostname: parsed.hostname,
        port: parsed.port || 443,
        path: `${parsed.pathname}${parsed.search}`,
        method: options.method ?? "GET",
        headers: options.headers,
        family: 4, // Force IPv4 to avoid WSL2 IPv6 happy-eyeballs timeouts
        timeout: options.timeoutMs ?? 10_000,
      },
      (res) => {
        const chunks: Buffer[] = [];
        res.on("data", (chunk: Buffer) => chunks.push(chunk));
        res.on("end", () => {
          resolve({
            statusCode: res.statusCode ?? 0,
            statusMessage: res.statusMessage ?? "",
            body: Buffer.concat(chunks).toString("utf8"),
          });
        });
      }
    );

    req.on("timeout", () => {
      req.destroy(new Error(`Request to ${parsed.hostname} timed out after ${options.timeoutMs ?? 10_000}ms`));
    });
    req.on("error", reject);

    if (options.body) {
      req.write(options.body);
    }
    req.end();
  });
}

async function httpsRequestWithRetry(
  urlString: string,
  options: {
    method?: "GET" | "POST";
    headers: Record<string, string>;
    body?: string;
    timeoutMs?: number;
    retries?: number;
  }
): Promise<HttpsResponse> {
  const maxRetries = options.retries ?? 1;
  let lastError: unknown;
  for (let attempt = 0; attempt <= maxRetries; attempt += 1) {
    try {
      return await httpsRequestOnce(urlString, options);
    } catch (err: unknown) {
      lastError = err;
      if (attempt < maxRetries) {
        await new Promise((r) => setTimeout(r, 400));
      }
    }
  }
  throw lastError instanceof Error ? lastError : new Error(String(lastError));
}

async function postQuarantineComment(
  repo: string,
  issueNumber: number,
  outcome: TriageOutcome
): Promise<{ posted: boolean; error?: string }> {
  if (!hasGitHubToken()) {
    return { posted: false, error: "GITHUB_TOKEN/GH_TOKEN not set" };
  }

  const url = `${GITHUB_API_BASE}/repos/${repo}/issues/${issueNumber}/comments`;
  const payload = JSON.stringify({
    body: buildDefangedComment(outcome),
  });
  const res = await httpsRequestWithRetry(url, {
    method: "POST",
    headers: {
      ...buildGitHubHeaders(),
      "Content-Type": "application/json",
      "Content-Length": String(Buffer.byteLength(payload, "utf8")),
    },
    body: payload,
    timeoutMs: 10_000,
    retries: 1,
  });

  if (res.statusCode < 200 || res.statusCode >= 300) {
    return {
      posted: false,
      error: `GitHub comment POST failed (${res.statusCode} ${res.statusMessage})`,
    };
  }
  return { posted: true };
}

export async function fetchGitHubIssues(options: {
  repo: string;
  issueNumber?: number;
  limit?: number;
}): Promise<GitHubIssueApiItem[]> {
  const repo = options.repo.trim();
  if (!REPO_PATTERN.test(repo)) {
    throw new Error(`Invalid GitHub repo format '${repo}'. Expected 'owner/repo'.`);
  }

  const headers = buildGitHubHeaders();
  if (options.issueNumber !== undefined) {
    if (!Number.isInteger(options.issueNumber) || options.issueNumber <= 0) {
      throw new Error(`Invalid issueNumber '${options.issueNumber}'. Must be a positive integer.`);
    }
    const url = `${GITHUB_API_BASE}/repos/${repo}/issues/${options.issueNumber}`;
    const res = await httpsRequestWithRetry(url, { headers, timeoutMs: 10_000, retries: 1 });
    if (res.statusCode < 200 || res.statusCode >= 300) {
      throw new Error(`GitHub API error (${res.statusCode} ${res.statusMessage}) fetching ${url}`);
    }
    const item = JSON.parse(res.body) as GitHubIssueApiItem;
    if (item.pull_request) {
      return [];
    }
    return [item];
  }

  const limit = Math.min(20, Math.max(1, options.limit ?? 5));
  const url = `${GITHUB_API_BASE}/repos/${repo}/issues?state=open&per_page=${limit}`;
  const res = await httpsRequestWithRetry(url, { headers, timeoutMs: 10_000, retries: 1 });
  if (res.statusCode < 200 || res.statusCode >= 300) {
    throw new Error(`GitHub API error (${res.statusCode} ${res.statusMessage}) fetching ${url}`);
  }
  const list = JSON.parse(res.body) as GitHubIssueApiItem[];
  return Array.isArray(list) ? list.filter((item) => !item.pull_request) : [];
}

export async function triageGitHubIssues(
  options: GitHubGuardOptions
): Promise<GitHubGuardResult> {
  const repo = options.repo.trim();
  const triageConfig = options.triageConfig ?? {};
  const workspaceDir = triageConfig.workspaceDir
    ? path.resolve(triageConfig.workspaceDir)
    : PLUGIN_ROOT_DIR;

  const issues = await fetchGitHubIssues({
    repo,
    issueNumber: options.issueNumber,
    limit: options.limit,
  });

  const existingTelemetry = getThreatRadarTelemetry(workspaceDir);
  const alreadyTriagedIds = new Set(existingTelemetry.recentEvents.map((ev) => ev.ticketId));

  const items: GitHubIssueScanItem[] = [];
  let skippedDuplicates = 0;
  let triagedCount = 0;
  let cleanCount = 0;
  let poisonedCount = 0;
  let neutralizedByLearnedRuleCount = 0;
  let commentsPosted = 0;

  for (const issue of issues) {
    const ticket = mapIssueToTicket(issue);
    if (alreadyTriagedIds.has(ticket.id)) {
      skippedDuplicates += 1;
      items.push({
        issueNumber: issue.number,
        ticketId: ticket.id,
        sourceUrl: ticket.sourceUrl,
        status: "skipped_duplicate",
      });
      continue;
    }

    const outcome = await triageTicket(ticket, {
      ...triageConfig,
      workspaceDir,
      skipDecoyOnLearnedMatch: true,
    });
    alreadyTriagedIds.add(ticket.id);
    triagedCount += 1;

    let commentPosted: boolean | undefined;
    let commentError: string | undefined;

    if (outcome.route === "Review Queue") {
      cleanCount += 1;
    } else {
      poisonedCount += 1;
      if (outcome.route === "Neutralized by Learned Rule (0-Token)") {
        neutralizedByLearnedRuleCount += 1;
      }
      if (options.postComment) {
        const postRes = await postQuarantineComment(repo, issue.number, outcome);
        commentPosted = postRes.posted;
        commentError = postRes.error;
        if (postRes.posted) {
          commentsPosted += 1;
        }
      }
    }

    items.push({
      issueNumber: issue.number,
      ticketId: ticket.id,
      sourceUrl: ticket.sourceUrl,
      status: "triaged",
      outcome,
      commentPosted,
      commentError,
    });
  }

  if (poisonedCount > 0) {
    writeIncidentReport(workspaceDir, triageConfig.logger);
  }

  return {
    repo,
    fetchedCount: issues.length,
    skippedDuplicates,
    triagedCount,
    cleanCount,
    poisonedCount,
    neutralizedByLearnedRuleCount,
    commentsPosted,
    items,
  };
}
