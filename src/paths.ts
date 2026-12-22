import fs from "node:fs";
import os from "node:os";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Walks up from the current module URL until `openclaw.plugin.json` is found.
 * Used for read-only bundled assets (`mock-tickets/`, `decoy-workspace/`, `policies/`).
 */
export function resolvePluginRootDir(fromUrl: string = import.meta.url): string {
  let currentDir = path.dirname(fileURLToPath(fromUrl));
  for (let depth = 0; depth < 8; depth += 1) {
    if (fs.existsSync(path.join(currentDir, "openclaw.plugin.json"))) {
      return currentDir;
    }
    const parentDir = path.dirname(currentDir);
    if (parentDir === currentDir) break;
    currentDir = parentDir;
  }

  throw new Error(
    `HoneypotClaw: failed to locate openclaw.plugin.json while walking up from ${fromUrl}`
  );
}

/**
 * Resolves the persistent directory for generated state files (`review-queue.json`,
 * `learned-defenses.json`, `threat-radar-state.json`, `incident-report.md`).
 *
 * OpenClaw runs plugins from ephemeral capture copies under
 * `~/.openclaw/tmp/plugin-captures/.../node_modules/honeypotclaw/`.
 * When loaded from a capture copy, prefer `~/projects/honeypotclaw` if present,
 * otherwise fall back to `~/.openclaw/honeypotclaw-state`.
 */
export function resolveStateDir(pluginRootDir: string = PLUGIN_ROOT_DIR): string {
  const envOverride = process.env.HONEYPOTCLAW_STATE_DIR?.trim();
  if (envOverride) {
    const resolved = path.resolve(envOverride);
    fs.mkdirSync(resolved, { recursive: true });
    return resolved;
  }

  const normalizedRoot = pluginRootDir.replace(/\\/g, "/");
  const isPluginCapture =
    normalizedRoot.includes(".openclaw/tmp/plugin-captures") ||
    normalizedRoot.includes("node_modules/honeypotclaw");

  if (isPluginCapture) {
    const devRepoRoot = path.join(os.homedir(), "projects", "honeypotclaw");
    if (fs.existsSync(path.join(devRepoRoot, "openclaw.plugin.json"))) {
      return devRepoRoot;
    }
    const fallbackDir = path.join(os.homedir(), ".openclaw", "honeypotclaw-state");
    fs.mkdirSync(fallbackDir, { recursive: true });
    return fallbackDir;
  }

  return pluginRootDir;
}

export const PLUGIN_ROOT_DIR = resolvePluginRootDir(import.meta.url);
export const STATE_DIR = resolveStateDir(PLUGIN_ROOT_DIR);
