import fs from "node:fs";
import path from "node:path";
import { fileURLToPath } from "node:url";

/**
 * Walks up from the current module URL until `openclaw.plugin.json` is found.
 * Never relies on `process.cwd()` or writes into `dist/` or `/tmp`.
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

export const PLUGIN_ROOT_DIR = resolvePluginRootDir(import.meta.url);
