// Tamper-evident audit chain: appends records to a tpt-mnemosyne log through the
// `tpt-mnemosyne-audit` command-line tool.
//
// Configuration (environment):
//   MNEMOSYNE_STORE      path to the store file. Unset = chain disabled.
//   MNEMOSYNE_SEED_FILE  file holding the platform's 32-byte signing seed, hex.
//   MNEMOSYNE_AUDIT_BIN  path to the tool (default: "tpt-mnemosyne-audit" on PATH).
//
// This module imports only Node built-ins, so it runs without the app's dependencies.

import { createHash } from "node:crypto";
import { execFile } from "node:child_process";

export interface ChainConfig {
  bin: string;
  store: string;
  seedFile: string;
}

export interface ChainReceipt {
  index: number;
  size: number;
  root: string;
}

interface ToolReply {
  ok: boolean;
  index?: number;
  size?: number;
  root?: string;
  error?: string;
}

/** Reads the chain configuration. Returns null when the chain is not configured. */
export function chainConfigFromEnv(env: NodeJS.ProcessEnv = process.env): ChainConfig | null {
  const store = env.MNEMOSYNE_STORE;
  if (!store) return null;
  const seedFile = env.MNEMOSYNE_SEED_FILE;
  if (!seedFile) {
    throw new Error("MNEMOSYNE_SEED_FILE must be set when MNEMOSYNE_STORE is set");
  }
  return { bin: env.MNEMOSYNE_AUDIT_BIN ?? "tpt-mnemosyne-audit", store, seedFile };
}

/** A stable 16-byte session id for a tenant, as 32 hex digits. */
export function sessionForTenant(tenantId: string): string {
  return createHash("sha256").update(`tpt-police:tenant:${tenantId}`).digest("hex").slice(0, 32);
}

/**
 * Appends `payload` to the chain and resolves with where it landed.
 * Rejects if the tool fails, so the caller can refuse the action.
 */
export function appendToChain(
  cfg: ChainConfig,
  payload: string,
  sessionHex: string,
  timestampNs: bigint,
): Promise<ChainReceipt> {
  const args = [
    "append",
    "--store",
    cfg.store,
    "--seed-file",
    cfg.seedFile,
    "--session",
    sessionHex,
    "--timestamp",
    timestampNs.toString(),
  ];
  return new Promise((resolve, reject) => {
    const child = execFile(cfg.bin, args, { timeout: 30_000 }, (err, stdout, stderr) => {
      const reply = parseReply(stdout);
      if (reply?.ok && typeof reply.index === "number" && typeof reply.size === "number" && reply.root) {
        resolve({ index: reply.index, size: reply.size, root: reply.root });
        return;
      }
      const reason = reply?.error ?? (stderr.trim() || err?.message || "no reply from tool");
      reject(new Error(`audit chain append failed: ${reason}`));
    });
    child.stdin?.end(payload);
  });
}

function parseReply(stdout: string): ToolReply | null {
  try {
    return JSON.parse(stdout.trim()) as ToolReply;
  } catch {
    return null;
  }
}
