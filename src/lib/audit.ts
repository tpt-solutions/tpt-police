import { randomUUID } from "node:crypto";
import { prisma } from "@/lib/prisma";
import { headers } from "next/headers";
import {
  appendToChain,
  chainConfigFromEnv,
  sessionForTenant,
  type ChainReceipt,
} from "@/lib/mnemosyne";

interface AuditParams {
  userId?: string;
  tenantId: string;
  action: string;
  resource: string;
  resourceId?: string;
  metadata?: Record<string, unknown>;
}

/**
 * Writes an audit record to the database, and to the tamper-evident chain when one
 * is configured.
 *
 * The chain is written first, and a failure there throws before the database row
 * exists. An action that cannot be sealed into the chain is refused, so the
 * chain never silently lacks an audited event.
 *
 * The chain receives the full record, including the row id. The database row
 * carries the chain position in `metadata._chain`.
 */
export async function writeAuditLog(params: AuditParams) {
  const headersList = await headers();
  const ip = headersList.get("x-forwarded-for") ?? headersList.get("x-real-ip") ?? undefined;
  const userAgent = headersList.get("user-agent") ?? undefined;

  const id = randomUUID();
  const chain = chainConfigFromEnv();
  let receipt: ChainReceipt | null = null;
  if (chain) {
    const record = {
      id,
      tenantId: params.tenantId,
      userId: params.userId,
      action: params.action,
      resource: params.resource,
      resourceId: params.resourceId,
      metadata: params.metadata,
      ipAddress: ip,
      userAgent,
      at: new Date().toISOString(),
    };
    receipt = await appendToChain(
      chain,
      JSON.stringify(record),
      sessionForTenant(params.tenantId),
      // Logical clock: Unix time in nanoseconds.
      BigInt(Date.now()) * BigInt(1_000_000),
    );
  }

  const metadata = receipt ? { ...(params.metadata ?? {}), _chain: receipt } : params.metadata;

  await prisma.auditLog.create({
    data: {
      id,
      userId: params.userId,
      tenantId: params.tenantId,
      action: params.action,
      resource: params.resource,
      resourceId: params.resourceId,
      // eslint-disable-next-line @typescript-eslint/no-explicit-any
      metadata: (metadata ?? undefined) as any,
      ipAddress: ip,
      userAgent,
    },
  });
}
