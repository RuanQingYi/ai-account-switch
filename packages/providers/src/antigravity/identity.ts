import crypto from 'node:crypto';
import fsp from 'node:fs/promises';
import path from 'node:path';
import { atomicWriteFile, getIdentityDir } from '@accsw/core';
import { getAgyCliDir } from './storage.js';

export function getAgyCliInstallationIdPath(): string {
  return path.join(getAgyCliDir(), 'installation_id');
}

function storedIdPath(home: string, accountId: string, kind: 'cli-install' | 'desktop-install' | 'desktop-updater'): string {
  const safe = accountId.replace(/[^a-zA-Z0-9._-]/g, '_');
  return path.join(getIdentityDir(home), 'antigravity', `${safe}.${kind}`);
}

async function readTrimmed(filePath: string): Promise<string | null> {
  const raw = await fsp.readFile(filePath, 'utf8').catch(() => null);
  const t = raw?.trim();
  return t && t.length > 0 ? t : null;
}

export async function claimOrMintAccountUuid(
  home: string,
  accountId: string,
  kind: 'cli-install' | 'desktop-install' | 'desktop-updater',
  livePath: string,
  allKnownAccountIds: string[],
): Promise<string> {
  const accountStorePath = storedIdPath(home, accountId, kind);
  const existingForAccount = await readTrimmed(accountStorePath);
  if (existingForAccount) return existingForAccount;

  const liveUuid = await readTrimmed(livePath);
  if (liveUuid) {
    let claimedByOther = false;
    for (const otherId of allKnownAccountIds) {
      if (otherId === accountId) continue;
      const otherUuid = await readTrimmed(storedIdPath(home, otherId, kind));
      if (otherUuid === liveUuid) {
        claimedByOther = true;
        break;
      }
    }
    if (!claimedByOther) {
      await atomicWriteFile(accountStorePath, `${liveUuid}\n`, 0o600);
      return liveUuid;
    }
  }

  const minted = crypto.randomUUID();
  await atomicWriteFile(accountStorePath, `${minted}\n`, 0o600);
  return minted;
}

export async function restoreAccountUuid(
  home: string,
  accountId: string,
  kind: 'cli-install' | 'desktop-install' | 'desktop-updater',
  livePath: string,
  allKnownAccountIds: string[],
): Promise<string> {
  const uuid = await claimOrMintAccountUuid(home, accountId, kind, livePath, allKnownAccountIds);
  await atomicWriteFile(livePath, `${uuid}\n`, 0o600);
  return uuid;
}
