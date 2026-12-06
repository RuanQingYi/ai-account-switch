import crypto from 'node:crypto';
import type { AccountRecord } from '@accsw/core';
import { redactSecrets } from '@accsw/core';
import { verifyAntigravityCredentialMatchesAccount } from './antigravity/index.js';
import type { ParsedAgyCredential } from './antigravity/storage.js';
import {
  extractClaudeOAuthData,
  isClaudeSetupToken,
  looksLikeClaudeApiKey,
} from './claude/credentials.js';
import {
  type ParsedCodexAuth,
  codexAccountIdFromRecordKey,
  parseCodexAuthJson,
} from './codex/auth.js';

export type LiveIdentityResolution =
  | { status: 'missing' }
  | {
      status: 'matched';
      account: AccountRecord;
      assurance: 'verified' | 'legacy_unverified';
      evidence: string;
    }
  | { status: 'ambiguous'; candidateIds: string[]; reason: string }
  | { status: 'conflict'; reason: string }
  | { status: 'unmatched'; reason: string; candidateAccountId?: string }
  | { status: 'error'; reason: string };

function sha256Digest(value: string): Buffer {
  return crypto.createHash('sha256').update(value, 'utf8').digest();
}

function timingSafeSha256Equal(a: string, b: string): boolean {
  return crypto.timingSafeEqual(sha256Digest(a), sha256Digest(b));
}

function inspectCodexRawRecordKeyConflict(rawAuthJson: string, parsed: ParsedCodexAuth): string | null {
  try {
    const obj = JSON.parse(rawAuthJson) as Record<string, unknown>;
    const tokens = obj?.tokens as Record<string, unknown> | undefined;
    const rawRecordKey =
      typeof tokens?.record_key === 'string' && tokens.record_key.trim()
        ? tokens.record_key.trim()
        : typeof obj?.record_key === 'string' && obj.record_key.trim()
          ? obj.record_key.trim()
          : undefined;
    if (rawRecordKey && parsed.recordKey && rawRecordKey !== parsed.recordKey) {
      return `Codex auth contains conflicting record_key (${rawRecordKey} vs ${parsed.recordKey})`;
    }
  } catch {
    return null;
  }
  return null;
}

function hasConsistentCodexRecordKey(acc: AccountRecord): boolean {
  const rk = acc.externalIds.recordKey?.trim();
  const userId = acc.externalIds.chatgptUserId?.trim();
  const wsId = acc.externalIds.chatgptAccountId?.trim();
  if (!rk || !userId || !wsId) return true;
  return rk === `${userId}::${wsId}`;
}

export function resolveCodexLiveIdentity(
  accounts: AccountRecord[],
  rawAuthJson: string | null | undefined,
): LiveIdentityResolution {
  if (!rawAuthJson || !rawAuthJson.trim()) {
    return { status: 'missing' };
  }

  let parsed: ParsedCodexAuth;
  try {
    parsed = parseCodexAuthJson(rawAuthJson);
  } catch (err) {
    const msg = redactSecrets(err instanceof Error ? err.message : String(err));
    if (
      msg.includes('missing chatgpt_account_id') ||
      msg.includes('missing chatgpt_user_id') ||
      msg.includes('missing tokens object') ||
      msg.includes('missing access_token or id_token')
    ) {
      return {
        status: 'unmatched',
        reason: `Codex auth lacks required strong identity (${msg})`,
      };
    }
    return { status: 'error', reason: msg };
  }

  const codexAccounts = accounts.filter((a) => a.provider === 'codex');

  if (parsed.authMode === 'apikey') {
    const keyHash = crypto.createHash('sha256').update(parsed.apiKey!, 'utf8').digest('hex').slice(0, 12);
    const localId = codexAccountIdFromRecordKey(`apikey::local::${keyHash}`);
    const matches = codexAccounts.filter((acc) => {
      if (acc.authMethod !== 'apikey') return false;
      const rk = acc.externalIds.recordKey?.trim();
      return Boolean(rk && rk.endsWith(`::${keyHash}`)) || acc.id === localId;
    });
    if (matches.length > 1) {
      return {
        status: 'ambiguous',
        candidateIds: matches.map((a) => a.id),
        reason: `Multiple Codex API-key accounts match live key hash (${matches.length})`,
      };
    }
    if (matches.length === 1) {
      return {
        status: 'matched',
        account: matches[0]!,
        assurance: 'verified',
        evidence: 'codex_apikey_hash',
      };
    }
    return {
      status: 'unmatched',
      reason: 'Live Codex API key does not match any registered Codex API-key account',
    };
  }

  const rawConflict = inspectCodexRawRecordKeyConflict(rawAuthJson, parsed);
  if (rawConflict) {
    return { status: 'conflict', reason: rawConflict };
  }

  const liveUserId = parsed.chatgptUserId?.trim();
  const liveWsId = parsed.chatgptAccountId?.trim();
  if (!liveUserId || !liveWsId) {
    return {
      status: 'unmatched',
      reason: 'Live Codex ChatGPT credential lacks chatgptUserId or chatgptAccountId; cannot verify by email alone',
    };
  }

  const expectedRecordKey = `${liveUserId}::${liveWsId}`;
  const expectedDerivedId = codexAccountIdFromRecordKey(expectedRecordKey);
  const chatgptAccounts = codexAccounts.filter((a) => a.authMethod === 'chatgpt');

  const conflicts: string[] = [];
  const strongMatches: AccountRecord[] = [];
  const workspaceOnlyMatches: AccountRecord[] = [];

  for (const acc of chatgptAccounts) {
    const accRk = acc.externalIds.recordKey?.trim();
    const accUserId = acc.externalIds.chatgptUserId?.trim();
    const accWsId = acc.externalIds.chatgptAccountId?.trim();

    const idMatch = acc.id === expectedDerivedId;
    const rkMatch = accRk === expectedRecordKey;
    const strongTupleMatch = Boolean(
      accUserId && accWsId && accUserId === liveUserId && accWsId === liveWsId,
    );

    if ((idMatch || rkMatch || strongTupleMatch) && !hasConsistentCodexRecordKey(acc)) {
      conflicts.push(`Account ${acc.id} has internally conflicting recordKey vs chatgptUserId/chatgptAccountId`);
      continue;
    }

    if (idMatch || rkMatch) {
      if (accWsId && accWsId !== liveWsId) {
        conflicts.push(
          `Account ${acc.id} conflicts on workspace ID (record has ${accWsId}, live has ${liveWsId})`,
        );
        continue;
      }
      if (accUserId && accUserId !== liveUserId) {
        conflicts.push(
          `Account ${acc.id} conflicts on user ID (record has ${accUserId}, live has ${liveUserId})`,
        );
        continue;
      }
      if (accRk && accRk !== expectedRecordKey) {
        conflicts.push(
          `Account ${acc.id} conflicts on recordKey (record has ${accRk}, live has ${expectedRecordKey})`,
        );
        continue;
      }
      if (!accUserId || !accWsId) {
        workspaceOnlyMatches.push(acc);
        continue;
      }
      strongMatches.push(acc);
      continue;
    }

    if (strongTupleMatch) {
      if (accRk && accRk !== expectedRecordKey) {
        conflicts.push(`Account ${acc.id} has conflicting recordKey ${accRk}`);
        continue;
      }
      strongMatches.push(acc);
      continue;
    }

    if (accWsId === liveWsId && !accUserId) {
      workspaceOnlyMatches.push(acc);
    }
  }

  if (conflicts.length > 0) {
    return {
      status: 'conflict',
      reason: conflicts[0]!,
    };
  }

  if (strongMatches.length > 1) {
    return {
      status: 'ambiguous',
      candidateIds: strongMatches.map((a) => a.id),
      reason: `Multiple Codex accounts (${strongMatches.length}) share strong identity (${expectedRecordKey})`,
    };
  }

  if (strongMatches.length === 1) {
    return {
      status: 'matched',
      account: strongMatches[0]!,
      assurance: 'verified',
      evidence:
        strongMatches[0]!.id === expectedDerivedId
          ? 'codex_record_key+workspace+user'
          : 'codex_workspace+user_fallback',
    };
  }

  if (workspaceOnlyMatches.length > 0) {
    return {
      status: 'unmatched',
      reason: `Found Codex workspace candidate(s) (${workspaceOnlyMatches.map((a) => a.id).join(', ')}) missing chatgptUserId; cannot auto-verify`,
      candidateAccountId: expectedDerivedId,
    };
  }

  return {
    status: 'unmatched',
    reason: `No registered Codex account matches workspace ${liveWsId} and user ${liveUserId} (email fallback disabled for recovery)`,
    candidateAccountId: expectedDerivedId,
  };
}

export function resolveAntigravityLiveIdentity(
  accounts: AccountRecord[],
  parsedLive: ParsedAgyCredential | null | undefined,
): LiveIdentityResolution {
  if (!parsedLive) {
    return { status: 'missing' };
  }

  const agyAccounts = accounts.filter((a) => a.provider === 'antigravity');
  const verifiedMatches: AccountRecord[] = [];
  const legacyMatches: AccountRecord[] = [];

  for (const acc of agyAccounts) {
    const check = verifyAntigravityCredentialMatchesAccount(parsedLive, acc);
    if (!check.ok) continue;
    if (check.assurance === 'verified') {
      verifiedMatches.push(acc);
    } else {
      legacyMatches.push(acc);
    }
  }

  if (verifiedMatches.length > 1) {
    return {
      status: 'ambiguous',
      candidateIds: verifiedMatches.map((a) => a.id),
      reason: `Multiple Antigravity accounts (${verifiedMatches.length}) match verified subject and scope`,
    };
  }

  if (verifiedMatches.length === 1) {
    return {
      status: 'matched',
      account: verifiedMatches[0]!,
      assurance: 'verified',
      evidence: 'antigravity_google_sub+scope',
    };
  }

  if (legacyMatches.length > 1) {
    return {
      status: 'ambiguous',
      candidateIds: legacyMatches.map((a) => a.id),
      reason: `Multiple legacy unverified Antigravity accounts (${legacyMatches.length}) match live credential`,
    };
  }

  if (legacyMatches.length === 1) {
    return {
      status: 'matched',
      account: legacyMatches[0]!,
      assurance: 'legacy_unverified',
      evidence: 'antigravity_legacy_email_or_id',
    };
  }

  return {
    status: 'unmatched',
    reason: 'Live Antigravity credential does not match any registered account',
    candidateAccountId: parsedLive.accountId,
  };
}

function extractStoredClaudeApiKey(secret: string): string | null {
  const trimmed = secret.trim();
  if (!trimmed) return null;
  if (looksLikeClaudeApiKey(trimmed)) return trimmed;
  try {
    const parsed = JSON.parse(trimmed) as { credentialsRaw?: unknown; primaryApiKey?: unknown };
    if (typeof parsed?.primaryApiKey === 'string' && parsed.primaryApiKey.trim()) {
      return parsed.primaryApiKey.trim();
    }
    if (
      typeof parsed?.credentialsRaw === 'string' &&
      looksLikeClaudeApiKey(parsed.credentialsRaw)
    ) {
      return parsed.credentialsRaw.trim();
    }
  } catch {
    return null;
  }
  return null;
}

function extractStoredClaudeSetupToken(secret: string): string | null {
  const trimmed = secret.trim();
  if (!trimmed) return null;
  try {
    const parsed = JSON.parse(trimmed) as { credentialsRaw?: unknown };
    const rawCreds =
      typeof parsed?.credentialsRaw === 'string' ? parsed.credentialsRaw : trimmed;
    const oauth = extractClaudeOAuthData(rawCreds);
    if (isClaudeSetupToken(oauth) && oauth?.accessToken) {
      return oauth.accessToken.trim();
    }
  } catch {
    return null;
  }
  return null;
}

export async function resolveClaudeLiveIdentity(opts: {
  accounts: AccountRecord[];
  liveRaw: string | null | undefined;
  oauthAccount?: { accountUuid?: string; organizationUuid?: string } | null;
  loadSecret: (accountId: string) => Promise<string | null>;
}): Promise<LiveIdentityResolution> {
  const { accounts, liveRaw, oauthAccount, loadSecret } = opts;
  if (!liveRaw || !liveRaw.trim()) {
    return { status: 'missing' };
  }

  const claudeAccounts = accounts.filter((a) => a.provider === 'claude');

  if (looksLikeClaudeApiKey(liveRaw)) {
    const liveKey = liveRaw.trim();
    const apiAccounts = claudeAccounts.filter(
      (a) => a.authMethod === 'apikey' || a.authMethod === 'api_key',
    );
    const matches: AccountRecord[] = [];
    for (const acc of apiAccounts) {
      let secret: string | null;
      try {
        secret = await loadSecret(acc.id);
      } catch (err) {
        return {
          status: 'error',
          reason: `Failed to read vault secret for Claude account ${acc.id}: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
        };
      }
      if (!secret) continue;
      const storedKey = extractStoredClaudeApiKey(secret);
      if (!storedKey) continue;
      if (timingSafeSha256Equal(liveKey, storedKey)) {
        matches.push(acc);
      }
    }

    if (matches.length > 1) {
      return {
        status: 'ambiguous',
        candidateIds: matches.map((a) => a.id),
        reason: `Multiple Claude API-key accounts (${matches.length}) match live key`,
      };
    }
    if (matches.length === 1) {
      return {
        status: 'matched',
        account: matches[0]!,
        assurance: 'verified',
        evidence: 'claude_api_key_sha256',
      };
    }
    return {
      status: 'unmatched',
      reason: 'Live Claude API key does not match any stored Claude API-key secret',
    };
  }

  const oauth = extractClaudeOAuthData(liveRaw);
  if (!oauth) {
    return {
      status: 'unmatched',
      reason: 'Live Claude credential is neither API key nor valid OAuth JSON',
    };
  }

  if (isClaudeSetupToken(oauth) && oauth.accessToken) {
    const liveToken = oauth.accessToken.trim();
    const setupAccounts = claudeAccounts.filter((a) => a.authMethod === 'setup-token');
    const matches: AccountRecord[] = [];
    for (const acc of setupAccounts) {
      let secret: string | null;
      try {
        secret = await loadSecret(acc.id);
      } catch (err) {
        return {
          status: 'error',
          reason: `Failed to read vault secret for Claude setup-token account ${acc.id}: ${redactSecrets(err instanceof Error ? err.message : String(err))}`,
        };
      }
      if (!secret) continue;
      const storedToken = extractStoredClaudeSetupToken(secret);
      if (storedToken && timingSafeSha256Equal(liveToken, storedToken)) {
        matches.push(acc);
      }
    }
    if (matches.length > 1) {
      return {
        status: 'ambiguous',
        candidateIds: matches.map((a) => a.id),
        reason: `Multiple Claude setup-token accounts (${matches.length}) match live token`,
      };
    }
    if (matches.length === 1) {
      return {
        status: 'matched',
        account: matches[0]!,
        assurance: 'verified',
        evidence: 'claude_setup_token_sha256',
      };
    }
    return {
      status: 'unmatched',
      reason: 'Live Claude setup token does not match any stored setup-token secret',
    };
  }

  const liveUuid = oauthAccount?.accountUuid?.trim();
  const liveOrgUuid = oauthAccount?.organizationUuid?.trim();
  if (!liveUuid) {
    return {
      status: 'unmatched',
      reason: 'Live Claude OAuth credential has no verified accountUuid in Claude global config; manual recovery or re-authentication required',
    };
  }

  const oauthAccounts = claudeAccounts.filter((a) => a.authMethod === 'oauth');
  const matches: AccountRecord[] = [];
  for (const acc of oauthAccounts) {
    const accUuid = acc.externalIds.accountUuid?.trim();
    if (!accUuid || accUuid !== liveUuid) continue;
    const accOrgUuid = acc.externalIds.organizationUuid?.trim();
    if (liveOrgUuid && accOrgUuid && accOrgUuid !== liveOrgUuid) continue;
    matches.push(acc);
  }

  if (matches.length > 1) {
    return {
      status: 'ambiguous',
      candidateIds: matches.map((a) => a.id),
      reason: `Multiple Claude OAuth accounts (${matches.length}) match accountUuid ${liveUuid}`,
    };
  }
  if (matches.length === 1) {
    return {
      status: 'matched',
      account: matches[0]!,
      assurance: 'verified',
      evidence: liveOrgUuid ? 'claude_account_uuid+org_uuid' : 'claude_account_uuid',
    };
  }

  return {
    status: 'unmatched',
    reason: `Live Claude OAuth accountUuid (${liveUuid}) does not match any registered Claude OAuth account`,
  };
}
