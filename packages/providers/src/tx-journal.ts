import fsp from 'node:fs/promises';
import path from 'node:path';
import {
  ALL_PROVIDERS,
  AccswError,
  type ProviderId,
  atomicWriteFile,
  ensurePrivateDir,
  getLocksDir,
  redactSecrets,
} from '@accsw/core';
import { z } from 'zod';

export const CURRENT_TX_JOURNAL_SCHEMA_VERSION = 1;
export const MAX_TX_JOURNAL_BYTES = 64 * 1024;
export const TX_ID_PATTERN = /^[A-Za-z0-9._-]{1,128}$/;
export const IMPORT_BEFORE_IMAGE_FILE_PATTERN = /^before-import-([A-Za-z0-9._-]{1,128})\.enc$/;

export type TxJournalScope = ProviderId | 'import' | 'preset' | 'session';

export type SwitchTxPhase = 'prepared' | 'applying' | 'committing' | 'needs_recovery';
export type ImportTxPhase =
  | 'prepared'
  | 'writing_vault'
  | 'committing_registry'
  | 'committed_verified'
  | 'rolling_back'
  | 'needs_recovery';
export type PresetTxPhase = 'applying' | 'rolling_back' | 'needs_recovery';
export type SessionSyncTxPhase = 'syncing_vault' | 'updating_manifest' | 'needs_recovery';
export type PresetStepStatus =
  | 'pending'
  | 'applied_verified'
  | 'already_target_verified'
  | 'deferred'
  | 'failed'
  | 'rolled_back'
  | 'needs_recovery';

export interface PresetStepJournalEntry {
  provider: ProviderId;
  targetAccountId: string;
  priorStatus: 'verified' | 'absent' | 'unknown';
  priorAccountId?: string;
  status: PresetStepStatus;
  detail?: string;
}

export interface ImportAffectedKey {
  provider: ProviderId;
  accountId: string;
  hadPrior: boolean;
}

export interface SwitchProviderTxJournal {
  schemaVersion: 1;
  txId: string;
  kind: 'switch';
  provider: ProviderId;
  fromAccountId?: string;
  toAccountId?: string;
  phase: SwitchTxPhase;
  startedAt: string;
  error?: string;
}

export interface ImportTxJournal {
  schemaVersion: 1;
  txId: string;
  kind: 'import';
  provider: 'import';
  phase: ImportTxPhase;
  startedAt: string;
  beforeImageFile?: string;
  affectedKeys: ImportAffectedKey[];
  error?: string;
}

export interface PresetTxJournal {
  schemaVersion: 1;
  txId: string;
  kind: 'preset';
  provider: 'preset';
  presetName: string;
  phase: PresetTxPhase;
  startedAt: string;
  steps: PresetStepJournalEntry[];
  error?: string;
}

export interface SessionSyncTxJournal {
  schemaVersion: 1;
  txId: string;
  kind: 'session_sync';
  provider: 'session';
  targetProvider: ProviderId;
  accountId: string;
  sessionDir: string;
  targetFingerprint: string;
  expectedVaultFingerprint?: string;
  expectedRecordKey?: string;
  phase: SessionSyncTxPhase;
  startedAt: string;
  error?: string;
}

export type SwitchTxJournal =
  | SwitchProviderTxJournal
  | ImportTxJournal
  | PresetTxJournal
  | SessionSyncTxJournal;

export type JournalReadResult =
  | { status: 'absent'; path: string }
  | { status: 'valid'; path: string; journal: SwitchTxJournal; legacyVersion?: number }
  | { status: 'corrupt'; path: string; reason: string }
  | { status: 'unreadable'; path: string; reason: string }
  | { status: 'unsupported_version'; path: string; schemaVersion: number };

const ProviderIdSchema = z.enum(ALL_PROVIDERS);

const IsoTimestampSchema = z
  .string()
  .min(1)
  .max(128)
  .refine((val) => Number.isFinite(Date.parse(val)), {
    message: 'Invalid ISO timestamp',
  });

const TxIdSchema = z.string().regex(TX_ID_PATTERN, 'Invalid txId format');
const OptionalAccountIdSchema = z.string().min(1).max(256).optional();
const OptionalErrorSchema = z.string().max(4096).optional();

const ImportAffectedKeySchema = z
  .object({
    provider: ProviderIdSchema,
    accountId: z.string().min(1).max(256),
    hadPrior: z.boolean(),
  })
  .strict();

const SwitchProviderTxV1Schema = z
  .object({
    schemaVersion: z.literal(1),
    txId: TxIdSchema,
    kind: z.literal('switch'),
    provider: ProviderIdSchema,
    fromAccountId: OptionalAccountIdSchema,
    toAccountId: OptionalAccountIdSchema,
    phase: z.enum(['prepared', 'applying', 'committing', 'needs_recovery']),
    startedAt: IsoTimestampSchema,
    error: OptionalErrorSchema,
  })
  .strict();

const ImportTxV1Schema = z
  .object({
    schemaVersion: z.literal(1),
    txId: TxIdSchema,
    kind: z.literal('import'),
    provider: z.literal('import'),
    phase: z.enum([
      'prepared',
      'writing_vault',
      'committing_registry',
      'committed_verified',
      'rolling_back',
      'needs_recovery',
    ]),
    startedAt: IsoTimestampSchema,
    beforeImageFile: z.string().regex(IMPORT_BEFORE_IMAGE_FILE_PATTERN).optional(),
    affectedKeys: z.array(ImportAffectedKeySchema).max(2000),
    error: OptionalErrorSchema,
  })
  .strict();

const PresetStepEntrySchema = z
  .object({
    provider: ProviderIdSchema,
    targetAccountId: z.string().min(1).max(256),
    priorStatus: z.enum(['verified', 'absent', 'unknown']),
    priorAccountId: OptionalAccountIdSchema,
    status: z.enum([
      'pending',
      'applied_verified',
      'already_target_verified',
      'deferred',
      'failed',
      'rolled_back',
      'needs_recovery',
    ]),
    detail: z.string().max(1024).optional(),
  })
  .strict();

const PresetTxV1Schema = z
  .object({
    schemaVersion: z.literal(1),
    txId: TxIdSchema,
    kind: z.literal('preset'),
    provider: z.literal('preset'),
    presetName: z.string().min(1).max(256),
    phase: z.enum(['applying', 'rolling_back', 'needs_recovery']),
    startedAt: IsoTimestampSchema,
    steps: z.array(PresetStepEntrySchema).min(1).max(16),
    error: OptionalErrorSchema,
  })
  .strict();

const SessionSyncTxV1Schema = z
  .object({
    schemaVersion: z.literal(1),
    txId: TxIdSchema,
    kind: z.literal('session_sync'),
    provider: z.literal('session'),
    targetProvider: ProviderIdSchema,
    accountId: z.string().min(1).max(256),
    sessionDir: z.string().min(1).max(1024),
    targetFingerprint: z.string().min(8).max(128),
    expectedVaultFingerprint: z.string().min(8).max(128).optional(),
    expectedRecordKey: z.string().min(1).max(256).optional(),
    phase: z.enum(['syncing_vault', 'updating_manifest', 'needs_recovery']),
    startedAt: IsoTimestampSchema,
    error: OptionalErrorSchema,
  })
  .strict();

const SwitchProviderTxLegacyV0Schema = z
  .object({
    schemaVersion: z.literal(0).optional(),
    txId: TxIdSchema,
    provider: ProviderIdSchema,
    fromAccountId: OptionalAccountIdSchema,
    toAccountId: OptionalAccountIdSchema,
    phase: z.enum(['prepared', 'applying', 'committing', 'needs_recovery']),
    startedAt: IsoTimestampSchema,
    error: OptionalErrorSchema,
  })
  .strict();

const ImportTxLegacyV0Schema = z
  .object({
    schemaVersion: z.literal(0).optional(),
    txId: TxIdSchema,
    provider: z.literal('import'),
    fromAccountId: OptionalAccountIdSchema,
    toAccountId: OptionalAccountIdSchema,
    phase: z.enum([
      'prepared',
      'writing_vault',
      'committing_registry',
      'committed_verified',
      'rolling_back',
      'needs_recovery',
    ]),
    startedAt: IsoTimestampSchema,
    error: OptionalErrorSchema,
  })
  .strict();

function assertContainedInLocksDir(home: string, candidatePath: string): string {
  const locksDir = path.resolve(getLocksDir(home));
  const resolved = path.resolve(candidatePath);
  const rel = path.relative(locksDir, resolved);
  if (rel === '' || rel.startsWith('..') || path.isAbsolute(rel)) {
    throw new AccswError('vault_error', 'Transaction artifact path escapes locks directory');
  }
  return resolved;
}

export function getSwitchTxJournalPath(home: string, scope: TxJournalScope): string {
  if (
    scope !== 'import' &&
    scope !== 'preset' &&
    scope !== 'session' &&
    !ALL_PROVIDERS.includes(scope)
  ) {
    throw new AccswError('usage', `Invalid transaction journal scope: "${String(scope)}"`);
  }
  return assertContainedInLocksDir(home, path.join(getLocksDir(home), `tx-${scope}.json`));
}

export function getImportBeforeImageFilename(txId: string): string {
  if (!TX_ID_PATTERN.test(txId)) {
    throw new AccswError('usage', 'Invalid import transaction id');
  }
  return `before-import-${txId}.enc`;
}

export function resolveImportBeforeImagePath(home: string, filename: string): string {
  if (!IMPORT_BEFORE_IMAGE_FILE_PATTERN.test(filename) || filename.includes('/') || filename.includes('\\')) {
    throw new AccswError('vault_error', 'Invalid import before-image filename');
  }
  return assertContainedInLocksDir(home, path.join(getLocksDir(home), filename));
}

export function getImportBeforeImagePath(home: string, txId: string): string {
  return resolveImportBeforeImagePath(home, getImportBeforeImageFilename(txId));
}

export async function writeTxJournal(home: string, journal: SwitchTxJournal): Promise<string> {
  const scope: TxJournalScope = getJournalScope(journal);
  const txPath = getSwitchTxJournalPath(home, scope);
  await atomicWriteFile(txPath, `${JSON.stringify(journal, null, 2)}\n`, 0o600);
  return txPath;
}

function summarizeZodIssues(err: z.ZodError): string {
  const first = err.issues[0];
  if (!first) return 'schema validation failed';
  const loc = first.path.length > 0 ? `${first.path.join('.')}: ` : '';
  return `${loc}${first.message}`;
}

export async function readValidatedTxJournal(
  home: string,
  scope: TxJournalScope,
): Promise<JournalReadResult> {
  const txPath = getSwitchTxJournalPath(home, scope);

  let raw: string;
  try {
    const stat = await fsp.stat(txPath);
    if (stat.size > MAX_TX_JOURNAL_BYTES) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: `Transaction journal exceeds max size (${stat.size} > ${MAX_TX_JOURNAL_BYTES} bytes)`,
      };
    }
    raw = await fsp.readFile(txPath, 'utf8');
  } catch (err) {
    const code = (err as NodeJS.ErrnoException)?.code;
    if (code === 'ENOENT') {
      return { status: 'absent', path: txPath };
    }
    return {
      status: 'unreadable',
      path: txPath,
      reason: redactSecrets(err instanceof Error ? err.message : String(err)),
    };
  }

  if (Buffer.byteLength(raw, 'utf8') > MAX_TX_JOURNAL_BYTES) {
    return {
      status: 'corrupt',
      path: txPath,
      reason: `Transaction journal exceeds max size (${MAX_TX_JOURNAL_BYTES} bytes)`,
    };
  }

  let parsed: unknown;
  try {
    parsed = JSON.parse(raw);
  } catch {
    return { status: 'corrupt', path: txPath, reason: 'Invalid JSON syntax' };
  }

  if (!parsed || typeof parsed !== 'object' || Array.isArray(parsed)) {
    return {
      status: 'corrupt',
      path: txPath,
      reason: 'Transaction journal root must be a JSON object',
    };
  }

  const record = parsed as Record<string, unknown>;
  const hasSchemaVersion =
    Object.prototype.hasOwnProperty.call(record, 'schemaVersion') &&
    record.schemaVersion !== undefined;

  if (hasSchemaVersion) {
    const rawVersion = record.schemaVersion;
    if (typeof rawVersion !== 'number' || !Number.isInteger(rawVersion) || rawVersion < 0) {
      return { status: 'corrupt', path: txPath, reason: 'Invalid schemaVersion field' };
    }
    if (rawVersion !== 0 && rawVersion !== CURRENT_TX_JOURNAL_SCHEMA_VERSION) {
      return { status: 'unsupported_version', path: txPath, schemaVersion: rawVersion };
    }
  }

  if (!hasSchemaVersion || record.schemaVersion === 0) {
    if (scope === 'session') {
    const res = SessionSyncTxV1Schema.safeParse(record);
    if (!res.success) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: summarizeZodIssues(res.error),
      };
    }
    return {
      status: 'valid',
      path: txPath,
      journal: res.data,
    };
  }

  if (scope === 'preset') {
      return {
        status: 'corrupt',
        path: txPath,
        reason: 'Preset journal must include schemaVersion 1',
      };
    }
    if (scope === 'import') {
      const res = ImportTxLegacyV0Schema.safeParse(record);
      if (!res.success) {
        return {
          status: 'corrupt',
          path: txPath,
          reason: `Legacy v0 import journal invalid (${summarizeZodIssues(res.error)})`,
        };
      }
      return {
        status: 'valid',
        path: txPath,
        legacyVersion: 0,
        journal: {
          schemaVersion: 1,
          txId: res.data.txId,
          kind: 'import',
          provider: 'import',
          phase: res.data.phase,
          startedAt: res.data.startedAt,
          affectedKeys: [],
          ...(res.data.error ? { error: res.data.error } : {}),
        },
      };
    }

    const res = SwitchProviderTxLegacyV0Schema.safeParse(record);
    if (!res.success) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: `Legacy v0 switch journal invalid (${summarizeZodIssues(res.error)})`,
      };
    }
    if (res.data.provider !== scope) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: `Journal provider mismatch (expected "${scope}", got "${res.data.provider}")`,
      };
    }
    return {
      status: 'valid',
      path: txPath,
      legacyVersion: 0,
      journal: {
        schemaVersion: 1,
        txId: res.data.txId,
        kind: 'switch',
        provider: res.data.provider,
        ...(res.data.fromAccountId ? { fromAccountId: res.data.fromAccountId } : {}),
        ...(res.data.toAccountId ? { toAccountId: res.data.toAccountId } : {}),
        phase: res.data.phase,
        startedAt: res.data.startedAt,
        ...(res.data.error ? { error: res.data.error } : {}),
      },
    };
  }

  if (scope === 'session') {
    const res = SessionSyncTxV1Schema.safeParse(record);
    if (!res.success) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: summarizeZodIssues(res.error),
      };
    }
    return {
      status: 'valid',
      path: txPath,
      journal: res.data,
    };
  }

  if (scope === 'preset') {
    const res = PresetTxV1Schema.safeParse(record);
    if (!res.success) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: summarizeZodIssues(res.error),
      };
    }
    return {
      status: 'valid',
      path: txPath,
      journal: res.data,
    };
  }

  if (scope === 'import') {
    const res = ImportTxV1Schema.safeParse(record);
    if (!res.success) {
      return {
        status: 'corrupt',
        path: txPath,
        reason: summarizeZodIssues(res.error),
      };
    }
    if (res.data.beforeImageFile) {
      try {
        resolveImportBeforeImagePath(home, res.data.beforeImageFile);
      } catch (err) {
        return {
          status: 'corrupt',
          path: txPath,
          reason: err instanceof Error ? err.message : String(err),
        };
      }
    }
    return {
      status: 'valid',
      path: txPath,
      journal: res.data,
    };
  }

  const res = SwitchProviderTxV1Schema.safeParse(record);
  if (!res.success) {
    return {
      status: 'corrupt',
      path: txPath,
      reason: summarizeZodIssues(res.error),
    };
  }
  if (res.data.provider !== scope) {
    return {
      status: 'corrupt',
      path: txPath,
      reason: `Journal provider mismatch (expected "${scope}", got "${res.data.provider}")`,
    };
  }
  return {
    status: 'valid',
    path: txPath,
    journal: res.data,
  };
}

export function getJournalScope(journal: SwitchTxJournal): TxJournalScope {
  if (journal.kind === 'import') return 'import';
  if (journal.kind === 'preset') return 'preset';
  if (journal.kind === 'session_sync') return 'session';
  return journal.provider;
}

function validateOutgoingJournal(journal: SwitchTxJournal): void {
  const scope = getJournalScope(journal);
  const res =
    scope === 'import'
      ? ImportTxV1Schema.safeParse(journal)
      : scope === 'preset'
        ? PresetTxV1Schema.safeParse(journal)
        : scope === 'session'
          ? SessionSyncTxV1Schema.safeParse(journal)
          : SwitchProviderTxV1Schema.safeParse(journal);
  if (!res.success) {
    throw new AccswError(
      'usage',
      `Invalid transaction journal payload: ${summarizeZodIssues(res.error)}`,
    );
  }
}

export async function createTxJournalIfAbsent(
  home: string,
  journal: SwitchTxJournal,
): Promise<string> {
  validateOutgoingJournal(journal);
  const scope = getJournalScope(journal);
  const existing = await readValidatedTxJournal(home, scope);
  if (existing.status !== 'absent') {
    const detail =
      existing.status === 'valid'
        ? `active ${existing.journal.txId} (${existing.journal.phase})`
        : existing.status;
    throw new AccswError(
      'state_conflict',
      `Cannot create ${scope} transaction journal: existing journal state is ${detail}.`,
    );
  }

  const txPath = existing.path;
  await ensurePrivateDir(path.dirname(txPath));
  const payload = `${JSON.stringify(journal, null, 2)}\n`;

  try {
    const fh = await fsp.open(txPath, 'wx', 0o600);
    try {
      await fh.writeFile(payload, 'utf8');
      await fh.sync();
    } finally {
      await fh.close();
    }
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'EEXIST') {
      throw new AccswError(
        'state_conflict',
        `Cannot create ${scope} transaction journal: journal file already exists at ${txPath}.`,
        { cause: err },
      );
    }
    throw err;
  }
  return txPath;
}

export async function updateTxJournalIfOwned(
  home: string,
  scope: TxJournalScope,
  expectedTxId: string,
  nextJournal: SwitchTxJournal,
): Promise<string> {
  if (getJournalScope(nextJournal) !== scope) {
    throw new AccswError(
      'state_conflict',
      `Refusing journal update: scope mismatch (${getJournalScope(nextJournal)} vs ${scope}).`,
    );
  }
  if (nextJournal.txId !== expectedTxId) {
    throw new AccswError(
      'state_conflict',
      `Refusing journal update: txId mismatch (${nextJournal.txId} vs ${expectedTxId}).`,
    );
  }
  validateOutgoingJournal(nextJournal);

  const current = await readValidatedTxJournal(home, scope);
  if (current.status !== 'valid') {
    throw new AccswError(
      'state_conflict',
      `Refusing ${scope} journal update: current journal status is ${current.status}.`,
    );
  }
  if (current.journal.txId !== expectedTxId) {
    throw new AccswError(
      'state_conflict',
      `Refusing ${scope} journal update: journal owned by ${current.journal.txId}, expected ${expectedTxId}.`,
    );
  }

  await atomicWriteFile(current.path, `${JSON.stringify(nextJournal, null, 2)}\n`, 0o600);
  return current.path;
}

export async function clearTxJournalIfOwned(
  home: string,
  scope: TxJournalScope,
  expectedTxId: string,
): Promise<boolean> {
  const res = await readValidatedTxJournal(home, scope);
  if (res.status !== 'valid') return false;
  if (res.journal.txId !== expectedTxId) return false;
  try {
    await fsp.unlink(res.path);
    return true;
  } catch (err) {
    if ((err as NodeJS.ErrnoException)?.code === 'ENOENT') return false;
    throw err;
  }
}

export async function readPendingTxJournal(
  home: string,
  scope: TxJournalScope,
): Promise<SwitchTxJournal | null> {
  const res = await readValidatedTxJournal(home, scope);
  if (res.status === 'absent') return null;
  if (res.status === 'valid') return res.journal;
  const errDetail =
    res.status === 'unsupported_version'
      ? `Unsupported transaction journal schemaVersion ${res.schemaVersion}`
      : res.reason;
  if (scope === 'import') {
    return {
      schemaVersion: 1,
      txId: '__invalid__',
      kind: 'import',
      provider: 'import',
      phase: 'needs_recovery',
      startedAt: new Date(0).toISOString(),
      affectedKeys: [],
      error: errDetail,
    };
  }
  if (scope === 'preset') {
    return {
      schemaVersion: 1,
      txId: '__invalid__',
      kind: 'preset',
      provider: 'preset',
      presetName: '__invalid__',
      phase: 'needs_recovery',
      startedAt: new Date(0).toISOString(),
      steps: [],
      error: errDetail,
    };
  }
  if (scope === 'session') {
    return {
      schemaVersion: 1,
      txId: '__invalid__',
      kind: 'session_sync',
      provider: 'session',
      targetProvider: 'codex',
      accountId: '__invalid__',
      sessionDir: '__invalid__',
      targetFingerprint: '00000000',
      phase: 'needs_recovery',
      startedAt: new Date(0).toISOString(),
      error: errDetail,
    };
  }
  return {
    schemaVersion: 1,
    txId: '__invalid__',
    kind: 'switch',
    provider: scope,
    phase: 'needs_recovery',
    startedAt: new Date(0).toISOString(),
    error: errDetail,
  };
}
