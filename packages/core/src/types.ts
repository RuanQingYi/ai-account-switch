export type ProviderId = 'claude' | 'codex' | 'antigravity';

export const ALL_PROVIDERS: readonly ProviderId[] = ['claude', 'codex', 'antigravity'] as const;

export function normalizeProviderId(input: string): ProviderId | null {
  const v = input.trim().toLowerCase();
  if (v === 'claude' || v === 'cc' || v === 'claude-code') return 'claude';
  if (v === 'codex' || v === 'cx' || v === 'codext') return 'codex';
  if (v === 'antigravity' || v === 'agy') return 'antigravity';
  return null;
}

export type SwitchImpact = 'hot' | 'restart_cli' | 'relaunch_desktop';

export type AutoSwitchStrategy =
  | 'best'
  | 'weekly-first'
  | 'consume-first'
  | 'priority-consume-first';

export type SwitchStrategy = AutoSwitchStrategy | 'next-available';

export interface QuotaWindow {
  usedPct: number;
  remainingPct: number;
  resetsAt?: string;
  label?: string;
  group?: string;
  stale?: boolean;
  expectedPct?: number;
  aheadOfPace?: boolean;
  projectedExhaustionAt?: string;
  willLastToReset?: boolean;
}

export interface ScopedModelWindow {
  name: string;
  usedPct: number;
  remainingPct: number;
  resetsAt?: string;
  probeAfter?: string;
  expectedPct?: number;
  aheadOfPace?: boolean;
}

export interface QuotaGroupSummary {
  name: string;
  description?: string;
  fiveHour?: QuotaWindow;
  weekly?: QuotaWindow;
}

export interface ResetCreditCard {
  id: string;
  status: string;
  expiresAt?: string;
  title?: string;
  resetsLeft?: number;
  usableNow?: boolean;
  clears?: string[];
  /** What the credit resets: 'full' (5-hour + week), '5h', '7d' or a model name such as 'fable'. */
  kind?: string;
}

export interface UsageSnapshot {
  provider: ProviderId;
  accountId: string;
  plan?: string;
  seatTier?: string;
  fiveHour?: QuotaWindow;
  weekly?: QuotaWindow;
  groups?: QuotaGroupSummary[];
  scopedModels?: ScopedModelWindow[];
  resetCredits?: {
    availableCount?: number;
    cards?: ResetCreditCard[];
  };
  creditsBalance?: string;
  rejected?: {
    resetsAt?: string;
    retryAfterSeconds?: number;
  };
  fetchedAt: string;
  stale?: boolean;
  ignored?: boolean;
  error?: string;
  retryAfterAt?: string;
  source: 'api' | 'local' | 'headers' | 'cache';
}

export interface QuotaDecisionSummary {
  schemaVersion: 1;
  status: 'ready' | 'wait' | 'unknown';
  reason: string;
  limitingWindow?: 'fiveHour' | 'weekly' | 'scopedModel' | 'rejected';
  limitingScope?: string;
  usedPct?: number;
  thresholdPct?: number;
  nextResetAt?: string;
  nextResetEstimated?: boolean;
  sampleAgeSeconds?: number;
  source?: UsageSnapshot['source'];
  stale: boolean;
}

export interface AccountRecord {
  id: string;
  provider: ProviderId;
  slot: number;
  email: string;
  alias?: string;
  aliasManual?: boolean;
  displayName?: string;
  authMethod: string;
  externalIds: Record<string, string>;
  plan?: string;
  seatTier?: string;
  planExpiresAt?: string;
  loginExpiresAt?: string;
  disabled?: boolean;
  thresholdPct?: number;
  weeklyThresholdPct?: number;
  priorityTier?: number;
  quarantined?: boolean;
  quarantineReason?: string;
  quarantinedFingerprint?: string;
  addedAt: string;
  lastUsedAt?: string;
  metadata?: Record<string, unknown>;
}

export interface WorkspacePreset {
  name: string;
  description?: string;
  targets: Partial<Record<ProviderId, string>>;
  mappedDirs?: string[];
}

export interface DirMapping {
  provider: ProviderId;
  accountId: string;
  dir: string;
}

export interface AutoSwitchSettings {
  threshold: number;
  weeklyThreshold: number;
  strategy: AutoSwitchStrategy;
  cooldownSeconds: number;
  hysteresisPct: number;
  pollIntervalSeconds: number;
  model?: string;
  includeApiKeyAccounts?: boolean;
}

export interface RegistrySettings {
  codexPriorityFile?: string;
  offlineMode: boolean;
  liveIntervalSeconds: number;
  autoswitch: AutoSwitchSettings;
  claudeHeaderProbe: boolean;
  claudeFableProbe: boolean;
  claudeShareHistory: boolean;
  agyShareHistory: boolean;
}

export interface ProviderState {
  manualGlobalAccountId?: string;
  activeAccountId?: string;
  previousAccountId?: string;
}

export interface RegistryData {
  schemaVersion: number;
  providers: Record<ProviderId, ProviderState>;
  accounts: AccountRecord[];
  presets: WorkspacePreset[];
  dirMappings: DirMapping[];
  settings: RegistrySettings;
}

export interface SwitchResult {
  provider: ProviderId;
  switched: boolean;
  fromAccountId?: string;
  toAccountId: string;
  toLabel: string;
  impact: SwitchImpact;
  reason?: string;
  warnings: string[];
  daemonOutcome?: string;
}

export interface AutoSwitchEvent {
  schemaVersion: 1;
  provider: ProviderId;
  event: 'poll' | 'switch' | 'no-switch' | 'account-quarantined' | 'all-exhausted' | 'error';
  ts: string;
  fromAccountId?: string;
  toAccountId?: string;
  reason?: string;
  details?: Record<string, unknown>;
}

export type AccswErrorCode =
  | 'usage'
  | 'account_not_found'
  | 'ambiguous_query'
  | 'previous_not_found'
  | 'credential_not_found'
  | 'credential_error'
  | 'credential_write_failed'
  | 'lock_timeout'
  | 'lock_error'
  | 'oauth_error'
  | 'quota_error'
  | 'state_conflict'
  | 'confirmation_required'
  | 'unsupported_registry_version'
  | 'dependency_missing'
  | 'vault_error'
  | 'migration_error'
  | 'internal_error';

export class AccswError extends Error {
  public readonly code: AccswErrorCode;
  public readonly hint?: string;
  public readonly candidates?: Array<{ id: string; label: string; email: string; alias?: string }>;

  constructor(
    code: AccswErrorCode,
    message: string,
    opts?: {
      hint?: string;
      candidates?: Array<{ id: string; label: string; email: string; alias?: string }>;
      cause?: unknown;
    },
  ) {
    super(message, { cause: opts?.cause });
    this.name = 'AccswError';
    this.code = code;
    this.hint = opts?.hint;
    this.candidates = opts?.candidates;
  }
}

export interface JsonEnvelope<T = unknown> {
  schemaVersion: 1;
  command: string;
  data?: T;
  error?: {
    code: AccswErrorCode;
    message: string;
    hint?: string;
    candidates?: Array<{ id: string; label: string; email: string; alias?: string }>;
  };
}
