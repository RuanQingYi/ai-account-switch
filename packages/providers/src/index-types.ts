import type { AccountRecord, ProviderId, SwitchResult, UsageSnapshot } from '@accsw/core';

export interface CaptureOptions {
  slot: number;
  alias?: string;
  emailOverride?: string;
  target?: 'all' | 'cli' | 'desktop';
  gcpProject?: string;
  gcpRegion?: string;
}

export interface SwitchOptions {
  pinGlobal?: boolean;
  automatic?: boolean;
  fromAccountId?: string;
  fromAccountEmail?: string;
  target?: 'all' | 'cli' | 'desktop';
  relaunch?: boolean;
  closeDesktop?: boolean;
  restartDaemon?: boolean;
  force?: boolean;
}

export interface UsageFetchOptions {
  offline?: boolean;
  claudeHeaderProbe?: boolean;
  claudeFableProbe?: boolean;
}

export interface ProviderAdapter {
  readonly id: ProviderId;
  readonly displayName: string;
  captureCurrentAccount(opts: CaptureOptions): Promise<{
    account: AccountRecord;
    payloadSerialized: string;
  }>;
  switchToAccount(
    target: AccountRecord,
    targetPayloadSerialized: string,
    opts: SwitchOptions & {
      saveOutgoing?: (livePayloadSerialized: string, fingerprint: string | null) => Promise<void>;
      saveRotatedTarget?: (newPayloadSerialized: string) => Promise<void>;
    },
  ): Promise<SwitchResult>;
  fetchUsage(
    account: AccountRecord,
    payloadSerialized: string,
    opts: UsageFetchOptions,
  ): Promise<{
    snapshot: UsageSnapshot;
    updatedPayloadSerialized?: string;
    quarantined?: string;
  }>;
  syncLivePayloadIfActive?(
    account: AccountRecord,
    vaultPayloadSerialized: string,
  ): Promise<string | null>;
  persistActivePayload?(
    account: AccountRecord,
    updatedPayloadSerialized: string,
  ): Promise<void>;
}
