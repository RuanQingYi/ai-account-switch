import { AlertTriangle, RefreshCw, ShieldCheck, WifiOff } from 'lucide-react';
import type { HealthAlert, WorkspacePreset } from '../api/client.js';

export type ThemeChoice = 'system' | 'light' | 'dark';

export interface TopBarProps {
  offlineMode: boolean;
  loading: boolean;
  presets: WorkspacePreset[];
  alerts: HealthAlert[];
  onToggleOffline: () => void;
  onRefreshAll: () => void;
  onApplyPreset: (name: string) => void;
  onOpenSettings: () => void;
}

export function TopBar({
  offlineMode,
  loading,
  presets,
  alerts,
  onToggleOffline,
  onRefreshAll,
  onApplyPreset,
  onOpenSettings,
}: TopBarProps) {
  return (
    <header
      className="border-b px-4 py-3 flex flex-wrap items-center justify-between gap-3"
      style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
    >
      <div className="flex items-center gap-3">
        <div
          className="w-8 h-8 rounded-lg flex items-center justify-center text-white font-bold text-sm"
          style={{ background: 'var(--accent-agy)' }}
        >
          AS
        </div>
        <div>
          <div className="font-semibold text-base leading-tight">AI Account Switch</div>
          <div className="text-xs font-mono-data" style={{ color: 'var(--ink-muted)' }}>
            accsw mission control
          </div>
        </div>
      </div>

      <div className="flex flex-wrap items-center gap-2">
        {alerts.length > 0 ? (
          <span
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border"
            style={{
              borderColor: 'var(--health-warn)',
              color: 'var(--health-warn)',
              background: 'var(--bg-subtle)',
            }}
          >
            <AlertTriangle size={14} />
            {alerts.length} alert{alerts.length > 1 ? 's' : ''}
          </span>
        ) : (
          <span
            className="inline-flex items-center gap-1.5 px-2.5 py-1 rounded-md text-xs font-medium border"
            style={{
              borderColor: 'var(--border-hairline)',
              color: 'var(--health-ok)',
              background: 'var(--bg-subtle)',
            }}
          >
            <ShieldCheck size={14} />
            Healthy
          </span>
        )}

        {presets.length > 0 && (
          <select
            aria-label="Apply workspace preset"
            defaultValue=""
            onChange={(e) => {
              if (e.target.value) {
                onApplyPreset(e.target.value);
                e.target.value = '';
              }
            }}
            className="px-2.5 py-1.5 text-xs rounded-md border cursor-pointer"
            style={{
              borderColor: 'var(--border-hairline)',
              background: 'var(--bg-subtle)',
              color: 'var(--ink-primary)',
            }}
          >
            <option value="" disabled>
              Apply preset...
            </option>
            {presets.map((p) => (
              <option key={p.name} value={p.name}>
                Preset: {p.name}
              </option>
            ))}
          </select>
        )}

        <button
          type="button"
          onClick={onToggleOffline}
          className="inline-flex items-center gap-1.5 px-2.5 py-1.5 text-xs font-medium rounded-md border cursor-pointer"
          style={{
            borderColor: offlineMode ? 'var(--health-warn)' : 'var(--border-hairline)',
            background: 'var(--bg-subtle)',
            color: offlineMode ? 'var(--health-warn)' : 'var(--ink-primary)',
          }}
        >
          <WifiOff size={13} />
          {offlineMode ? 'Offline mode' : 'API mode'}
        </button>

        <button
          type="button"
          onClick={onRefreshAll}
          disabled={loading}
          className="inline-flex items-center gap-1.5 px-3 py-1.5 text-xs font-medium rounded-md text-white border-0 cursor-pointer disabled:opacity-60"
          style={{ background: 'var(--accent-agy)' }}
        >
          <RefreshCw size={13} className={loading ? 'animate-spin' : ''} />
          Refresh all
        </button>

        <button
          type="button"
          onClick={onOpenSettings}
          className="px-2.5 py-1.5 text-xs font-medium rounded-md border cursor-pointer"
          style={{
            borderColor: 'var(--border-hairline)',
            background: 'var(--bg-subtle)',
            color: 'var(--ink-primary)',
          }}
        >
          Settings
        </button>
      </div>
    </header>
  );
}
