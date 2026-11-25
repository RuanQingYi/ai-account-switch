import { useState } from 'react';
import {
  type AccountWithUsage,
  type DoctorReport,
  type MigrateReport,
  type ProviderId,
  type RegistrySettings,
  type WorkspacePreset,
} from '../api/client.js';

export function PresetManager({
  presets,
  accountsByProvider,
  onSavePreset,
  onApplyPreset,
  onDeletePreset,
}: {
  presets: WorkspacePreset[];
  accountsByProvider: Record<ProviderId, AccountWithUsage[]>;
  onSavePreset: (preset: WorkspacePreset) => void;
  onApplyPreset: (name: string) => void;
  onDeletePreset: (name: string) => void;
}) {
  const [name, setName] = useState('');
  const [claudeId, setClaudeId] = useState('');
  const [codexId, setCodexId] = useState('');
  const [agyId, setAgyId] = useState('');

  return (
    <div className="flex flex-col gap-4">
      <form
        className="p-4 rounded-lg border grid grid-cols-1 md:grid-cols-5 gap-3 items-end"
        style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
        onSubmit={(e) => {
          e.preventDefault();
          if (!name.trim()) return;
          onSavePreset({
            name: name.trim(),
            targets: {
              ...(claudeId ? { claude: claudeId } : {}),
              ...(codexId ? { codex: codexId } : {}),
              ...(agyId ? { antigravity: agyId } : {}),
            },
          });
          setName('');
        }}
      >
        <div className="flex flex-col gap-1">
          <label className="text-xs font-medium">Preset name</label>
          <input
            type="text"
            value={name}
            onChange={(e) => setName(e.target.value)}
            placeholder="e.g. work"
            className="px-2.5 py-1.5 text-sm rounded border"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          />
        </div>
        {(['claude', 'codex', 'antigravity'] as const).map((pid) => {
          const val = pid === 'claude' ? claudeId : pid === 'codex' ? codexId : agyId;
          const setVal = pid === 'claude' ? setClaudeId : pid === 'codex' ? setCodexId : setAgyId;
          return (
            <div key={pid} className="flex flex-col gap-1">
              <label className="text-xs font-medium capitalize">{pid}</label>
              <select
                value={val}
                onChange={(e) => setVal(e.target.value)}
                className="px-2.5 py-1.5 text-sm rounded border"
                style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
              >
                <option value="">(skip)</option>
                {accountsByProvider[pid].map((a) => (
                  <option key={a.account.id} value={a.account.id}>
                    {a.account.alias || a.account.email}
                  </option>
                ))}
              </select>
            </div>
          );
        })}
        <button
          type="submit"
          className="px-3 py-2 text-sm font-medium rounded text-white border-0 cursor-pointer"
          style={{ background: 'var(--accent-agy)' }}
        >
          Save preset
        </button>
      </form>

      <div className="grid grid-cols-1 md:grid-cols-2 gap-3">
        {presets.map((p) => (
          <div
            key={p.name}
            className="p-4 rounded-lg border flex items-center justify-between gap-3"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
          >
            <div>
              <div className="font-semibold text-sm">{p.name}</div>
              <div className="text-xs font-mono-data" style={{ color: 'var(--ink-muted)' }}>
                {Object.entries(p.targets)
                  .map(([k, v]) => `${k}: ${v}`)
                  .join(' | ') || 'No targets'}
              </div>
            </div>
            <div className="flex gap-2">
              <button
                type="button"
                onClick={() => onApplyPreset(p.name)}
                className="px-3 py-1.5 text-xs font-medium rounded text-white border-0 cursor-pointer"
                style={{ background: 'var(--accent-codex)' }}
              >
                Apply preset
              </button>
              <button
                type="button"
                onClick={() => onDeletePreset(p.name)}
                className="px-2.5 py-1.5 text-xs rounded border cursor-pointer"
                style={{ borderColor: 'var(--border-hairline)', color: 'var(--health-crit)' }}
              >
                Delete
              </button>
            </div>
          </div>
        ))}
      </div>
    </div>
  );
}

export function AutoSwitchPanel({
  settings,
  running,
  events,
  onToggleRunning,
  onRunTick,
  onUpdateSettings,
}: {
  settings: RegistrySettings;
  running: boolean;
  events: Array<{ provider: ProviderId; event: string; ts: string; reason?: string }>;
  onToggleRunning: (next: boolean) => void;
  onRunTick: (dryRun: boolean) => void;
  onUpdateSettings: (patch: Record<string, unknown>) => void;
}) {
  return (
    <div className="flex flex-col gap-4">
      <div
        className="p-4 rounded-lg border flex flex-wrap items-center justify-between gap-3"
        style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
      >
        <div>
          <div className="font-semibold text-sm">
            Auto-Switch Engine: {running ? 'Running (60s)' : 'Stopped'}
          </div>
          <div className="text-xs" style={{ color: 'var(--ink-muted)' }}>
            Shared across Claude Code, Codex, and Antigravity.
          </div>
        </div>
        <div className="flex gap-2">
          <button
            type="button"
            onClick={() => onRunTick(true)}
            className="px-3 py-1.5 text-xs rounded border cursor-pointer"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          >
            Dry-run tick
          </button>
          <button
            type="button"
            onClick={() => onRunTick(false)}
            className="px-3 py-1.5 text-xs rounded border cursor-pointer"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          >
            Run 1 tick
          </button>
          <button
            type="button"
            onClick={() => onToggleRunning(!running)}
            className="px-3 py-1.5 text-xs font-medium rounded text-white border-0 cursor-pointer"
            style={{ background: running ? 'var(--health-crit)' : 'var(--accent-codex)' }}
          >
            {running ? 'Stop engine' : 'Start engine'}
          </button>
        </div>
      </div>

      <div
        className="p-4 rounded-lg border grid grid-cols-1 md:grid-cols-4 gap-3"
        style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
      >
        <div className="flex flex-col gap-1">
          <label className="text-xs font-medium">Strategy</label>
          <select
            value={settings.autoswitch.strategy}
            onChange={(e) => onUpdateSettings({ autoswitch: { strategy: e.target.value } })}
            className="px-2.5 py-1.5 text-sm rounded border"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          >
            <option value="best">best (most headroom)</option>
            <option value="weekly-first">weekly-first</option>
            <option value="consume-first">consume-first</option>
            <option value="priority-consume-first">priority-consume-first</option>
          </select>
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-xs font-medium">5H Threshold (%)</label>
          <input
            type="number"
            min={50}
            max={99.9}
            step={1}
            defaultValue={settings.autoswitch.threshold}
            onBlur={(e) =>
              onUpdateSettings({ autoswitch: { threshold: Number(e.target.value) } })
            }
            className="px-2.5 py-1.5 text-sm rounded border tabular-nums"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-xs font-medium">Weekly Threshold (%)</label>
          <input
            type="number"
            min={50}
            max={99.9}
            step={1}
            defaultValue={settings.autoswitch.weeklyThreshold}
            onBlur={(e) =>
              onUpdateSettings({ autoswitch: { weeklyThreshold: Number(e.target.value) } })
            }
            className="px-2.5 py-1.5 text-sm rounded border tabular-nums"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          />
        </div>
        <div className="flex flex-col gap-1">
          <label className="text-xs font-medium">Cooldown (sec)</label>
          <input
            type="number"
            min={0}
            max={86400}
            step={30}
            defaultValue={settings.autoswitch.cooldownSeconds}
            onBlur={(e) =>
              onUpdateSettings({ autoswitch: { cooldownSeconds: Number(e.target.value) } })
            }
            className="px-2.5 py-1.5 text-sm rounded border tabular-nums"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          />
        </div>
      </div>

      <div
        className="p-4 rounded-lg border"
        style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
      >
        <div className="text-xs font-semibold mb-2">Recent Engine Events</div>
        {events.length === 0 ? (
          <div className="text-xs" style={{ color: 'var(--ink-muted)' }}>
            No events recorded yet.
          </div>
        ) : (
          <div className="flex flex-col gap-1 font-mono-data text-xs max-h-56 overflow-auto">
            {events
              .slice()
              .reverse()
              .map((ev, i) => (
                <div key={`${ev.ts}-${i}`}>
                  [{ev.ts.slice(11, 19)}] <strong>{ev.provider}</strong>: {ev.event}{' '}
                  {ev.reason ? `(${ev.reason})` : ''}
                </div>
              ))}
          </div>
        )}
      </div>
    </div>
  );
}

export function MigrateDoctorView({
  migrateReport,
  doctorReport,
  onRunMigrate,
  onRunDoctor,
}: {
  migrateReport: MigrateReport | null;
  doctorReport: DoctorReport | null;
  onRunMigrate: (source: string, dryRun: boolean) => void;
  onRunDoctor: () => void;
}) {
  return (
    <div className="grid grid-cols-1 lg:grid-cols-2 gap-4">
      <section
        className="p-4 rounded-lg border flex flex-col gap-3"
        style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
      >
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold m-0">Legacy Migration (Read-only)</h2>
            <p className="text-xs m-0" style={{ color: 'var(--ink-muted)' }}>
              Import accounts from cswap, codex-auth, and agy-auth without altering original files.
            </p>
          </div>
          <div className="flex gap-2">
            <button
              type="button"
              onClick={() => onRunMigrate('all', true)}
              className="px-2.5 py-1.5 text-xs rounded border cursor-pointer"
              style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
            >
              Preview all
            </button>
            <button
              type="button"
              onClick={() => onRunMigrate('all', false)}
              className="px-3 py-1.5 text-xs font-medium rounded text-white border-0 cursor-pointer"
              style={{ background: 'var(--accent-agy)' }}
            >
              Import all
            </button>
          </div>
        </div>
        {migrateReport && (
          <div className="text-xs flex flex-col gap-1.5">
            <div className="font-medium">
              {migrateReport.dryRun ? 'Dry-run:' : 'Applied:'} {migrateReport.importedCount} imported,{' '}
              {migrateReport.skippedCount} skipped, {migrateReport.errorCount} errors
            </div>
            {migrateReport.items.map((item, idx) => (
              <div
                key={idx}
                className="px-2 py-1 rounded border flex justify-between"
                style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
              >
                <span>
                  [{item.source}] {item.alias || item.email}
                </span>
                <span>{item.status}</span>
              </div>
            ))}
          </div>
        )}
      </section>

      <section
        className="p-4 rounded-lg border flex flex-col gap-3"
        style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-surface)' }}
      >
        <div className="flex items-center justify-between">
          <div>
            <h2 className="text-sm font-semibold m-0">System Doctor</h2>
            <p className="text-xs m-0" style={{ color: 'var(--ink-muted)' }}>
              Verify CLI binaries, OS keyring/DPAPI, daemon socket, and drift.
            </p>
          </div>
          <button
            type="button"
            onClick={onRunDoctor}
            className="px-3 py-1.5 text-xs font-medium rounded border cursor-pointer"
            style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
          >
            Run Doctor
          </button>
        </div>
        {doctorReport && (
          <div className="flex flex-col gap-1.5 text-xs">
            {doctorReport.checks.map((chk) => (
              <div
                key={chk.id}
                className="px-2.5 py-1.5 rounded border flex justify-between gap-2"
                style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
              >
                <span className="font-medium">{chk.label}</span>
                <span
                  style={{
                    color:
                      chk.status === 'ok'
                        ? 'var(--health-ok)'
                        : chk.status === 'warn'
                          ? 'var(--health-warn)'
                          : 'var(--health-crit)',
                  }}
                >
                  {chk.detail}
                </span>
              </div>
            ))}
          </div>
        )}
      </section>
    </div>
  );
}
