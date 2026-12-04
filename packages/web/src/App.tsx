import { useCallback, useEffect, useMemo, useRef, useState } from 'react';
import {
  type AccountWithUsage,
  type DoctorReport,
  type MigrateReport,
  type ProviderId,
  type SystemStatePayload,
  apiClient,
  formatCountdown,
} from './api/client.js';
import { AccountTable } from './components/AccountTable.js';
import { ConfirmDialog } from './components/ConfirmDialog.js';
import { ResetCreditModal } from './components/ResetCreditModal.js';
import { type ThemeChoice, TopBar } from './components/TopBar.js';
import { AutoSwitchPanel, MigrateDoctorView, PresetManager } from './components/WorkspacePanels.js';

type ActiveTab = 'overview' | 'presets' | 'autoswitch' | 'migrate' | 'settings';

function getSystemScheme(): 'light' | 'dark' {
  return window.matchMedia('(prefers-color-scheme: dark)').matches ? 'dark' : 'light';
}

function readStoredTheme(): ThemeChoice {
  try {
    const val = localStorage.getItem('color-scheme');
    if (val === 'light' || val === 'dark') return val;
  } catch {
    // ignore
  }
  return 'system';
}

export function App() {
  const [state, setState] = useState<SystemStatePayload | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [toast, setToast] = useState<string | null>(null);
  const [activeTab, setActiveTab] = useState<ActiveTab>('overview');
  const [providerFilter, setProviderFilter] = useState<'all' | ProviderId>('all');
  const [search, setSearch] = useState('');
  const [busyId, setBusyId] = useState<string | null>(null);
  const [nowMs, setNowMs] = useState(() => Date.now());
  const [theme, setTheme] = useState<ThemeChoice>(readStoredTheme);
  const [systemScheme, setSystemScheme] = useState<'light' | 'dark'>(getSystemScheme);

  const [resetTarget, setResetTarget] = useState<AccountWithUsage | null>(null);
  const [deleteTarget, setDeleteTarget] = useState<AccountWithUsage | null>(null);
  const [migrateReport, setMigrateReport] = useState<MigrateReport | null>(null);
  const [doctorReport, setDoctorReport] = useState<DoctorReport | null>(null);
  const [tokenInput, setTokenInput] = useState('');

  const settingsDialogRef = useRef<HTMLDialogElement>(null);

  const applyThemeChoice = useCallback((next: ThemeChoice) => {
    setTheme(next);
    const meta = document.querySelector('meta[name="color-scheme"]');
    try {
      if (next === 'system') {
        localStorage.removeItem('color-scheme');
        if (meta) meta.setAttribute('content', 'light dark');
      } else {
        localStorage.setItem('color-scheme', next);
        if (meta) meta.setAttribute('content', next);
      }
    } catch {
      if (meta) meta.setAttribute('content', next === 'system' ? 'light dark' : next);
    }
  }, []);

  useEffect(() => {
    const mq = window.matchMedia('(prefers-color-scheme: dark)');
    const onMq = () => setSystemScheme(mq.matches ? 'dark' : 'light');
    const onStorage = (e: StorageEvent) => {
      if (e.key === 'color-scheme') setTheme(readStoredTheme());
    };
    mq.addEventListener('change', onMq);
    window.addEventListener('storage', onStorage);
    return () => {
      mq.removeEventListener('change', onMq);
      window.removeEventListener('storage', onStorage);
    };
  }, []);

  const loadState = useCallback(async (refresh = false) => {
    try {
      setError(null);
      const next = await apiClient.getState({ refresh });
      setState(next);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadState(false);
    const tick = setInterval(() => setNowMs(Date.now()), 1000);

    const token = apiClient.getToken();
    const sseUrl = token
      ? `/api/v1/events?token=${encodeURIComponent(token)}`
      : '/api/v1/events';
    const es = new EventSource(sseUrl, { withCredentials: true });
    es.onmessage = (ev) => {
      try {
        const msg = JSON.parse(ev.data) as { type?: string };
        if (msg.type === 'state_updated' || msg.type === 'switch' || msg.type === 'autoswitch_tick') {
          void loadState(false);
        }
      } catch {
        // ignore
      }
    };

    return () => {
      clearInterval(tick);
      es.close();
    };
  }, [loadState]);

  const showToast = (msg: string) => {
    setToast(msg);
    setTimeout(() => setToast((cur) => (cur === msg ? null : cur)), 5000);
  };

  const handleRefreshAll = async () => {
    setLoading(true);
    try {
      const next = await apiClient.refreshAll({ force: true });
      setState(next);
      showToast('Usage refreshed.');
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setLoading(false);
    }
  };

  const handleSwitch = async (provider: ProviderId, accountId: string, relaunch = false) => {
    setBusyId(accountId);
    try {
      const res = await apiClient.switchAccount({ provider, accountId, relaunch });
      showToast(`Switched ${provider} -> ${res.toLabel} (${res.impact})`);
      await loadState(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleRotate = async (provider: ProviderId) => {
    setBusyId(provider);
    try {
      const res = await apiClient.rotateProvider({ provider });
      showToast(
        res.switched
          ? `Rotated ${provider} -> ${res.toLabel}`
          : `${provider}: ${res.reason ?? 'already healthy'}`,
      );
      await loadState(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const handleCapture = async (provider: ProviderId) => {
    setBusyId(`capture-${provider}`);
    try {
      await apiClient.captureAccount({ provider });
      showToast(`Captured active ${provider} login.`);
      await loadState(false);
    } catch (err) {
      setError(err instanceof Error ? err.message : String(err));
    } finally {
      setBusyId(null);
    }
  };

  const filteredRows = useMemo(() => {
    if (!state) return [];
    const list =
      providerFilter === 'all'
        ? [
            ...state.providers.claude.accounts,
            ...state.providers.codex.accounts,
            ...state.providers.antigravity.accounts,
          ]
        : state.providers[providerFilter].accounts;
    const q = search.trim().toLowerCase();
    if (!q) return list;
    return list.filter(
      (r) =>
        r.account.email.toLowerCase().includes(q) ||
        (r.account.alias ?? '').toLowerCase().includes(q) ||
        (r.account.externalIds.projectId ?? '').toLowerCase().includes(q),
    );
  }, [state, providerFilter, search]);

  return (
    <div className="min-h-screen flex flex-col">
      <TopBar
        offlineMode={Boolean(state?.settings.offlineMode)}
        loading={loading}
        presets={state?.presets ?? []}
        alerts={state?.alerts ?? []}
        onToggleOffline={async () => {
          if (!state) return;
          await apiClient.updateSettings({ offlineMode: !state.settings.offlineMode });
          await loadState(false);
        }}
        onRefreshAll={handleRefreshAll}
        onApplyPreset={async (name) => {
          try {
            const res = await apiClient.applyPreset(name);
            showToast(`Applied preset "${name}" (${res.results.length} providers).`);
            await loadState(false);
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          }
        }}
        onOpenSettings={() => settingsDialogRef.current?.showModal()}
      />

      <main className="max-w-7xl w-full mx-auto px-4 py-5 flex flex-col gap-5">
        {error && (
          <div
            role="alert"
            className="p-3 rounded-md border text-sm flex justify-between items-center"
            style={{
              borderColor: 'var(--health-crit)',
              background: 'var(--bg-surface)',
              color: 'var(--health-crit)',
            }}
          >
            <span>{error}</span>
            <button type="button" onClick={() => setError(null)} className="text-xs underline cursor-pointer bg-transparent border-0 text-inherit">
              Dismiss
            </button>
          </div>
        )}

        {toast && (
          <div
            role="status"
            className="p-3 rounded-md border text-sm"
            style={{
              borderColor: 'var(--health-ok)',
              background: 'var(--bg-surface)',
              color: 'var(--health-ok)',
            }}
          >
            {toast}
          </div>
        )}

        {state && state.alerts.length > 0 && (
          <section className="flex flex-col gap-2" aria-label="Health radar alerts">
            {state.alerts.map((a) => (
              <div
                key={a.id}
                className="px-3 py-2 rounded-md border text-xs flex justify-between gap-2"
                style={{
                  borderColor:
                    a.severity === 'critical' ? 'var(--health-crit)' : 'var(--health-warn)',
                  background: 'var(--bg-surface)',
                }}
              >
                <span>
                  <strong>{a.title}</strong> — {a.detail}
                </span>
                <span className="uppercase font-mono-data">{a.provider}</span>
              </div>
            ))}
          </section>
        )}

        {state && (
          <section className="grid grid-cols-1 md:grid-cols-3 gap-3" aria-label="Active CLI summary">
            {(['claude', 'codex', 'antigravity'] as const).map((pid) => {
              const prov = state.providers[pid];
              const active = prov.accounts.find((a) => a.active);
              const accent =
                pid === 'claude'
                  ? 'var(--accent-claude)'
                  : pid === 'codex'
                    ? 'var(--accent-codex)'
                    : 'var(--accent-agy)';
              return (
                <div
                  key={pid}
                  className="p-4 rounded-lg border flex flex-col gap-3"
                  style={{
                    borderColor: 'var(--border-hairline)',
                    background: 'var(--bg-surface)',
                    borderTop: `3px solid ${accent}`,
                  }}
                >
                  <div className="flex items-start justify-between gap-2">
                    <div>
                      <div className="text-sm font-semibold">{prov.displayName}</div>
                      <div className="text-xs" style={{ color: 'var(--ink-muted)' }}>
                        {active
                          ? active.account.alias || active.account.email
                          : 'No active account'}
                      </div>
                    </div>
                    <span
                      className="text-[11px] px-2 py-0.5 rounded border"
                      style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
                    >
                      {pid === 'claude' ? 'Hot-switch' : pid === 'codex' ? 'Daemon reload / Restart' : 'CLI + Desktop'}
                    </span>
                  </div>

                  {active && (
                    <div className="grid grid-cols-2 gap-2 text-xs tabular-nums">
                      <div className="p-2 rounded" style={{ background: 'var(--bg-subtle)' }}>
                        <div style={{ color: 'var(--ink-muted)' }}>5H window</div>
                        <div className="font-semibold">
                          {active.usage?.fiveHour
                            ? `${Math.round(active.usage.fiveHour.remainingPct)}% left`
                            : '-'}
                        </div>
                        <div style={{ color: 'var(--ink-muted)' }}>
                          {formatCountdown(active.usage?.fiveHour?.resetsAt, nowMs)}
                        </div>
                      </div>
                      <div className="p-2 rounded" style={{ background: 'var(--bg-subtle)' }}>
                        <div style={{ color: 'var(--ink-muted)' }}>Weekly</div>
                        <div className="font-semibold">
                          {active.usage?.weekly
                            ? `${Math.round(active.usage.weekly.remainingPct)}% left`
                            : '-'}
                        </div>
                        <div style={{ color: 'var(--ink-muted)' }}>
                          {formatCountdown(active.usage?.weekly?.resetsAt, nowMs)}
                        </div>
                      </div>
                    </div>
                  )}

                  <div className="flex gap-2 mt-auto">
                    <button
                      type="button"
                      disabled={prov.accounts.length < 2 || busyId === pid}
                      onClick={() => handleRotate(pid)}
                      className="flex-1 px-2.5 py-1.5 text-xs font-medium rounded text-white border-0 cursor-pointer disabled:opacity-40"
                      style={{ background: accent }}
                    >
                      Rotate best
                    </button>
                    <button
                      type="button"
                      disabled={busyId === `capture-${pid}`}
                      onClick={() => handleCapture(pid)}
                      className="px-2.5 py-1.5 text-xs rounded border cursor-pointer"
                      style={{
                        borderColor: 'var(--border-hairline)',
                        background: 'var(--bg-subtle)',
                        color: 'var(--ink-primary)',
                      }}
                    >
                      Capture current
                    </button>
                  </div>
                </div>
              );
            })}
          </section>
        )}

        <nav
          className="flex flex-wrap items-center gap-1 border-b pb-2"
          style={{ borderColor: 'var(--border-hairline)' }}
          aria-label="Workspace sections"
        >
          {(
            [
              ['overview', 'Accounts'],
              ['presets', 'Workspace Presets'],
              ['autoswitch', 'Auto-Switch'],
              ['migrate', 'Migrate & Doctor'],
            ] as const
          ).map(([id, label]) => (
            <button
              key={id}
              type="button"
              onClick={() => setActiveTab(id)}
              className="px-3 py-1.5 text-sm font-medium rounded-md border-0 cursor-pointer"
              style={{
                background: activeTab === id ? 'var(--bg-surface)' : 'transparent',
                color: activeTab === id ? 'var(--ink-primary)' : 'var(--ink-muted)',
                outline: activeTab === id ? '1px solid var(--border-hairline)' : 'none',
              }}
            >
              {label}
            </button>
          ))}
        </nav>

        {activeTab === 'overview' && state && (
          <div className="flex flex-col gap-3">
            <div className="flex flex-wrap items-center justify-between gap-3">
              <div className="flex flex-wrap gap-1.5">
                {(['all', 'claude', 'codex', 'antigravity'] as const).map((p) => (
                  <button
                    key={p}
                    type="button"
                    onClick={() => setProviderFilter(p)}
                    className="px-2.5 py-1 text-xs font-medium rounded-md border cursor-pointer capitalize"
                    style={{
                      borderColor:
                        providerFilter === p ? 'var(--accent-agy)' : 'var(--border-hairline)',
                      background: providerFilter === p ? 'var(--bg-surface)' : 'var(--bg-subtle)',
                      color: 'var(--ink-primary)',
                    }}
                  >
                    {p}
                  </button>
                ))}
              </div>
              <div className="flex flex-wrap items-center gap-2">
                <input
                  type="search"
                  value={search}
                  onChange={(e) => setSearch(e.target.value)}
                  placeholder="Filter by email, alias, project..."
                  aria-label="Filter accounts"
                  className="px-3 py-1.5 text-xs rounded-md border w-56"
                  style={{
                    borderColor: 'var(--border-hairline)',
                    background: 'var(--bg-surface)',
                    color: 'var(--ink-primary)',
                  }}
                />
                <form
                  className="flex items-center gap-1"
                  onSubmit={async (e) => {
                    e.preventDefault();
                    if (!tokenInput.trim()) return;
                    try {
                      await apiClient.addClaudeToken({ token: tokenInput.trim() });
                      setTokenInput('');
                      showToast('Added Claude token.');
                      await loadState(false);
                    } catch (err) {
                      setError(err instanceof Error ? err.message : String(err));
                    }
                  }}
                >
                  <input
                    type="password"
                    value={tokenInput}
                    onChange={(e) => setTokenInput(e.target.value)}
                    placeholder="Add Claude sk-ant-..."
                    aria-label="Add Claude token"
                    className="px-2.5 py-1.5 text-xs rounded-md border w-44"
                    style={{
                      borderColor: 'var(--border-hairline)',
                      background: 'var(--bg-surface)',
                    }}
                  />
                  <button
                    type="submit"
                    className="px-2.5 py-1.5 text-xs rounded-md border cursor-pointer"
                    style={{
                      borderColor: 'var(--border-hairline)',
                      background: 'var(--bg-subtle)',
                    }}
                  >
                    Add token
                  </button>
                </form>
              </div>
            </div>

            <AccountTable
              rows={filteredRows}
              nowMs={nowMs}
              busyId={busyId}
              onSwitch={handleSwitch}
              onUpdateAccount={async (provider, accountId, patch) => {
                try {
                  await apiClient.updateAccount(provider, accountId, patch);
                  await loadState(false);
                } catch (err) {
                  setError(err instanceof Error ? err.message : String(err));
                }
              }}
              onOpenResetCredit={(row) => setResetTarget(row)}
              onRequestDelete={(row) => setDeleteTarget(row)}
            />
          </div>
        )}

        {activeTab === 'presets' && state && (
          <PresetManager
            presets={state.presets}
            accountsByProvider={{
              claude: state.providers.claude.accounts,
              codex: state.providers.codex.accounts,
              antigravity: state.providers.antigravity.accounts,
            }}
            onSavePreset={async (preset) => {
              await apiClient.upsertPreset(preset);
              showToast(`Saved preset "${preset.name}".`);
              await loadState(false);
            }}
            onApplyPreset={async (name) => {
              const res = await apiClient.applyPreset(name);
              showToast(`Applied preset "${name}" (${res.results.length} providers).`);
              await loadState(false);
            }}
            onDeletePreset={async (name) => {
              await apiClient.deletePreset(name);
              await loadState(false);
            }}
          />
        )}

        {activeTab === 'autoswitch' && state && (
          <AutoSwitchPanel
            settings={state.settings}
            running={state.autoSwitch.running}
            events={state.autoSwitch.recentEvents}
            onToggleRunning={async (running) => {
              await apiClient.toggleAutoSwitch(running);
              await loadState(false);
            }}
            onRunTick={async (dryRun) => {
              const res = await apiClient.tickAutoSwitch(dryRun);
              showToast(`Auto-switch tick complete (${res.events.length} provider(s)).`);
              await loadState(false);
            }}
            onUpdateSettings={async (patch) => {
              await apiClient.updateSettings(patch);
              await loadState(false);
            }}
          />
        )}

        {activeTab === 'migrate' && (
          <MigrateDoctorView
            migrateReport={migrateReport}
            doctorReport={doctorReport}
            onRunMigrate={async (source, dryRun) => {
              const rep = await apiClient.migrate(source, dryRun);
              setMigrateReport(rep);
              if (!dryRun) await loadState(false);
            }}
            onRunDoctor={async () => {
              const rep = await apiClient.doctor();
              setDoctorReport(rep);
            }}
          />
        )}
      </main>

      <ResetCreditModal
        target={resetTarget}
        busy={busyId === 'redeem'}
        onClose={() => setResetTarget(null)}
        onConfirmRedeem={async (accountId, creditId, redeemRequestId) => {
          setBusyId('redeem');
          try {
            const res = await apiClient.redeemResetCredit({
              accountId,
              creditId,
              redeemRequestId,
              confirmed: true,
            });
            showToast(`Reset credit outcome: ${res.outcome}`);
            setResetTarget(null);
            await loadState(true);
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          } finally {
            setBusyId(null);
          }
        }}
      />

      <ConfirmDialog
        open={Boolean(deleteTarget)}
        title="Remove stored account?"
        description={
          deleteTarget
            ? `Remove ${deleteTarget.account.alias || deleteTarget.account.email} (${deleteTarget.account.provider}) from accsw vault? Live CLI login files are left intact.`
            : ''
        }
        confirmLabel="Remove account"
        destructive
        onCancel={() => setDeleteTarget(null)}
        onConfirm={async () => {
          if (!deleteTarget) return;
          try {
            await apiClient.deleteAccount(deleteTarget.account.provider, deleteTarget.account.id);
            showToast(`Removed ${deleteTarget.account.email}.`);
            setDeleteTarget(null);
            await loadState(false);
          } catch (err) {
            setError(err instanceof Error ? err.message : String(err));
          }
        }}
      />

      <dialog ref={settingsDialogRef} aria-labelledby="settings-dialog-title">
        <div className="p-5 flex flex-col gap-4">
          <h1 id="settings-dialog-title" className="text-base font-semibold m-0">
            Dashboard Settings
          </h1>
          <div className="flex flex-col gap-2">
            <span className="text-xs font-medium">Color scheme</span>
            <div className="flex flex-col gap-1.5 text-sm">
              {(
                [
                  ['system', `System (Currently ${systemScheme})`],
                  ['light', 'Light'],
                  ['dark', 'Dark'],
                ] as const
              ).map(([value, label]) => (
                <label key={value} className="flex items-center gap-2 cursor-pointer">
                  <input
                    type="radio"
                    name="theme-choice"
                    checked={theme === value}
                    onChange={() => applyThemeChoice(value)}
                  />
                  <span>{label}</span>
                </label>
              ))}
            </div>
          </div>

          {state && (
            <div className="flex flex-col gap-2 pt-2 border-t text-sm" style={{ borderColor: 'var(--border-hairline)' }}>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={state.settings.claudeHeaderProbe}
                  onChange={async (e) => {
                    await apiClient.updateSettings({ claudeHeaderProbe: e.target.checked });
                    await loadState(false);
                  }}
                />
                <span>Enable Claude setup-token 1-token header probe</span>
              </label>
              <label className="flex items-center gap-2 cursor-pointer">
                <input
                  type="checkbox"
                  checked={state.settings.claudeShareHistory}
                  onChange={async (e) => {
                    await apiClient.updateSettings({ claudeShareHistory: e.target.checked });
                    await loadState(false);
                  }}
                />
                <span>Share conversation history across Claude session runs</span>
              </label>
            </div>
          )}

          <div className="flex justify-end pt-2">
            <button
              type="button"
              onClick={() => settingsDialogRef.current?.close()}
              className="px-3 py-1.5 text-sm rounded-md border cursor-pointer"
              style={{
                borderColor: 'var(--border-hairline)',
                background: 'var(--bg-subtle)',
                color: 'var(--ink-primary)',
              }}
            >
              Close
            </button>
          </div>
        </div>
      </dialog>
    </div>
  );
}
