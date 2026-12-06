import { useId, useState } from 'react';
import {
  type AccountWithUsage,
  type ProviderId,
  type QuotaWindow,
  describeQuotaDecision,
  formatCountdown,
} from '../api/client.js';

export interface AccountTableProps {
  rows: AccountWithUsage[];
  nowMs: number;
  busyId: string | null;
  onSwitch: (provider: ProviderId, accountId: string, relaunch?: boolean) => void;
  onUpdateAccount: (
    provider: ProviderId,
    accountId: string,
    patch: { alias?: string | null; disabled?: boolean; thresholdPct?: number | null },
  ) => void;
  onOpenResetCredit: (row: AccountWithUsage) => void;
  onRequestDelete: (row: AccountWithUsage) => void;
}

function QuotaMeter({ win, stale, nowMs }: { win?: QuotaWindow; stale?: boolean; nowMs: number }) {
  if (!win) return <span style={{ color: 'var(--ink-muted)' }}>-</span>;
  const rem = Math.max(0, Math.min(100, Math.round(win.remainingPct)));
  const color =
    rem <= 10 ? 'var(--health-crit)' : rem <= 25 ? 'var(--health-warn)' : 'var(--health-ok)';
  return (
    <div className="flex flex-col gap-1 min-w-[115px]">
      <div className="flex justify-between text-xs tabular-nums">
        <span className="font-medium">
          {rem}% left{stale || win.stale ? '*' : ''}
        </span>
        <span style={{ color: 'var(--ink-muted)' }}>{formatCountdown(win.resetsAt, nowMs)}</span>
      </div>
      <div
        className="w-full h-1.5 rounded-full overflow-hidden"
        style={{ background: 'var(--bg-subtle)' }}
      >
        <div className="h-full rounded-full" style={{ width: `${rem}%`, background: color }} />
      </div>
      {win.aheadOfPace && (
        <span className="text-[11px]" style={{ color: 'var(--health-warn)' }}>
          ahead of pace
        </span>
      )}
    </div>
  );
}

function providerAccent(provider: ProviderId): string {
  if (provider === 'claude') return 'var(--accent-claude)';
  if (provider === 'codex') return 'var(--accent-codex)';
  return 'var(--accent-agy)';
}

export function AccountTable({
  rows,
  nowMs,
  busyId,
  onSwitch,
  onUpdateAccount,
  onOpenResetCredit,
  onRequestDelete,
}: AccountTableProps) {
  const captionId = useId();
  const [editingAlias, setEditingAlias] = useState<{ id: string; value: string } | null>(null);

  if (rows.length === 0) {
    return (
      <div
        className="p-8 text-center rounded-lg border text-sm"
        style={{
          borderColor: 'var(--border-hairline)',
          background: 'var(--bg-surface)',
          color: 'var(--ink-muted)',
        }}
      >
        No accounts stored for this filter. Capture a signed-in CLI account or run Migration.
      </div>
    );
  }

  return (
    <div tabIndex={0} role="region" aria-labelledby={captionId} className="table-wrapper">
      <table className="acc-table">
        <caption id={captionId} className="sr-only">
          Managed AI CLI Accounts
        </caption>
        <thead>
          <tr>
            <th>Account</th>
            <th>Provider</th>
            <th>Plan</th>
            <th>5H Quota</th>
            <th>Weekly Quota</th>
            <th>Status</th>
            <th>Actions</th>
          </tr>
        </thead>
        <tbody>
          {rows.map((row) => {
            const { account, active, usage } = row;
            const manualAlias = account.aliasManual ? account.alias : undefined;
            const isEditing = editingAlias?.id === `${account.provider}:${account.id}`;
            const hasCredits =
              account.provider === 'codex' &&
              account.authMethod === 'chatgpt' &&
              ((usage?.resetCredits?.availableCount ?? 0) > 0 ||
                (usage?.resetCredits?.cards?.length ?? 0) > 0);

            return (
              <tr key={`${account.provider}:${account.id}`} className={active ? 'is-active' : ''}>
                <th scope="row">
                  <div className="flex flex-col gap-0.5">
                    <div className="flex items-center gap-2">
                      <span
                        className="w-2 h-2 rounded-full shrink-0"
                        style={{
                          background: active ? providerAccent(account.provider) : 'var(--border-hairline)',
                        }}
                      />
                      <span>{manualAlias || account.email}</span>
                      {active && (
                        <span
                          className="text-[11px] px-1.5 py-0.5 rounded font-medium"
                          style={{
                            background: 'var(--bg-canvas)',
                            color: providerAccent(account.provider),
                            border: '1px solid var(--border-hairline)',
                          }}
                        >
                          Active
                        </span>
                      )}
                    </div>
                    <div className="text-xs font-normal" style={{ color: 'var(--ink-muted)' }}>
                      {manualAlias ? account.email : account.id}
                      {account.displayName &&
                      account.displayName !== (manualAlias || account.email)
                        ? ` · ${account.displayName}`
                        : ''}
                      {account.externalIds.projectId ? ` [${account.externalIds.projectId}]` : ''}
                    </div>
                    {usage?.groups && usage.groups.length === 1 && (
                      <div className="flex flex-wrap gap-1 pt-0.5">
                        {usage.groups.map((g) => (
                          <span
                            key={g.name}
                            className="text-[11px] px-1.5 py-0.5 rounded border font-normal"
                            style={{
                              borderColor: 'var(--border-hairline)',
                              background: 'var(--bg-canvas)',
                              color: 'var(--ink-muted)',
                            }}
                          >
                            {g.name}: {g.fiveHour ? `${Math.round(g.fiveHour.remainingPct)}%` : '-'}
                          </span>
                        ))}
                      </div>
                    )}
                  </div>
                </th>

                <td data-label="Provider">
                  <span className="text-xs font-medium capitalize">{account.provider}</span>
                </td>

                <td data-label="Plan">
                  <div className="flex flex-wrap items-center gap-1 text-xs">
                    <span>{usage?.plan || account.plan || '-'}</span>
                    {(usage?.seatTier || account.seatTier) && (
                      <span
                        className="text-[11px] px-1.5 py-0.5 rounded font-medium border"
                        style={
                          (usage?.seatTier || account.seatTier)?.toLowerCase() === 'premium'
                            ? {
                                borderColor: 'var(--health-warn)',
                                color: 'var(--health-warn)',
                                background: 'var(--bg-canvas)',
                              }
                            : {
                                borderColor: 'var(--border-hairline)',
                                color: 'var(--ink-muted)',
                                background: 'var(--bg-canvas)',
                              }
                        }
                      >
                        {usage?.seatTier || account.seatTier}
                      </span>
                    )}
                  </div>
                </td>

                <td data-label="5H Quota">
                  {usage?.groups && usage.groups.length > 1 ? (
                    <div className="flex flex-col gap-2">
                      {usage.groups.map((g) => (
                        <div key={g.name} className="flex flex-col gap-0.5">
                          <span className="text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                            {g.name}
                          </span>
                          <QuotaMeter win={g.fiveHour} stale={usage.stale} nowMs={nowMs} />
                        </div>
                      ))}
                    </div>
                  ) : (
                    <QuotaMeter win={usage?.fiveHour} stale={usage?.stale} nowMs={nowMs} />
                  )}
                </td>

                <td data-label="Weekly Quota">
                  {usage?.groups && usage.groups.length > 1 ? (
                    <div className="flex flex-col gap-2">
                      {usage.groups.map((g) => (
                        <div key={g.name} className="flex flex-col gap-0.5">
                          <span className="text-[11px] font-medium" style={{ color: 'var(--ink-muted)' }}>
                            {g.name}
                          </span>
                          <QuotaMeter win={g.weekly} stale={usage.stale} nowMs={nowMs} />
                        </div>
                      ))}
                    </div>
                  ) : (
                    <QuotaMeter win={usage?.weekly} stale={usage?.stale} nowMs={nowMs} />
                  )}
                </td>

                <td data-label="Status">
                  <div className="flex flex-col gap-1 text-xs">
                    {(() => {
                      const decisionView = describeQuotaDecision(row.quotaDecision, nowMs);
                      if (!decisionView) return null;
                      const decColor =
                        decisionView.status === 'ready'
                          ? 'var(--health-ok)'
                          : decisionView.status === 'wait'
                            ? 'var(--health-crit)'
                            : 'var(--health-warn)';
                      return (
                        <div className="flex flex-wrap items-center gap-1.5">
                          <span
                            className="text-[11px] px-1.5 py-0.5 rounded font-medium border uppercase"
                            style={{
                              borderColor: decColor,
                              color: decColor,
                              background: 'var(--bg-canvas)',
                            }}
                          >
                            {decisionView.label}
                          </span>
                          {decisionView.detail && (
                            <span style={{ color: 'var(--ink-muted)' }}>{decisionView.detail}</span>
                          )}
                        </div>
                      );
                    })()}
                    <div className="flex flex-wrap gap-1">
                      {account.quarantined && (
                        <span
                          title={account.quarantineReason}
                          style={{ color: 'var(--health-crit)' }}
                        >
                          re-login needed
                        </span>
                      )}
                      {account.disabled && (
                        <span style={{ color: 'var(--health-warn)' }}>disabled</span>
                      )}
                      {usage?.error && !account.quarantined && (
                        <span style={{ color: 'var(--ink-muted)' }}>{usage.error}</span>
                      )}
                      {!account.quarantined && !account.disabled && !usage?.error && !row.quotaDecision && (
                        <span style={{ color: 'var(--ink-muted)' }}>{account.authMethod}</span>
                      )}
                    </div>
                  </div>
                </td>

                <td data-label="Actions">
                  <div className="flex flex-wrap items-center gap-1.5">
                    {!active && (
                      <button
                        type="button"
                        disabled={busyId === account.id}
                        onClick={() => onSwitch(account.provider, account.id)}
                        className="px-2.5 py-1 text-xs font-medium rounded text-white border-0 cursor-pointer"
                        style={{ background: providerAccent(account.provider) }}
                      >
                        Switch now
                      </button>
                    )}

                    {!active && account.provider === 'antigravity' && (
                      <button
                        type="button"
                        disabled={busyId === account.id}
                        onClick={() => onSwitch(account.provider, account.id, true)}
                        className="px-2 py-1 text-xs rounded border cursor-pointer"
                        style={{
                          borderColor: 'var(--border-hairline)',
                          background: 'var(--bg-subtle)',
                          color: 'var(--ink-primary)',
                        }}
                      >
                        Switch & Relaunch
                      </button>
                    )}

                    {hasCredits && (
                      <button
                        type="button"
                        onClick={() => onOpenResetCredit(row)}
                        className="px-2 py-1 text-xs rounded border cursor-pointer"
                        style={{
                          borderColor: 'var(--health-warn)',
                          background: 'var(--bg-subtle)',
                          color: 'var(--health-warn)',
                        }}
                      >
                        Redeem credit ({usage?.resetCredits?.availableCount ?? usage?.resetCredits?.cards?.length})
                      </button>
                    )}

                    {isEditing ? (
                      <form
                        className="flex items-center gap-1"
                        onSubmit={(e) => {
                          e.preventDefault();
                          onUpdateAccount(account.provider, account.id, {
                            alias: editingAlias.value.trim() || null,
                          });
                          setEditingAlias(null);
                        }}
                      >
                        <input
                          type="text"
                          value={editingAlias.value}
                          onChange={(e) =>
                            setEditingAlias({ ...editingAlias, value: e.target.value })
                          }
                          aria-label="Account alias"
                          className="w-24 px-1.5 py-0.5 text-xs rounded border"
                          style={{
                            borderColor: 'var(--border-hairline)',
                            background: 'var(--bg-canvas)',
                            color: 'var(--ink-primary)',
                          }}
                        />
                        <button
                          type="submit"
                          className="px-2 py-0.5 text-xs rounded border cursor-pointer"
                          style={{ borderColor: 'var(--border-hairline)' }}
                        >
                          Save
                        </button>
                      </form>
                    ) : (
                      <button
                        type="button"
                        onClick={() =>
                          setEditingAlias({
                            id: `${account.provider}:${account.id}`,
                            value: manualAlias ?? '',
                          })
                        }
                        className="px-2 py-1 text-xs rounded border cursor-pointer"
                        style={{
                          borderColor: 'var(--border-hairline)',
                          background: 'var(--bg-subtle)',
                          color: 'var(--ink-primary)',
                        }}
                      >
                        Alias
                      </button>
                    )}

                    <button
                      type="button"
                      onClick={() =>
                        onUpdateAccount(account.provider, account.id, {
                          disabled: !account.disabled,
                        })
                      }
                      className="px-2 py-1 text-xs rounded border cursor-pointer"
                      style={{
                        borderColor: 'var(--border-hairline)',
                        background: 'var(--bg-subtle)',
                        color: 'var(--ink-primary)',
                      }}
                    >
                      {account.disabled ? 'Enable' : 'Disable'}
                    </button>

                    <button
                      type="button"
                      onClick={() => onRequestDelete(row)}
                      className="px-2 py-1 text-xs rounded border cursor-pointer"
                      style={{
                        borderColor: 'var(--border-hairline)',
                        background: 'var(--bg-subtle)',
                        color: 'var(--health-crit)',
                      }}
                    >
                      Remove
                    </button>
                  </div>
                </td>
              </tr>
            );
          })}
        </tbody>
      </table>
    </div>
  );
}
