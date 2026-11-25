import { useEffect, useId, useRef, useState } from 'react';
import type { AccountWithUsage } from '../api/client.js';

export interface ResetCreditModalProps {
  target: AccountWithUsage | null;
  busy: boolean;
  onConfirmRedeem: (accountId: string, creditId: string, redeemRequestId: string) => void;
  onClose: () => void;
}

export function ResetCreditModal({
  target,
  busy,
  onConfirmRedeem,
  onClose,
}: ResetCreditModalProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();
  const [confirmedCheck, setConfirmedCheck] = useState(false);
  const [selectedCreditId, setSelectedCreditId] = useState('');
  const [redeemRequestId, setRedeemRequestId] = useState('');

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (target) {
      const cards = target.usage?.resetCredits?.cards ?? [];
      setSelectedCreditId(cards[0]?.id ?? '');
      setRedeemRequestId(crypto.randomUUID());
      setConfirmedCheck(false);
      if (!dialog.open) dialog.showModal();
    } else if (dialog.open) {
      dialog.close();
    }
  }, [target]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const handleClose = () => {
      dialog.returnValue = '';
      onClose();
    };
    dialog.addEventListener('close', handleClose);
    return () => dialog.removeEventListener('close', handleClose);
  }, [onClose]);

  const cards = target?.usage?.resetCredits?.cards ?? [];

  return (
    <dialog ref={dialogRef} aria-labelledby={titleId}>
      <div className="p-5 flex flex-col gap-4">
        <h1 id={titleId} className="text-base font-semibold m-0">
          Redeem Codex Reset Credit
        </h1>
        <p className="text-sm m-0" style={{ color: 'var(--ink-muted)' }}>
          Account: <strong style={{ color: 'var(--ink-primary)' }}>{target?.account.alias || target?.account.email}</strong>
        </p>

        {cards.length > 0 ? (
          <div className="flex flex-col gap-1.5">
            <label htmlFor="credit-select" className="text-xs font-medium">
              Select credit card
            </label>
            <select
              id="credit-select"
              value={selectedCreditId}
              onChange={(e) => setSelectedCreditId(e.target.value)}
              className="px-2.5 py-1.5 text-sm rounded-md border"
              style={{
                borderColor: 'var(--border-hairline)',
                background: 'var(--bg-subtle)',
                color: 'var(--ink-primary)',
              }}
            >
              {cards.map((c) => (
                <option key={c.id} value={c.id}>
                  {c.title || c.id} ({c.status}
                  {c.expiresAt ? `, exp ${c.expiresAt.slice(0, 10)}` : ''})
                </option>
              ))}
            </select>
          </div>
        ) : (
          <div className="flex flex-col gap-1.5">
            <label htmlFor="credit-manual" className="text-xs font-medium">
              Credit ID
            </label>
            <input
              id="credit-manual"
              type="text"
              value={selectedCreditId}
              onChange={(e) => setSelectedCreditId(e.target.value)}
              placeholder="Enter credit ID from Codex usage"
              className="px-2.5 py-1.5 text-sm rounded-md border font-mono-data"
              style={{
                borderColor: 'var(--border-hairline)',
                background: 'var(--bg-subtle)',
                color: 'var(--ink-primary)',
              }}
            />
          </div>
        )}

        <div
          className="text-xs p-2.5 rounded-md border font-mono-data break-all"
          style={{ borderColor: 'var(--border-hairline)', background: 'var(--bg-subtle)' }}
        >
          Idempotency key: {redeemRequestId}
        </div>

        <label className="flex items-start gap-2 text-sm cursor-pointer">
          <input
            type="checkbox"
            checked={confirmedCheck}
            onChange={(e) => setConfirmedCheck(e.target.checked)}
            className="mt-1"
          />
          <span>
            I confirm consuming 1 paid reset credit on ChatGPT backend for this account.
          </span>
        </label>

        <div className="flex justify-end gap-2 pt-2">
          <button
            type="button"
            autoFocus
            onClick={() => dialogRef.current?.close('cancel')}
            className="px-3 py-1.5 text-sm rounded-md border cursor-pointer"
            style={{
              borderColor: 'var(--border-hairline)',
              background: 'var(--bg-subtle)',
              color: 'var(--ink-primary)',
            }}
          >
            Cancel
          </button>
          <button
            type="button"
            disabled={!confirmedCheck || !selectedCreditId.trim() || busy}
            onClick={() => {
              if (target) {
                onConfirmRedeem(target.account.id, selectedCreditId.trim(), redeemRequestId);
              }
            }}
            className="px-3 py-1.5 text-sm font-medium rounded-md text-white border-0 cursor-pointer disabled:opacity-50"
            style={{ background: 'var(--health-warn)' }}
          >
            {busy ? 'Redeeming...' : 'Redeem 1 credit'}
          </button>
        </div>
      </div>
    </dialog>
  );
}
