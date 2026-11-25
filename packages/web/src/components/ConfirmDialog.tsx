import { useEffect, useId, useRef } from 'react';

export interface ConfirmDialogProps {
  open: boolean;
  title: string;
  description: string;
  confirmLabel: string;
  destructive?: boolean;
  busy?: boolean;
  onConfirm: () => void;
  onCancel: () => void;
}

export function ConfirmDialog({
  open,
  title,
  description,
  confirmLabel,
  destructive = true,
  busy = false,
  onConfirm,
  onCancel,
}: ConfirmDialogProps) {
  const dialogRef = useRef<HTMLDialogElement>(null);
  const titleId = useId();

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    if (open && !dialog.open) {
      dialog.showModal();
    } else if (!open && dialog.open) {
      dialog.close();
    }
  }, [open]);

  useEffect(() => {
    const dialog = dialogRef.current;
    if (!dialog) return;
    const handleClose = () => {
      const rv = dialog.returnValue;
      dialog.returnValue = '';
      if (rv === 'confirm') {
        onConfirm();
      } else {
        onCancel();
      }
    };
    dialog.addEventListener('close', handleClose);
    return () => dialog.removeEventListener('close', handleClose);
  }, [onConfirm, onCancel]);

  return (
    <dialog ref={dialogRef} aria-labelledby={titleId}>
      <div className="p-5 flex flex-col gap-4">
        <h1 id={titleId} className="text-base font-semibold m-0">
          {title}
        </h1>
        <p className="text-sm m-0" style={{ color: 'var(--ink-muted)' }}>
          {description}
        </p>
        <form method="dialog" className="flex justify-end gap-2 pt-2">
          <button
            value="cancel"
            autoFocus={destructive}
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
            value="confirm"
            disabled={busy}
            className="px-3 py-1.5 text-sm font-medium rounded-md text-white cursor-pointer border-0"
            style={{
              background: destructive ? 'var(--health-crit)' : 'var(--accent-agy)',
            }}
          >
            {confirmLabel}
          </button>
        </form>
      </div>
    </dialog>
  );
}
