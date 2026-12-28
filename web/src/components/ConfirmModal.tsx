import React, { useCallback, useEffect, useState } from 'react';
import { AlertTriangle, X } from 'lucide-react';

export interface ConfirmOptions {
  title?: string;
  message: string;
  confirmLabel?: string;
  cancelLabel?: string;
  danger?: boolean;
}

interface PendingConfirm extends ConfirmOptions {
  resolve: (accepted: boolean) => void;
}

export const ConfirmModal: React.FC<{
  pending: PendingConfirm | null;
  onResolve: (accepted: boolean) => void;
}> = ({ pending, onResolve }) => {
  useEffect(() => {
    if (!pending) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onResolve(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [pending, onResolve]);

  if (!pending) return null;
  const isDanger = pending.danger !== false;

  return (
    <div
      className="fixed inset-0 z-[100] bg-black/50 backdrop-blur-[1px] flex items-center justify-center p-4"
      onClick={() => onResolve(false)}
      role="dialog"
      aria-modal="true"
    >
      <div
        className="w-full max-w-sm rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden text-xs"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="flex items-start justify-between gap-3 px-4 pt-4 pb-2">
          <div className="flex items-center gap-2">
            <div
              className={`w-7 h-7 rounded-lg flex items-center justify-center shrink-0 ${
                isDanger
                  ? 'bg-rose-50 text-rose-600 dark:bg-rose-950/40 dark:text-rose-400'
                  : 'bg-indigo-50 text-indigo-600 dark:bg-indigo-950/40 dark:text-indigo-400'
              }`}
            >
              <AlertTriangle className="w-4 h-4" />
            </div>
            <h3 className="text-sm font-semibold text-slate-900 dark:text-white">
              {pending.title || '操作确认'}
            </h3>
          </div>
          <button
            type="button"
            onClick={() => onResolve(false)}
            className="p-1 rounded-md text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
            aria-label="关闭"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="px-4 py-2 text-xs text-slate-600 dark:text-slate-300 leading-relaxed whitespace-pre-wrap">
          {pending.message}
        </div>
        <div className="flex items-center justify-end gap-2 px-4 py-3 mt-1 border-t border-slate-100 dark:border-slate-800 bg-slate-50/70 dark:bg-slate-950/40">
          <button
            type="button"
            onClick={() => onResolve(false)}
            className="px-3 py-1.5 rounded-lg border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 text-slate-700 dark:text-slate-200 hover:bg-slate-50 dark:hover:bg-slate-800 font-medium"
          >
            {pending.cancelLabel || '取消'}
          </button>
          <button
            type="button"
            onClick={() => onResolve(true)}
            className={`px-3.5 py-1.5 rounded-lg font-medium text-white ${
              isDanger
                ? 'bg-rose-600 hover:bg-rose-500'
                : 'bg-indigo-600 hover:bg-indigo-500'
            }`}
          >
            {pending.confirmLabel || '确认'}
          </button>
        </div>
      </div>
    </div>
  );
};

export function useConfirm() {
  const [pending, setPending] = useState<PendingConfirm | null>(null);

  const confirm = useCallback((messageOrOpts: string | ConfirmOptions): Promise<boolean> => {
    const opts: ConfirmOptions =
      typeof messageOrOpts === 'string' ? { message: messageOrOpts } : messageOrOpts;
    return new Promise<boolean>((resolve) => {
      setPending((prev) => {
        if (prev) prev.resolve(false);
        return { ...opts, resolve };
      });
    });
  }, []);

  const handleResolve = useCallback((accepted: boolean) => {
    setPending((prev) => {
      if (prev) prev.resolve(accepted);
      return null;
    });
  }, []);

  const confirmDialog = <ConfirmModal pending={pending} onResolve={handleResolve} />;

  return { confirm, confirmDialog };
}
