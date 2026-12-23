import React, { useEffect, useRef, useState } from 'react';
import { createPortal } from 'react-dom';
import {
  AlertCircle,
  AlertTriangle,
  CheckCircle2,
  Copy,
  Check,
  Info,
  X,
} from 'lucide-react';

export type FloatingNoticeType = 'info' | 'success' | 'error' | 'warning' | 'auto';

interface FloatingNoticeProps {
  message?: string | null;
  type?: FloatingNoticeType;
  onClose: () => void;
  onViewDetail?: () => void;
  autoDismissMs?: number;
}

const TOAST_ROOT_ID = 'netpulse-floating-toast-root';

function getToastHost(): HTMLElement | null {
  if (typeof document === 'undefined') return null;
  let host = document.getElementById(TOAST_ROOT_ID);
  if (!host) {
    host = document.createElement('div');
    host.id = TOAST_ROOT_ID;
    host.className =
      'fixed top-16 right-4 sm:right-6 z-[80] flex flex-col gap-2 w-[calc(100vw-2rem)] max-w-md pointer-events-none';
    document.body.appendChild(host);
  }
  return host;
}

function inferNoticeType(type: FloatingNoticeType, message: string): Exclude<FloatingNoticeType, 'auto'> {
  if (type !== 'auto') return type;
  const text = message.trim();
  if (/^(正在|检查中|加载中|处理中)/.test(text)) return 'info';
  if (/(失败|错误|无效|不能为空|无法|拒绝|不存在|未通过|404|500|error|failed)/i.test(text)) {
    return 'error';
  }
  if (/(警告|注意|提示|请填写|请选择|请先)/.test(text)) {
    return 'warning';
  }
  if (/(成功|已完成|已保存|已创建|已删除|已更新|已启动|已停止|已重启|已重载|已启用|已停用|已隐藏|已恢复|已开启|已关闭|已清理|已执行|已同步|已升级)/.test(text)) {
    return 'success';
  }
  return 'info';
}

export const FloatingNotice: React.FC<FloatingNoticeProps> = ({
  message,
  type = 'auto',
  onClose,
  onViewDetail,
  autoDismissMs = 4500,
}) => {
  const [hovered, setHovered] = useState(false);
  const [detailOpen, setDetailOpen] = useState(false);
  const [copied, setCopied] = useState(false);
  const onCloseRef = useRef(onClose);
  onCloseRef.current = onClose;

  const trimmed = (message || '').trim();
  const resolvedType = inferNoticeType(type, trimmed);
  const isProgress = /^(正在|检查中|加载中|处理中)/.test(trimmed);
  const isLong = trimmed.length > 120 || trimmed.includes('\n');

  useEffect(() => {
    setDetailOpen(false);
    setCopied(false);
  }, [trimmed]);

  useEffect(() => {
    if (!trimmed) return;
    if (hovered || detailOpen || isProgress) return;
    if (resolvedType === 'error' || resolvedType === 'warning') return;
    if (!autoDismissMs || autoDismissMs <= 0) return;

    const timer = window.setTimeout(() => {
      onCloseRef.current();
    }, autoDismissMs);
    return () => window.clearTimeout(timer);
  }, [trimmed, hovered, detailOpen, isProgress, resolvedType, autoDismissMs]);

  useEffect(() => {
    if (!detailOpen) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setDetailOpen(false);
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [detailOpen]);

  if (!trimmed) return null;

  const host = getToastHost();
  if (!host) return null;

  const palette =
    resolvedType === 'error'
      ? {
          card: 'bg-white/95 dark:bg-slate-900/95 border-rose-200 dark:border-rose-900/80 text-rose-800 dark:text-rose-200',
          iconWrap: 'text-rose-600 dark:text-rose-400',
          accent: 'bg-rose-500',
          Icon: AlertCircle,
        }
      : resolvedType === 'warning'
      ? {
          card: 'bg-white/95 dark:bg-slate-900/95 border-amber-200 dark:border-amber-900/80 text-amber-800 dark:text-amber-200',
          iconWrap: 'text-amber-600 dark:text-amber-400',
          accent: 'bg-amber-500',
          Icon: AlertTriangle,
        }
      : resolvedType === 'success'
      ? {
          card: 'bg-white/95 dark:bg-slate-900/95 border-emerald-200 dark:border-emerald-900/80 text-emerald-800 dark:text-emerald-200',
          iconWrap: 'text-emerald-600 dark:text-emerald-400',
          accent: 'bg-emerald-500',
          Icon: CheckCircle2,
        }
      : {
          card: 'bg-white/95 dark:bg-slate-900/95 border-blue-200 dark:border-blue-900/80 text-slate-800 dark:text-slate-100',
          iconWrap: 'text-blue-600 dark:text-blue-400',
          accent: 'bg-blue-500',
          Icon: Info,
        };

  const StatusIcon = palette.Icon;

  const handleCopy = async () => {
    try {
      await navigator.clipboard.writeText(trimmed);
      setCopied(true);
      window.setTimeout(() => setCopied(false), 1800);
    } catch {
      // ignore clipboard errors
    }
  };

  const toastNode = (
    <div
      role={resolvedType === 'error' ? 'alert' : 'status'}
      onMouseEnter={() => setHovered(true)}
      onMouseLeave={() => setHovered(false)}
      className={`pointer-events-auto relative overflow-hidden rounded-lg border shadow-lg shadow-slate-900/10 dark:shadow-black/40 backdrop-blur-md px-3.5 py-2.5 text-xs flex items-start gap-2.5 ${palette.card}`}
    >
      <span className={`absolute inset-y-0 left-0 w-1 ${palette.accent}`} />
      <StatusIcon className={`w-4 h-4 shrink-0 mt-0.5 ${palette.iconWrap}`} />
      <div className="min-w-0 flex-1 leading-relaxed">
        <div className="line-clamp-2 break-words" title={trimmed}>
          {trimmed}
        </div>
        {isLong && (
          <button
            type="button"
            onClick={() => {
              if (onViewDetail) onViewDetail();
              else setDetailOpen(true);
            }}
            className="mt-1 inline-flex items-center text-[11px] font-medium underline underline-offset-2 opacity-85 hover:opacity-100"
          >
            查看详情
          </button>
        )}
      </div>
      <button
        type="button"
        onClick={onClose}
        aria-label="关闭提示"
        className="shrink-0 p-0.5 rounded opacity-60 hover:opacity-100 hover:bg-black/5 dark:hover:bg-white/10 transition-colors"
      >
        <X className="w-3.5 h-3.5" />
      </button>
    </div>
  );

  const detailModalNode = detailOpen
    ? createPortal(
        <div
          className="fixed inset-0 z-[90] bg-slate-950/60 backdrop-blur-[1px] flex items-center justify-center p-4"
          onClick={() => setDetailOpen(false)}
        >
          <div
            className="w-full max-w-2xl rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
            onClick={(e) => e.stopPropagation()}
          >
            <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between gap-2">
              <div className="flex items-center gap-2 text-sm font-semibold text-slate-900 dark:text-white">
                <StatusIcon className={`w-4 h-4 ${palette.iconWrap}`} />
                <span>{resolvedType === 'error' ? '错误详情' : '提示详情'}</span>
              </div>
              <div className="flex items-center gap-1.5">
                <button
                  type="button"
                  onClick={() => void handleCopy()}
                  className="h-7 px-2.5 rounded border border-slate-200 dark:border-slate-700 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-100 dark:hover:bg-slate-800 inline-flex items-center gap-1"
                >
                  {copied ? <Check className="w-3.5 h-3.5 text-emerald-500" /> : <Copy className="w-3.5 h-3.5" />}
                  {copied ? '已复制' : '复制'}
                </button>
                <button
                  type="button"
                  onClick={() => setDetailOpen(false)}
                  className="p-1 rounded text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <pre className="p-4 max-h-[65vh] overflow-auto whitespace-pre-wrap break-words font-mono text-xs leading-relaxed bg-slate-50 dark:bg-slate-950 text-slate-800 dark:text-slate-200">
              {trimmed}
            </pre>
          </div>
        </div>,
        document.body
      )
    : null;

  return (
    <>
      {createPortal(toastNode, host)}
      {detailModalNode}
    </>
  );
};
