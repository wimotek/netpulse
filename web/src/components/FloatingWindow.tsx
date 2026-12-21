import React, { useState, useRef, useEffect } from 'react';
import { X, Maximize2, Minimize2, GripHorizontal } from 'lucide-react';

interface FloatingWindowProps {
  open: boolean;
  title: string;
  subtitle?: string;
  shortcut?: string;
  icon?: React.ReactNode;
  zIndex: number;
  initialPos?: { x: number; y: number };
  initialWidth?: number;
  initialHeight?: number;
  onFocus: () => void;
  onClose: () => void;
  children: React.ReactNode;
}

export const FloatingWindow: React.FC<FloatingWindowProps> = ({
  open,
  title,
  subtitle,
  shortcut,
  icon,
  zIndex,
  initialPos = { x: 80, y: 72 },
  initialWidth = 960,
  initialHeight = 620,
  onFocus,
  onClose,
  children,
}) => {
  const [maximized, setMaximized] = useState(false);
  const [pos, setPos] = useState(() => {
    const maxW = typeof window !== 'undefined' ? window.innerWidth : 1280;
    const maxH = typeof window !== 'undefined' ? window.innerHeight : 800;
    const w = Math.min(initialWidth, maxW - 32);
    const h = Math.min(initialHeight, maxH - 48);
    return {
      x: Math.max(16, Math.min(initialPos.x, maxW - w - 16)),
      y: Math.max(16, Math.min(initialPos.y, maxH - h - 16)),
    };
  });
  const dragRef = useRef<{ startX: number; startY: number; origX: number; origY: number } | null>(null);

  useEffect(() => {
    const onMove = (e: MouseEvent) => {
      if (!dragRef.current) return;
      const dx = e.clientX - dragRef.current.startX;
      const dy = e.clientY - dragRef.current.startY;
      const maxX = Math.max(16, window.innerWidth - 260);
      const maxY = Math.max(16, window.innerHeight - 80);
      setPos({
        x: Math.max(8, Math.min(dragRef.current.origX + dx, maxX)),
        y: Math.max(8, Math.min(dragRef.current.origY + dy, maxY)),
      });
    };
    const onUp = () => {
      dragRef.current = null;
    };
    window.addEventListener('mousemove', onMove);
    window.addEventListener('mouseup', onUp);
    return () => {
      window.removeEventListener('mousemove', onMove);
      window.removeEventListener('mouseup', onUp);
    };
  }, []);

  if (!open) return null;

  const widthPx = typeof window !== 'undefined' ? Math.min(initialWidth, window.innerWidth - 32) : initialWidth;
  const heightPx = typeof window !== 'undefined' ? Math.min(initialHeight, window.innerHeight - 48) : initialHeight;

  return (
    <div
      onMouseDown={onFocus}
      style={
        maximized
          ? { zIndex, inset: 16 }
          : { zIndex, left: pos.x, top: pos.y, width: widthPx, height: heightPx }
      }
      className="fixed flex flex-col rounded-xl border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden"
    >
      <div
        onMouseDown={(e) => {
          if (maximized) return;
          if ((e.target as Element).closest('button')) return;
          dragRef.current = {
            startX: e.clientX,
            startY: e.clientY,
            origX: pos.x,
            origY: pos.y,
          };
        }}
        onDoubleClick={() => setMaximized((v) => !v)}
        className="h-11 px-3.5 border-b border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950/90 flex items-center justify-between gap-2 select-none cursor-move shrink-0"
      >
        <div className="flex items-center gap-2 min-w-0">
          <GripHorizontal className="w-4 h-4 text-slate-400 shrink-0" />
          {icon}
          <span className="text-xs font-semibold text-slate-900 dark:text-white truncate">{title}</span>
          {subtitle && (
            <span className="text-[11px] font-mono text-slate-500 dark:text-slate-400 truncate hidden sm:inline">
              {subtitle}
            </span>
          )}
          {shortcut && (
            <kbd className="text-[10px] font-mono text-slate-500 border border-slate-200 dark:border-slate-700 rounded px-1.5 py-0.5 shrink-0">
              {shortcut}
            </kbd>
          )}
        </div>
        <div className="flex items-center gap-1 shrink-0">
          <button
            type="button"
            onClick={() => setMaximized((v) => !v)}
            title={maximized ? '还原窗口' : '最大化窗口'}
            className="p-1.5 rounded-md text-slate-500 hover:bg-slate-200/70 dark:hover:bg-slate-800"
          >
            {maximized ? <Minimize2 className="w-3.5 h-3.5" /> : <Maximize2 className="w-3.5 h-3.5" />}
          </button>
          <button
            type="button"
            onClick={onClose}
            title="关闭窗口"
            className="p-1.5 rounded-md text-slate-500 hover:text-rose-600 hover:bg-rose-50 dark:hover:bg-rose-950/40"
          >
            <X className="w-3.5 h-3.5" />
          </button>
        </div>
      </div>

      <div className="flex-1 min-h-0 overflow-y-auto p-4 bg-slate-50/40 dark:bg-slate-950/40">
        {children}
      </div>
    </div>
  );
};
