import React, { useEffect, useRef, useState } from 'react';
import { Check, Monitor, Moon, Sun } from 'lucide-react';
import type { ThemePreference } from '../lib/theme';

interface ThemeMenuProps {
  themePref: ThemePreference;
  onChangeTheme: (pref: ThemePreference) => void;
  align?: 'left' | 'right';
}

const THEME_OPTIONS: Array<{
  id: ThemePreference;
  label: string;
  desc: string;
  icon: React.ComponentType<{ className?: string }>;
}> = [
  { id: 'system', label: '跟随系统', desc: '自动匹配操作系统外观', icon: Monitor },
  { id: 'light', label: '亮色模式', desc: '高对比度日间界面', icon: Sun },
  { id: 'dark', label: '暗色模式', desc: '低眩光夜间运维界面', icon: Moon },
];

export const ThemeMenu: React.FC<ThemeMenuProps> = ({
  themePref,
  onChangeTheme,
  align = 'right',
}) => {
  const [open, setOpen] = useState(false);
  const containerRef = useRef<HTMLDivElement | null>(null);

  useEffect(() => {
    if (!open) return;
    const onPointerDown = (e: MouseEvent) => {
      if (containerRef.current && !containerRef.current.contains(e.target as Node)) {
        setOpen(false);
      }
    };
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') setOpen(false);
    };
    window.addEventListener('mousedown', onPointerDown);
    window.addEventListener('keydown', onKeyDown);
    return () => {
      window.removeEventListener('mousedown', onPointerDown);
      window.removeEventListener('keydown', onKeyDown);
    };
  }, [open]);

  const current = THEME_OPTIONS.find((opt) => opt.id === themePref) || THEME_OPTIONS[0];
  const ActiveIcon = current.icon;

  return (
    <div ref={containerRef} className="relative shrink-0">
      <button
        type="button"
        onClick={() => setOpen((v) => !v)}
        aria-haspopup="menu"
        aria-expanded={open}
        aria-label={`切换主题（当前：${current.label}）`}
        title={`主题：${current.label}`}
        className="w-8 h-8 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300 inline-flex items-center justify-center transition-colors focus-visible:outline-none focus-visible:ring-2 focus-visible:ring-blue-500/40"
      >
        <ActiveIcon className="w-4 h-4" />
      </button>

      {open && (
        <div
          role="menu"
          className={`absolute top-full mt-2 z-50 w-48 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-1.5 shadow-lg shadow-slate-950/10 dark:shadow-slate-950/50 ${
            align === 'right' ? 'right-0' : 'left-0'
          }`}
        >
          <div className="px-2.5 py-1.5 text-[11px] font-medium text-slate-400 dark:text-slate-500">
            界面主题
          </div>
          {THEME_OPTIONS.map(({ id, label, desc, icon: Icon }) => {
            const selected = themePref === id;
            return (
              <button
                key={id}
                type="button"
                role="menuitemradio"
                aria-checked={selected}
                onClick={() => {
                  onChangeTheme(id);
                  setOpen(false);
                }}
                className={`w-full px-2.5 py-2 rounded-md text-left flex items-center gap-2.5 transition-colors ${
                  selected
                    ? 'bg-blue-50 dark:bg-blue-950/40 text-blue-700 dark:text-blue-300'
                    : 'text-slate-700 dark:text-slate-200 hover:bg-slate-100 dark:hover:bg-slate-800/70'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" />
                <div className="flex-1 min-w-0">
                  <div className="text-xs font-medium leading-tight">{label}</div>
                  <div className="text-[11px] text-slate-400 dark:text-slate-500 truncate mt-0.5">
                    {desc}
                  </div>
                </div>
                {selected && <Check className="w-3.5 h-3.5 shrink-0 text-blue-600 dark:text-blue-400" />}
              </button>
            );
          })}
        </div>
      )}
    </div>
  );
};
