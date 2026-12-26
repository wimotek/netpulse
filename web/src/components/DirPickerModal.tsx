import React, { useCallback, useEffect, useState } from 'react';
import { FileCode2, FolderOpen, ArrowUp, X } from 'lucide-react';
import { apiRequest } from '../lib/api';

interface DirEntry {
  name: string;
  path: string;
  isDir: boolean;
}

interface DirPickerModalProps {
  open: boolean;
  nodeId: string;
  initialPath: string;
  mode?: 'dir' | 'compose-file';
  title?: string;
  onClose: () => void;
  onSelectDir: (dirPath: string) => void;
  onSelectFile?: (dirPath: string, filePath: string) => void;
}

function isComposeFileName(name: string): boolean {
  const lower = name.toLowerCase();
  return lower.endsWith('.yml') || lower.endsWith('.yaml');
}

function parentPosixPath(p: string): string {
  const trimmed = p.replace(/\/+$/, '');
  if (!trimmed || trimmed === '/') return '/';
  const idx = trimmed.lastIndexOf('/');
  return idx <= 0 ? '/' : trimmed.slice(0, idx);
}

export const DirPickerModal: React.FC<DirPickerModalProps> = ({
  open,
  nodeId,
  initialPath,
  mode = 'dir',
  title,
  onClose,
  onSelectDir,
  onSelectFile,
}) => {
  const [currentPath, setCurrentPath] = useState(initialPath || '/opt/netpulse');
  const [inputPath, setInputPath] = useState(initialPath || '/opt/netpulse');
  const [entries, setEntries] = useState<DirEntry[]>([]);
  const [loading, setLoading] = useState(false);
  const [errorMsg, setErrorMsg] = useState('');

  const loadPath = useCallback(
    async (rawPath: string) => {
      const target = rawPath.trim() || '/';
      setCurrentPath(target);
      setInputPath(target);
      setLoading(true);
      setErrorMsg('');
      try {
        const res = await apiRequest<{ path?: string; entries?: DirEntry[] }>(
          `/api/panel/files?nodeId=${encodeURIComponent(nodeId)}&path=${encodeURIComponent(target)}`
        );
        const resolved = res.path || target;
        setCurrentPath(resolved);
        setInputPath(resolved);
        const list = res.entries || [];
        if (mode === 'compose-file') {
          setEntries(list.filter((e) => e.isDir || isComposeFileName(e.name)));
        } else {
          setEntries(list.filter((e) => e.isDir));
        }
      } catch (err) {
        setEntries([]);
        setErrorMsg(err instanceof Error ? err.message : '无法读取该目录（请确认目录存在且容器已挂载）');
      } finally {
        setLoading(false);
      }
    },
    [nodeId, mode]
  );

  useEffect(() => {
    if (!open) return;
    void loadPath(initialPath || '/opt/netpulse');
  }, [open, initialPath, loadPath]);

  useEffect(() => {
    if (!open) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if (e.key === 'Escape') onClose();
    };
    document.addEventListener('keydown', onKeyDown);
    return () => document.removeEventListener('keydown', onKeyDown);
  }, [open, onClose]);

  if (!open) return null;

  const heading = title || (mode === 'compose-file' ? '选择已有 Compose 文件或目录' : '选择工作目录');

  return (
    <div
      className="fixed inset-0 z-[70] bg-slate-950/60 flex items-center justify-center p-4"
      onClick={onClose}
    >
      <div
        className="w-full max-w-lg rounded-xl border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 shadow-2xl overflow-hidden text-xs"
        onClick={(e) => e.stopPropagation()}
      >
        <div className="px-4 py-3 border-b border-slate-200 dark:border-slate-800 flex items-center justify-between">
          <h4 className="font-semibold text-slate-900 dark:text-white">{heading}</h4>
          <button
            type="button"
            onClick={onClose}
            aria-label="关闭目录选择器"
            className="text-slate-400 hover:text-slate-600 dark:hover:text-slate-200"
          >
            <X className="w-4 h-4" />
          </button>
        </div>

        <div className="p-4 space-y-3">
          <div className="flex items-center gap-2">
            <button
              type="button"
              onClick={() => void loadPath(parentPosixPath(currentPath))}
              className="h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 shrink-0"
              title="返回上级目录"
            >
              <ArrowUp className="w-3.5 h-3.5" />
              上级
            </button>
            <input
              value={inputPath}
              onChange={(e) => setInputPath(e.target.value)}
              onKeyDown={(e) => {
                if (e.key === 'Enter') {
                  e.preventDefault();
                  void loadPath(inputPath);
                }
              }}
              placeholder="/opt/netpulse"
              className="flex-1 h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-950 font-mono"
            />
            <button
              type="button"
              onClick={() => void loadPath(inputPath)}
              className="h-8 px-2.5 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800 shrink-0"
            >
              跳转
            </button>
          </div>

          <div className="flex flex-wrap items-center gap-1.5 text-[11px]">
            <span className="text-slate-400">快捷路径：</span>
            {['/opt/netpulse', '/opt/netpulse/data/stacks', '/opt/stacks', '/opt', '/root', '/'].map((qp) => (
              <button
                key={qp}
                type="button"
                onClick={() => void loadPath(qp)}
                className="px-2 py-0.5 rounded border border-slate-200 dark:border-slate-700 bg-slate-50 dark:bg-slate-800/70 hover:bg-slate-100 dark:hover:bg-slate-700 font-mono text-slate-600 dark:text-slate-300"
              >
                {qp}
              </button>
            ))}
          </div>

          {errorMsg && (
            <div className="rounded-md border border-amber-200 dark:border-amber-900/60 bg-amber-50 dark:bg-amber-950/30 px-3 py-2 text-[11px] text-amber-800 dark:text-amber-300">
              {errorMsg}
            </div>
          )}

          <div className="border border-slate-200 dark:border-slate-800 rounded-lg max-h-64 overflow-y-auto divide-y divide-slate-100 dark:divide-slate-800">
            {loading ? (
              <div className="p-6 text-center text-slate-400">正在读取目录...</div>
            ) : entries.length === 0 ? (
              <div className="p-6 text-center text-slate-400">
                {mode === 'compose-file' ? '当前目录下无子文件夹或 .yml / .yaml 文件' : '当前目录下无子文件夹'}
              </div>
            ) : (
              entries.map((entry) => {
                const isYaml = !entry.isDir && isComposeFileName(entry.name);
                return (
                  <button
                    key={entry.path}
                    type="button"
                    onClick={() => {
                      if (entry.isDir) {
                        void loadPath(entry.path);
                      } else if (isYaml && onSelectFile) {
                        onSelectFile(currentPath, entry.path);
                        onClose();
                      }
                    }}
                    className={`w-full px-3 py-2 text-left flex items-center justify-between gap-2 hover:bg-slate-50 dark:hover:bg-slate-800 font-mono ${
                      isYaml ? 'text-blue-700 dark:text-blue-300 bg-blue-50/40 dark:bg-blue-950/20' : ''
                    }`}
                  >
                    <span className="flex items-center gap-2 min-w-0">
                      {entry.isDir ? (
                        <FolderOpen className="w-3.5 h-3.5 text-amber-500 shrink-0" />
                      ) : (
                        <FileCode2 className="w-3.5 h-3.5 text-blue-500 shrink-0" />
                      )}
                      <span className="truncate">{entry.name}</span>
                    </span>
                    {isYaml && <span className="text-[10px] text-blue-600 dark:text-blue-400 shrink-0">点击导入</span>}
                  </button>
                );
              })
            )}
          </div>

          <div className="flex items-center justify-between gap-2 pt-1">
            <span className="text-[11px] text-slate-400 truncate font-mono">
              当前：{currentPath}
            </span>
            <div className="flex items-center gap-2 shrink-0">
              <button
                type="button"
                onClick={onClose}
                className="h-8 px-3 rounded border border-slate-200 dark:border-slate-700 hover:bg-slate-50 dark:hover:bg-slate-800"
              >
                取消
              </button>
              <button
                type="button"
                onClick={() => {
                  onSelectDir(currentPath);
                  onClose();
                }}
                className="h-8 px-3.5 rounded bg-blue-600 text-white hover:bg-blue-700 font-medium"
              >
                {mode === 'compose-file' ? '使用此目录' : '使用此目录'}
              </button>
            </div>
          </div>
        </div>
      </div>
    </div>
  );
};
