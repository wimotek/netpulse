import React, { useEffect, useState, useCallback, useMemo, useRef } from 'react';
import {
  Folder,
  FileText,
  FileCode2,
  ArrowUp,
  RefreshCw,
  FolderPlus,
  FilePlus2,
  Upload,
  Download,
  Trash2,
  Edit3,
  Save,
  Bookmark,
  Star,
  Copy,
  Check,
  Search,
  ChevronRight,
  X,
  RotateCw,
} from 'lucide-react';
import { apiRequest } from '../lib/api';
import type { FileBookmarkItem, FileEntryItem, PanelNode } from '../types';

const BOOKMARKS_KEY = 'netpulse_file_bookmarks_v1';

const DEFAULT_BOOKMARKS: FileBookmarkItem[] = [
  { id: 'bm-root', label: '根目录', path: '/' },
  { id: 'bm-openresty', label: 'OpenResty 配置', path: '/opt/netpulse-openresty' },
  { id: 'bm-data', label: 'NetPulse 数据', path: '/data' },
  { id: 'bm-etc', label: '系统配置 /etc', path: '/etc' },
  { id: 'bm-logs', label: '系统日志', path: '/var/log' },
  { id: 'bm-opt', label: '应用目录 /opt', path: '/opt' },
  { id: 'bm-tmp', label: '临时目录 /tmp', path: '/tmp' },
];

function loadBookmarks(): FileBookmarkItem[] {
  try {
    const raw = window.localStorage.getItem(BOOKMARKS_KEY);
    if (!raw) return DEFAULT_BOOKMARKS;
    const parsed = JSON.parse(raw) as FileBookmarkItem[];
    return Array.isArray(parsed) && parsed.length > 0 ? parsed : DEFAULT_BOOKMARKS;
  } catch {
    return DEFAULT_BOOKMARKS;
  }
}

function formatBytes(bytes: number): string {
  if (!bytes || bytes < 0) return '0 B';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(2)} MB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GB`;
}

function parentPath(p: string): string {
  const clean = p.replace(/\/+$/, '') || '/';
  if (clean === '/') return '/';
  const idx = clean.lastIndexOf('/');
  return idx <= 0 ? '/' : clean.slice(0, idx);
}

function isEditableTextFile(name: string): boolean {
  const lower = name.toLowerCase();
  const textExts = [
    '.conf', '.yml', '.yaml', '.json', '.toml', '.ini', '.env', '.sh', '.bash', '.zsh',
    '.txt', '.md', '.log', '.cfg', '.service', '.timer', '.lua', '.py', '.go', '.ts',
    '.tsx', '.js', '.jsx', '.css', '.html', '.xml', '.sql', '.pem', '.crt', '.pub', '.dockerfile',
  ];
  if (lower === 'dockerfile' || lower === 'makefile' || lower === '.env' || lower === 'caddyfile') return true;
  return textExts.some((ext) => lower.endsWith(ext));
}

interface FileManagerViewProps {
  nodeId: string;
  nodes: PanelNode[];
  onChangeNode: (id: string) => void;
  initialPath?: string;
  initialFilePath?: string;
  onFilePathConsumed?: () => void;
  compact?: boolean;
}

export const FileManagerView: React.FC<FileManagerViewProps> = ({
  nodeId,
  nodes,
  onChangeNode,
  initialPath,
  initialFilePath,
  onFilePathConsumed,
  compact = false,
}) => {
  const [currentPath, setCurrentPath] = useState(
    initialPath || (initialFilePath ? parentPath(initialFilePath) : '/opt/netpulse-openresty')
  );
  const [pathInput, setPathInput] = useState(
    initialPath || (initialFilePath ? parentPath(initialFilePath) : '/opt/netpulse-openresty')
  );
  const [entries, setEntries] = useState<FileEntryItem[]>([]);
  const [loading, setLoading] = useState(true);
  const [search, setSearch] = useState('');
  const [feedback, setFeedback] = useState('');
  const [errorMsg, setErrorMsg] = useState('');
  const [bookmarks, setBookmarks] = useState<FileBookmarkItem[]>(() => loadBookmarks());
  const [copiedPath, setCopiedPath] = useState('');
  const [isDragging, setIsDragging] = useState(false);

  // Inline Editor state
  const [editorFile, setEditorFile] = useState<{ path: string; content: string; original: string; size: number } | null>(null);
  const [savingEditor, setSavingEditor] = useState(false);

  // Modals: New folder / New file / Rename
  const [mkdirOpen, setMkdirOpen] = useState(false);
  const [mkdirName, setMkdirName] = useState('');
  const [newFileOpen, setNewFileOpen] = useState(false);
  const [newFileName, setNewFileName] = useState('');
  const [renameTarget, setRenameTarget] = useState<FileEntryItem | null>(null);
  const [renameTo, setRenameTo] = useState('');

  const fileInputRef = useRef<HTMLInputElement | null>(null);

  useEffect(() => {
    if (initialPath && initialPath !== currentPath) {
      setCurrentPath(initialPath);
      setPathInput(initialPath);
    }
  }, [initialPath]);

  useEffect(() => {
    if (!initialFilePath) return;
    const dir = parentPath(initialFilePath);
    setCurrentPath(dir);
    setPathInput(dir);
    let cancelled = false;
    setFeedback(`正在读取 ${initialFilePath}...`);
    void apiRequest<{ path?: string; content?: string; size?: number }>(
      `/api/panel/files/content?nodeId=${encodeURIComponent(nodeId)}&path=${encodeURIComponent(initialFilePath)}`
    )
      .then((res) => {
        if (cancelled) return;
        const content = res.content ?? '';
        setEditorFile({
          path: res.path || initialFilePath,
          content,
          original: content,
          size: res.size ?? content.length,
        });
        setFeedback('');
        onFilePathConsumed?.();
      })
      .catch((err) => {
        if (cancelled) return;
        setFeedback(err instanceof Error ? err.message : `读取 ${initialFilePath} 失败`);
        onFilePathConsumed?.();
      });
    return () => {
      cancelled = true;
    };
  }, [initialFilePath, nodeId, onFilePathConsumed]);

  const loadDirectory = useCallback(async (targetNode: string, dirPath: string) => {
    setLoading(true);
    setErrorMsg('');
    try {
      const res = await apiRequest<{ path?: string; entries?: FileEntryItem[] }>(
        `/api/panel/files?nodeId=${encodeURIComponent(targetNode)}&path=${encodeURIComponent(dirPath)}`
      );
      const resolved = res.path || dirPath;
      setCurrentPath(resolved);
      setPathInput(resolved);
      setEntries(res.entries || []);
    } catch (err) {
      setErrorMsg(err instanceof Error ? err.message : '读取目录失败');
    } finally {
      setLoading(false);
    }
  }, []);

  useEffect(() => {
    void loadDirectory(nodeId, currentPath);
  }, [nodeId, currentPath, loadDirectory]);

  const saveBookmarks = (next: FileBookmarkItem[]) => {
    setBookmarks(next);
    try {
      window.localStorage.setItem(BOOKMARKS_KEY, JSON.stringify(next));
    } catch {
      // ignore storage quota errors
    }
  };

  const isCurrentBookmarked = useMemo(
    () => bookmarks.some((b) => b.path === currentPath),
    [bookmarks, currentPath]
  );

  const toggleBookmarkCurrent = () => {
    if (isCurrentBookmarked) {
      saveBookmarks(bookmarks.filter((b) => b.path !== currentPath));
    } else {
      const seg = currentPath === '/' ? '根目录' : currentPath.split('/').filter(Boolean).pop() || currentPath;
      saveBookmarks([...bookmarks, { id: `bm-${Date.now()}`, label: seg, path: currentPath }]);
      setFeedback(`已收藏快捷目录 ${currentPath}`);
    }
  };

  const breadcrumbs = useMemo(() => {
    const clean = currentPath.replace(/\/+$/, '') || '/';
    if (clean === '/') return [{ label: '/', path: '/' }];
    const parts = clean.split('/').filter(Boolean);
    const out = [{ label: '/', path: '/' }];
    let acc = '';
    for (const part of parts) {
      acc += '/' + part;
      out.push({ label: part, path: acc });
    }
    return out;
  }, [currentPath]);

  const filteredEntries = useMemo(() => {
    const kw = search.trim().toLowerCase();
    const list = kw ? entries.filter((e) => e.name.toLowerCase().includes(kw)) : entries;
    return [...list].sort((a, b) => {
      if (a.isDir !== b.isDir) return a.isDir ? -1 : 1;
      return a.name.localeCompare(b.name);
    });
  }, [entries, search]);

  const openFileEditor = async (entry: FileEntryItem) => {
    setFeedback(`正在读取 ${entry.name}...`);
    try {
      const res = await apiRequest<{ path?: string; content?: string; size?: number }>(
        `/api/panel/files/content?nodeId=${encodeURIComponent(nodeId)}&path=${encodeURIComponent(entry.path)}`
      );
      const content = res.content ?? '';
      setEditorFile({
        path: res.path || entry.path,
        content,
        original: content,
        size: res.size ?? content.length,
      });
      setFeedback('');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '打开文件失败');
    }
  };

  const saveEditorContent = useCallback(async () => {
    if (!editorFile) return;
    setSavingEditor(true);
    try {
      await apiRequest('/api/panel/files/content', {
        method: 'PUT',
        body: JSON.stringify({
          nodeId,
          path: editorFile.path,
          content: editorFile.content,
        }),
      });
      setEditorFile((prev) => (prev ? { ...prev, original: prev.content, size: prev.content.length } : null));
      setFeedback(`已保存文件 ${editorFile.path}`);
      await loadDirectory(nodeId, currentPath);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '保存文件失败');
    } finally {
      setSavingEditor(false);
    }
  }, [editorFile, nodeId, currentPath, loadDirectory]);

  // Ctrl+S / Cmd+S shortcut inside editor
  useEffect(() => {
    if (!editorFile) return;
    const onKeyDown = (e: KeyboardEvent) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 's') {
        e.preventDefault();
        void saveEditorContent();
      }
    };
    window.addEventListener('keydown', onKeyDown);
    return () => window.removeEventListener('keydown', onKeyDown);
  }, [editorFile, saveEditorContent]);

  const handleMkdir = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = mkdirName.trim().replace(/^\/+/, '');
    if (!name) return;
    const full = currentPath === '/' ? `/${name}` : `${currentPath.replace(/\/+$/, '')}/${name}`;
    try {
      await apiRequest('/api/panel/files/mkdir', {
        method: 'POST',
        body: JSON.stringify({ nodeId, path: full }),
      });
      setMkdirOpen(false);
      setMkdirName('');
      setFeedback(`已创建目录 ${full}`);
      await loadDirectory(nodeId, currentPath);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '创建目录失败');
    }
  };

  const handleNewFile = async (e: React.FormEvent) => {
    e.preventDefault();
    const name = newFileName.trim().replace(/^\/+/, '');
    if (!name) return;
    const full = currentPath === '/' ? `/${name}` : `${currentPath.replace(/\/+$/, '')}/${name}`;
    try {
      await apiRequest('/api/panel/files/content', {
        method: 'PUT',
        body: JSON.stringify({ nodeId, path: full, content: '' }),
      });
      setNewFileOpen(false);
      setNewFileName('');
      setEditorFile({ path: full, content: '', original: '', size: 0 });
      await loadDirectory(nodeId, currentPath);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '创建文件失败');
    }
  };

  const handleRename = async (e: React.FormEvent) => {
    e.preventDefault();
    if (!renameTarget || !renameTo.trim()) return;
    try {
      await apiRequest('/api/panel/files/rename', {
        method: 'POST',
        body: JSON.stringify({ nodeId, from: renameTarget.path, to: renameTo.trim() }),
      });
      setRenameTarget(null);
      setRenameTo('');
      setFeedback('重命名 / 移动完成');
      await loadDirectory(nodeId, currentPath);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '重命名失败');
    }
  };

  const handleDelete = async (entry: FileEntryItem) => {
    if (!window.confirm(`确认删除 ${entry.isDir ? '目录' : '文件'} ${entry.path}？此操作不可恢复。`)) return;
    try {
      await apiRequest(
        `/api/panel/files?nodeId=${encodeURIComponent(nodeId)}&path=${encodeURIComponent(entry.path)}`,
        { method: 'DELETE' }
      );
      setFeedback(`已删除 ${entry.path}`);
      if (editorFile?.path === entry.path) setEditorFile(null);
      await loadDirectory(nodeId, currentPath);
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '删除失败');
    }
  };

  const uploadBrowserFiles = async (files: FileList | null) => {
    if (!files || files.length === 0) return;
    for (const file of Array.from(files)) {
      if (file.size > 10 * 1024 * 1024) {
        setFeedback(`文件 ${file.name} 超过 10MB 限制`);
        continue;
      }
      setFeedback(`正在上传 ${file.name}...`);
      const buf = await file.arrayBuffer();
      let binary = '';
      const bytes = new Uint8Array(buf);
      for (let i = 0; i < bytes.byteLength; i++) {
        binary += String.fromCharCode(bytes[i]);
      }
      const contentBase64 = window.btoa(binary);
      try {
        await apiRequest('/api/panel/files/upload', {
          method: 'POST',
          body: JSON.stringify({
            nodeId,
            dir: currentPath,
            filename: file.name,
            contentBase64,
          }),
        });
        setFeedback(`已上传 ${file.name} 到 ${currentPath}`);
      } catch (err) {
        setFeedback(err instanceof Error ? err.message : `上传 ${file.name} 失败`);
      }
    }
    await loadDirectory(nodeId, currentPath);
  };

  const downloadFile = (entry: FileEntryItem) => {
    const url = `/api/panel/files/download?nodeId=${encodeURIComponent(nodeId)}&path=${encodeURIComponent(entry.path)}`;
    const a = document.createElement('a');
    a.href = url;
    a.download = entry.name;
    document.body.appendChild(a);
    a.click();
    a.remove();
  };

  const reloadOpenRestyFromEditor = async () => {
    setFeedback('正在校验配置并热重载 OpenResty...');
    try {
      const res = await apiRequest<{ message?: string }>('/api/panel/openresty/reload', {
        method: 'POST',
        body: JSON.stringify({ nodeId }),
      });
      setFeedback(res.message || 'OpenResty 热重载成功');
    } catch (err) {
      setFeedback(err instanceof Error ? err.message : '重载失败');
    }
  };

  const isDirty = editorFile ? editorFile.content !== editorFile.original : false;

  return (
    <div
      className="space-y-4"
      onDragOver={(e) => {
        e.preventDefault();
        setIsDragging(true);
      }}
      onDragLeave={() => setIsDragging(false)}
      onDrop={(e) => {
        e.preventDefault();
        setIsDragging(false);
        void uploadBrowserFiles(e.dataTransfer.files);
      }}
    >
      {/* Top Header */}
      <div className="flex flex-wrap items-center justify-between gap-3">
        {!compact && (
          <div>
            <h2 className="text-lg font-semibold tracking-tight">宿主机文件管理</h2>
            <p className="text-xs text-slate-500 dark:text-slate-400 mt-0.5">
              支持本机与远程 SSH 节点目录浏览、快捷书签、拖拽上传、在线配置编辑与 Ctrl+S 实时保存
            </p>
          </div>
        )}
        <div className="flex flex-wrap items-center gap-2">
          <select
            value={nodeId}
            onChange={(e) => onChangeNode(e.target.value)}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 text-xs font-medium"
          >
            {nodes.map((n) => (
              <option key={n.id} value={n.id}>{n.name}</option>
            ))}
          </select>
          <button
            type="button"
            onClick={() => setNewFileOpen(true)}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1"
          >
            <FilePlus2 className="w-3.5 h-3.5" />
            新建文件
          </button>
          <button
            type="button"
            onClick={() => setMkdirOpen(true)}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium inline-flex items-center gap-1"
          >
            <FolderPlus className="w-3.5 h-3.5" />
            新建目录
          </button>
          <button
            type="button"
            onClick={() => fileInputRef.current?.click()}
            className="h-8 px-3 rounded-md bg-blue-600 hover:bg-blue-700 text-white text-xs font-medium inline-flex items-center gap-1"
          >
            <Upload className="w-3.5 h-3.5" />
            上传文件
          </button>
          <input
            ref={fileInputRef}
            type="file"
            multiple
            className="hidden"
            onChange={(e) => {
              void uploadBrowserFiles(e.target.files);
              e.target.value = '';
            }}
          />
        </div>
      </div>

      {/* Shortcut Bookmarks Bar */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 px-3.5 py-2.5 flex flex-wrap items-center gap-2">
        <span className="text-[11px] font-medium text-slate-500 dark:text-slate-400 inline-flex items-center gap-1 mr-1">
          <Bookmark className="w-3.5 h-3.5" />
          快捷路径:
        </span>
        {bookmarks.map((bm) => {
          const active = currentPath === bm.path;
          return (
            <div key={bm.id} className="inline-flex items-center group">
              <button
                type="button"
                onClick={() => setCurrentPath(bm.path)}
                className={`h-7 px-2.5 rounded-md text-xs font-medium transition-colors whitespace-nowrap ${
                  active
                    ? 'bg-blue-50 dark:bg-blue-950/60 text-blue-700 dark:text-blue-300 border border-blue-200 dark:border-blue-800'
                    : 'bg-slate-50 dark:bg-slate-950 text-slate-600 dark:text-slate-300 border border-slate-200 dark:border-slate-800 hover:border-slate-300 dark:hover:border-slate-700'
                }`}
                title={bm.path}
              >
                {bm.label}
              </button>
              {!DEFAULT_BOOKMARKS.some((d) => d.id === bm.id) && (
                <button
                  type="button"
                  onClick={() => saveBookmarks(bookmarks.filter((x) => x.id !== bm.id))}
                  title="移除书签"
                  className="ml-0.5 text-slate-400 hover:text-red-500 text-xs px-0.5"
                >
                  ×
                </button>
              )}
            </div>
          );
        })}
        <button
          type="button"
          onClick={toggleBookmarkCurrent}
          className="ml-auto h-7 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 text-xs text-slate-600 dark:text-slate-300 hover:bg-slate-50 dark:hover:bg-slate-800 inline-flex items-center gap-1 whitespace-nowrap"
        >
          <Star className={`w-3.5 h-3.5 ${isCurrentBookmarked ? 'fill-amber-400 text-amber-500' : ''}`} />
          {isCurrentBookmarked ? '已收藏当前目录' : '收藏当前目录'}
        </button>
      </div>

      {/* Path Bar + Breadcrumb + Search */}
      <div className="rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-3 space-y-2.5">
        <div className="flex flex-wrap items-center gap-2">
          <button
            type="button"
            onClick={() => setCurrentPath(parentPath(currentPath))}
            disabled={currentPath === '/'}
            title="返回上级目录"
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 disabled:opacity-40"
          >
            <ArrowUp className="w-3.5 h-3.5" />
          </button>
          <form
            onSubmit={(e) => {
              e.preventDefault();
              if (pathInput.trim()) setCurrentPath(pathInput.trim());
            }}
            className="flex-1 min-w-[240px] flex items-center gap-1.5"
          >
            <input
              value={pathInput}
              onChange={(e) => setPathInput(e.target.value)}
              className="flex-1 h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 bg-slate-50 dark:bg-slate-950 font-mono text-xs focus:outline-none focus:border-blue-500"
            />
            <button type="submit" className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs font-medium">
              跳转
            </button>
          </form>
          <div className="relative">
            <Search className="w-3.5 h-3.5 text-slate-400 absolute left-2.5 top-1/2 -translate-y-1/2" />
            <input
              value={search}
              onChange={(e) => setSearch(e.target.value)}
              placeholder="过滤当前目录..."
              className="h-8 pl-8 pr-3 w-48 rounded-md border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-950 text-xs"
            />
          </div>
          <button
            type="button"
            onClick={() => void loadDirectory(nodeId, currentPath)}
            disabled={loading}
            className="h-8 px-2.5 rounded-md border border-slate-200 dark:border-slate-800 hover:bg-slate-50 dark:hover:bg-slate-800 text-xs inline-flex items-center gap-1"
          >
            <RefreshCw className={`w-3.5 h-3.5 ${loading ? 'animate-spin' : ''}`} />
          </button>
        </div>

        <div className="flex flex-wrap items-center gap-1 text-xs font-mono text-slate-500">
          {breadcrumbs.map((b, idx) => (
            <React.Fragment key={b.path}>
              {idx > 0 && <ChevronRight className="w-3 h-3 text-slate-400" />}
              <button
                type="button"
                onClick={() => setCurrentPath(b.path)}
                className="hover:text-blue-600 dark:hover:text-blue-400 hover:underline px-1 rounded"
              >
                {b.label}
              </button>
            </React.Fragment>
          ))}
        </div>
      </div>

      {isDragging && (
        <div className="rounded-lg border-2 border-dashed border-blue-500 bg-blue-50/70 dark:bg-blue-950/30 py-6 text-center text-xs font-medium text-blue-700 dark:text-blue-300">
          释放文件即可上传至 {currentPath}
        </div>
      )}

      {errorMsg && (
        <div className="rounded-md border border-red-200 dark:border-red-900/60 bg-red-50 dark:bg-red-950/30 px-3.5 py-2 text-xs text-red-700 dark:text-red-300">
          {errorMsg}
        </div>
      )}

      {feedback && (
        <div className="rounded-md border border-blue-200 dark:border-blue-900/60 bg-blue-50 dark:bg-blue-950/30 px-3.5 py-2 text-xs text-blue-800 dark:text-blue-200 flex items-center justify-between">
          <span>{feedback}</span>
          <button type="button" onClick={() => setFeedback('')} className="hover:underline">关闭</button>
        </div>
      )}

      {/* Main Split: File Table + Optional Inline Editor */}
      <div className={`grid grid-cols-1 ${editorFile ? 'xl:grid-cols-12' : ''} gap-4`}>
        <div className={`${editorFile ? 'xl:col-span-6' : ''} rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 overflow-x-auto`}>
          <table className="w-full text-left text-xs">
            <thead className="bg-slate-50 dark:bg-slate-950/60 text-slate-500 border-b border-slate-200 dark:border-slate-800">
              <tr>
                <th className="py-2.5 px-4 font-medium">名称</th>
                <th className="py-2.5 px-3 font-medium">大小</th>
                <th className="py-2.5 px-3 font-medium">权限 / 属主</th>
                <th className="py-2.5 px-3 font-medium">修改时间</th>
                <th className="py-2.5 px-4 font-medium text-right">操作</th>
              </tr>
            </thead>
            <tbody className="divide-y divide-slate-100 dark:divide-slate-800/80">
              {filteredEntries.map((entry) => {
                const editable = !entry.isDir && isEditableTextFile(entry.name);
                return (
                  <tr key={entry.path} className="hover:bg-slate-50/70 dark:hover:bg-slate-800/40">
                    <td className="py-2 px-4">
                      <button
                        type="button"
                        onClick={() => {
                          if (entry.isDir) setCurrentPath(entry.path);
                          else void openFileEditor(entry);
                        }}
                        className="inline-flex items-center gap-2 font-mono font-medium text-left hover:text-blue-600 dark:hover:text-blue-400"
                      >
                        {entry.isDir ? (
                          <Folder className="w-4 h-4 text-amber-500 shrink-0" />
                        ) : editable ? (
                          <FileCode2 className="w-4 h-4 text-blue-500 shrink-0" />
                        ) : (
                          <FileText className="w-4 h-4 text-slate-400 shrink-0" />
                        )}
                        <span className="truncate max-w-[260px]">{entry.name}</span>
                        {entry.isSymlink && <span className="text-[10px] text-slate-400">(软链)</span>}
                      </button>
                    </td>
                    <td className="py-2 px-3 font-mono tabular-nums text-slate-500 whitespace-nowrap">
                      {entry.isDir ? '-' : formatBytes(entry.size)}
                    </td>
                    <td className="py-2 px-3 font-mono text-[11px] text-slate-500 whitespace-nowrap">
                      {entry.permissions} {entry.owner ? `${entry.owner}:${entry.group || ''}` : ''}
                    </td>
                    <td className="py-2 px-3 font-mono tabular-nums text-[11px] text-slate-400 whitespace-nowrap">
                      {entry.modifiedAt ? entry.modifiedAt.replace('T', ' ').slice(0, 19) : '-'}
                    </td>
                    <td className="py-2 px-4 text-right whitespace-nowrap space-x-1.5">
                      {!entry.isDir && (
                        <button
                          type="button"
                          onClick={() => void openFileEditor(entry)}
                          title="在线编辑"
                          className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-blue-600"
                        >
                          <Edit3 className="w-3.5 h-3.5 inline" />
                        </button>
                      )}
                      {!entry.isDir && (
                        <button
                          type="button"
                          onClick={() => downloadFile(entry)}
                          title="下载"
                          className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-600 dark:text-slate-300"
                        >
                          <Download className="w-3.5 h-3.5 inline" />
                        </button>
                      )}
                      <button
                        type="button"
                        onClick={() => {
                          void navigator.clipboard.writeText(entry.path);
                          setCopiedPath(entry.path);
                          window.setTimeout(() => setCopiedPath(''), 1200);
                        }}
                        title="复制完整路径"
                        className="p-1 rounded hover:bg-slate-100 dark:hover:bg-slate-800 text-slate-500"
                      >
                        {copiedPath === entry.path ? <Check className="w-3.5 h-3.5 inline text-emerald-500" /> : <Copy className="w-3.5 h-3.5 inline" />}
                      </button>
                      <button
                        type="button"
                        onClick={() => {
                          setRenameTarget(entry);
                          setRenameTo(entry.path);
                        }}
                        className="text-[11px] text-slate-600 dark:text-slate-300 hover:text-blue-600 hover:underline px-1"
                      >
                        重命名
                      </button>
                      <button
                        type="button"
                        onClick={() => void handleDelete(entry)}
                        title="删除"
                        className="p-1 rounded hover:bg-red-50 dark:hover:bg-red-950/40 text-red-600"
                      >
                        <Trash2 className="w-3.5 h-3.5 inline" />
                      </button>
                    </td>
                  </tr>
                );
              })}
              {filteredEntries.length === 0 && (
                <tr>
                  <td colSpan={5} className="py-10 text-center text-slate-400">
                    {loading ? '正在加载目录内容...' : '此目录为空（可直接拖拽文件到此处上传）'}
                  </td>
                </tr>
              )}
            </tbody>
          </table>
        </div>

        {/* Inline Code/Config Editor */}
        {editorFile && (
          <div className="xl:col-span-6 rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 flex flex-col overflow-hidden min-h-[540px]">
            <div className="px-3.5 py-2.5 border-b border-slate-200 dark:border-slate-800 flex flex-wrap items-center justify-between gap-2 bg-slate-50 dark:bg-slate-950/60">
              <div className="min-w-0">
                <div className="font-mono text-xs font-semibold truncate">{editorFile.path}</div>
                <div className="text-[11px] text-slate-500 tabular-nums">
                  {formatBytes(editorFile.content.length)} · {editorFile.content.split('\n').length} 行 {isDirty ? '· 未保存 (Ctrl+S 保存)' : '· 已同步'}
                </div>
              </div>
              <div className="flex items-center gap-1.5">
                {editorFile.path.includes('openresty') && (
                  <button
                    type="button"
                    onClick={() => void reloadOpenRestyFromEditor()}
                    className="h-7 px-2.5 rounded border border-emerald-200 dark:border-emerald-900/60 bg-emerald-50 dark:bg-emerald-950/30 text-emerald-700 dark:text-emerald-300 text-xs font-medium inline-flex items-center gap-1"
                  >
                    <RotateCw className="w-3 h-3" />
                    重载 OpenResty
                  </button>
                )}
                <button
                  type="button"
                  disabled={savingEditor || !isDirty}
                  onClick={() => void saveEditorContent()}
                  className="h-7 px-3 rounded bg-blue-600 hover:bg-blue-700 disabled:opacity-40 text-white text-xs font-medium inline-flex items-center gap-1"
                >
                  <Save className="w-3.5 h-3.5" />
                  {savingEditor ? '保存中...' : '保存'}
                </button>
                <button
                  type="button"
                  onClick={() => setEditorFile(null)}
                  className="p-1 text-slate-400 hover:text-slate-700"
                >
                  <X className="w-4 h-4" />
                </button>
              </div>
            </div>
            <textarea
              value={editorFile.content}
              onChange={(e) => setEditorFile({ ...editorFile, content: e.target.value })}
              spellCheck={false}
              className="flex-1 w-full p-4 bg-slate-950 text-slate-100 font-mono text-xs leading-relaxed resize-none focus:outline-none"
            />
          </div>
        )}
      </div>

      {/* Modals */}
      {mkdirOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form onSubmit={handleMkdir} className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
            <h3 className="text-sm font-semibold">新建目录</h3>
            <div className="text-xs font-mono text-slate-500">当前位置: {currentPath}</div>
            <input
              autoFocus
              value={mkdirName}
              onChange={(e) => setMkdirName(e.target.value)}
              placeholder="输入目录名称"
              className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setMkdirOpen(false)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" className="h-8 px-3 rounded-md bg-blue-600 text-white text-xs font-medium">创建</button>
            </div>
          </form>
        </div>
      )}

      {newFileOpen && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form onSubmit={handleNewFile} className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
            <h3 className="text-sm font-semibold">新建空文件并编辑</h3>
            <div className="text-xs font-mono text-slate-500">当前位置: {currentPath}</div>
            <input
              autoFocus
              value={newFileName}
              onChange={(e) => setNewFileName(e.target.value)}
              placeholder="例如 docker-compose.yml 或 site.conf"
              className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setNewFileOpen(false)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" className="h-8 px-3 rounded-md bg-blue-600 text-white text-xs font-medium">创建并打开</button>
            </div>
          </form>
        </div>
      )}

      {renameTarget && (
        <div className="fixed inset-0 z-50 bg-slate-950/55 flex items-center justify-center p-4">
          <form onSubmit={handleRename} className="w-full max-w-md rounded-lg border border-slate-200 dark:border-slate-800 bg-white dark:bg-slate-900 p-5 space-y-3">
            <h3 className="text-sm font-semibold">重命名 / 移动</h3>
            <div className="text-xs font-mono text-slate-500 break-all">原路径: {renameTarget.path}</div>
            <input
              autoFocus
              value={renameTo}
              onChange={(e) => setRenameTo(e.target.value)}
              className="w-full h-9 px-3 rounded-md border border-slate-300 dark:border-slate-700 bg-white dark:bg-slate-950 text-xs font-mono"
            />
            <div className="flex justify-end gap-2">
              <button type="button" onClick={() => setRenameTarget(null)} className="h-8 px-3 rounded-md border border-slate-200 dark:border-slate-700 text-xs">取消</button>
              <button type="submit" className="h-8 px-3 rounded-md bg-blue-600 text-white text-xs font-medium">确认</button>
            </div>
          </form>
        </div>
      )}
    </div>
  );
};
