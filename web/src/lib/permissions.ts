import type { AuthStatus, NavSection, UserPermissionsMap, UserRole } from '../types';

export interface PermissionModuleMeta {
  id: NavSection;
  label: string;
  group: string;
  description: string;
}

export const PERMISSION_MODULES: PermissionModuleMeta[] = [
  { id: 'overview', label: '运行总览', group: '工作台', description: '仪表盘指标与系统运行状态' },
  { id: 'appstore', label: '应用商店', group: '工作台', description: '一键应用模板与安装部署' },
  { id: 'websites', label: '网站管理', group: '工作台', description: 'OpenResty 反向代理、静态站点与 SNI' },
  { id: 'ssl', label: 'SSL 证书', group: '工作台', description: 'ACME 自动签发、续期与推送部署' },
  { id: 'runtimes', label: '运行环境', group: '工作台', description: 'PHP/Node/Go/Python/Java/DotNet 环境' },
  { id: 'databases', label: '数据库管理', group: '工作台', description: 'MySQL/PostgreSQL/Redis/SQLite 管理' },
  { id: 'containers', label: '容器管理', group: '工作台', description: '容器、编排、镜像、仓库、模板与 Docker 设置' },
  { id: 'files', label: '文件管理', group: '工作台', description: '宿主机目录浏览、编辑、上传下载' },
  { id: 'services', label: '系统服务与防火墙', group: '工作台', description: 'Systemd 服务、监听端口与防火墙规则' },
  { id: 'terminal', label: '终端与快捷命令', group: '工作台', description: 'WebSSH、宿主机 PTY 与容器终端' },
  { id: 'monitors', label: '监控', group: '工作台', description: 'HTTP / HTTPS / TCP / DNS 可用性拨测与告警规则' },
  { id: 'dns', label: 'DNS 解析同步', group: '云网与安全', description: '多厂商 DNS 记录与双栈同步' },
  { id: 'cloud', label: '多云与 OCI', group: '云网与安全', description: '云账号、实例资产与 OCI 抢机' },
  { id: 'ops', label: '自动化任务', group: '云网与安全', description: '定时调度任务与系统事件中心' },
  { id: 'mcp', label: 'MCP / API', group: '系统与审计', description: '个人隔离 MCP Token、API 文档与 AI 提示词' },
  { id: 'notifications', label: '通知渠道', group: '系统与审计', description: 'SMTP、Wimotek/Notify 与第三方消息推送渠道' },
  { id: 'audit', label: '审计日志', group: '系统与审计', description: '操作与安全审计追踪查询及导出' },
  { id: 'users', label: '用户与权限', group: '系统与审计', description: '多用户账号管理与 RBAC 权限分配' },
  { id: 'security', label: '设置', group: '系统与审计', description: '基础设置、安全策略、SMTP 邮件、SSO、备份与迁移、Redis' },
];

export function buildDefaultPermissions(role: UserRole): UserPermissionsMap {
  const perms: UserPermissionsMap = {};
  for (const mod of PERMISSION_MODULES) {
    if (role === 'admin') {
      perms[mod.id] = 'write';
    } else if (role === 'operator') {
      perms[mod.id] =
        mod.id === 'users' || mod.id === 'security' || mod.id === 'notifications'
          ? 'none'
          : mod.id === 'audit'
          ? 'read'
          : 'write';
    } else if (role === 'viewer') {
      perms[mod.id] =
        mod.id === 'terminal' || mod.id === 'users' || mod.id === 'security' || mod.id === 'notifications'
          ? 'none'
          : 'read';
    } else {
      perms[mod.id] = mod.id === 'overview' || mod.id === 'mcp' ? 'read' : 'none';
    }
  }
  return perms;
}

export function canAccessSection(auth: AuthStatus | null, section: NavSection): boolean {
  if (!auth?.authenticated) return false;
  if (auth.role === 'admin') return true;
  if (!auth.role) return false;
  const level = auth.permissions?.[section];
  if (level === undefined) {
    return buildDefaultPermissions(auth.role)[section] !== 'none';
  }
  return level === 'read' || level === 'write';
}

export function canWriteSection(auth: AuthStatus | null, section: NavSection): boolean {
  if (!auth?.authenticated) return false;
  if (auth.role === 'admin') return true;
  if (!auth.role) return false;
  const level = auth.permissions?.[section];
  if (level === undefined) {
    return buildDefaultPermissions(auth.role)[section] === 'write';
  }
  return level === 'write';
}

export function roleLabel(role?: UserRole | string): string {
  switch (role) {
    case 'admin':
      return '超级管理员';
    case 'operator':
      return '运维工程师';
    case 'viewer':
      return '只读访客';
    case 'custom':
      return '自定义权限';
    default:
      return role || '用户';
  }
}

export function allowedMcpScopesForAuth(auth: AuthStatus | null): string[] {
  if (!auth?.authenticated || !auth.role) {
    return [];
  }
  if (auth.role === 'admin') {
    return ['read', 'ops', 'dns', 'database', 'backup', 'events'];
  }
  const scopes: string[] = ['read'];
  if (canWriteSection(auth, 'containers') || canWriteSection(auth, 'websites') || canWriteSection(auth, 'services') || canWriteSection(auth, 'ops')) {
    scopes.push('ops');
  }
  if (canAccessSection(auth, 'dns')) {
    scopes.push('dns');
  }
  if (canAccessSection(auth, 'databases')) {
    scopes.push('database');
  }
  if (canWriteSection(auth, 'ops')) {
    scopes.push('backup', 'events');
  }
  return Array.from(new Set(scopes));
}
