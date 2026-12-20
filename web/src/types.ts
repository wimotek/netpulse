export type NavSection =
  | 'overview'
  | 'dns'
  | 'cloud'
  | 'panel'
  | 'terminal'
  | 'ops'
  | 'security';

export interface AuthStatus {
  authenticated: boolean;
  username?: string;
  loginMethod?: string;
  envManagedAdmin?: boolean;
  securityEntranceEnabled: boolean;
  entranceUnlocked: boolean;
  oauthProviders?: Array<{
    id: string;
    name: string;
    enabled: boolean;
  }>;
  security?: {
    captchaDifficulty: 'standard' | 'high';
    powDifficulty: number;
    requireSliderVerify: boolean;
    minFormDwellMs: number;
  };
}

export interface CaptchaChallenge {
  challengeId: string;
  svg: string;
  powSalt: string;
  powDifficulty: number;
  sliderTarget: number;
  requireSlider: boolean;
  failedAttempts: number;
  sliderThreshold: number;
  issuedAt: number;
  expiresAt: number;
}

export interface AuditLogEntry {
  id: string;
  timestamp: string;
  category: string;
  severity: 'info' | 'success' | 'warning' | 'error';
  action: string;
  actor: string;
  ip: string;
  target?: string;
  details: string;
}

export interface TLSStatus {
  httpsEnabled: boolean;
  httpsListening: boolean;
  httpsPort: number;
  certDir: string;
  hasCert: boolean;
  source?: string;
  subject?: string;
  issuer?: string;
  notAfter?: string;
  daysRemaining?: number;
  error?: string;
}

export interface OverviewData {
  dnsProviders: number;
  dnsRules: number;
  totalIpv4Targets: number;
  totalIpv6Targets: number;
  ociProfiles: number;
  runningSnipers: number;
  totalSniperAttempts: number;
  cloudHosts: number;
  managedIps: number;
  monitorsTotal: number;
  monitorsUp: number;
  monitorsDown: number;
  activeCronJobs: number;
  notificationChannels: number;
  auditStats?: {
    totalLogs: number;
    diskBytes?: number;
    maxMb?: number;
  };
  recentLogs: AuditLogEntry[];
  tlsStatus?: TLSStatus;
  containerInfo?: {
    nodeVersion: string;
    platform: string;
    arch: string;
    hostname: string;
    dataDir: string;
    uptimeSeconds: number;
  };
}

export interface SecurityConfig {
  captchaDifficulty: 'standard' | 'high';
  powDifficulty: number;
  requireSliderVerify: boolean;
  minFormDwellMs: number;
  maxLoginAttempts: number;
  lockoutMinutes: number;
  rateLimitWindowSec: number;
  rateLimitMaxRequests: number;
  auditMaxMb: number;
  auditRetentionDays: number;
  securityEntrance: string;
}

export interface DnsProvider {
  id: string;
  name: string;
  type: string;
  zoneId?: string;
  domain?: string;
  endpointUrl?: string;
  accountEmail?: string;
  hasCredentials?: boolean;
  createdAt?: string;
}

export interface DnsRule {
  id: string;
  name: string;
  providerId: string;
  zoneId?: string;
  domain: string;
  recordName: string;
  ttl: number;
  proxied?: boolean;
  enabled: boolean;
  autoDetectIp?: boolean;
  ipv4Targets?: string[];
  ipv6Targets?: string[];
  lastSyncAt?: string;
  lastStatus?: string;
  lastError?: string;
}

export interface ManagedDomain {
  id: string;
  domain: string;
  providerId?: string;
  zoneId?: string;
  expectedNs?: string[];
  actualNs?: string[];
  nsStatus?: string;
  lastCheckedAt?: string;
}

export interface DnsRecordItem {
  id: string;
  providerId: string;
  domain: string;
  type: string;
  name: string;
  value: string;
  ttl: number;
  proxied?: boolean;
  group?: string;
  syncState?: string;
}

export interface CloudAccount {
  id: string;
  name: string;
  provider: 'aws' | 'aliyun' | 'gcp' | string;
  region: string;
  projectId?: string;
  accessKeyId?: string;
  hasCredentials?: boolean;
  lastTestedAt?: string;
  lastStatus?: string;
}

export interface OciProfile {
  id: string;
  name: string;
  region: string;
  tenancyOcid: string;
  userOcid: string;
  compartmentOcid?: string;
  fingerprint?: string;
  hasPrivateKey?: boolean;
}

export interface CloudHost {
  id: string;
  name: string;
  provider: string;
  region: string;
  instanceId?: string;
  state: string;
  shape?: string;
  publicIpv4?: string;
  publicIpv6?: string;
  privateIp?: string;
  boundDomain?: string;
  lastSyncAt?: string;
}

export interface SniperTask {
  id: string;
  name: string;
  profileId: string;
  availabilityDomain: string;
  subnetId: string;
  imageId: string;
  shape: string;
  ocpus: number;
  memoryInGBs: number;
  intervalSec: number;
  enabled: boolean;
  status: string;
  attempts: number;
  lastMessage?: string;
  lastAttemptAt?: string;
}

export interface PanelNode {
  id: string;
  name: string;
  type: 'local' | 'ssh' | string;
  host?: string;
  online?: boolean;
}

export interface PanelSystemMetrics {
  hostname: string;
  os: string;
  kernel: string;
  arch: string;
  uptime: string;
  cpuModel?: string;
  cpuCores: number;
  cpuUsagePercent: number;
  loadAvg?: string;
  memTotalMb: number;
  memUsedMb: number;
  memPercent: number;
  diskTotalGb: number;
  diskUsedGb: number;
  diskPercent: number;
  dockerAvailable: boolean;
  dockerVersion?: string;
}

export interface OpenRestyStatus {
  installed: boolean;
  running: boolean;
  mode: string;
  networkMode?: string;
  version?: string;
  containerName: string;
  baseDir: string;
  httpPort: number;
  httpsPort: number;
  image: string;
  websiteCount?: number;
}

export interface PanelWebsite {
  id: string;
  nodeId: string;
  name: string;
  primaryDomain: string;
  aliases?: string[];
  type: 'proxy' | 'static' | 'redirect';
  enabled: boolean;
  httpPort: number;
  httpsEnabled: boolean;
  httpsPort: number;
  forceHttps: boolean;
  http2: boolean;
  gzip: boolean;
  websocket: boolean;
  proxyPass?: string;
  redirectUrl?: string;
  rootDir?: string;
  confPath?: string;
  remark?: string;
}

export interface DockerContainerItem {
  id: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports?: string;
  networks?: string;
}

export interface SslCertificateItem {
  id: string;
  domains: string[];
  issuer?: string;
  provider?: string;
  status?: string;
  notAfter?: string;
  daysRemaining?: number;
  autoRenew?: boolean;
}

export interface PanelDatabaseItem {
  id: string;
  name: string;
  engine: string;
  host: string;
  port: number;
  username?: string;
  database?: string;
  status?: string;
}

export interface AppStoreTemplate {
  id: string;
  name: string;
  category: string;
  description: string;
  image: string;
  defaultPort: string;
  singleMountSummary: string;
  defaultName: string;
  composeTemplate: string;
}

export interface SshProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: 'password' | 'privateKey';
  hasSecret?: boolean;
}

export interface TerminalSession {
  id: string;
  title: string;
  mode: 'ssh' | 'local' | 'docker' | string;
  status: string;
  profileId?: string;
  createdAt?: string;
}

export interface ServiceMonitor {
  id: string;
  name: string;
  type: 'http' | 'tcp' | 'ping' | string;
  target: string;
  intervalSec: number;
  enabled: boolean;
  status: 'up' | 'down' | 'pending' | string;
  latencyMs?: number;
  lastCheckedAt?: string;
  lastMessage?: string;
}

export interface CronJobItem {
  id: string;
  name: string;
  schedule: string;
  actionType: string;
  enabled: boolean;
  lastRunAt?: string;
  lastStatus?: string;
  lastOutput?: string;
}

export interface NotificationChannel {
  id: string;
  name: string;
  type: string;
  enabled: boolean;
  endpoint?: string;
}

export interface BackupArchive {
  id: string;
  filename: string;
  sizeBytes: number;
  scopes: string[];
  createdAt: string;
  note?: string;
}

export interface McpTokenItem {
  id: string;
  name: string;
  prefix: string;
  scopes: string[];
  enabled: boolean;
  lastUsedAt?: string;
  createdAt?: string;
}
