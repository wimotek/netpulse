export type NavSection =
  | 'overview'
  | 'appstore'
  | 'websites'
  | 'databases'
  | 'ssl'
  | 'runtimes'
  | 'containers'
  | 'files'
  | 'services'
  | 'terminal'
  | 'dns'
  | 'cloud'
  | 'monitors'
  | 'ops'
  | 'mcp'
  | 'notifications'
  | 'audit'
  | 'users'
  | 'security';

export type UserRole = 'admin' | 'operator' | 'viewer' | 'custom';

export interface UserPermissionsMap {
  overview?: 'none' | 'read' | 'write';
  appstore?: 'none' | 'read' | 'write';
  websites?: 'none' | 'read' | 'write';
  databases?: 'none' | 'read' | 'write';
  ssl?: 'none' | 'read' | 'write';
  runtimes?: 'none' | 'read' | 'write';
  containers?: 'none' | 'read' | 'write';
  files?: 'none' | 'read' | 'write';
  services?: 'none' | 'read' | 'write';
  terminal?: 'none' | 'read' | 'write';
  dns?: 'none' | 'read' | 'write';
  cloud?: 'none' | 'read' | 'write';
  monitors?: 'none' | 'read' | 'write';
  ops?: 'none' | 'read' | 'write';
  mcp?: 'none' | 'read' | 'write';
  notifications?: 'none' | 'read' | 'write';
  audit?: 'none' | 'read' | 'write';
  users?: 'none' | 'read' | 'write';
  security?: 'none' | 'read' | 'write';
  [key: string]: 'none' | 'read' | 'write' | undefined;
}

export interface ManagedUserItem {
  id: string;
  username: string;
  email?: string;
  emailVerified?: boolean;
  displayName?: string;
  role: UserRole;
  enabled: boolean;
  permissions: UserPermissionsMap;
  allowedWebsiteGroups?: string[];
  hasPassword?: boolean;
  lastLoginAt?: string;
  createdAt?: string;
  updatedAt?: string;
  isPrimaryAdmin?: boolean;
}

export interface PanelGeneralSettings {
  siteTitle: string;
  siteSubtitle: string;
  language: 'zh-CN' | 'zh-TW' | 'en-US';
  theme: 'system' | 'light' | 'dark';
  allowSelfRegister: boolean;
  requireEmailVerifyOnRegister: boolean;
  requireEmailVerifyOnChange: boolean;
}

export interface SmtpConfigItem {
  enabled: boolean;
  host: string;
  port: number;
  secure: boolean;
  username: string;
  fromAddress: string;
  fromName: string;
  hasPassword?: boolean;
  passwordPreview?: string;
}

export interface AuthStatus {
  authenticated: boolean;
  userId?: string;
  username?: string;
  email?: string;
  emailVerified?: boolean;
  role?: UserRole;
  permissions?: UserPermissionsMap;
  allowedWebsiteGroups?: string[];
  loginMethod?: string;
  envManagedAdmin?: boolean;
  securityEntranceEnabled: boolean;
  entranceUnlocked: boolean;
  panelSettings?: PanelGeneralSettings;
  smtpConfigured?: boolean;
  turnstile?: {
    enabled: boolean;
    siteKey: string;
    theme?: 'auto' | 'light' | 'dark';
    mode?: 'always' | 'after_failures' | 'disabled';
    failedAttempts?: number;
  };
  forgotPasswordEnabled?: boolean;
  wimotekOAuth?: {
    enabled: boolean;
    configured?: boolean;
    directLogin?: boolean;
    allowNewUserRegistration?: boolean;
    issuerUrl?: string;
    clientId?: string;
    loginPath?: string;
    logoutPath?: string;
  };
  oauthProviders?: Array<{
    provider?: string;
    id?: string;
    name?: string;
    configured?: boolean;
    enabled: boolean;
    boundCount?: number;
  }>;
  security?: {
    captchaDifficulty: 'standard' | 'high';
    powDifficulty: number;
    requireSliderVerify: boolean;
    minFormDwellMs: number;
    humanVerifyMode?: 'captcha' | 'turnstile' | 'both';
    requireCaptcha?: boolean;
    requireTurnstile?: boolean;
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
  enabled?: boolean;
  httpsEnabled: boolean;
  httpsListening: boolean;
  httpsPort: number;
  certDir: string;
  customCertDir?: string;
  activeDir?: string;
  hasCert: boolean;
  readable?: boolean;
  source?: string;
  subject?: string;
  issuer?: string;
  notAfter?: string;
  validTo?: string;
  daysRemaining?: number;
  error?: string;
  permissionIssue?: string;
}

export interface PanelNetworkCertOption {
  id: string;
  name: string;
  primaryDomain: string;
  status: string;
  daysRemaining?: number;
}

export interface PanelNetworkConfig {
  host: string;
  port: number;
  httpsEnabled: boolean;
  httpsRedirect: boolean;
  inContainer: boolean;
  tlsStatus?: TLSStatus;
  managedCerts?: PanelNetworkCertOption[];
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
  turnstileEnabled?: boolean;
  turnstileSiteKey?: string;
  turnstileSecretKey?: string;
  hasTurnstileSecret?: boolean;
  turnstileSecretPreview?: string;
  turnstileTheme?: 'auto' | 'light' | 'dark';
  turnstileMode?: 'always' | 'after_failures' | 'disabled';
  humanVerifyMode?: 'captcha' | 'turnstile' | 'both';
}

// ==================== DNS & Managed IPs (1:1 Go store/dns_models.go) ====================

export interface DnsProvider {
  id: string;
  name: string;
  type: 'cloudflare' | 'tencent' | 'dnspod' | 'aliyun' | 'route53' | 'porkbun' | 'namecheap' | 'huawei' | 'webhook' | string;
  zoneId?: string;
  domain?: string;
  endpointUrl?: string;
  accountEmail?: string;
  hasSecret?: boolean;
  hasCredentials?: boolean;
  secretPreview?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface ProviderDomainSummary {
  id: string;
  name: string;
  status?: string;
  nameServers?: string[];
  originalNameServers?: string[];
}

export interface DnsIPv6Target {
  id: string;
  recordName: string;
  address: string;
  proxied?: boolean;
  enabled: boolean;
  ociIpv6Id?: string;
  lastSyncedAt?: string;
  lastStatus?: string;
  lastMessage?: string;
}

export interface DnsRule {
  id: string;
  name: string;
  providerId: string;
  domain: string;
  resolvedZoneId?: string;
  recordName: string;
  ttl: number;
  proxied: boolean;
  line?: string;
  syncIpv4: boolean;
  ipv4Address: string;
  ipv4Source: 'manual' | 'auto_public' | 'cloud_host' | string;
  syncIpv6: boolean;
  ipv6Mode: 'round_robin' | 'per_host' | string;
  ipv6Targets: DnsIPv6Target[];
  linkedHostId?: string;
  ociProfileId?: string;
  ociInstanceId?: string;
  ociInstanceName?: string;
  ociVnicId?: string;
  ociPrimaryPrivateIpId?: string;
  ociPublicIpId?: string;
  ociPublicIpLifetime?: string;
  dryRun: boolean;
  enabled: boolean;
  lastSyncedAt?: string;
  lastStatus?: string;
  lastMessage?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface ManagedDomain {
  id: string;
  providerId: string;
  domain: string;
  zoneId?: string;
  status: string;
  nameServers: string[];
  originalNameServers?: string[];
  currentLiveNs?: string[];
  nsVerified?: boolean;
  nsCheckedAt?: string;
  nsNote?: string;
  notes?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface DnsRecordItem {
  id: string;
  providerId: string;
  domain: string;
  zoneId?: string;
  remoteRecordId?: string;
  name: string;
  fqdn: string;
  type: string;
  content: string;
  value?: string;
  ttl: number;
  proxied?: boolean;
  priority?: number;
  line?: string;
  groupName: string;
  notes?: string;
  source?: string;
  syncState?: string;
  lastSyncedAt?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface DnsPullPolicy {
  filterMode: 'none' | 'whitelist' | 'blacklist' | string;
  patterns: string[];
  whitelistPatterns?: string[];
  blacklistPatterns?: string[];
  recordTypes: string[];
  updatedAt?: string;
}

export interface DnsPullSnapshot {
  id: string;
  createdAt: string;
  providerId: string;
  providerName: string;
  scope: string;
  domain?: string;
  domains: string[];
  recordCount: number;
  filteredOutCount?: number;
  filterSummary?: string;
  records: DnsRecordItem[];
}

export interface ManagedIPRecord {
  id: string;
  address: string;
  version: 'ipv4' | 'ipv6' | string;
  label: string;
  domain?: string;
  dnsRuleId?: string;
  hostId?: string;
  hostName?: string;
  provider?: string;
  region?: string;
  ociProfileId?: string;
  ociVnicId?: string;
  ociResourceId?: string;
  ociPrivateIpId?: string;
  ociLifetime?: string;
  linkedDnsRuleIds: string[];
  status: string;
  lastRotatedAt?: string;
  replacedAt?: string;
  previousAddress?: string;
  notes?: string;
  createdAt?: string;
  updatedAt?: string;
}

// ==================== Multi-Cloud & OCI (1:1 Go store/cloud_models.go) ====================

export interface CloudAccount {
  id: string;
  name: string;
  provider: 'aws' | 'aliyun' | 'tencent' | 'gcp' | string;
  region: string;
  zone?: string;
  projectId?: string;
  clientEmail?: string;
  hasCredentials?: boolean;
  accessKeyIdPreview?: string;
  instanceCount?: number;
  status?: string;
  lastCheckedAt?: string;
  notes?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface OciProfile {
  id: string;
  name: string;
  region: string;
  homeRegion?: string;
  tenancyOcid: string;
  userOcid: string;
  compartmentOcid?: string;
  fingerprint?: string;
  subnetOcid?: string;
  availabilityDomains?: string[];
  hasPrivateKey?: boolean;
  privateKeyPreview?: string;
  instanceCount?: number;
  status?: string;
  lastCheckedAt?: string;
  notes?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface OciVnicSummary {
  instanceId?: string;
  instanceName?: string;
  lifecycleState?: string;
  vnicId: string;
  vnicName?: string;
  subnetId?: string;
  publicIp?: string;
  privateIp?: string;
  ipv6s?: Array<{ id: string; ipAddress: string }>;
}

export interface CloudHost {
  id: string;
  name: string;
  groupName?: string;
  provider: string;
  region: string;
  instanceId: string;
  architecture?: string;
  specs?: string;
  ipv4: string;
  ipv6List: string[];
  sshPort: number;
  sshUser: string;
  linkedDnsRuleId?: string;
  linkedDnsRuleIds?: string[];
  ociProfileId?: string;
  ociVnicId?: string;
  ociPrimaryPrivateIpId?: string;
  ociPublicIpId?: string;
  ociPublicIpLifetime?: string;
  ociIpv6Entries?: Array<{ id: string; ipAddress: string }>;
  ociLifecycleState?: string;
  availabilityDomain?: string;
  cloudAccountId?: string;
  cloudZone?: string;
  cloudNetworkInterfaceId?: string;
  cloudEipAllocationId?: string;
  cloudAllocationAssociationId?: string;
  hasApiSecret?: boolean;
  status: string;
  lastCheckedAt?: string;
  lastLatencyMs?: number;
  lastProbeMessage?: string;
  notes?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface SniperTask {
  id: string;
  name: string;
  profileId: string;
  displayName: string;
  shape: string;
  ocpus: number;
  memoryInGBs: number;
  bootVolumeSizeInGBs: number;
  imageOcid: string;
  osPreset: string;
  sshPublicKey: string;
  availabilityDomains: string[];
  assignPublicIp: boolean;
  assignIpv6: boolean;
  adaptiveInterval?: boolean;
  minIntervalSeconds?: number;
  intervalSeconds: number;
  maxIntervalSeconds?: number;
  stepUp429Seconds?: number;
  stepDownOkSeconds?: number;
  currentIntervalSeconds?: number;
  consecutive429Count?: number;
  consecutiveOkCount?: number;
  jitterPercent: number;
  retryOnOutOfCapacity: boolean;
  backoffOn429Seconds: number;
  maxAttempts: number;
  autoStopOnSuccess: boolean;
  autoBindDnsRuleId?: string;
  useSystemNotifications: boolean;
  notifyChannelIds: string[];
  status: 'running' | 'paused' | 'succeeded' | 'failed' | string;
  attempts: number;
  lastAttemptAt?: string;
  nextAttemptAt?: string;
  lastResponseCode?: number;
  lastMessage?: string;
  createdInstanceId?: string;
  createdAt?: string;
  updatedAt?: string;
}

// ==================== Host Panel, Docker, Files, Websites, SSL, DB ====================

export interface PanelNode {
  id: string;
  name: string;
  kind?: 'local' | 'ssh' | string;
  type?: 'local' | 'ssh' | string;
  host?: string;
  port?: number;
  username?: string;
  groupName?: string;
  online?: boolean;
}

export interface DiskEntryItem {
  filesystem: string;
  size: string;
  used: string;
  avail: string;
  usePercent: string;
  mount: string;
}

export interface NetInterfaceItem {
  name: string;
  ipv4?: string;
  ipv6?: string;
  mac?: string;
}

export interface ProcessEntryItem {
  pid: string;
  user: string;
  cpu: string;
  mem: string;
  command: string;
}

export interface PanelSystemMetrics {
  nodeId?: string;
  hostname: string;
  platform?: string;
  distro?: string;
  os?: string;
  kernel: string;
  arch: string;
  uptimeSeconds?: number;
  uptime?: string;
  cpuModel?: string;
  cpuCores: number;
  cpuUsagePercent: number;
  loadAvg?: [number, number, number] | string;
  memTotalBytes?: number;
  memUsedBytes?: number;
  memFreeBytes?: number;
  swapTotalBytes?: number;
  swapUsedBytes?: number;
  memTotalMb?: number;
  memUsedMb?: number;
  memPercent?: number;
  diskTotalGb?: number;
  diskUsedGb?: number;
  diskPercent?: number;
  disks?: DiskEntryItem[];
  networkInterfaces?: NetInterfaceItem[];
  topProcesses?: ProcessEntryItem[];
  dockerAvailable: boolean;
  dockerVersion?: string;
  dockerHint?: string;
  collectedAt?: string;
}

export interface OpenRestyPaths {
  baseDir: string;
  confDir: string;
  httpConfDir?: string;
  confDDir?: string;
  defaultConfDir?: string;
  sitesConfDir: string;
  sitesRootDir: string;
  streamConfDir?: string;
  streamSniFile?: string;
  certsDir: string;
  logsDir: string;
  composeFile: string;
  mainConfFile: string;
}

export interface OpenRestyStatus {
  installed: boolean;
  initialized?: boolean;
  running: boolean;
  mode: string;
  networkMode?: string;
  version?: string;
  containerStatus?: string;
  containerName: string;
  baseDir: string;
  dataDir?: string;
  hostDataDir?: string;
  hostMountDir?: string;
  suggestedBaseDir?: string;
  isLocalContainer?: boolean;
  dockerAvailable?: boolean;
  dockerPermissionOk?: boolean;
  dockerVersion?: string;
  dockerError?: string;
  dockerFixSteps?: string[];
  httpPort: number;
  httpsPort: number;
  image: string;
  websiteCount?: number;
  siteCount?: number;
  mountSpec?: string;
  paths?: OpenRestyPaths;
  config?: {
    baseDir: string;
    httpPort: number;
    httpsPort: number;
    image: string;
    containerName: string;
    mode: string;
  };
}

export type WebsiteProjectType =
  | 'deployment'
  | 'runtime'
  | 'static'
  | 'proxy'
  | 'subsite'
  | 'redirect'
  | 'tcp_udp';

export type WebsiteRuntimeLanguage = 'php' | 'java' | 'node' | 'go' | 'python' | 'dotnet';

export interface WebsiteDomainEntry {
  domain: string;
  hostname?: string;
  port: number;
  allowFirewall?: boolean;
  ssl?: boolean;
}

export interface WebsiteGroup {
  id: string;
  name: string;
  color?: string;
  remark?: string;
  siteCount?: number;
  createdAt?: string;
}

export interface PanelWebsite {
  id: string;
  nodeId: string;
  name: string;
  primaryDomain: string;
  aliases?: string[];
  domainEntries?: WebsiteDomainEntry[];
  type: 'proxy' | 'static' | 'redirect' | 'tcp_udp' | 'subsite';
  projectType?: WebsiteProjectType;
  runtimeLanguage?: WebsiteRuntimeLanguage;
  runtimeMode?: 'traditional' | 'swoole' | 'thinkphp' | 'async';
  runtimeId?: string;
  runtimeName?: string;
  appId?: string;
  appName?: string;
  appSource?: 'installed' | 'new';
  groupId?: string;
  groupName?: string;
  alias?: string;
  enabled: boolean;
  listenIpv6?: boolean;
  allowFirewall?: boolean;
  httpPort: number;
  httpsEnabled: boolean;
  httpsPort: number;
  forceHttps: boolean;
  http2: boolean;
  gzip: boolean;
  websocket: boolean;
  proxyPass?: string;
  redirectUrl?: string;
  redirectCode?: number;
  subsitePath?: string;
  parentSiteId?: string;
  tcpProtocol?: 'tcp' | 'udp' | 'tcp_udp';
  tcpListenPort?: number;
  tcpTarget?: string;
  rootDir?: string;
  confPath?: string;
  certDir?: string;
  sslCertId?: string;
  indexFiles?: string;
  runSubDir?: string;
  rewritePreset?: string;
  rewriteConf?: string;
  fastcgiPass?: string;
  runCommand?: string;
  runDir?: string;
  hsts?: boolean;
  clientMaxBodySize?: string;
  antiHotlinkEnabled?: boolean;
  antiHotlinkDomains?: string;
  antiHotlinkExts?: string;
  rateLimitEnabled?: boolean;
  rateLimitConn?: number;
  rateLimitRate?: string;
  ipAccessMode?: '' | 'allow' | 'deny' | string;
  ipAccessList?: string;
  wafEnabled?: boolean;
  wafMode?: 'block' | 'log' | string;
  wafSqlInjection?: boolean;
  wafXss?: boolean;
  wafPathTraversal?: boolean;
  wafScannerBlock?: boolean;
  wafCcEnabled?: boolean;
  wafCcRate?: number;
  wafCcBurst?: number;
  wafCcStatus?: number;
  wafIpWhitelist?: string;
  wafCustomRules?: string;
  proxyRules?: WebsiteProxyRule[];
  alertEnabled?: boolean;
  alertSslExpireDays?: number;
  alertOnSiteDown?: boolean;
  alertHealthPath?: string;
  alertExpectedStatus?: number;
  alertChannelIds?: string[];
  alertLastCheckAt?: string;
  alertLastStatus?: 'healthy' | 'warning' | 'critical' | '' | string;
  alertLastMessage?: string;
  databaseId?: string;
  databaseName?: string;
  ftpAccount?: string;
  remark?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface WebsiteProxyHeader {
  name: string;
  value: string;
}

export interface WebsiteProxyRule {
  id: string;
  name?: string;
  path: string;
  target: string;
  host?: string;
  stripPrefix?: boolean;
  websocket?: boolean;
  cacheEnabled?: boolean;
  cacheTtl?: string;
  connectTimeout?: number;
  readTimeout?: number;
  requestHeaders?: WebsiteProxyHeader[];
  responseHeaders?: WebsiteProxyHeader[];
  enabled: boolean;
}

export interface WebsiteAlertCheckResult {
  websiteId: string;
  primaryDomain: string;
  status: 'healthy' | 'warning' | 'critical' | string;
  sslDaysRemaining?: number;
  sslAlertTriggered?: boolean;
  httpStatusCode?: number;
  latencyMs?: number;
  siteDownTriggered?: boolean;
  message: string;
  notified?: boolean;
  deliverySummary?: string;
  checkedAt: string;
}

export interface WebsiteAnalyticsBucket {
  label: string;
  requests: number;
  errors: number;
  bytes: number;
}

export interface WebsiteAnalyticsTopItem {
  key: string;
  hits: number;
  bytes: number;
  errors: number;
}

export interface WebsiteAccessAnalytics {
  websiteId: string;
  primaryDomain: string;
  logPath: string;
  parsedLines: number;
  totalRequests: number;
  uniqueIps: number;
  totalBytes: number;
  avgBytes: number;
  errorRate: number;
  peakRpm: number;
  statusCodes: {
    s2xx: number;
    s3xx: number;
    s4xx: number;
    s5xx: number;
    other: number;
  };
  timeline: WebsiteAnalyticsBucket[];
  topUrls: WebsiteAnalyticsTopItem[];
  topIps: WebsiteAnalyticsTopItem[];
  topMethods: WebsiteAnalyticsTopItem[];
  generatedAt: string;
}

export interface WebsiteNodeSyncResult {
  ok: boolean;
  mode: 'sync' | 'migrate' | string;
  sourceNodeId: string;
  targetNodeId: string;
  sourceWebsiteId: string;
  targetWebsite: PanelWebsite;
  sslSynced: boolean;
  sslCertId?: string;
  sourceDisabled?: boolean;
  message: string;
}

export interface WebsiteConfigSnapshot {
  id: string;
  websiteId: string;
  nodeId?: string;
  primaryDomain: string;
  confPath: string;
  content: string;
  reason: string;
  actor?: string;
  createdAt: string;
}

export interface WebsiteBackupItem {
  id: string;
  websiteId: string;
  nodeId?: string;
  primaryDomain: string;
  alias: string;
  filename: string;
  filePath: string;
  sizeBytes: number;
  includeFiles: boolean;
  includeConf: boolean;
  remark?: string;
  createdAt: string;
}

export interface DockerContainerItem {
  id: string;
  shortId?: string;
  name: string;
  image: string;
  state: string;
  status: string;
  ports?: string;
  createdAt?: string;
  networks?: string[] | string;
}

export interface ContainerAutoUpdateResult {
  id: string;
  name: string;
  image: string;
  mode?: 'compose' | 'recreate' | string;
  status: 'updated' | 'up_to_date' | 'skipped' | 'error' | string;
  oldImageId?: string;
  newImageId?: string;
  message: string;
  updatedAt?: string;
}

export interface ContainerAutoUpdateConfig {
  enabled: boolean;
  cronExpression: string;
  onlyIfChanged: boolean;
  cleanupOld: boolean;
  lastRunAt?: string;
  lastStatus?: 'success' | 'partial' | 'error' | 'skipped' | string;
  lastSummary?: string;
  lastResults?: ContainerAutoUpdateResult[];
}

export interface ContainerAutoUpdateLiveState {
  nodeId: string;
  running: boolean;
  phase: 'idle' | 'running' | 'self_restarting' | 'completed' | 'error' | string;
  startedAt?: string;
  finishedAt?: string;
  total: number;
  completed: number;
  currentTarget?: string;
  selfRestart?: boolean;
  logs: string[];
  results: ContainerAutoUpdateResult[];
  message?: string;
}

export interface ContainerPrefs {
  pinned: string[];
  hidden: string[];
  autoUpdate?: string[];
  autoUpdateConfig?: ContainerAutoUpdateConfig;
  remarks: Record<string, string>;
}

export interface DockerRepositoryItem {
  id: string;
  name: string;
  type: 'dockerhub' | 'ghcr' | 'aliyun' | 'harbor' | 'quay' | 'custom' | string;
  url: string;
  namespace?: string;
  authRequired?: boolean;
  username?: string;
  hasPassword?: boolean;
  passwordPreview?: string;
  isDefault?: boolean;
  enabled: boolean;
  status?: string;
  lastCheckedAt?: string;
  remark?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface ComposeTemplateItem {
  id: string;
  name: string;
  category: string;
  description: string;
  composeYaml: string;
  envHint?: string;
  builtin?: boolean;
  createdBy?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface DockerDaemonSettings {
  running: boolean;
  enabled: boolean;
  version: string;
  registryMirrors: string[];
  insecureRegistries: string[];
  ipv6: boolean;
  logOptionEnabled: boolean;
  logDriver: string;
  logMaxSize: string;
  logMaxFile: string;
  iptables: boolean;
  nvidiaGpuSupport: boolean;
  liveRestore: boolean;
  cgroupDriver: 'cgroupfs' | 'systemd';
  unixSocket: string;
  dataRoot: string;
  storageDriver: string;
  dns: string[];
  defaultAddressPools: string[];
  rawJson?: string;
  updatedAt?: string;
}

export interface DockerImageItem {
  id: string;
  repository: string;
  tag: string;
  size: string;
  created: string;
}

export interface DockerVolumeItem {
  name: string;
  driver: string;
  mountpoint: string;
}

export interface DockerNetworkItem {
  id: string;
  name: string;
  driver: string;
  scope: string;
}

export interface ComposeStackItem {
  id: string;
  nodeId: string;
  name: string;
  workDir: string;
  composeFile?: string;
  composeYaml: string;
  status?: string;
  lastStatus?: string;
  updatedAt?: string;
}

export interface DetectedComposeStackItem {
  name: string;
  workDir: string;
  composeFile: string;
  services: string[];
  containers: string[];
  running: number;
  total: number;
  status: 'running' | 'partial' | 'stopped' | string;
  readable: boolean;
  imported: boolean;
  stackId?: string;
  isSelf?: boolean;
}

export interface FileEntryItem {
  name: string;
  path: string;
  isDir: boolean;
  isSymlink?: boolean;
  size: number;
  permissions: string;
  owner?: string;
  group?: string;
  modifiedAt: string;
}

export interface ServiceEntryItem {
  name: string;
  load: string;
  active: string;
  sub: string;
  description: string;
}

export interface PortEntryItem {
  protocol: string;
  localAddress: string;
  port: string;
  state: string;
  process: string;
}

export interface FirewallRuleItem {
  id: string;
  number?: number;
  port: string;
  protocol: 'tcp' | 'udp' | 'any' | string;
  action: 'allow' | 'deny' | 'reject' | 'limit' | string;
  source: string;
  direction?: 'in' | 'out' | string;
  comment?: string;
  raw?: string;
}

export interface FirewallStatus {
  backend: string;
  active: boolean;
  defaultIncoming?: string;
  defaultOutgoing?: string;
  rules?: string[];
  rawRules?: string;
  parsedRules?: FirewallRuleItem[];
}

export interface AcmeAccountItem {
  id: string;
  name: string;
  email: string;
  provider: string;
  directoryUrl?: string;
  keyAlgorithm: string;
  eabKid?: string;
  hasEabHmacKey?: boolean;
  isDefault: boolean;
  status: string;
  lastError?: string;
  createdAt?: string;
}

export interface SslDeploymentItem {
  id: string;
  kind: string;
  nodeId: string;
  websiteId?: string;
  websiteDomain?: string;
  targetDir?: string;
  remark?: string;
  deployedAt: string;
  status: string;
  message?: string;
}

export interface SslCertificateItem {
  id: string;
  name?: string;
  primaryDomain?: string;
  domains: string[];
  source?: string;
  status?: string;
  acmeAccountId?: string;
  dnsProviderId?: string;
  keyAlgorithm?: string;
  issuer?: string;
  subject?: string;
  serialNumber?: string;
  fingerprintSha256?: string;
  validFrom?: string;
  validTo?: string;
  notAfter?: string;
  daysRemaining?: number;
  hasCert?: boolean;
  hasKey?: boolean;
  autoRenew?: boolean;
  renewBeforeDays?: number;
  autoPushOnRenew?: boolean;
  deployments?: SslDeploymentItem[];
  lastError?: string;
  lastLog?: string;
  remark?: string;
}

export interface PanelDatabaseItem {
  id: string;
  name: string;
  engine: 'mysql' | 'mariadb' | 'postgresql' | 'redis' | 'sqlite' | 'mongodb' | string;
  mode?: 'docker' | 'remote' | 'local_file' | string;
  nodeId?: string;
  containerName?: string;
  host: string;
  port: number;
  username?: string;
  database?: string;
  filePath?: string;
  hasPassword?: boolean;
  status?: string;
  version?: string;
  lastTestedAt?: string;
  lastError?: string;
  remark?: string;
}

export interface AppStoreTemplate {
  id: string;
  name: string;
  category: string;
  description: string;
  image: string;
  defaultPort: string;
  port?: number;
  singleMountSummary: string;
  defaultName: string;
  composeTemplate: string;
  version?: string;
  latestVersion?: string;
  versions?: string[];
  architectures?: string[];
  installed?: boolean;
  installedName?: string;
  installedVersion?: string;
  installedStatus?: string;
  installedAt?: string;
  hasUpdate?: boolean;
  localApp?: boolean;
  websiteUrl?: string;
  iconText?: string;
  iconColor?: string;
  remark?: string;
}

export interface AppStoreSettings {
  repoUrl: string;
  localDir: string;
  autoSync: boolean;
  syncIntervalHours: number;
  lastSyncAt?: string;
  totalApps?: number;
  mcpAutoEnabled?: boolean;
}

export interface StreamSniRule {
  id: string;
  domain: string;
  target: string;
  remark?: string;
  enabled: boolean;
}

export interface StreamSniConflictSite {
  id: string;
  primaryDomain: string;
  httpsPort: number;
  httpPort: number;
  httpsEnabled: boolean;
}

export interface StreamSniConfig {
  nodeId?: string;
  enabled: boolean;
  listenPort: number;
  ipv6: boolean;
  reuseport: boolean;
  rejectEmptySni: boolean;
  emptyTarget: string;
  defaultPort: number;
  defaultTarget: string;
  proxyTimeout: string;
  proxyConnectTimeout: string;
  rules: StreamSniRule[];
  confPath: string;
  mainConfPath: string;
  nginxStreamIncludeOk: boolean;
  openrestyHttpsPort: number;
  conflictingWebsites: StreamSniConflictSite[];
  renderedConf: string;
  updatedAt?: string;
}

export type RuntimeLanguage = 'php' | 'java' | 'node' | 'go' | 'python' | 'dotnet';

export interface RuntimeEnvironmentItem {
  id: string;
  nodeId: string;
  language: RuntimeLanguage;
  name: string;
  directory: string;
  source: 'appstore' | 'local' | 'build' | string;
  version: string;
  image: string;
  port: string;
  runtimeMode?: 'traditional' | 'swoole' | 'thinkphp' | 'async' | string;
  upstreamAddress?: string;
  runCommand?: string;
  containerName?: string;
  status: 'running' | 'stopped' | 'building' | 'error' | string;
  extensions?: string[];
  logs?: string;
  remark?: string;
  createdAt: string;
  updatedAt?: string;
}

export interface RuntimeExtensionTemplate {
  id: string;
  language: RuntimeLanguage;
  name: string;
  extensions: string[];
  description: string;
}

// ==================== Terminal ====================

export interface SshKeyItem {
  id: string;
  name: string;
  keyType: string;
  fingerprint?: string;
  publicKey?: string;
  hasPassphrase?: boolean;
  linkedProfileCount?: number;
  remark?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface SshProfile {
  id: string;
  name: string;
  host: string;
  port: number;
  username: string;
  authType: 'password' | 'privateKey';
  sshKeyId?: string;
  sshKeyName?: string;
  hasPassword?: boolean;
  hasPrivateKey?: boolean;
  hasPassphrase?: boolean;
  hasSecret?: boolean;
  groupName?: string;
  linkedHostId?: string;
  keepaliveIntervalSec?: number;
  notes?: string;
  lastConnectedAt?: string;
  createdAt?: string;
  updatedAt?: string;
}

export interface SshTestResult {
  ok: boolean;
  summary?: string;
  error?: string;
  latencyMs?: number;
}

export interface TerminalSession {
  id: string;
  title: string;
  mode: 'ssh' | 'local' | 'docker' | string;
  status: string;
  profileId?: string;
  containerName?: string;
  createdAt?: string;
}

export interface DockerExecRequest {
  nodeId: string;
  containerId: string;
  containerName: string;
}

// ==================== Operations, Monitors, Cron, Events, Backups, MCP, OAuth, Redis ====================

export interface ServiceMonitor {
  id: string;
  name: string;
  groupName?: string;
  type: 'http' | 'https' | 'tcp' | 'dns' | string;
  target: string;
  port?: number;
  expectedIp?: string;
  httpMethod?: string;
  httpKeyword?: string;
  expectedStatusCodes?: string;
  ignoreTlsErrors?: boolean;
  checkTlsCert?: boolean;
  tlsCertWarningDays?: number;
  tlsDaysRemaining?: number;
  tlsCertIssuer?: string;
  intervalSeconds: number;
  timeoutMs: number;
  failureThreshold: number;
  enabled: boolean;
  notifyOnAlert: boolean;
  notifyOnDown?: boolean;
  notifyOnRecover?: boolean;
  notifyChannelIds?: string[];
  status: 'up' | 'degraded' | 'down' | 'pending' | string;
  consecutiveFailures?: number;
  lastCheckedAt?: string;
  lastLatencyMs?: number;
  lastMessage?: string;
  uptimePercent?: number;
  history?: Array<{ timestamp: string; status: string; latencyMs: number; message: string }>;
}

export interface CronIpSyncPolicy {
  scope: 'all' | 'group' | 'hosts' | string;
  targetGroups: string[];
  targetHostIds: string[];
  action: 'sync_dns_only' | 'swap_ipv4' | 'add_ipv6' | 'swap_all_ipv6' | 'delete_excess_ipv6' | 'rotate_dual_stack' | string;
  ipv6Count?: number;
  syncDnsAfter: boolean;
  notifyOnComplete: boolean;
}

export interface CronJobItem {
  id: string;
  name: string;
  type: 'oci_ip_dns_policy' | 'dns_batch_sync' | 'oci_sniper_sweep' | 'cloud_ip_refresh' | 'monitor_sweep' | 'audit_cleanup' | 'backup_schedule' | 'docker_auto_update' | string;
  expression: string;
  targetIds: string[];
  ipPolicy?: CronIpSyncPolicy;
  enabled: boolean;
  systemProtected?: boolean;
  lastRunAt?: string;
  nextRunAt?: string;
  lastStatus?: string;
  lastSummary?: string;
  runCount?: number;
}

export interface NotificationChannel {
  id: string;
  name: string;
  type: 'email' | 'notify' | 'telegram' | 'bark' | 'discord' | 'dingtalk' | 'wecom' | 'feishu' | 'webhook' | string;
  enabled: boolean;
  events: string[];
  smtpHost?: string;
  smtpPort?: number;
  smtpSecure?: boolean;
  smtpUser?: string;
  emailFrom?: string;
  emailTo?: string;
  target?: string;
  hasSecret?: boolean;
  secretPreview?: string;
  lastSentAt?: string;
  lastStatus?: string;
  lastMessage?: string;
}

export interface SystemEventRule {
  id: string;
  name: string;
  event: string;
  enabled: boolean;
  channelIds: string[];
  cooldownSeconds: number;
  severityFilter?: string[];
  titleTemplate?: string;
  bodyTemplate?: string;
  lastTriggeredAt?: string;
  triggerCount: number;
}

export interface SystemEventRecord {
  id: string;
  event: string;
  severity: string;
  title: string;
  message: string;
  source?: string;
  actor?: string;
  ip?: string;
  notifiedChannelIds: string[];
  notifiedChannelNames: string[];
  deliveryStatus: string;
  deliverySummary?: string;
  acknowledged: boolean;
  acknowledgedAt?: string;
  acknowledgedBy?: string;
  createdAt: string;
}

export interface BackupArchive {
  id: string;
  name?: string;
  filename: string;
  filePath?: string;
  sizeBytes: number;
  scopes: string[];
  encrypted?: boolean;
  includeSecrets?: boolean;
  trigger?: string;
  createdAt: string;
  note?: string;
}

export interface BackupScheduleItem {
  id: string;
  name: string;
  enabled: boolean;
  cronExpression: string;
  scopes: string[];
  includeSecrets: boolean;
  encrypt: boolean;
  retentionCount: number;
  retentionDays?: number;
  lastRunAt?: string;
  lastStatus?: string;
  lastMessage?: string;
}

export interface McpTokenItem {
  id: string;
  name: string;
  tokenPrefix: string;
  prefix?: string;
  scopes: string[];
  enabled: boolean;
  ownerUserId?: string;
  ownerUsername?: string;
  ownerRole?: string;
  expiresAt?: string;
  lastUsedAt?: string;
  lastUsedIp?: string;
  callCount?: number;
  createdAt?: string;
}

export interface McpAccessLogItem {
  id: string;
  tokenId: string;
  tokenName: string;
  ownerUserId?: string;
  ownerUsername?: string;
  method: string;
  toolOrResource?: string;
  status: string;
  durationMs: number;
  ip: string;
  summary?: string;
  createdAt: string;
}

export interface OAuthProviderConfigItem {
  provider: string;
  displayName?: string;
  enabled: boolean;
  configured?: boolean;
  envManaged?: boolean;
  clientId?: string;
  issuerUrl?: string;
  redirectUri?: string;
  callbackUri?: string;
  callbackUrl?: string;
  directLogin?: boolean;
  allowNewUserRegistration?: boolean;
  adminEmail?: string;
  restrictToBoundOnly?: boolean;
  tenantId?: string;
  teamId?: string;
  keyId?: string;
  hasClientSecret?: boolean;
  hasSecret?: boolean;
  secretPreview?: string;
  hasPrivateKey?: boolean;
  boundCount?: number;
}

export interface BoundOAuthAccountItem {
  id: string;
  userId?: string;
  linkedUserId?: string;
  linkedUsername?: string;
  role?: string;
  provider: string;
  subject: string;
  email?: string;
  displayName?: string;
  boundAt: string;
  lastLoginAt?: string;
}

export interface RedisConfigItem {
  enabled: boolean;
  host: string;
  port: number;
  db: number;
  username?: string;
  tls: boolean;
  keyPrefix: string;
  useForSessions: boolean;
  useForCache: boolean;
  useForRateLimit: boolean;
  hasPassword?: boolean;
  passwordPreview?: string;
}

export interface QuickCommandItem {
  id: string;
  name: string;
  category: string;
  command: string;
  autoEnter?: boolean;
}

export interface FileBookmarkItem {
  id: string;
  label: string;
  path: string;
}
