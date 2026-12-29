import type { PanelWebsite, WebsiteDomainEntry } from '../types';

export const REWRITE_SNIPPETS: Record<string, { label: string; desc: string; snippet: string }> = {
  default: {
    label: '默认（标准静态/直通）',
    desc: '不做额外路由重写，未命中文件返回 404。',
    snippet: `location / {\n    try_files $uri $uri/ =404;\n}`,
  },
  spa: {
    label: 'SPA 单页应用 (Vue / React / Vite)',
    desc: '所有前端路由回退到 index.html，支持 History 模式。',
    snippet: `location / {\n    try_files $uri $uri/ /index.html;\n}`,
  },
  wordpress: {
    label: 'WordPress',
    desc: '支持固定链接重写与 REST API 路由。',
    snippet: `location / {\n    try_files $uri $uri/ /index.php?$args;\n}\nrewrite /wp-admin$ $scheme://$host$uri/ permanent;`,
  },
  laravel: {
    label: 'Laravel',
    desc: '将所有非静态请求交由 public/index.php 处理。',
    snippet: `location / {\n    try_files $uri $uri/ /index.php?$query_string;\n}`,
  },
  thinkphp: {
    label: 'ThinkPHP',
    desc: '隐藏入口文件 index.php，兼容 PATHINFO 路由。',
    snippet: `location / {\n    if (!-e $request_filename) {\n        rewrite ^(.*)$ /index.php?s=/$1 last;\n        break;\n    }\n}`,
  },
  typecho: {
    label: 'Typecho',
    desc: '隐藏 Typecho 入口 index.php，支持自定义永久链接。',
    snippet: `location / {\n    if (!-e $request_filename) {\n        rewrite ^(.*)$ /index.php$1 last;\n    }\n}`,
  },
};

export interface ParsedDomainLine {
  raw: string;
  valid: boolean;
  entry?: WebsiteDomainEntry;
  error?: string;
}

const DOMAIN_OR_IP_RE =
  /^(\*\.)?[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?(\.[a-zA-Z0-9]([a-zA-Z0-9-]{0,61}[a-zA-Z0-9])?)+$/;
const IPV4_RE =
  /^(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)(\.(25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)){3}$/;

export function isValidDomainOrIp(raw: string): boolean {
  const s = raw.trim().toLowerCase();
  if (!s || s.length > 253) return false;
  return IPV4_RE.test(s) || DOMAIN_OR_IP_RE.test(s);
}

export function parseDomainLine(rawLine: string, defaultPort = 80): ParsedDomainLine {
  const trimmed = rawLine.trim();
  if (!trimmed || trimmed.startsWith('#')) {
    return { raw: rawLine, valid: false };
  }
  const lower = trimmed.toLowerCase();
  let domain = lower;
  let port = defaultPort;
  const colonIdx = lower.lastIndexOf(':');
  if (colonIdx > 0) {
    const maybePort = lower.slice(colonIdx + 1);
    if (!/^\d+$/.test(maybePort)) {
      return { raw: rawLine, valid: false, error: `端口格式无效: ${maybePort}` };
    }
    const p = Number(maybePort);
    if (p < 1 || p > 65535) {
      return { raw: rawLine, valid: false, error: `端口超出范围 (1-65535): ${p}` };
    }
    domain = lower.slice(0, colonIdx);
    port = p;
  }
  if (!isValidDomainOrIp(domain)) {
    return { raw: rawLine, valid: false, error: `无效域名或 IP: ${domain}` };
  }
  return {
    raw: rawLine,
    valid: true,
    entry: {
      domain,
      hostname: domain,
      port,
      allowFirewall: false,
      ssl: port === 443,
    },
  };
}

export function deriveSiteAlias(domain: string): string {
  const d = domain.trim().toLowerCase();
  if (!d) return '';
  return d.replace(/^\*\./, 'wildcard_').replace(/[^a-z0-9._-]/g, '_');
}

export function isPhpTraditional(site: Partial<PanelWebsite>): boolean {
  return (
    site.projectType === 'runtime' &&
    site.runtimeLanguage === 'php' &&
    (!site.runtimeMode || site.runtimeMode === 'traditional')
  );
}

export function isAsyncRuntime(site: Partial<PanelWebsite>): boolean {
  if (site.projectType !== 'runtime') return false;
  if (site.runtimeLanguage === 'php') {
    return site.runtimeMode === 'swoole' || site.runtimeMode === 'thinkphp' || site.runtimeMode === 'async';
  }
  return Boolean(site.runtimeLanguage);
}

export function normalizeFastcgiPass(raw: string): string {
  const t = (raw || '127.0.0.1:9000').trim();
  if (t.startsWith('unix:')) return t;
  return t.replace(/^https?:\/\//i, '').replace(/\/.*$/, '') || '127.0.0.1:9000';
}

export function normalizeProxyPass(raw: string): string {
  const t = (raw || 'http://127.0.0.1:8080').trim();
  if (/^https?:\/\//i.test(t)) return t;
  return `http://${t}`;
}

export function generateWebsiteNginxConf(site: Partial<PanelWebsite>, baseDir = '/opt/netpulse/data/openresty'): string {
  const isTcp = site.type === 'tcp_udp' || site.projectType === 'tcp_udp';
  const listenIpv6 = site.listenIpv6 !== false;

  if (isTcp) {
    const port = Number(site.tcpListenPort) || 3306;
    const proto = site.tcpProtocol === 'udp' ? ' udp' : '';
    const target = (site.tcpTarget || '127.0.0.1:3306').trim();
    const lines: string[] = [
      `# Managed by NetPulse Stream — ${site.name || `tcp-${port}`}`,
      'server {',
      `    listen ${port}${proto};`,
    ];
    if (listenIpv6) lines.push(`    listen [::]:${port}${proto};`);
    if (site.tcpProtocol === 'tcp_udp') {
      lines.push(`    listen ${port} udp;`);
      if (listenIpv6) lines.push(`    listen [::]:${port} udp;`);
    }
    lines.push(
      `    proxy_pass ${target};`,
      '    proxy_connect_timeout 5s;',
      '    proxy_timeout 600s;',
      '}',
      ''
    );
    return lines.join('\n');
  }

  const primaryDomain = (site.primaryDomain || 'example.com').trim().toLowerCase();
  const safeName = (site.alias || deriveSiteAlias(primaryDomain) || 'site').trim();
  const aliases = Array.isArray(site.aliases) ? site.aliases.filter(Boolean) : [];
  const serverNames = Array.from(new Set([primaryDomain, ...aliases])).join(' ');
  const baseRootDir = (site.rootDir || `${baseDir}/sites/${safeName}`).trim();
  const cleanSubDir = (site.runSubDir || '').trim().replace(/^\/+/, '').replace(/\/+$/, '');
  const rootDir = cleanSubDir ? `${baseRootDir.replace(/\/+$/, '')}/${cleanSubDir}` : baseRootDir;
  const certDir = (site.certDir || `${baseDir}/certs/${safeName}`).trim();
  const maxBody = (site.clientMaxBodySize || '50m').trim();
  const gzip = site.gzip !== false;
  const http2 = site.http2 !== false;
  const ws = site.websocket !== false;
  const httpsEnabled = Boolean(site.httpsEnabled);
  const httpsPort = Number(site.httpsPort) || 443;
  const forceHttps = Boolean(site.forceHttps && httpsEnabled);

  // Collect distinct HTTP listen ports from domainEntries (fallback to httpPort)
  const portSet = new Set<number>();
  if (Array.isArray(site.domainEntries) && site.domainEntries.length > 0) {
    for (const d of site.domainEntries) {
      const p = Number(d.port) || 80;
      if (!(httpsEnabled && p === httpsPort)) portSet.add(p);
    }
  }
  if (portSet.size === 0) portSet.add(Number(site.httpPort) || 80);
  const httpPorts = Array.from(portSet);

  const renderBody = (): string[] => {
    const body: string[] = [];
    body.push(`    client_max_body_size ${maxBody};`);
    body.push(`    gzip ${gzip ? 'on' : 'off'};`);

    if (site.wafEnabled) {
      const wafMode = site.wafMode === 'log' ? 'log' : 'block';
      const ccRate = Math.max(1, Number(site.wafCcRate) || 20);
      const ccBurst = Math.max(0, Number(site.wafCcBurst) || 40);
      const ccLimit = ccRate + ccBurst;
      const ccStatus = [429, 503, 444].includes(Number(site.wafCcStatus)) ? Number(site.wafCcStatus) : 429;
      const escLua = (s: string) => s.replace(/\\/g, '\\\\').replace(/"/g, '\\"').replace(/[\r\n\0]/g, '');
      const wl = (site.wafIpWhitelist || '')
        .split(/[\s,]+/)
        .map((x) => x.trim())
        .filter((x) => /^[0-9a-fA-F:./]+$/.test(x));
      const wlEntries = ['["127.0.0.1"] = true', '["::1"] = true', ...wl.map((ip) => `["${escLua(ip)}"] = true`)];
      body.push('    # NetPulse OpenResty WAF & CC Protection');
      body.push('    access_by_lua_block {');
      body.push('        local ip = ngx.var.remote_addr or ""');
      body.push(`        local wl = { ${wlEntries.join(', ')} }`);
      body.push('        if wl[ip] then return end');
      body.push(`        local site_name = "${escLua(primaryDomain)}"`);
      body.push(`        local waf_mode = "${wafMode}"`);
      body.push('        local uri = ngx.var.request_uri or ""');
      body.push('        local ua = ngx.var.http_user_agent or ""');
      body.push('        local function hit(rule, status_code)');
      body.push('            ngx.log(ngx.WARN, "[NP-WAF] site=", site_name, " ip=", ip, " mode=", waf_mode, " rule=", rule, " uri=", uri)');
      body.push('            if waf_mode == "block" then');
      body.push('                if status_code == 444 then return ngx.exit(444) end');
      body.push('                ngx.status = status_code or 403');
      body.push('                ngx.header["Content-Type"] = "application/json; charset=utf-8"');
      body.push('                ngx.say(\'{"error":"Blocked by NetPulse WAF","rule":"\' .. rule .. \'"}\')');
      body.push('                return ngx.exit(ngx.status)');
      body.push('            end');
      body.push('        end');
      if (site.wafCcEnabled) {
        body.push('        local cc_dict = ngx.shared.np_waf_cc');
        body.push('        if cc_dict then');
        body.push('            local key = "cc:" .. site_name .. ":" .. ip');
        body.push('            local count = cc_dict:incr(key, 1, 0, 1)');
        body.push(`            if count and count > ${ccLimit} then hit("CC_RATE_LIMIT", ${ccStatus}) end`);
        body.push('        end');
      }
      if (site.wafPathTraversal) {
        body.push('        if ngx.re.find(uri, "(\\\\.\\\\./|\\\\.\\\\.%2f|%2e%2e/|/\\\\.git/|/\\\\.env|/\\\\.svn/|wp-config\\\\.php|/etc/passwd)", "ijo") then');
        body.push('            hit("PATH_TRAVERSAL", 403)');
        body.push('        end');
      }
      if (site.wafSqlInjection) {
        body.push('        if ngx.re.find(uri, "(union\\\\s+select|select\\\\s+.+from|insert\\\\s+into|drop\\\\s+table|information_schema|sleep\\\\(|benchmark\\\\(|or\\\\s+1=1|and\\\\s+1=1)", "ijo") then');
        body.push('            hit("SQL_INJECTION", 403)');
        body.push('        end');
      }
      if (site.wafXss) {
        body.push('        if ngx.re.find(uri, "(<script|%3cscript|javascript:|onerror=|onload=|document\\\\.cookie)", "ijo") then');
        body.push('            hit("XSS_ATTACK", 403)');
        body.push('        end');
      }
      if (site.wafScannerBlock) {
        body.push('        if ua ~= "" and ngx.re.find(ua, "(sqlmap|nikto|acunetix|masscan|nmap|dirbuster|gobuster|wpscan|havij|zgrab|nessus)", "ijo") then');
        body.push('            hit("SCANNER_UA", 403)');
        body.push('        end');
      }
      const customLines = (site.wafCustomRules || '')
        .split('\n')
        .map((l) => l.trim())
        .filter((l) => l && !l.startsWith('#') && !/[;{}\r\n\0]/.test(l) && !l.includes(']]'))
        .slice(0, 50);
      customLines.forEach((rule, idx) => {
        body.push(`        do local ok, m = pcall(ngx.re.find, uri, "${escLua(rule)}", "ijo"); if ok and m then hit("CUSTOM_RULE_${idx + 1}", 403) end end`);
      });
      body.push('    }');
    }

    if (site.rateLimitEnabled) {
      const conn = Number(site.rateLimitConn) || 0;
      if (conn > 0) body.push(`    limit_conn perip ${conn};`);
      const rate = (site.rateLimitRate || '').trim();
      if (rate) body.push(`    limit_rate ${rate};`);
    }

    const ipMode = (site.ipAccessMode || '').trim().toLowerCase();
    if (ipMode === 'allow' || ipMode === 'deny') {
      const ips = (site.ipAccessList || '')
        .split(/[\s,]+/)
        .map((s) => s.trim())
        .filter((s) => s && !/[;{}]/.test(s));
      if (ips.length > 0) {
        for (const ip of ips) body.push(`    ${ipMode} ${ip};`);
        if (ipMode === 'allow') body.push('    deny all;');
      }
    }

    if (site.antiHotlinkEnabled) {
      const exts = (site.antiHotlinkExts || 'jpg|jpeg|gif|png|webp|svg|bmp|flv|mp4|mp3').trim();
      const extraDomains = (site.antiHotlinkDomains || '').trim();
      const referers = `none blocked server_names${extraDomains ? ` ${extraDomains}` : ''}`;
      body.push(`    location ~* \\.(${exts})$ {`);
      body.push(`        valid_referers ${referers};`);
      body.push('        if ($invalid_referer) {');
      body.push('            return 403;');
      body.push('        }');
      body.push('        expires 30d;');
      body.push('        access_log off;');
      body.push('    }');
    }

    if (site.type === 'redirect') {
      const code = site.redirectCode === 302 ? 302 : 301;
      const target = (site.redirectUrl || 'https://target.example.com').trim();
      body.push(`    return ${code} ${target}$request_uri;`);
      return body;
    }

    if (Array.isArray(site.proxyRules) && site.proxyRules.length > 0) {
      for (const rule of site.proxyRules) {
        if (!rule.enabled || !rule.path?.trim() || !rule.target?.trim()) continue;
        const p = rule.path.trim();
        let target = normalizeProxyPass(rule.target.trim());
        if (rule.stripPrefix && p.startsWith('/') && !target.endsWith('/')) {
          try {
            const u = new URL(target);
            if (!u.pathname || u.pathname === '/') target = `${target.replace(/\/+$/, '')}/`;
          } catch {
            // keep original target
          }
        }
        const hostHeader = (rule.host || '').trim() || '$host';
        if (rule.name?.trim()) {
          body.push(`    # Proxy Rule: ${rule.name.trim().replace(/[\r\n]/g, ' ')}`);
        }
        body.push(`    location ${p} {`);
        body.push(`        proxy_pass ${target};`);
        body.push(`        proxy_set_header Host ${hostHeader};`);
        body.push('        proxy_set_header X-Real-IP $remote_addr;');
        body.push('        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
        body.push('        proxy_set_header X-Forwarded-Proto $scheme;');
        if (rule.websocket) {
          body.push('        proxy_http_version 1.1;');
          body.push('        proxy_set_header Upgrade $http_upgrade;');
          body.push('        proxy_set_header Connection "upgrade";');
        }
        if (rule.connectTimeout && rule.connectTimeout > 0) {
          body.push(`        proxy_connect_timeout ${rule.connectTimeout}s;`);
        }
        if (rule.readTimeout && rule.readTimeout > 0) {
          body.push(`        proxy_read_timeout ${rule.readTimeout}s;`);
        }
        if (rule.cacheEnabled) {
          const ttl = (rule.cacheTtl || '10m').trim();
          body.push('        proxy_cache np_proxy_cache;');
          body.push(`        proxy_cache_valid 200 302 ${ttl};`);
          body.push('        proxy_cache_valid 404 1m;');
          body.push('        add_header X-NP-Cache $upstream_cache_status always;');
        }
        for (const h of rule.requestHeaders || []) {
          if (h.name?.trim()) {
            body.push(`        proxy_set_header ${h.name.trim()} "${(h.value || '').replace(/[\r\n;{}"]/g, '')}";`);
          }
        }
        for (const h of rule.responseHeaders || []) {
          if (h.name?.trim()) {
            body.push(`        add_header ${h.name.trim()} "${(h.value || '').replace(/[\r\n;{}"]/g, '')}" always;`);
          }
        }
        body.push('    }');
      }
    }

    if (site.type === 'subsite') {
      const subPath = (site.subsitePath || '/app/').trim();
      const normalizedPath = subPath.startsWith('/') ? subPath : `/${subPath}`;
      body.push(`    location ${normalizedPath} {`);
      body.push(`        proxy_pass ${normalizeProxyPass(site.proxyPass || 'http://127.0.0.1:8080')};`);
      body.push('        proxy_set_header Host $host;');
      body.push('        proxy_set_header X-Real-IP $remote_addr;');
      body.push('        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
      body.push('        proxy_set_header X-Forwarded-Proto $scheme;');
      if (ws) {
        body.push('        proxy_http_version 1.1;');
        body.push('        proxy_set_header Upgrade $http_upgrade;');
        body.push('        proxy_set_header Connection "upgrade";');
      }
      body.push('    }');
      return body;
    }

    if (isPhpTraditional(site)) {
      const indexFiles = (site.indexFiles || 'index.php index.html index.htm').trim();
      const fpm = normalizeFastcgiPass(site.fastcgiPass || site.proxyPass || '127.0.0.1:9000');
      const rewrite =
        (site.rewriteConf || '').trim() ||
        (REWRITE_SNIPPETS[site.rewritePreset || 'default'] || REWRITE_SNIPPETS.default).snippet;

      body.push(`    root ${rootDir};`);
      body.push(`    index ${indexFiles};`);
      body.push('');
      for (const line of rewrite.split('\n')) {
        body.push(`    ${line}`);
      }
      body.push('');
      body.push('    location ~ \\.php$ {');
      body.push(`        fastcgi_pass ${fpm};`);
      body.push('        fastcgi_index index.php;');
      body.push('        include fastcgi_params;');
      body.push('        fastcgi_param SCRIPT_FILENAME $document_root$fastcgi_script_name;');
      body.push('    }');
      body.push('');
      body.push('    location ~ /\\.(?!well-known) {');
      body.push('        deny all;');
      body.push('    }');
      return body;
    }

    if (site.type === 'static') {
      const indexFiles = (site.indexFiles || 'index.html index.htm').trim();
      const rewrite =
        (site.rewriteConf || '').trim() ||
        (REWRITE_SNIPPETS[site.rewritePreset || 'default'] || REWRITE_SNIPPETS.default).snippet;
      body.push(`    root ${rootDir};`);
      body.push(`    index ${indexFiles};`);
      body.push('');
      for (const line of rewrite.split('\n')) {
        body.push(`    ${line}`);
      }
      body.push('');
      body.push('    location ~* \\.(js|css|png|jpg|jpeg|gif|ico|svg|webp|woff2?)$ {');
      body.push('        expires 30d;');
      body.push('        access_log off;');
      body.push('    }');
      return body;
    }

    // Reverse proxy / deployment / async runtime (Swoole, ThinkPHP async, Node, Java, Go, Python, .NET)
    const upstream = normalizeProxyPass(site.proxyPass || 'http://127.0.0.1:8080');
    if (isAsyncRuntime(site)) {
      body.push(`    root ${rootDir};`);
      body.push('    # 静态资源直出，其余动态请求反代至常驻进程');
      body.push('    location ~* \\.(js|css|png|jpg|jpeg|gif|ico|svg|webp|woff2?)$ {');
      body.push('        try_files $uri @backend;');
      body.push('        expires 7d;');
      body.push('        access_log off;');
      body.push('    }');
      body.push('');
      body.push('    location / {');
      body.push('        try_files $uri @backend;');
      body.push('    }');
      body.push('');
      body.push('    location @backend {');
    } else {
      body.push('    location / {');
    }
    body.push(`        proxy_pass ${upstream};`);
    body.push('        proxy_set_header Host $host;');
    body.push('        proxy_set_header X-Real-IP $remote_addr;');
    body.push('        proxy_set_header X-Forwarded-For $proxy_add_x_forwarded_for;');
    body.push('        proxy_set_header X-Forwarded-Proto $scheme;');
    if (ws) {
      body.push('        proxy_http_version 1.1;');
      body.push('        proxy_set_header Upgrade $http_upgrade;');
      body.push('        proxy_set_header Connection "upgrade";');
      body.push('        proxy_read_timeout 300s;');
    }
    body.push('    }');
    return body;
  };

  const out: string[] = [];
  if (site.enabled === false) {
    out.push(`# Site disabled via NetPulse — ${primaryDomain}`);
    out.push('# 启用后将恢复以下配置：');
  } else {
    out.push(`# Managed by NetPulse OpenResty — ${primaryDomain}`);
  }

  // HTTP server block
  out.push('server {');
  for (const p of httpPorts) {
    out.push(`    listen ${p};`);
    if (listenIpv6) out.push(`    listen [::]:${p};`);
  }
  out.push(`    server_name ${serverNames};`);
  out.push('');
  out.push(`    access_log ${baseDir}/logs/${safeName}.access.log;`);
  out.push(`    error_log  ${baseDir}/logs/${safeName}.error.log;`);
  out.push('');
  out.push('    location /.well-known/acme-challenge/ {');
  out.push(`        root ${rootDir};`);
  out.push('    }');
  out.push('');
  if (forceHttps) {
    out.push('    location / {');
    out.push('        return 301 https://$host$request_uri;');
    out.push('    }');
  } else {
    out.push(...renderBody());
  }
  out.push('}');

  // HTTPS server block
  if (httpsEnabled) {
    const h2Token = http2 ? ' http2' : '';
    out.push('');
    out.push('server {');
    out.push(`    listen ${httpsPort} ssl${h2Token};`);
    if (listenIpv6) out.push(`    listen [::]:${httpsPort} ssl${h2Token};`);
    out.push(`    server_name ${serverNames};`);
    out.push('');
    out.push(`    access_log ${baseDir}/logs/${safeName}.access.log;`);
    out.push(`    error_log  ${baseDir}/logs/${safeName}.error.log;`);
    out.push('');
    out.push(`    ssl_certificate     ${certDir}/fullchain.pem;`);
    out.push(`    ssl_certificate_key ${certDir}/privkey.pem;`);
    out.push('    ssl_protocols TLSv1.2 TLSv1.3;');
    out.push('    ssl_ciphers HIGH:!aNULL:!MD5;');
    out.push('    ssl_prefer_server_ciphers on;');
    if (site.hsts) {
      out.push('    add_header Strict-Transport-Security "max-age=31536000; includeSubDomains" always;');
    }
    out.push('');
    out.push(...renderBody());
    out.push('}');
  }

  out.push('');
  return out.join('\n');
}
