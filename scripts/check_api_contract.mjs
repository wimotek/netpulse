#!/usr/bin/env node
/**
 * Lightweight frontend-to-Go API contract checker.
 * Extracts literal /api/... endpoints referenced in netpulse/web/src/
 * and verifies matching route definitions exist in netpulse/internal/api/
 * (including chi r.Route("/prefix", ...) groups).
 */
import fs from 'node:fs';
import path from 'node:path';

const ROOT = path.resolve(path.dirname(new URL(import.meta.url).pathname), '..');
const WEB_SRC = path.join(ROOT, 'web', 'src');
const GO_API = path.join(ROOT, 'internal', 'api');

function walk(dir, extList, out = []) {
  for (const entry of fs.readdirSync(dir, { withFileTypes: true })) {
    const full = path.join(dir, entry.name);
    if (entry.isDirectory()) walk(full, extList, out);
    else if (extList.some((ext) => entry.name.endsWith(ext))) out.push(full);
  }
  return out;
}

function normalizePath(p) {
  return p
    .split('?')[0]
    .replace(/\$\{[^}]+\}/g, ':param')
    .replace(/\{[^}]+\}/g, ':param')
    .replace(/\/+$/, '');
}

const goRoutes = new Set();
const directRouteRegex = /\.(?:Get|Post|Put|Delete|Patch|HandleFunc|Handle)\(\s*"(\/api\/[^"]+)"/g;
const routeGroupRegex = /\.Route\(\s*"(\/api\/[^"]+)"\s*,\s*func\s*\(\s*(\w+)\s+chi\.Router\s*\)\s*\{([\s\S]*?)^\t\}\)/gm;

for (const file of walk(GO_API, ['.go'])) {
  const src = fs.readFileSync(file, 'utf8');
  for (const match of src.matchAll(directRouteRegex)) {
    goRoutes.add(normalizePath(match[1]));
  }
  for (const grp of src.matchAll(routeGroupRegex)) {
    const prefix = grp[1].replace(/\/+$/, '');
    const routerVar = grp[2];
    const body = grp[3];
    const innerRe = new RegExp(`${routerVar}(?:\\.With\\([^)]*\\))?\\.(?:Get|Post|Put|Delete|Patch)\\(\\s*"(\\/[^"]*)"`, 'g');
    for (const m of body.matchAll(innerRe)) {
      goRoutes.add(normalizePath(prefix + m[1]));
    }
  }
}

const missing = new Map();
const feRegex = /['"`](\/api\/[A-Za-z0-9_/${}.:-]+)(?:\?[^'"`]*)?['"`]/g;
for (const file of walk(WEB_SRC, ['.ts', '.tsx'])) {
  const src = fs.readFileSync(file, 'utf8');
  const rel = path.relative(ROOT, file);
  for (const match of src.matchAll(feRegex)) {
    const raw = match[1];
    // Skip dynamic prefix-only strings or template suffix concatenations like `${id}${qs}`
    if (raw.endsWith('/')) continue;
    const norm = normalizePath(raw).replace(/([^/]):param$/g, '$1');
    if (norm.includes(':param') && [...goRoutes].some((r) => r.startsWith(norm.split(':param')[0]))) {
      continue;
    }
    if (!goRoutes.has(norm)) {
      if (!missing.has(norm)) missing.set(norm, []);
      missing.get(norm).push(rel);
    }
  }
}

console.log(`Checked Go routes: ${goRoutes.size}`);
if (missing.size === 0) {
  console.log('OK: All literal frontend /api/* endpoints match Go route definitions.');
} else {
  console.log(`Potential mismatches (${missing.size}):`);
  for (const [route, files] of [...missing.entries()].sort()) {
    console.log(`  - ${route}  (used in: ${[...new Set(files)].join(', ')})`);
  }
  process.exitCode = 1;
}
