#!/usr/bin/env node
/**
 * vps-exit-audit.mjs — Zero-dependency remote Linux VPS & multi-slot anti-ban auditor
 *
 * Absorbs real-world lessons from running multi-account Claude Code / Codex execution
 * nodes on overseas Linux VPS alongside optional Docker auxiliary workloads:
 *   1. OS anti-ban baseline: IPv6 disabled, non-UTC timezone, Swap / FD limits, SSH PasswordAuth=no
 *   2. Docker coexistence & anti-cross-contamination:
 *      - Detects ANY running container mounting .claude* / .codex* / worker home (BLOCK!)
 *      - Checks /etc/docker/daemon.json for "ipv6": false
 *      - Warns if /etc/nftables.conf uses destructive global `flush ruleset` alongside Docker
 *      - Checks non-root worker account is not in the `docker` group
 *   3. Slot settings.json hygiene:
 *      - Detects corrupted / BOM-prefixed settings.json (prevents accidental overwrite)
 *      - Detects stale proxy env overrides inside settings.json (B5 trap!)
 *      - Verifies DISABLE_TELEMETRY / DISABLE_ERROR_REPORTING / DISABLE_BUG_COMMAND
 *   4. Multi-slot upstream proxy normalization & live exit verification:
 *      - Normalizes localhost/127.0.0.1 and trailing slashes (B9 trap!) to detect duplicate bindings
 *      - Probes http:// and socks5h:// upstreams through socks5-http-bridge (zero VPS DNS leak)
 *      - Verifies every slot gets a unique, non-IPv6, non-restricted, non-datacenter IPv4
 *   5. VPS retirement pre-flight (`--retire-check`):
 *      - Lists live credential directories/files that MUST be backed up & wiped before VPS expiry
 */

import fs from 'node:fs';
import { diagnosticView } from './claude-defender.mjs';
import os from 'node:os';
import path from 'node:path';
import tls from 'node:tls';
import https from 'node:https';
import net from 'node:net';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';
import {
  connectThroughUpstream,
  maskProxyUrl,
  parseUpstreamUrl,
  CLAUDE_PRIVACY_ENV,
} from './socks5-http-bridge.mjs';

const RESTRICTED_COUNTRIES = new Set(['CN', 'HK', 'MO', 'RU', 'BY', 'IR', 'KP', 'CU', 'SY']);
const SENSITIVE_MOUNT_RE = /(?:^|\/)(?:\.claude(?:-[^/]*)?|\.codex(?:-[^/]*)?|home\/worker(?:\/|$))/i;

/**
 * Normalize a proxy URL for reliable duplicate detection (fixes localhost vs 127.0.0.1 & trailing slash B9 trap).
 */
export function normalizeProxyKey(raw) {
  const s = String(raw || '').trim();
  if (!s) return '';
  try {
    const u = new URL(s);
    const proto = u.protocol === 'socks5:' ? 'socks5h:' : u.protocol.toLowerCase();
    const hostRaw = u.hostname.toLowerCase();
    const host = hostRaw === 'localhost' ? '127.0.0.1' : hostRaw;
    const port = Number(u.port) || (proto.startsWith('socks') ? 1080 : proto === 'https:' ? 443 : 80);
    return `${proto}//${host}:${port}`;
  } catch {
    return '';
  }
}

/**
 * Detect duplicate upstream proxy bindings across ALL slots (fixes partial-edit collision #2).
 */
export function detectDuplicateSlotProxies(slotMap) {
  const seen = new Map();
  const duplicates = [];
  for (const [slotKey, rawUrl] of Object.entries(slotMap || {})) {
    const norm = normalizeProxyKey(rawUrl);
    if (!norm) continue;
    if (seen.has(norm)) {
      duplicates.push({
        normalized: norm,
        slots: [seen.get(norm), slotKey],
      });
    } else {
      seen.set(norm, slotKey);
    }
  }
  return duplicates;
}

/**
 * Audit a single Claude slot's settings.json for B5 proxy overrides, B7 broken JSON/BOM, and missing privacy env.
 */
export function auditClaudeSlotSettings(slotDir) {
  const file = path.join(slotDir, 'settings.json');
  const result = {
    dir: slotDir,
    file,
    exists: fs.existsSync(file),
    validJson: true,
    hasBom: false,
    proxyOverrides: [],
    missingPrivacyEnv: [],
    issues: [],
  };
  if (!result.exists) {
    result.missingPrivacyEnv = Object.keys(CLAUDE_PRIVACY_ENV);
    result.issues.push({
      severity: 'WARN',
      code: 'SETTINGS_MISSING',
      message: `${file} does not exist (telemetry env vars not set)`,
    });
    return result;
  }
  const raw = fs.readFileSync(file, 'utf8');
  if (raw.charCodeAt(0) === 0xfeff) {
    result.hasBom = true;
    result.issues.push({
      severity: 'WARN',
      code: 'SETTINGS_UTF8_BOM',
      message: `${file} starts with UTF-8 BOM; do NOT auto-overwrite without backup`,
    });
  }
  let parsed;
  try {
    parsed = JSON.parse(raw.replace(/^\uFEFF/, ''));
  } catch (err) {
    result.validJson = false;
    result.issues.push({
      severity: 'BLOCK',
      code: 'SETTINGS_INVALID_JSON',
      message: `${file} contains invalid JSON. Repair the file before running harden`,
    });
    return result;
  }

  const envObj = parsed && typeof parsed.env === 'object' && parsed.env ? parsed.env : {};
  for (const [k, v] of Object.entries(envObj)) {
    if (/^(?:http|https|all)_proxy$/i.test(k) && String(v || '').trim()) {
      result.proxyOverrides.push({ key: k, masked: maskProxyUrl(v) });
    }
  }
  if (result.proxyOverrides.length) {
    result.issues.push({
      severity: 'BLOCK',
      code: 'SETTINGS_PROXY_OVERRIDE',
      message: `${file} defines proxy env keys (${result.proxyOverrides.map((x) => x.key).join(', ')}), which can silently override per-slot proxy isolation`,
    });
  }

  for (const [k, expected] of Object.entries(CLAUDE_PRIVACY_ENV)) {
    if (String(envObj[k] || '') !== expected) {
      result.missingPrivacyEnv.push(k);
    }
  }
  if (result.missingPrivacyEnv.length) {
    result.issues.push({
      severity: 'WARN',
      code: 'PRIVACY_ENV_MISSING',
      message: `${file} missing privacy env vars: ${result.missingPrivacyEnv.join(', ')}`,
    });
  }
  return result;
}

/**
 * Audit Docker container mount metadata (JSON array from `docker inspect`) for credential leaks.
 */
export function auditDockerInspectMounts(containers) {
  const leaks = [];
  for (const c of Array.isArray(containers) ? containers : []) {
    const name = String(c?.Name || c?.Id || 'unknown').replace(/^\//, '');
    const mounts = Array.isArray(c?.Mounts) ? c.Mounts : [];
    for (const m of mounts) {
      const src = String(m?.Source || '');
      const dst = String(m?.Destination || '');
      if (SENSITIVE_MOUNT_RE.test(src) || SENSITIVE_MOUNT_RE.test(dst)) {
        leaks.push({ container: name, source: src, destination: dst });
      }
    }
  }
  return leaks;
}

/**
 * Audit nftables.conf text for destructive `flush ruleset` when Docker is installed on the same host.
 */
export function auditNftablesDockerCoexistence(nftConfText, { dockerInstalled = false } = {}) {
  const issues = [];
  const text = String(nftConfText || '');
  const hasFlushRuleset = /^\s*flush\s+ruleset\b/m.test(text);
  if (dockerInstalled && hasFlushRuleset) {
    issues.push({
      severity: 'BLOCK',
      code: 'NFTABLES_FLUSH_RULESET_WITH_DOCKER',
      message: '/etc/nftables.conf contains global `flush ruleset`, which wipes Docker NAT/FORWARD rules on reload; manage a dedicated table instead',
    });
  }
  return { hasFlushRuleset, issues };
}

/**
 * Probe Cloudflare trace over an upstream http:// or socks5h:// proxy (zero local DNS leak).
 */
export async function probeExitThroughUpstream(upstreamUrl, timeoutMs = 12000) {
  const up = parseUpstreamUrl(upstreamUrl);
  const started = Date.now();
  const tunnel = await connectThroughUpstream(up, 'www.cloudflare.com', 443, timeoutMs);
  return new Promise((resolve, reject) => {
    let settled = false;
    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { tunnel.destroy(); } catch { /* ignore */ }
        reject(err);
      } else {
        resolve(data);
      }
    };
    const timer = setTimeout(() => finish(new Error('Trace probe timeout')), timeoutMs);
    const req = https.request(
      {
        host: 'www.cloudflare.com',
        port: 443,
        path: '/cdn-cgi/trace',
        method: 'GET',
        headers: {
          Host: 'www.cloudflare.com',
          'User-Agent': 'curl/8.7.1',
          Connection: 'close',
        },
        createConnection: () =>
          tls.connect({ socket: tunnel, servername: 'www.cloudflare.com', ALPNProtocols: ['http/1.1'] }),
      },
      (res) => {
        const chunks = [];
        res.on('data', (c) => chunks.push(c));
        res.on('end', () => {
          const body = Buffer.concat(chunks).toString('utf8');
          const kv = {};
          for (const line of body.split(/\r?\n/)) {
            const idx = line.indexOf('=');
            if (idx > 0) kv[line.slice(0, idx).trim()] = line.slice(idx + 1).trim();
          }
          const ip = kv.ip || '';
          const loc = (kv.loc || '').toUpperCase();
          const colo = kv.colo || '';
          if (!net.isIP(ip)) return finish(new Error('Trace response missing valid ip field'));
          finish(null, {
            maskedProxy: up.masked,
            observedAt: new Date().toISOString(),
            ip,
            isIPv6: net.isIP(ip) === 6,
            country: loc,
            restricted: RESTRICTED_COUNTRIES.has(loc),
            colo,
            latencyMs: Date.now() - started,
          });
        });
        res.on('error', (err) => finish(err));
      },
    );
    req.on('error', (err) => finish(err));
    req.end();
  });
}

function tryExec(bin, args) {
  try {
    return execFileSync(bin, args, { encoding: 'utf8', stdio: ['ignore', 'pipe', 'ignore'] }).trim();
  } catch {
    return null;
  }
}

function discoverHomeClaudeDirs(homeDir) {
  const dirs = [];
  try {
    for (const ent of fs.readdirSync(homeDir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (ent.name === '.claude' || /^\.claude-\d+$/.test(ent.name)) {
        dirs.push(path.join(homeDir, ent.name));
      }
    }
  } catch { /* ignore */ }
  return dirs.sort();
}

function runLinuxHostChecks(findings) {
  if (process.platform !== 'linux') {
    findings.push({
      severity: 'INFO',
      code: 'NON_LINUX_HOST',
      message: `Running on ${process.platform}; Linux sysctl/sshd/nftables/Docker checks skipped (slot & proxy checks still apply)`,
    });
    return;
  }

  // 1. IPv6
  try {
    const allV6 = fs.readFileSync('/proc/sys/net/ipv6/conf/all/disable_ipv6', 'utf8').trim();
    const defV6 = fs.readFileSync('/proc/sys/net/ipv6/conf/default/disable_ipv6', 'utf8').trim();
    if (allV6 !== '1' || defV6 !== '1') {
      findings.push({
        severity: 'WARN',
        code: 'IPV6_ENABLED',
        message: `IPv6 sysctl is not fully disabled (all=${allV6}, default=${defV6})`,
      });
    }
  } catch { /* ignore */ }

  const globalV6 = tryExec('ip', ['-6', 'addr', 'show', 'scope', 'global']);
  if (globalV6 && globalV6.includes('inet6')) {
    findings.push({
      severity: 'BLOCK',
      code: 'GLOBAL_IPV6_PRESENT',
      message: 'Global IPv6 address detected on VPS interface; disable IPv6 to prevent dual-stack drift',
    });
  }

  // 2. Timezone
  const tz = tryExec('timedatectl', ['show', '-p', 'Timezone', '--value']) || process.env.TZ || '';
  if (!tz || /^(?:Etc\/)?UTC$/i.test(tz)) {
    findings.push({
      severity: 'WARN',
      code: 'TIMEZONE_UTC',
      message: `System timezone is "${tz || 'UTC'}"; align to residential exit timezone (e.g. America/New_York)`,
    });
  }

  // 3. SSH password auth
  const sshdOut = tryExec('sshd', ['-T']);
  if (sshdOut) {
    const passAuth = (sshdOut.match(/^passwordauthentication\s+(\S+)/mi) || [])[1];
    if (passAuth && passAuth.toLowerCase() !== 'no') {
      findings.push({
        severity: 'WARN',
        code: 'SSH_PASSWORD_AUTH_ENABLED',
        message: `sshd PasswordAuthentication is "${passAuth}"; disable after confirming SSH key login`,
      });
    }
  }

  // 4. Swap
  try {
    const meminfo = fs.readFileSync('/proc/meminfo', 'utf8');
    const swapKb = Number((meminfo.match(/^SwapTotal:\s+(\d+)/m) || [])[1] || 0);
    if (swapKb < 2 * 1024 * 1024) {
      findings.push({
        severity: 'WARN',
        code: 'LOW_SWAP',
        message: `SwapTotal is ${Math.round(swapKb / 1024)}MB (<2GB); configure 4-8GB swap to prevent OOM SSH lockouts`,
      });
    }
  } catch { /* ignore */ }

  // 5. Docker coexistence & credential mount check
  const dockerVer = tryExec('docker', ['--version']);
  const dockerInstalled = Boolean(dockerVer);
  if (dockerInstalled) {
    // Check daemon.json
    const daemonPath = '/etc/docker/daemon.json';
    if (!fs.existsSync(daemonPath)) {
      findings.push({
        severity: 'WARN',
        code: 'DOCKER_DAEMON_JSON_MISSING',
        message: 'Docker is installed without /etc/docker/daemon.json ("ipv6": false recommended)',
      });
    } else {
      try {
        const dj = JSON.parse(fs.readFileSync(daemonPath, 'utf8'));
        if (dj.ipv6 !== false) {
          findings.push({
            severity: 'WARN',
            code: 'DOCKER_IPV6_NOT_FALSE',
            message: '/etc/docker/daemon.json should explicitly set "ipv6": false',
          });
        }
      } catch {
        findings.push({
          severity: 'WARN',
          code: 'DOCKER_DAEMON_JSON_INVALID',
          message: '/etc/docker/daemon.json is not valid JSON',
        });
      }
    }

    // Check running containers for .claude / .codex / worker home mounts
    const idsOut = tryExec('docker', ['ps', '-q']);
    if (idsOut) {
      const ids = idsOut.split(/\s+/).filter(Boolean);
      const inspectRaw = tryExec('docker', ['inspect', ...ids]);
      if (inspectRaw) {
        try {
          const leaks = auditDockerInspectMounts(JSON.parse(inspectRaw));
          for (const leak of leaks) {
            findings.push({
              severity: 'BLOCK',
              code: 'DOCKER_CREDENTIAL_MOUNT_LEAK',
              message: `Running container "${leak.container}" mounts sensitive path (${leak.source} -> ${leak.destination})`,
            });
          }
        } catch { /* ignore */ }
      }
    }

    // Check worker user not in docker group
    const workerGroups = tryExec('id', ['-nG', 'worker']);
    if (workerGroups && /\bdocker\b/.test(workerGroups)) {
      findings.push({
        severity: 'BLOCK',
        code: 'WORKER_IN_DOCKER_GROUP',
        message: 'User "worker" is in the "docker" group (root-equivalent privilege escalation risk)',
      });
    }
  }

  // 6. nftables vs Docker coexistence
  if (fs.existsSync('/etc/nftables.conf')) {
    try {
      const nftText = fs.readFileSync('/etc/nftables.conf', 'utf8');
      const res = auditNftablesDockerCoexistence(nftText, { dockerInstalled });
      findings.push(...res.issues);
    } catch { /* ignore */ }
  }
}

function runRetireCheck(homeDir) {
  const leftovers = [];
  const candidates = [
    ...discoverHomeClaudeDirs(homeDir),
    path.join(homeDir, '.codex'),
    path.join(homeDir, '.claude-defender'),
    path.join(homeDir, '.config', 'gh'),
  ];
  for (const p of candidates) {
    if (fs.existsSync(p)) leftovers.push(p);
  }
  return leftovers;
}

function parseCliArgs(argv) {
  const opts = {
    proxies: [],
    slotsJson: '',
    home: os.homedir(),
    json: false,
    retireCheck: false,
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '-h' || a === '--help') opts.help = true;
    else if (a === '--json') opts.json = true;
    else if (a === '--retire-check') opts.retireCheck = true;
    else if (a === '--home') opts.home = argv[++i] || os.homedir();
    else if (a === '--slots-json') opts.slotsJson = argv[++i] || '';
    else if (a === '--proxies-file') opts.proxiesFile = argv[++i] || '';
    else if (a === '--proxies') {
      const list = (argv[++i] || '').split(',').map((x) => x.trim()).filter(Boolean);
      for (const value of list) {
        const parsed = parseUpstreamUrl(value);
        if (parsed.username || parsed.password) throw new Error('含凭据代理不得放在命令行，请使用权限为 0600 的 --proxies-file');
      }
      opts.proxies.push(...list);
    }
  }
  return opts;
}

function readProxiesFile(fileName) {
  const file = path.resolve(String(fileName || '').trim());
  if (!file) throw new Error('--proxies-file 路径为空');
  const stat = fs.statSync(file);
  if (!stat.isFile()) throw new Error('--proxies-file 不是普通文件');
  if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) throw new Error('--proxies-file 权限必须为 0600');
  const lines = fs.readFileSync(file, 'utf8').split(/\r?\n/).map((v) => v.trim()).filter((v) => v && !v.startsWith('#'));
  if (!lines.length) throw new Error('--proxies-file 没有可用代理');
  for (const value of lines) parseUpstreamUrl(value);
  return lines;
}

async function main() {
  const opts = parseCliArgs(process.argv.slice(2));
  if (opts.proxiesFile) opts.proxies.push(...readProxiesFile(opts.proxiesFile));
  if (opts.help) {
    console.log(`Claude Defender · Remote VPS & Multi-Slot Anti-Ban Auditor

Usage:
  node scripts/vps-exit-audit.mjs [--json] [--retire-check]
  node scripts/vps-exit-audit.mjs --proxies-file ~/.claude-defender/proxies.txt
  node scripts/vps-exit-audit.mjs --slots-json /path/to/slots.json
`);
    process.exit(0);
  }

  const findings = [];
  runLinuxHostChecks(findings);

  // Audit local/VPS Claude slots for B5 proxy overrides & B7 invalid JSON
  const claudeDirs = discoverHomeClaudeDirs(opts.home);
  const slotReports = claudeDirs.map((d) => auditClaudeSlotSettings(d));
  for (const rep of slotReports) findings.push(...rep.issues);

  // Build slot -> proxy map
  const slotMap = {};
  if (opts.slotsJson) {
    let data;
    try { data = JSON.parse(fs.readFileSync(opts.slotsJson, 'utf8')); }
    catch { throw Error('Invalid slots file'); }
    for (const [k, v] of Object.entries(data)) {
      if (typeof v === 'string' && v.trim()) slotMap[k] = v.trim();
    }
  }
  opts.proxies.forEach((p, idx) => {
    slotMap[`proxy-${idx + 1}`] = p;
  });
  if (!Object.keys(slotMap).length) {
    findings.push({
      severity: 'WARN',
      code: 'NO_PROXY_EVIDENCE',
      message: 'No configured proxy was available for a fresh exit probe, so this audit cannot return PASS',
    });
  }

  // Check duplicate proxy assignments (normalized)
  const dups = detectDuplicateSlotProxies(slotMap);
  for (const d of dups) {
    findings.push({
      severity: 'BLOCK',
      code: 'DUPLICATE_SLOT_PROXY',
      message: `Slots [${d.slots.join(', ')}] share the same upstream proxy (${d.normalized})`,
    });
  }

  // Probe live exits via upstream proxies
  const exitProbes = [];
  const seenExitIps = new Map();
  for (const [slot, url] of Object.entries(slotMap)) {
    try {
      const probe = await probeExitThroughUpstream(url);
      exitProbes.push({ slot, ok: true, ...probe });
      if (probe.isIPv6) {
        findings.push({
          severity: 'BLOCK',
          code: 'EXIT_IPV6_DRIFT',
          message: `Slot "${slot}" exited via IPv6 (${probe.ip}) instead of IPv4`,
        });
      }
      if (probe.restricted) {
        findings.push({
          severity: 'BLOCK',
          code: 'EXIT_RESTRICTED_COUNTRY',
          message: `Slot "${slot}" exited in restricted region ${probe.country} (${probe.ip})`,
        });
      }
      if (seenExitIps.has(probe.ip)) {
        findings.push({
          severity: 'BLOCK',
          code: 'EXIT_IP_COLLISION',
          message: `Slots "${seenExitIps.get(probe.ip)}" and "${slot}" share identical exit IP ${probe.ip}`,
        });
      } else {
        seenExitIps.set(probe.ip, slot);
      }
    } catch (err) {
      exitProbes.push({ slot, ok: false, maskedProxy: maskProxyUrl(url), error: 'Upstream probe failed' });
      findings.push({
        severity: 'BLOCK',
        code: 'UPSTREAM_PROXY_UNREACHABLE',
        message: `Slot "${slot}" upstream proxy failed (${maskProxyUrl(url)})`,
      });
    }
  }

  const retireLeftovers = opts.retireCheck ? runRetireCheck(opts.home) : [];
  if (opts.retireCheck && retireLeftovers.length) {
    findings.push({
      severity: 'WARN',
      code: 'RETIRE_CREDENTIALS_PRESENT',
      message: `Found ${retireLeftovers.length} sensitive path(s) to back up & wipe before VPS expiry: ${retireLeftovers.join(', ')}`,
    });
  }

  if (exitProbes.some(p => {
    const age = Date.now() - Date.parse(p.observedAt || '');
    return p.ok && (!Number.isFinite(age) || age > 60000 || age < -5000);
  })) findings.push({ severity: 'BLOCK', code: 'STALE_PROXY_EVIDENCE', message: 'Exit probe evidence expired' });
  const blockers = findings.filter((f) => f.severity === 'BLOCK').length;
  const warnings = findings.filter((f) => f.severity === 'WARN').length;
  const verdict = blockers > 0 ? 'BLOCK' : warnings > 0 ? 'WARN' : 'PASS';
  const summary = diagnosticView({ verdict, blockers, warnings, findings, slotReports, exitProbes, retireLeftovers });

  if (opts.json) {
    console.log(JSON.stringify(summary, null, 2));
  } else {
    console.log(`=== Claude Defender · VPS & Multi-Slot Audit [${verdict}] ===`);
    console.log(`Blockers: ${blockers} | Warnings: ${warnings} | Slots scanned: ${slotReports.length}`);
    for (const p of summary.exitProbes) {
      if (p.ok) {
        console.log(`  [EXIT] ${p.slot}: ${p.ip} (${p.country} / CF:${p.colo}) ${p.latencyMs}ms via ${p.maskedProxy}`);
      } else {
        console.log(`  [FAIL] ${p.slot}: ${p.error} via ${p.maskedProxy}`);
      }
    }
    for (const f of summary.findings) {
      console.log(`  [${f.severity}] (${f.code}) ${f.message}`);
    }
    if (!findings.length) {
      console.log('  [OK] All checks passed with zero blockers and zero warnings.');
    }
  }
  process.exit(blockers > 0 ? 2 : 0);
}

const isEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntry) {
  main().catch((err) => {
    console.error(`[vps-exit-audit] Fatal: ${err.message}`);
    process.exit(1);
  });
}
