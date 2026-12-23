#!/usr/bin/env node
/**
 * sync-tier-whitelist.mjs — Zero-dependency Tier-Based Whitelist Auto-Allocator
 *
 * Automatically assigns a high-purity Whitelist exit port (default 127.0.0.1:7904)
 * exclusively to the single highest-tier Claude account (max_20x > max_5x > enterprise > team > max > pro),
 * while keeping all secondary/Pro accounts on strictly distinct residential ISP ports (default 7898,7901,7902,7903).
 *
 * Security guarantees:
 *   - Reads ONLY subscriptionType & rateLimitTier from local .credentials.json (never logs or stores tokens).
 *   - Strict 1-account-1-IP invariant: aborts if any two slots would share a port.
 *   - Anti-flapping: refuses to strip the whitelist port when credentials are temporarily missing.
 *   - Safe by default: dry-run unless --apply is passed; backs up modified files before atomic writes.
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { pathToFileURL } from 'node:url';

const SKIP_DIRS = new Set(['defender', 'history-archive', 'mem']);

export function scoreTier(subscriptionType, rateLimitTier) {
  const sub = String(subscriptionType || '').toLowerCase().trim();
  const rate = String(rateLimitTier || '').toLowerCase().trim();
  if (rate.includes('max_20x')) return { score: 40, label: 'max_20x', isHighTier: true };
  if (rate.includes('max_5x')) return { score: 30, label: 'max_5x', isHighTier: true };
  if (sub === 'enterprise') return { score: 28, label: 'enterprise', isHighTier: true };
  if (sub === 'team') return { score: 25, label: 'team', isHighTier: true };
  if (sub === 'max' || rate.includes('max')) return { score: 20, label: 'max', isHighTier: true };
  if (sub === 'pro') return { score: 10, label: 'pro', isHighTier: false };
  if (sub === 'free') return { score: 5, label: 'free', isHighTier: false };
  return { score: 0, label: 'unknown', isHighTier: false };
}

function readJsonSafe(filePath) {
  try {
    if (!fs.existsSync(filePath)) return null;
    return JSON.parse(fs.readFileSync(filePath, 'utf8').replace(/^\uFEFF/, ''));
  } catch {
    return null;
  }
}

function parsePort(val) {
  if (typeof val === 'number' && Number.isInteger(val) && val > 0) return val;
  if (typeof val === 'string') {
    const m = val.match(/:(\d{2,5})\s*$/);
    if (m) return Number(m[1]);
    const n = Number(val);
    if (Number.isInteger(n) && n > 0) return n;
  }
  return null;
}

export function inspectSlotTier(slot, homeDir = os.homedir()) {
  const dir = slot === 'default' ? path.join(homeDir, '.claude') : path.join(homeDir, `.claude-${slot}`);
  const data = readJsonSafe(path.join(dir, '.credentials.json'));
  const oauth = data?.claudeAiOauth;
  if (!oauth || typeof oauth !== 'object') {
    return { slot, dir, hasCreds: false, subscriptionType: null, rateLimitTier: null, ...scoreTier(null, null) };
  }
  const sub = typeof oauth.subscriptionType === 'string' ? oauth.subscriptionType : null;
  const rate = typeof oauth.rateLimitTier === 'string' ? oauth.rateLimitTier : null;
  return { slot, dir, hasCreds: true, subscriptionType: sub, rateLimitTier: rate, ...scoreTier(sub, rate) };
}

function sortSlots(slots) {
  return [...new Set(slots)].sort((a, b) => {
    if (a === 'default') return -1;
    if (b === 'default') return 1;
    const na = Number(a), nb = Number(b);
    if (!Number.isNaN(na) && !Number.isNaN(nb)) return na - nb;
    return String(a).localeCompare(String(b));
  });
}

export function computeTierAllocation({
  slots,
  tierInfo,
  currentPorts = {},
  whitelistPort = 7904,
  ispPool = [7898, 7901, 7902, 7903],
  prefer = null,
  demoteIfNoMax = false,
}) {
  const ordered = sortSlots(slots);
  const warnings = [];
  const holders = ordered.filter((s) => currentPorts[s] === whitelistPort);
  const currentHolder = holders.length === 1 ? holders[0] : null;
  if (holders.length > 1) {
    warnings.push(`Multiple slots pointed to :${whitelistPort} (${holders.join(', ')}); enforcing 1-slot exclusivity.`);
  }

  const highTiers = ordered
    .map((s) => ({ slot: s, ...(tierInfo[s] || {}) }))
    .filter((x) => x.isHighTier)
    .sort((a, b) => b.score - a.score);
  let winner = null;
  let decisionReason = '';
  if (highTiers.length > 0) {
    const top = highTiers[0].score;
    const tied = highTiers.filter((x) => x.score === top);
    if (tied.length === 1) {
      winner = tied[0].slot;
      decisionReason = `Unique highest tier (${tied[0].label})`;
    } else if (prefer && tied.some((x) => x.slot === prefer)) {
      winner = prefer;
      decisionReason = `Tied top tier (${tied[0].label}); selected via --prefer ${prefer}`;
    } else if (currentHolder && tied.some((x) => x.slot === currentHolder)) {
      winner = currentHolder;
      decisionReason = `Tied top tier (${tied[0].label}); kept existing whitelist holder for stability`;
    } else {
      winner = tied[0].slot;
      decisionReason = `Tied top tier (${tied[0].label}); selected deterministically`;
    }
  } else if (currentHolder && !demoteIfNoMax) {
    winner = currentHolder;
    decisionReason = `No high-tier credentials readable; anti-flap kept "${currentHolder}" on :${whitelistPort}`;
    warnings.push(`Anti-flap preserved "${currentHolder}" on :${whitelistPort}. Pass --demote-if-no-max to move it back to ISP pool.`);
  } else {
    decisionReason = 'No high-tier account detected; assigning all slots to static ISP pool';
  }

  const desired = {};
  const used = new Set();
  if (winner) {
    desired[winner] = whitelistPort;
    used.add(whitelistPort);
  }
  const remaining = [];
  for (const s of ordered) {
    if (s === winner) continue;
    const cur = currentPorts[s];
    if (cur && ispPool.includes(cur) && !used.has(cur)) {
      desired[s] = cur;
      used.add(cur);
    } else {
      remaining.push(s);
    }
  }
  for (const s of remaining) {
    const free = ispPool.find((p) => !used.has(p));
    if (!free) throw new Error(`Not enough isolated ISP ports for slot "${s}"; aborting to prevent IP collision!`);
    desired[s] = free;
    used.add(free);
  }

  const seen = new Map();
  for (const s of ordered) {
    const p = desired[s];
    if (seen.has(p)) throw new Error(`Collision detected: slots "${seen.get(p)}" and "${s}" both mapped to :${p}`);
    seen.set(p, s);
  }
  const sparePorts = [...ispPool, whitelistPort].filter((p) => !used.has(p));
  return { desired, winner, decisionReason, warnings, sparePorts };
}

function hardenPrivateFileAcl(filePath) {
  if (process.platform === 'win32') {
    const user = process.env.USERDOMAIN && process.env.USERNAME
      ? `${process.env.USERDOMAIN}\\${process.env.USERNAME}`
      : os.userInfo().username;
    execFileSync('icacls', [filePath, '/inheritance:r', '/grant:r', `${user}:(F)`], {
      stdio: 'ignore',
      windowsHide: true,
    });
  } else {
    try { fs.chmodSync(filePath, 0o600); } catch { /* ignore */ }
  }
}

function writeWithBackup(filePath, content, { privateAcl = false } = {}) {
  fs.mkdirSync(path.dirname(filePath), { recursive: true });
  if (fs.existsSync(filePath)) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-').slice(0, 19);
    fs.copyFileSync(filePath, `${filePath}.bak-${stamp}`);
  }
  const tmp = `${filePath}.tmp-${process.pid}`;
  fs.writeFileSync(tmp, content, 'utf8');
  if (privateAcl) hardenPrivateFileAcl(tmp);
  fs.renameSync(tmp, filePath);
  if (privateAcl) hardenPrivateFileAcl(filePath);
}

function parseCliArgs(argv) {
  const opts = {
    apply: false,
    json: false,
    prefer: null,
    demoteIfNoMax: false,
    whitelistPort: 7904,
    ispPool: [7898, 7901, 7902, 7903],
    home: os.homedir(),
    loopNodePath: null,
    manifestPath: null,
  };
  for (let i = 0; i < argv.length; i += 1) {
    const a = argv[i];
    if (a === '--apply') opts.apply = true;
    else if (a === '--dry-run') opts.apply = false;
    else if (a === '--json') opts.json = true;
    else if (a === '--demote-if-no-max') opts.demoteIfNoMax = true;
    else if (a === '--prefer' && argv[i + 1]) opts.prefer = String(argv[++i]).trim();
    else if (a === '--whitelist-port' && argv[i + 1]) opts.whitelistPort = Number(argv[++i]);
    else if (a === '--isp-ports' && argv[i + 1]) opts.ispPool = String(argv[++i]).split(',').map((x) => Number(x.trim())).filter(Boolean);
    else if (a === '--home' && argv[i + 1]) opts.home = String(argv[++i]);
    else if (a === '--loop-node' && argv[i + 1]) opts.loopNodePath = String(argv[++i]);
    else if (a === '--manifest' && argv[i + 1]) opts.manifestPath = String(argv[++i]);
    else if (a === '-h' || a === '--help') {
      console.log(`Usage: node sync-tier-whitelist.mjs [--dry-run|--apply] [--whitelist-port 7904] [--isp-ports 7898,7901,7902,7903] [--prefer <slot>] [--json]`);
      process.exit(0);
    }
  }
  return opts;
}

function runCli() {
  const opts = parseCliArgs(process.argv.slice(2));
  const home = opts.home;
  const manifestPath = opts.manifestPath || path.join(home, '.claude-defender', 'accounts.json');
  const loopNodePath = opts.loopNodePath || (process.platform === 'win32'
    ? path.join(home, 'AppData', 'Roaming', 'VPSCLoop', 'control', 'node.json')
    : path.join(home, '.config', 'VPSCLoop', 'control', 'node.json'));

  const manifest = readJsonSafe(manifestPath);
  const loopNode = readJsonSafe(loopNodePath);
  if (opts.apply) {
    for (const [file, data, key] of [[manifestPath, manifest, 'slots'], [loopNodePath, loopNode, 'executors']]) {
      if (!fs.existsSync(file)) continue;
      if (!data || typeof data !== 'object' || Array.isArray(data) || !data[key] ||
          typeof data[key] !== 'object' || Array.isArray(data[key])) {
        fs.copyFileSync(file, file + '.corrupt-' + Date.now(), fs.constants.COPYFILE_EXCL);
        throw Error('配置无效，已备份并拒绝覆盖');
      }
    }
  }

  const slotSet = new Set();
  for (const k of Object.keys(loopNode?.executors?.claude?.slotProxies || {})) slotSet.add(k);
  for (const k of Object.keys(manifest?.slots || {})) slotSet.add(k);
  try {
    for (const ent of fs.readdirSync(home, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (ent.name === '.claude' && fs.existsSync(path.join(home, '.claude', '.credentials.json'))) slotSet.add('default');
      else if (ent.name.startsWith('.claude-')) {
        const suffix = ent.name.slice(8);
        if (!suffix || SKIP_DIRS.has(suffix) || suffix.startsWith('backup') || suffix.startsWith('archive')) continue;
        if (fs.existsSync(path.join(home, ent.name, '.credentials.json'))) slotSet.add(suffix);
      }
    }
  } catch { /* ignore */ }

  const slots = sortSlots([...slotSet]);
  if (!slots.length) {
    console.error('[sync-tier-whitelist] No Claude account slots found.');
    process.exit(1);
  }
  const tierInfo = Object.fromEntries(slots.map((s) => [s, inspectSlotTier(s, home)]));
  const currentPorts = {};
  for (const s of slots) {
    currentPorts[s] =
      parsePort(loopNode?.executors?.claude?.slotProxies?.[s]) ??
      parsePort(manifest?.slots?.[s]?.proxy ?? manifest?.slots?.[s]?.port) ??
      null;
  }

  const plan = computeTierAllocation({
    slots,
    tierInfo,
    currentPorts,
    whitelistPort: opts.whitelistPort,
    ispPool: opts.ispPool,
    prefer: opts.prefer,
    demoteIfNoMax: opts.demoteIfNoMax,
  });

  const changes = slots
    .filter((s) => currentPorts[s] !== plan.desired[s])
    .map((s) => ({ slot: s, tier: tierInfo[s].label, fromPort: currentPorts[s], toPort: plan.desired[s] }));

  const updatedFiles = [];
  if (opts.apply) {
    if (loopNode) {
      loopNode.executors = loopNode.executors || {};
      loopNode.executors.claude = loopNode.executors.claude || {};
      loopNode.executors.claude.whitelistProxy = `http://127.0.0.1:${opts.whitelistPort}`;
      loopNode.executors.claude.slotProxies = Object.fromEntries(slots.map((s) => [s, `http://127.0.0.1:${plan.desired[s]}`]));
      if (plan.desired.default) loopNode.executors.claude.proxy = `http://127.0.0.1:${plan.desired.default}`;
      writeWithBackup(loopNodePath, JSON.stringify(loopNode, null, 2) + '\n', { privateAcl: true });
      updatedFiles.push(loopNodePath);
    }
    const nextManifest = {
      ...(manifest && typeof manifest === 'object' ? manifest : { version: 1 }),
      updatedAt: new Date().toISOString(),
      whitelistPort: opts.whitelistPort,
      ispPool: opts.ispPool,
      whitelistSlot: plan.winner,
      decisionReason: plan.decisionReason,
      sparePorts: plan.sparePorts,
      slots: Object.fromEntries(
        slots.map((s) => [
          s,
          {
            ...Object.fromEntries(Object.entries(manifest?.slots?.[s] || {}).filter(([key]) => !['proxyFile', 'proxyLabel'].includes(key))),
            proxy: `http://127.0.0.1:${plan.desired[s]}`,
            port: plan.desired[s],
            tier: tierInfo[s].label,
            subscriptionType: tierInfo[s].subscriptionType,
            rateLimitTier: tierInfo[s].rateLimitTier,
          },
        ]),
      ),
    };
    writeWithBackup(manifestPath, JSON.stringify(nextManifest, null, 2) + '\n');
    updatedFiles.push(manifestPath);
  }

  const out = {
    mode: opts.apply ? 'apply' : 'dry-run',
    whitelistSlot: plan.winner,
    decisionReason: plan.decisionReason,
    sparePorts: plan.sparePorts,
    warnings: plan.warnings,
    changes,
    updatedFiles,
    slots: slots.map((s) => ({
      slot: s,
      tier: tierInfo[s].label,
      currentPort: currentPorts[s],
      desiredPort: plan.desired[s],
    })),
  };
  if (opts.json) {
    console.log(JSON.stringify(out, null, 2));
    return;
  }
  console.log(`\n=== Claude Defender Tier-Whitelist Sync (${opts.apply ? 'APPLY' : 'DRY-RUN'}) ===`);
  console.log(`Whitelist :${opts.whitelistPort} -> ${plan.winner ? `slot "${plan.winner}"` : 'none'} (${plan.decisionReason})`);
  for (const r of out.slots) {
    console.log(`  [${r.slot}] tier=${r.tier}  :${r.currentPort || '-'} -> :${r.desiredPort}`);
  }
  for (const w of plan.warnings) console.log(`  [WARN] ${w}`);
  if (opts.apply) console.log(`Updated: ${updatedFiles.join(', ')}`);
  else console.log('Dry-run only. Pass --apply to write changes.');
}

if (process.argv[1] && import.meta.url === pathToFileURL(process.argv[1]).href) {
  runCli();
}
