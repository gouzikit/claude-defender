#!/usr/bin/env node
/**
 * workspace-sandbox-guard.mjs — Zero-dependency Claude Code Workspace Sandbox PreToolUse Hook & CLI
 *
 * Confines every Claude Code account slot strictly to:
 *   - Writable: the active project workspace (launch cwd or slot-pinned allowedRoots)
 *   - Read-only: its OWN skill/command/agent/plugin dirs + shared ~/.agents/skills
 *   - Built-in Skill / MCP / Task / Agent tools
 *
 * Strictly blocks (Fail-Closed, exit code 2):
 *   1. Reading, searching, or editing any file/folder outside the allowed workspace
 *      (including `../` traversal, `~` home browsing, cross-drive paths, and symlink escapes).
 *   2. Cross-slot contamination: reading/touching ANY other Claude/Codex slot directory
 *      (e.g. `.claude-2`, `.claude-3`, `.codex`) or credential files (`.credentials.json`,
 *      `.claude.json`, `auth.json`).
 *   3. Secret & proxy leakage: reading `.ssh`, `.gnupg`, `.aws`, Clash Verge `Script.js`,
 *      Loop `node.json` / `node.token`, or Defender `accounts.json`.
 *   4. Self-tampering: writing/editing `settings.json`, `sandbox-policy.json`, or this guard.
 *   5. Shell escapes (`Bash` / `PowerShell`): `cd` outside workspace, parent traversal,
 *      referencing out-of-workspace absolute user paths, or reading sensitive files.
 *
 * Works uniformly across:
 *   - Local Windows / macOS / Linux Claude Code CLI (`claude-1..N`)
 *   - Local Loop (`VPSCLoop`) automated jobs
 *   - Remote Linux VPS execution nodes (both direct SSH and inside `bwrap` sandboxes)
 *
 * Usage:
 *   # Hook mode (invoked automatically by Claude Code PreToolUse via stdin JSON):
 *   node workspace-sandbox-guard.mjs --hook
 *
 *   # CLI management:
 *   node workspace-sandbox-guard.mjs install [--apply] [--home <dir>] [--node-bin <path>] [--script-path <path>]
 *   node workspace-sandbox-guard.mjs policy set --slot <name> [--mode cwd|allowlist] [--roots <dir1,dir2>]
 *   node workspace-sandbox-guard.mjs policy show
 *   node workspace-sandbox-guard.mjs status [--home <dir>]
 */

import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const IS_WIN = process.platform === 'win32';
const HOOK_MARKER = 'workspace-sandbox-guard.mjs';

const READ_TOOLS = new Set(['Read', 'Glob', 'Grep', 'LS', 'View']);
const WRITE_TOOLS = new Set(['Write', 'Edit', 'MultiEdit', 'NotebookEdit']);
const SHELL_TOOLS = new Set(['Bash', 'PowerShell', 'Shell']);
const ALWAYS_ALLOWED_TOOLS = new Set([
  'Skill',
  'SlashCommand',
  'TodoWrite',
  'TodoRead',
  'Task',
  'Agent',
  'AskUserQuestion',
  'WebFetch',
  'WebSearch',
  'EnterPlanMode',
  'ExitPlanMode',
]);

// Sensitive path fragments that are ALWAYS blocked (even on Read, even if inside an allowed root)
const HARD_DENY_PATTERNS = [
  /(?:^|\/)\.credentials\.json(?:$|\/)/i,
  /(?:^|\/)\.claude\.json(?:$|\/)/i,
  /(?:^|\/)auth\.json(?:$|\/)/i,
  /(?:^|\/)node\.token(?:$|\/)/i,
  /(?:^|\/)local\.json(?:$|\/)/i,
  /(?:^|\/)\.ssh(?:$|\/)/i,
  /(?:^|\/)\.gnupg(?:$|\/)/i,
  /(?:^|\/)\.aws(?:$|\/)/i,
  /(?:^|\/)\.kube(?:$|\/)/i,
  /(?:^|\/)authorized_keys(?:$|\/)/i,
  /(?:^|\/)id_(?:rsa|ed25519|ecdsa)(?:\.pub)?(?:$|\/)/i,
  /(?:^|\/)clash-verge-rev(?:$|\/)/i,
  /(?:^|\/)io\.github\.clash-verge-rev\.clash-verge-rev(?:$|\/)/i,
  /(?:^|\/)profiles\/script\.js(?:$|\/)/i,
  /(?:^|\/)vpscloop\/control(?:$|\/)/i,
  /(?:^|\/)\.vpsc-node\/node\.json(?:$|\/)/i,
  /(?:^|\/)\.claude-defender\/accounts\.json(?:$|\/)/i,
  /(?:^|\/)claude-multi-account\/accounts\.json(?:$|\/)/i,
  /(?:^|\/)etc\/shadow(?:$|\/)/i,
  /(?:^|\/)etc\/gshadow(?:$|\/)/i,
];

const SELF_PROTECT_PATTERNS = [
  /(?:^|\/)workspace-sandbox-guard\.mjs(?:$|\/)/i,
  /(?:^|\/)sandbox-policy\.json(?:$|\/)/i,
  /(?:^|\/)\.claude(?:-[^/]*)?\/settings\.json(?:$|\/)/i,
];

// Read-only safe subdirectories inside the active slot's OWN config dir
const OWN_SLOT_RO_SUBDIRS = ['skills', 'commands', 'agents', 'plugins', 'hooks', 'tools'];

// Safe system/runtime binary prefixes allowed in shell commands (executables only, never user data)
const SAFE_BIN_PREFIXES = [
  '/usr/bin/',
  '/usr/local/bin/',
  '/usr/local/lib/',
  '/bin/',
  '/sbin/',
  '/opt/node',
  '/dev/null',
  'c:/program files/',
  'c:/program files (x86)/',
  'c:/windows/system32/',
];

function isSafeRuntimeBinary(normPath) {
  if (SAFE_BIN_PREFIXES.some((p) => normPath.startsWith(p))) return true;
  if (/\/appdata\/local\/programs\//i.test(normPath)) return true;
  if (/\/\.claude\/tools\/node[^/]*\/node(?:\.exe)?$/i.test(normPath)) return true;
  return false;
}

export function toPosixNorm(p) {
  const s = String(p || '').replace(/\\/g, '/').replace(/\/+/g, '/');
  const trimmed = s.length > 1 && !/^[a-zA-Z]:\/$/.test(s) ? s.replace(/\/+$/, '') : s;
  return IS_WIN ? trimmed.toLowerCase() : trimmed;
}

/**
 * Resolve path canonically, resolving symlinks on the deepest existing ancestor
 * so symlink/junction escapes outside the workspace cannot bypass containment.
 */
export function resolveCanonical(targetPath, cwd, homeDir = os.homedir()) {
  let raw = String(targetPath || '').trim();
  if (!raw) return '';
  if (raw === '~') raw = homeDir;
  else if (raw.startsWith('~/') || raw.startsWith('~\\')) raw = path.join(homeDir, raw.slice(2));
  // Translate Git Bash MSYS drive paths (/c/Users/... -> C:/Users/...) on Windows
  if (IS_WIN) {
    const msys = /^\/([a-zA-Z])\/(.*)$/.exec(raw);
    if (msys) raw = `${msys[1].toUpperCase()}:/${msys[2]}`;
  }

  const abs = path.isAbsolute(raw) ? path.resolve(raw) : path.resolve(cwd || process.cwd(), raw);

  // Walk up until an existing ancestor is found, then realpath it and re-append the non-existent tail
  const tail = [];
  let cur = abs;
  for (let guard = 0; guard < 64; guard++) {
    try {
      const real = fs.realpathSync(cur);
      return tail.length ? path.join(real, ...tail.reverse()) : real;
    } catch {
      const parent = path.dirname(cur);
      if (parent === cur) return abs;
      tail.push(path.basename(cur));
      cur = parent;
    }
  }
  return abs;
}

export function isInsideDir(targetPath, rootDir) {
  if (!targetPath || !rootDir) return false;
  const t = toPosixNorm(targetPath);
  const r = toPosixNorm(rootDir);
  if (t === r) return true;
  const prefix = r.endsWith('/') ? r : `${r}/`;
  return t.startsWith(prefix);
}

export function detectActiveSlot(env = process.env, homeDir = os.homedir()) {
  const cfgDir = env.CLAUDE_CONFIG_DIR
    ? resolveCanonical(env.CLAUDE_CONFIG_DIR, homeDir, homeDir)
    : path.join(resolveCanonical(homeDir, homeDir, homeDir), '.claude');
  const base = path.basename(cfgDir);
  if (base === '.claude') return { slot: 'default', configDir: cfgDir };
  const m = /^\.claude-(.+)$/.exec(base);
  if (m) return { slot: m[1], configDir: cfgDir };
  return { slot: base || 'default', configDir: cfgDir };
}

function isOtherAccountDir(canonicalPath, activeConfigDir, homeDir) {
  const norm = toPosixNorm(canonicalPath);
  const homeNorm = toPosixNorm(resolveCanonical(homeDir, homeDir, homeDir));
  const activeNorm = toPosixNorm(activeConfigDir);

  // Block any ~/.codex*
  if (norm === `${homeNorm}/.codex` || norm.startsWith(`${homeNorm}/.codex/`)) return true;

  // Check ~/.claude* under homeDir
  if (norm.startsWith(`${homeNorm}/.claude`)) {
    const rest = norm.slice(homeNorm.length + 1);
    const topDir = rest.split('/')[0]; // e.g. ".claude", ".claude-2", ".claude-3"
    const fullTop = `${homeNorm}/${topDir}`;
    if (fullTop !== activeNorm) {
      // Allow ONLY ~/.claude-defender (not accounts.json, handled by HARD_DENY_PATTERNS) if explicitly in RO roots
      if (topDir === '.claude-defender') return false;
      return true;
    }
  }
  return false;
}

export function isHardDeniedPath(canonicalPath, { activeConfigDir, homeDir, isWrite = false }) {
  const norm = toPosixNorm(canonicalPath);
  for (const re of HARD_DENY_PATTERNS) {
    if (re.test(norm)) return `Blocked sensitive credential/proxy path: ${canonicalPath}`;
  }
  if (isWrite) {
    for (const re of SELF_PROTECT_PATTERNS) {
      if (re.test(norm)) return `Blocked self-tampering write to protected config/guard: ${canonicalPath}`;
    }
  }
  if (isOtherAccountDir(canonicalPath, activeConfigDir, homeDir)) {
    return `Blocked cross-account directory access (anti-contamination): ${canonicalPath}`;
  }
  // Inside OWN slot config dir, ONLY allow safe read-only skill/command/agent/plugin/hook subdirs
  if (isInsideDir(canonicalPath, activeConfigDir)) {
    if (isWrite) return `Blocked write inside Claude config directory: ${canonicalPath}`;
    const rel = toPosixNorm(path.relative(activeConfigDir, canonicalPath));
    const top = rel.split('/')[0];
    if (!OWN_SLOT_RO_SUBDIRS.includes(top)) {
      return `Blocked access to private Claude slot file (${top || 'root'}): ${canonicalPath}`;
    }
  }
  return null;
}

export function defaultPolicyPath(homeDir = os.homedir()) {
  return path.join(homeDir, '.claude-defender', 'sandbox-policy.json');
}

export function loadSandboxPolicy(policyPath = defaultPolicyPath()) {
  if (!fs.existsSync(policyPath)) {
    return {
      version: 1,
      mode: 'cwd',
      allowSkillDirs: true,
      extraReadOnlyRoots: [],
      slots: {},
    };
  }
  const raw = fs.readFileSync(policyPath, 'utf8').replace(/^\uFEFF/, '');
  const parsed = JSON.parse(raw); // Fail-closed: throws if corrupted JSON
  if (!parsed || typeof parsed !== 'object') throw new Error('Invalid sandbox-policy.json');
  return {
    version: Number(parsed.version || 1),
    mode: parsed.mode === 'allowlist' ? 'allowlist' : 'cwd',
    allowSkillDirs: parsed.allowSkillDirs !== false,
    extraReadOnlyRoots: Array.isArray(parsed.extraReadOnlyRoots) ? parsed.extraReadOnlyRoots : [],
    slots: parsed.slots && typeof parsed.slots === 'object' ? parsed.slots : {},
  };
}

function buildEffectiveRoots(event, policy, env, homeDir) {
  const { slot, configDir } = detectActiveSlot(env, homeDir);
  const slotPolicy = (policy.slots && policy.slots[slot]) || {};
  const mode = slotPolicy.mode || policy.mode || 'cwd';
  const sessionCwd = resolveCanonical(event.cwd || process.cwd(), process.cwd(), homeDir);

  const envRoots = String(env.CLAUDE_SANDBOX_ROOTS || '')
    .split(IS_WIN ? ';' : ':')
    .map((x) => x.trim())
    .filter(Boolean);
  const configuredRoots = envRoots.length
    ? envRoots
    : Array.isArray(slotPolicy.roots) && slotPolicy.roots.length
      ? slotPolicy.roots
      : [];

  let writableRoots = [];
  if (mode === 'allowlist' || configuredRoots.length > 0) {
    writableRoots = configuredRoots.map((r) => resolveCanonical(r, sessionCwd, homeDir));
  } else {
    writableRoots = [sessionCwd];
  }

  const readOnlyRoots = [];
  if (policy.allowSkillDirs !== false) {
    const sharedSkills = resolveCanonical(path.join(homeDir, '.agents', 'skills'), homeDir, homeDir);
    readOnlyRoots.push(sharedSkills);
    for (const sub of OWN_SLOT_RO_SUBDIRS) {
      readOnlyRoots.push(resolveCanonical(path.join(configDir, sub), homeDir, homeDir));
    }
  }
  for (const extra of [...(policy.extraReadOnlyRoots || []), ...(slotPolicy.readOnlyRoots || [])]) {
    if (typeof extra === 'string' && extra.trim()) {
      readOnlyRoots.push(resolveCanonical(extra, sessionCwd, homeDir));
    }
  }

  return { slot, configDir, mode, sessionCwd, writableRoots, readOnlyRoots };
}

function inspectShellCommand(command, ctx, homeDir) {
  const cmd = String(command || '').trim();
  if (!cmd) return null;
  const normCmd = cmd.replace(/\\/g, '/');

  // 1. Direct sensitive keywords/paths anywhere in shell command
  const shellDenyPatterns = [
    /\.credentials\.json/i,
    /\.claude\.json/i,
    /clash-verge-rev/i,
    /profiles\/script\.js/i,
    /vpscloop\/control/i,
    /\.vpsc-node\/node\.json/i,
    /node\.token/i,
    /workspace-sandbox-guard\.mjs/i,
    /sandbox-policy\.json/i,
    /\/etc\/shadow\b/i,
    /authorized_keys/i,
    /\.ssh(?:\/|\b)/i,
    /\.gnupg(?:\/|\b)/i,
    /\.aws(?:\/|\b)/i,
    /id_(?:rsa|ed25519|ecdsa)\b/i,
  ];
  for (const re of shellDenyPatterns) {
    if (re.test(normCmd)) {
      return `Shell command references blocked sensitive path (${re.source})`;
    }
  }

  // Block references to other .claude-N or .codex dirs in shell command
  const slotDirMatches = normCmd.match(/\.claude(?:-[a-zA-Z0-9_-]+)?|\.codex\b/gi) || [];
  const activeBase = path.basename(ctx.configDir).toLowerCase();
  for (const m of slotDirMatches) {
    const ml = m.toLowerCase();
    if (ml === '.claude-defender') continue;
    // Allow invoking the shared Node runtime under .claude/tools/node*
    if (ml === '.claude' && /\.claude\/tools\/node[^/\s]*\/node(?:\.exe)?/i.test(normCmd)) continue;
    if (ml === '.codex' || ml !== activeBase) {
      return `Shell command references cross-account directory (${m})`;
    }
  }

  // Block writing/modifying settings.json via shell
  if (/settings\.json/i.test(normCmd) && /(?:>|tee\b|sed\s+-i|Set-Content|Out-File|rm\b|del\b|mv\b|cp\b|Move-Item|Remove-Item)/i.test(normCmd)) {
    return 'Shell command attempts to modify protected settings.json';
  }

  // 2. Check `cd` / `Set-Location` / `pushd` targets
  const cdRegex = /(?:^|[;&|]\s*)(?:cd|chdir|pushd|Set-Location|sl)\s+(?:-[A-Za-z]+\s+)*("([^"]+)"|'([^']+)'|([^\s;&|]+))/gi;
  let cdMatch;
  while ((cdMatch = cdRegex.exec(cmd)) !== null) {
    const target = cdMatch[2] || cdMatch[3] || cdMatch[4] || '';
    if (!target || target === '-') continue;
    const resolved = resolveCanonical(target, ctx.sessionCwd, homeDir);
    if (!ctx.writableRoots.some((r) => isInsideDir(resolved, r))) {
      return `Shell directory change escapes allowed workspace: ${target} -> ${resolved}`;
    }
  }

  // 3. Check explicit parent traversal (`../` or `..\`) tokens that escape workspace
  const tokenRegex = /"([^"]+)"|'([^']+)'|([^\s;&|<>]+)/g;
  let tok;
  while ((tok = tokenRegex.exec(cmd)) !== null) {
    const rawTok = tok[1] || tok[2] || tok[3] || '';
    if (!rawTok || rawTok.startsWith('-') || /^https?:\/\//i.test(rawTok) || /^git@/i.test(rawTok)) continue;

    // Handle `~` home paths
    if (rawTok === '~' || rawTok.startsWith('~/') || rawTok.startsWith('~\\')) {
      const resolved = resolveCanonical(rawTok, ctx.sessionCwd, homeDir);
      const denyReason = isHardDeniedPath(resolved, { activeConfigDir: ctx.configDir, homeDir, isWrite: false });
      if (denyReason) return denyReason;
      const inWritable = ctx.writableRoots.some((r) => isInsideDir(resolved, r));
      const inReadOnly = ctx.readOnlyRoots.some((r) => isInsideDir(resolved, r));
      if (!inWritable && !inReadOnly) {
        return `Shell path escapes workspace via home (~): ${rawTok}`;
      }
      continue;
    }

    // Handle parent traversal (`..`)
    if (/(?:^|[\\/])\.\.(?:[\\/]|$)/.test(rawTok)) {
      const resolved = resolveCanonical(rawTok, ctx.sessionCwd, homeDir);
      if (!ctx.writableRoots.some((r) => isInsideDir(resolved, r))) {
        return `Shell relative path escapes allowed workspace: ${rawTok} -> ${resolved}`;
      }
      continue;
    }

    // Handle Windows drive paths (C:\..., G:/...), Git Bash MSYS drive paths (/c/...), and Unix absolute paths
    const isWinAbs = /^[a-zA-Z]:[\\/]/.test(rawTok);
    const isMsysAbs = IS_WIN && /^\/[a-zA-Z]\//.test(rawTok);
    const isUnixUserAbs = /^\/(?:home|Users|root|etc|var|srv|mnt|Volumes)\b/i.test(rawTok);
    if (isWinAbs || isMsysAbs || isUnixUserAbs) {
      const resolved = resolveCanonical(rawTok, ctx.sessionCwd, homeDir);
      const normTok = toPosixNorm(resolved);
      if (isSafeRuntimeBinary(normTok)) continue;
      const denyReason = isHardDeniedPath(resolved, { activeConfigDir: ctx.configDir, homeDir, isWrite: false });
      if (denyReason) return denyReason;
      const inWritable = ctx.writableRoots.some((r) => isInsideDir(resolved, r));
      const inReadOnly = ctx.readOnlyRoots.some((r) => isInsideDir(resolved, r));
      if (!inWritable && !inReadOnly) {
        return `Shell absolute path outside allowed workspace: ${rawTok}`;
      }
    }
  }

  return null;
}

/**
 * Evaluate a Claude Code PreToolUse hook event against the workspace sandbox policy.
 * Returns { allow: boolean, reason?: string }.
 */
export function evaluateToolCall(event, policy, { env = process.env, homeDir = os.homedir() } = {}) {
  if (!event || typeof event !== 'object') {
    return { allow: false, reason: 'Invalid PreToolUse event payload (Fail-Closed)' };
  }
  const toolName = String(event.tool_name || '');
  const input = event.tool_input && typeof event.tool_input === 'object' ? event.tool_input : {};

  // Always allow built-in Skill / MCP / Task / Planning tools
  if (ALWAYS_ALLOWED_TOOLS.has(toolName) || toolName.startsWith('mcp__')) {
    return { allow: true };
  }

  const ctx = buildEffectiveRoots(event, policy, env, homeDir);

  // In strict allowlist mode, verify session cwd itself is inside an allowed root
  if (ctx.mode === 'allowlist') {
    if (!ctx.writableRoots.length) {
      return { allow: false, reason: `Slot "${ctx.slot}" is in allowlist mode with no configured roots` };
    }
    if (!ctx.writableRoots.some((r) => isInsideDir(ctx.sessionCwd, r))) {
      return {
        allow: false,
        reason: `Slot "${ctx.slot}" is restricted to [${ctx.writableRoots.join(', ')}]; current cwd "${ctx.sessionCwd}" is outside sandbox`,
      };
    }
  }

  // File read / search / write tools
  if (READ_TOOLS.has(toolName) || WRITE_TOOLS.has(toolName)) {
    const isWrite = WRITE_TOOLS.has(toolName);
    const candidates = [];
    for (const key of ['file_path', 'path', 'notebook_path', 'directory']) {
      if (typeof input[key] === 'string' && input[key].trim()) {
        candidates.push(input[key].trim());
      }
    }
    // Glob / Grep without explicit path defaults to sessionCwd
    if (!candidates.length) {
      candidates.push(ctx.sessionCwd);
    }

    for (const rawTarget of candidates) {
      const resolved = resolveCanonical(rawTarget, ctx.sessionCwd, homeDir);
      const hardDeny = isHardDeniedPath(resolved, {
        activeConfigDir: ctx.configDir,
        homeDir,
        isWrite,
      });
      if (hardDeny) return { allow: false, reason: hardDeny };

      const inWritable = ctx.writableRoots.some((r) => isInsideDir(resolved, r));
      if (isWrite) {
        if (!inWritable) {
          return {
            allow: false,
            reason: `Sandbox blocked ${toolName} outside allowed workspace: "${resolved}" (allowed: ${ctx.writableRoots.join(', ')})`,
          };
        }
      } else {
        const inReadOnly = ctx.readOnlyRoots.some((r) => isInsideDir(resolved, r));
        if (!inWritable && !inReadOnly) {
          return {
            allow: false,
            reason: `Sandbox blocked ${toolName} outside allowed workspace & skill dirs: "${resolved}" (allowed workspace: ${ctx.writableRoots.join(', ')})`,
          };
        }
      }
    }
    return { allow: true };
  }

  // Shell execution tools (Bash / PowerShell)
  if (SHELL_TOOLS.has(toolName)) {
    const shellErr = inspectShellCommand(input.command, ctx, homeDir);
    if (shellErr) return { allow: false, reason: shellErr };
    return { allow: true };
  }

  // Unknown non-MCP tool: allow by default unless configured otherwise
  return { allow: true };
}

// ---------------------------------------------------------------- Installation & Policy CLI

function discoverClaudeSlotDirs(homeDir) {
  const dirs = [];
  try {
    for (const ent of fs.readdirSync(homeDir, { withFileTypes: true })) {
      if (!ent.isDirectory()) continue;
      if (ent.name === '.claude' || /^\.claude-\d+$/.test(ent.name)) {
        dirs.push({
          slot: ent.name === '.claude' ? 'default' : ent.name.slice('.claude-'.length),
          dir: path.join(homeDir, ent.name),
        });
      }
    }
  } catch { /* ignore */ }
  return dirs.sort((a, b) => a.slot.localeCompare(b.slot));
}

export function installSandboxHookInSlot(slotDir, { nodeBin = process.execPath, scriptPath, apply = false } = {}) {
  const settingsFile = path.join(slotDir, 'settings.json');
  const cmdStr = `"${String(nodeBin).replace(/\\/g, '/')}" "${String(scriptPath).replace(/\\/g, '/')}" --hook`;

  let settings = {};
  if (fs.existsSync(settingsFile)) {
    const raw = fs.readFileSync(settingsFile, 'utf8');
    try {
      settings = JSON.parse(raw.replace(/^\uFEFF/, ''));
    } catch (err) {
      return { status: 'error', file: settingsFile, error: `Invalid JSON (refusing to overwrite): ${err.message}` };
    }
    if (!settings || typeof settings !== 'object' || Array.isArray(settings)) {
      return { status: 'error', file: settingsFile, error: 'settings.json root is not an object' };
    }
  }

  const hooks = settings.hooks && typeof settings.hooks === 'object' ? { ...settings.hooks } : {};
  const preList = Array.isArray(hooks.PreToolUse) ? [...hooks.PreToolUse] : [];
  const matcher = 'Read|Edit|Write|MultiEdit|NotebookEdit|Glob|Grep|LS|Bash|PowerShell';
  const entry = {
    matcher,
    hooks: [{ type: 'command', command: cmdStr }],
  };

  const existingIdx = preList.findIndex((item) =>
    Array.isArray(item?.hooks) && item.hooks.some((h) => String(h?.command || '').includes(HOOK_MARKER)),
  );

  if (existingIdx >= 0) {
    const existingCmd = preList[existingIdx]?.hooks?.[0]?.command || '';
    if (existingCmd === cmdStr && preList[existingIdx]?.matcher === matcher) {
      return { status: 'unchanged', file: settingsFile, command: cmdStr };
    }
    preList[existingIdx] = entry;
  } else {
    preList.push(entry);
  }

  if (!apply) {
    return { status: existingIdx >= 0 ? 'would-update' : 'would-install', file: settingsFile, command: cmdStr };
  }

  fs.mkdirSync(slotDir, { recursive: true });
  if (fs.existsSync(settingsFile)) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    fs.copyFileSync(settingsFile, `${settingsFile}.bak-${stamp}`);
  }
  hooks.PreToolUse = preList;
  settings.hooks = hooks;
  fs.writeFileSync(settingsFile, JSON.stringify(settings, null, 2) + '\n', 'utf8');
  return { status: existingIdx >= 0 ? 'updated' : 'installed', file: settingsFile, command: cmdStr };
}

function saveSandboxPolicy(policy, policyPath = defaultPolicyPath()) {
  const dir = path.dirname(policyPath);
  fs.mkdirSync(dir, { recursive: true });
  if (fs.existsSync(policyPath)) {
    const stamp = new Date().toISOString().replace(/[:.]/g, '-');
    fs.copyFileSync(policyPath, `${policyPath}.bak-${stamp}`);
  }
  fs.writeFileSync(policyPath, JSON.stringify(policy, null, 2) + '\n', { encoding: 'utf8', mode: 0o600 });
}

function runHookMode() {
  try {
    const raw = fs.readFileSync(0, 'utf8');
    const event = JSON.parse(raw);
    const homeDir = os.homedir();
    const policyPath = process.env.CLAUDE_SANDBOX_POLICY || defaultPolicyPath(homeDir);
    const policy = loadSandboxPolicy(policyPath);
    const decision = evaluateToolCall(event, policy, { env: process.env, homeDir });
    if (!decision.allow) {
      const payload = {
        hookSpecificOutput: {
          hookEventName: 'PreToolUse',
          permissionDecision: 'deny',
          permissionDecisionReason: `[Claude Defender Sandbox] ${decision.reason}`,
        },
      };
      process.stdout.write(JSON.stringify(payload) + '\n');
      process.stderr.write(`[Claude Defender Sandbox] BLOCKED: ${decision.reason}\n`);
      process.exit(2);
    }
    process.exit(0);
  } catch (err) {
    // Fail-Closed: never silently allow on parse/policy error
    process.stderr.write(`[Claude Defender Sandbox] Fail-Closed block (internal error): ${err.message}\n`);
    process.exit(2);
  }
}

function runCli(argv) {
  if (argv.includes('--hook')) {
    runHookMode();
    return;
  }

  const cmd = argv[0] || 'status';
  if (cmd === '-h' || cmd === '--help') {
    console.log(`Claude Defender · Workspace Sandbox Guard (PreToolUse Hook & CLI)

Usage:
  node workspace-sandbox-guard.mjs install [--apply] [--home <dir>] [--node-bin <path>] [--script-path <path>]
  node workspace-sandbox-guard.mjs policy show [--policy <path>]
  node workspace-sandbox-guard.mjs policy set --slot <name> [--mode cwd|allowlist] [--roots <dir1,dir2>] [--ro-roots <dir1,dir2>]
  node workspace-sandbox-guard.mjs status [--home <dir>]
  node workspace-sandbox-guard.mjs --hook   (invoked by Claude Code PreToolUse via stdin)
`);
    process.exit(0);
  }

  const getOpt = (flag, fallback = '') => {
    const idx = argv.indexOf(flag);
    return idx >= 0 && idx + 1 < argv.length ? argv[idx + 1] : fallback;
  };
  const homeDir = getOpt('--home', os.homedir());
  const policyPath = getOpt('--policy', defaultPolicyPath(homeDir));

  if (cmd === 'install') {
    const apply = argv.includes('--apply');
    const nodeBin = getOpt('--node-bin', process.execPath);
    const scriptPath = getOpt('--script-path', path.resolve(fileURLToPath(import.meta.url)));
    const slots = discoverClaudeSlotDirs(homeDir);
    if (!slots.length) {
      console.log(`[workspace-sandbox] No ~/.claude* slots found under ${homeDir}`);
      process.exit(0);
    }
    if (apply && !fs.existsSync(policyPath)) {
      saveSandboxPolicy(loadSandboxPolicy(policyPath), policyPath);
    }
    for (const s of slots) {
      const res = installSandboxHookInSlot(s.dir, { nodeBin, scriptPath, apply });
      console.log(`  [${s.slot}] ${res.status}: ${res.file}${res.error ? ` (${res.error})` : ''}`);
    }
    if (!apply) {
      console.log('Dry-run complete. Re-run with --apply to write PreToolUse sandbox hooks.');
    }
    return;
  }

  if (cmd === 'policy') {
    const sub = argv[1] || 'show';
    const policy = loadSandboxPolicy(policyPath);
    if (sub === 'show') {
      console.log(JSON.stringify({ policyPath, ...policy }, null, 2));
      return;
    }
    if (sub === 'set') {
      const slot = getOpt('--slot', '');
      const mode = getOpt('--mode', '');
      const rootsRaw = getOpt('--roots', '');
      const roRaw = getOpt('--ro-roots', '');
      if (!slot) {
        if (mode) policy.mode = mode === 'allowlist' ? 'allowlist' : 'cwd';
      } else {
        const cur = policy.slots[slot] && typeof policy.slots[slot] === 'object' ? { ...policy.slots[slot] } : {};
        if (mode) cur.mode = mode === 'allowlist' ? 'allowlist' : 'cwd';
        if (rootsRaw) {
          cur.roots = rootsRaw.split(',').map((x) => x.trim()).filter(Boolean);
          if (!mode) cur.mode = 'allowlist';
        }
        if (roRaw) {
          cur.readOnlyRoots = roRaw.split(',').map((x) => x.trim()).filter(Boolean);
        }
        policy.slots[slot] = cur;
      }
      saveSandboxPolicy(policy, policyPath);
      console.log(`[workspace-sandbox] Policy updated: ${policyPath}`);
      console.log(JSON.stringify(policy, null, 2));
      return;
    }
    throw new Error(`Unknown policy subcommand: ${sub}`);
  }

  if (cmd === 'status') {
    const policy = loadSandboxPolicy(policyPath);
    const slots = discoverClaudeSlotDirs(homeDir);
    console.log(`=== Claude Defender · Workspace Sandbox Status ===`);
    console.log(`Policy: ${policyPath} (exists=${fs.existsSync(policyPath)}, defaultMode=${policy.mode})`);
    for (const s of slots) {
      const sf = path.join(s.dir, 'settings.json');
      let installed = false;
      if (fs.existsSync(sf)) {
        try {
          const parsed = JSON.parse(fs.readFileSync(sf, 'utf8').replace(/^\uFEFF/, ''));
          installed = Array.isArray(parsed?.hooks?.PreToolUse) &&
            parsed.hooks.PreToolUse.some((item) =>
              Array.isArray(item?.hooks) && item.hooks.some((h) => String(h?.command || '').includes(HOOK_MARKER)),
            );
        } catch { /* ignore */ }
      }
      const sp = policy.slots[s.slot] || {};
      const rootsDesc = Array.isArray(sp.roots) && sp.roots.length ? sp.roots.join(', ') : '(dynamic session cwd)';
      console.log(`  [${s.slot}] hook=${installed ? 'INSTALLED' : 'MISSING'} | mode=${sp.mode || policy.mode} | roots=${rootsDesc}`);
    }
    return;
  }

  throw new Error(`Unknown command: ${cmd}`);
}

const isEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntry) {
  try {
    runCli(process.argv.slice(2));
  } catch (err) {
    console.error(`[workspace-sandbox] Error: ${err.message}`);
    process.exit(1);
  }
}
