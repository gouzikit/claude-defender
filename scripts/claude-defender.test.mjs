import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import vm from 'node:vm';
import net from 'node:net';
import { PassThrough } from 'node:stream';
import { spawnSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

import {
  parseProxyLine,
  allocatePorts,
  generateClashScript,
  discoverClaudeSlots,
  hardenChromeProfileDir,
  hardenClaudeSettings,
  languageForCountry,
  computeRiskVerdict,
  loadManifest,
  saveManifest,
  cleanupSlot,
  buildKillswitchPlan,
  buildShellSnippet,
  installShellBlock,
  findProjectSlot,
  renderAuditHtml,
  diagnosticView,
  installClaudeSessionHook,
  buildSshTunnelArgs,
  testTcp,
  runGate,
  checkIsolatedBrowserExitGuard,
  isProfileLockActive,
  buildIsolatedBrowserLaunchSpec,
  auditClashDnsConfig,
  DOH_TEMPLATE,
  CLAUDE_PRIVACY_ENV,
} from './claude-defender.mjs';

import {
  scoreTier,
  computeTierAllocation,
} from './sync-tier-whitelist.mjs';

import {
  validateUpstreamTarget,
  parseUpstreamUrl,
  createSocks5HttpBridge,
  attachBrowserCdp,
  createWindowsBrowserPeerGuard,
  canUseFrontPort,
  connectThroughUpstream,
} from './socks5-http-bridge.mjs';

import {
  normalizeProxyKey,
  detectDuplicateSlotProxies,
  auditClaudeSlotSettings,
  auditDockerInspectMounts,
  auditNftablesDockerCoexistence,
} from './vps-exit-audit.mjs';

import {
  evaluateToolCall,
  installSandboxHookInSlot,
} from './workspace-sandbox-guard.mjs';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const CLI_PATH = path.join(__dirname, 'claude-defender.mjs');
const AUDIT_PATH = path.join(__dirname, 'vps-exit-audit.mjs');
const SKILL_CLI_PATH = path.resolve(__dirname, '../skills/claude-defender/scripts/claude-defender.mjs');

test('parseProxyLine supports URL and host:port:user:pass formats', () => {
  assert.equal(parseProxyLine('# comment'), null);
  assert.equal(parseProxyLine('   '), null);

  const p1 = parseProxyLine('http://alice:p%40ss@198.51.100.10:20001');
  assert.deepEqual(p1, { type: 'http', server: '198.51.100.10', port: 20001, username: 'alice', password: 'p@ss' });

  const p2 = parseProxyLine('socks5://bob:secret@203.0.113.20:1080');
  assert.deepEqual(p2, { type: 'socks5', server: '203.0.113.20', port: 1080, username: 'bob', password: 'secret' });

  const p3 = parseProxyLine('198.51.100.12:30001:user3:pa:ss');
  assert.deepEqual(p3, { type: 'http', server: '198.51.100.12', port: 30001, username: 'user3', password: 'pa:ss' });

  assert.throws(() => parseProxyLine('invalid-line'));
});

test('allocatePorts skips reserved Clash/system ports 7897/7899/7900', () => {
  assert.deepEqual(allocatePorts(4, 7898), [7898, 7901, 7902, 7903]);
  assert.deepEqual(allocatePorts(3, 7897), [7898, 7901, 7902]);
});

test('generateClashScript produces valid Mihomo main(config) with DNS leak protection and isolated listeners', () => {
  const input = [
    'http://u1:p1@198.51.100.10:20001',
    'socks5://u2:p2@198.51.100.11:20002',
    '198.51.100.12:20003:u3:p3',
  ].join('\n');

  const { script, mappings } = generateClashScript(input, { startPort: 7898 });
  assert.equal(mappings.length, 3);
  assert.deepEqual(mappings.map((m) => m.localUrl), [
    'http://127.0.0.1:7898',
    'http://127.0.0.1:7901',
    'http://127.0.0.1:7902',
  ]);

  const sandbox = {};
  vm.runInNewContext(`${script}\nthis.main = main;`, sandbox);
  const out = sandbox.main({
    proxies: [
      { name: '美国-高速01', type: 'ss', server: 'example.com', port: 443 },
      { name: '剩余流量：100GB', type: 'ss', server: 'example.com', port: 443 },
    ],
    'proxy-groups': [],
    rules: ['MATCH,DIRECT'],
  });

  assert.equal(out.ipv6, false);
  assert.equal(out.dns.ipv6, false);
  assert.equal(out.dns['respect-rules'], true);
  assert.equal(out['global-client-fingerprint'], 'chrome');
  assert.ok(out.dns.nameserver.includes('https://1.1.1.1/dns-query'));
  assert.equal(out.listeners.length, 3);
  assert.deepEqual([...out.listeners.map((l) => l.port)], [7898, 7901, 7902]);
  assert.ok(out.rules.includes('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT'));
  assert.ok(out.rules.includes('IP-CIDR6,::1/128,DIRECT,no-resolve'));
  const v6RejectIdx = out.rules.indexOf('IP-CIDR6,::/0,REJECT,no-resolve');
  const matchIdx = out.rules.indexOf('MATCH,DIRECT');
  assert.ok(v6RejectIdx > 0 && v6RejectIdx < matchIdx);
  assert.ok(out.rules.includes('DOMAIN-SUFFIX,cloudflare-dns.com,AI-ISP-EXIT'));
  assert.ok(out.rules.includes('DOMAIN-SUFFIX,anthropic.com,AI-ISP-EXIT'));
  const fb = out['proxy-groups'].find((g) => g.name === 'AI前置-自动故障转移');
  assert.equal(fb.type, 'fallback');
  assert.deepEqual([...fb.proxies], ['美国-高速01']);
});

test('hardenChromeProfileDir writes Secure DoH, WebRTC policy and language across all profiles', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-chrome-'));
  try {
    fs.mkdirSync(path.join(tmp, 'Default'), { recursive: true });
    fs.mkdirSync(path.join(tmp, 'Profile 2'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'Local State'), JSON.stringify({ existing: true }), 'utf8');
    fs.writeFileSync(path.join(tmp, 'Profile 2', 'Preferences'), JSON.stringify({ custom: 1 }), 'utf8');

    const res = hardenChromeProfileDir(tmp, { acceptLanguages: 'en-US,en', allProfiles: true, backup: true });
    assert.deepEqual(res.profiles.sort(), ['Default', 'Profile 2']);

    const ls = JSON.parse(fs.readFileSync(path.join(tmp, 'Local State'), 'utf8'));
    assert.equal(ls.existing, true);
    assert.deepEqual(ls.dns_over_https, { mode: 'secure', templates: DOH_TEMPLATE });

    const p2 = JSON.parse(fs.readFileSync(path.join(tmp, 'Profile 2', 'Preferences'), 'utf8'));
    assert.equal(p2.custom, 1);
    assert.equal(p2.webrtc.ip_handling_policy, 'disable_non_proxied_udp');
    assert.equal(p2.dns_prefetching.enabled, false);
    assert.equal(p2.net.network_prediction_options, 2);
    assert.equal(p2.intl.accept_languages, 'en-US,en');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('hardenClaudeSettings preserves existing keys, writes privacy env, and is idempotent', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-claude-'));
  try {
    const file = path.join(tmp, 'settings.json');
    fs.writeFileSync(file, JSON.stringify({ model: 'opus', env: { CUSTOM_KEY: 'keep' } }), 'utf8');

    const dry = hardenClaudeSettings(tmp, true);
    assert.equal(dry.status, 'would-update');

    const r1 = hardenClaudeSettings(tmp, false);
    assert.equal(r1.status, 'updated');
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(saved.model, 'opus');
    assert.equal(saved.env.CUSTOM_KEY, 'keep');
    for (const [k, v] of Object.entries(CLAUDE_PRIVACY_ENV)) {
      assert.equal(saved.env[k], v);
    }

    const r2 = hardenClaudeSettings(tmp, false);
    assert.equal(r2.status, 'already-hardened');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('runGate enforces Fail-Closed on restricted region, IP collision, and IPv6 leak', async () => {
  const observedAt = new Date().toISOString();
  const okProbe = async (url) => ({
    ok: true, label: url, ip: url.endsWith('7898') ? '198.51.100.10' : '203.0.113.20',
    country: 'US', timezone: Intl.DateTimeFormat().resolvedOptions().timeZone, colo: 'IAD', latencyMs: 50, observedAt,
  });

  const pass = await runGate('http://127.0.0.1:7898', {
    peers: ['http://127.0.0.1:7901'],
    probeFn: okProbe,
    ipv6Fn: () => [],
  });
  assert.equal(pass.ok, true);
  assert.equal(pass.exitCode, 0);

  const collision = await runGate('http://127.0.0.1:7898', {
    peers: ['http://127.0.0.1:7901'],
    probeFn: async (url) => ({ ok: true, label: url, ip: '198.51.100.10', country: 'US', timezone: 'America/New_York', latencyMs: 40, observedAt }),
    ipv6Fn: () => [],
  });
  assert.equal(collision.ok, false);
  assert.equal(collision.exitCode, 2);

  const restricted = await runGate('http://127.0.0.1:7898', {
    probeFn: async (url) => ({ ok: true, label: url, ip: '198.51.100.99', country: 'HK', regionWarn: '受限地区 HK', latencyMs: 40, observedAt }),
    ipv6Fn: () => [],
  });
  assert.equal(restricted.ok, false);
  assert.equal(restricted.exitCode, 1);

  const v6Leak = await runGate('http://127.0.0.1:7898', {
    probeFn: okProbe,
    ipv6Fn: () => [{ iface: 'eth0', prefix: '2001:db8:123...' }],
  });
  assert.equal(v6Leak.ok, false);
  assert.equal(v6Leak.exitCode, 1);

  const stale = await runGate('http://127.0.0.1:7898', {
    probeFn: async () => ({ ok: true, label: 'stale', ip: '198.51.100.10', observedAt: new Date(Date.now() - 120_000).toISOString() }),
    ipv6Fn: () => [],
  });
  assert.equal(stale.ok, false);
  assert.match(stale.reasons.join(' '), /过期/);

  const missing = await runGate('', { probeFn: okProbe, ipv6Fn: () => [] });
  assert.equal(missing.ok, false);
});

test('testTcp rejects closed local port quickly (Fail-Closed)', async () => {
  const srv = net.createServer();
  await new Promise((r) => srv.listen(0, '127.0.0.1', r));
  const { port } = srv.address();
  await new Promise((r) => srv.close(r));

  const res = await testTcp(`http://127.0.0.1:${port}`, 400);
  assert.equal(res.ok, false);
});

test('manifest roundtrip, languageForCountry, computeRiskVerdict, and skill script parity', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-mf-'));
  try {
    const mfPath = path.join(tmp, 'accounts.json');
    saveManifest({ slots: { default: { proxy: 'http://127.0.0.1:7898' } } }, mfPath);
    const loaded = loadManifest(mfPath);
    assert.equal(loaded.slots.default.proxy, 'http://127.0.0.1:7898');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  assert.equal(languageForCountry('US'), 'en-US,en');
  assert.equal(languageForCountry('jp'), 'ja-JP,ja,en');
  assert.equal(computeRiskVerdict([]).verdict, 'PASS');
  assert.equal(computeRiskVerdict([{ level: 'WARN' }]).verdict, 'WARN');
  assert.equal(computeRiskVerdict([{ level: 'BLOCK' }]).verdict, 'BLOCK');

  // Ensure root CLI and skill-bundled CLI are byte-identical
  assert.equal(fs.readFileSync(CLI_PATH, 'utf8'), fs.readFileSync(SKILL_CLI_PATH, 'utf8'));

  // CLI --help smoke test
  const run = spawnSync(process.execPath, [CLI_PATH, '--help'], { encoding: 'utf8' });
  assert.equal(run.status, 0);
  assert.match(run.stdout, /claude-defender/);
  assert.match(run.stdout, /wizard/);
  assert.match(run.stdout, /shell-init/);
  assert.match(run.stdout, /install-hook/);
  assert.match(run.stdout, /tunnel/);
  assert.match(run.stdout, /cleanup/);
  assert.match(run.stdout, /killswitch-plan/);
});

test('credentialed CLI proxy input is rejected without echoing the secret', () => {
  const secretUrl = 'socks5h://cli-user:cli-secret@example.invalid:1080';
  for (const cmd of ['gate', 'probe']) {
    const args = [CLI_PATH, cmd, '--proxy', secretUrl];
    const run = spawnSync(process.execPath, args, { encoding: 'utf8' });
    assert.notEqual(run.status, 0, cmd);
    assert.doesNotMatch(`${run.stdout}\n${run.stderr}`, /cli-secret/);
  }
});

test('proxy-file credentials remain usable without appearing in CLI output', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-proxy-file-'));
  const file = path.join(tmp, 'proxy.txt');
  try {
    fs.writeFileSync(file, 'socks5h://file-user:file-secret@127.0.0.1:9\n', 'utf8');
    if (process.platform !== 'win32') fs.chmodSync(file, 0o600);
    const run = spawnSync(process.execPath, [CLI_PATH, 'run', '--slot', 'default', '--proxy-file', file, '--tool', 'claude', '--strict', '--', '--help'], { encoding: 'utf8' });
    assert.notEqual(run.status, 0);
    assert.doesNotMatch(`${run.stdout}\n${run.stderr}`, /file-secret/);
    assert.doesNotMatch(`${run.stdout}\n${run.stderr}`, /file-user/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('corrupted account manifest is backed up and never replaced by an empty manifest', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-manifest-corrupt-'));
  const file = path.join(tmp, 'accounts.json');
  try {
    fs.writeFileSync(file, '{broken manifest', 'utf8');
    assert.throws(() => loadManifest(file), /拒绝覆盖原文件/);
    assert.equal(fs.readFileSync(file, 'utf8'), '{broken manifest');
    assert.ok(fs.readdirSync(tmp).some((name) => name.startsWith('accounts.json.corrupt-')));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('vps bootstrap keeps proxy credentials out of argv and avoids curl pipe-to-shell', () => {
  const sh = fs.readFileSync(path.join(__dirname, '../install/vps-bootstrap.sh'), 'utf8');
  assert.doesNotMatch(sh, /curl[^\n]*\s-x\s+\"?\$PROXY_URL/);
  assert.match(sh, /curl -q -4 -fsS --max-time 10 --noproxy "" -K -/);
  assert.match(sh, /PROXY_URL\"\s*==\s*\*'@'\*/);
  assert.doesNotMatch(sh, /curl[^\n]*\|\s*(?:ba)?sh\b/);
});

test('cleanupSlot protects default, previews in dry-run, and reversibly archives on apply', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-clean-'));
  try {
    const slotDir = path.join(tmp, '.claude-2');
    const profDir = path.join(tmp, '.claude-defender', 'profiles', 'claude-2');
    const mfPath = path.join(tmp, '.claude-defender', 'accounts.json');
    fs.mkdirSync(slotDir, { recursive: true });
    fs.mkdirSync(profDir, { recursive: true });
    fs.writeFileSync(path.join(slotDir, 'settings.json'), '{}', 'utf8');
    saveManifest({ slots: { default: { proxy: 'http://127.0.0.1:7898' }, 2: { proxy: 'http://127.0.0.1:7901' } } }, mfPath);

    // Protects default slot unless --allow-default is passed
    assert.throws(() => cleanupSlot('default', { homeDir: tmp, manifestPath: mfPath, apply: false }));

    // Dry-run does not mutate disk
    const dry = cleanupSlot('2', { homeDir: tmp, manifestPath: mfPath, apply: false });
    assert.equal(dry.mode, 'dry-run');
    assert.equal(dry.targets.length, 2);
    assert.equal(dry.hasManifest, true);
    assert.equal(fs.existsSync(slotDir), true);

    // Apply moves directories into archive and removes only slot 2 from manifest
    const applied = cleanupSlot('2', { homeDir: tmp, manifestPath: mfPath, apply: true });
    assert.equal(applied.mode, 'applied');
    assert.equal(fs.existsSync(slotDir), false);
    assert.equal(fs.existsSync(profDir), false);
    assert.ok(applied.archiveDir && fs.existsSync(applied.archiveDir));
    const mfAfter = loadManifest(mfPath);
    assert.equal(mfAfter.slots['2'], undefined);
    assert.equal(mfAfter.slots.default.proxy, 'http://127.0.0.1:7898');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('buildKillswitchPlan returns read-only IPv6 & firewall commands with rollback for win/mac/linux', () => {
  for (const osName of ['win', 'mac', 'linux']) {
    const plan = buildKillswitchPlan({ platform: osName, proxyPort: 7901 });
    assert.ok(plan.disableIpv6.length > 0);
    assert.ok(plan.rollbackIpv6.length > 0);
    assert.ok(plan.killswitch.length > 0);
    assert.ok(plan.rollbackKillswitch.length > 0);
    assert.match(plan.verify[0], /7901/);
  }
});

test('buildShellSnippet & installShellBlock are idempotent across pwsh and bash/zsh', () => {
  const pwsh = buildShellSnippet({ shell: 'pwsh', scriptPath: 'C:\\tools\\claude-defender.mjs', slots: ['default', '2', 'work'] });
  assert.match(pwsh, /function claude1 /);
  assert.match(pwsh, /function claude2 /);
  assert.match(pwsh, /function claude-work /);
  assert.match(pwsh, /function claude-web /);

  const zsh = buildShellSnippet({ shell: 'zsh', scriptPath: '/opt/claude-defender.mjs', slots: ['default', '2'] });
  assert.match(zsh, /alias claude1=/);
  assert.match(zsh, /alias claude2=/);
  assert.match(zsh, /claude-web\(\)/);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-sh-'));
  try {
    const profile = path.join(tmp, '.zshrc');
    fs.writeFileSync(profile, '# existing user config\nexport FOO=bar\n', 'utf8');
    installShellBlock(profile, zsh);
    installShellBlock(profile, zsh); // second call must replace cleanly, not duplicate
    const content = fs.readFileSync(profile, 'utf8');
    assert.equal(content.match(/# >>> claude-defender >>>/g).length, 1);
    assert.match(content, /export FOO=bar/);
    const backups = fs.readdirSync(tmp).filter((n) => n.startsWith('.zshrc.bak-'));
    assert.ok(backups.length >= 1);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('all one-click installer scripts exist and shell scripts use Unix LF line endings', () => {
  const installDir = path.resolve(__dirname, '../install');
  const expected = [
    'local-setup.ps1',
    'local-setup.sh',
    'vm-bootstrap.sh',
    'vm-reset-identity.sh',
    'vps-bootstrap.sh',
    'docker/Dockerfile',
    'docker/entrypoint.sh',
    'docker/docker-compose.yml',
    'docker/docker-launch.sh',
    'docker/docker-launch.ps1',
  ];
  for (const name of expected) {
    const full = path.join(installDir, name);
    assert.ok(fs.existsSync(full), `missing installer: ${name}`);
    if (name.endsWith('.sh')) {
      const raw = fs.readFileSync(full, 'utf8');
      assert.ok(!raw.includes('\r\n'), `${name} must use LF line endings for Linux/macOS`);
    }
  }
});

test('findProjectSlot walks ancestor directories for .claude-slot', () => {
  const root = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-slot-'));
  try {
    const nested = path.join(root, 'packages', 'api', 'src');
    fs.mkdirSync(nested, { recursive: true });
    fs.writeFileSync(path.join(root, '.claude-slot'), '# work account\nwork-2\n', 'utf8');
    const hit = findProjectSlot(nested);
    assert.equal(hit.slot, 'work-2');
    assert.equal(hit.file, path.join(root, '.claude-slot'));
  } finally {
    fs.rmSync(root, { recursive: true, force: true });
  }
});

test('renderAuditHtml renders dark dashboard and escapes HTML safely', () => {
  const html = renderAuditHtml({
    verdict: 'WARN',
    score: 85,
    system: { platform: 'win32', timezone: 'America/New_York', locale: 'en-US', publicIpv6: [] },
    accounts: [{ slot: 'default', loggedIn: true, userIdHash: 'abcd1234', telemetryDisabled: true, customBaseUrl: false }],
    browsers: [{ name: 'Chrome', dohSecure: true, profilesChecked: 2, unhardenedWebrtc: [] }],
    proxies: [{ slot: 'default', ok: true, label: '127.0.0.1:7898', country: 'US', ip: '198.51.100.10', timezone: 'America/New_York', colo: 'IAD', latencyMs: 120 }],
    findings: [{ level: 'WARN', area: 'test', message: '<script>alert(1)</script>' }],
    nextActions: ['Run harden'],
  });
  assert.match(html, /Claude Defender 安全体检报告/);
  assert.doesNotMatch(html, /198\.51\.100\.10/);
  assert.match(html, /85/);
  assert.ok(!html.includes('<script>alert(1)</script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
});

test('installClaudeSessionHook preserves existing hooks and is idempotent', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-hook-'));
  try {
    const file = path.join(tmp, 'settings.json');
    fs.writeFileSync(file, JSON.stringify({ hooks: { PreToolUse: [{ hooks: [{ type: 'command', command: 'echo ok' }] }] } }), 'utf8');
    const dry = installClaudeSessionHook(tmp, { slot: '2', scriptPath: '/opt/cd.mjs', dryRun: true });
    assert.equal(dry.status, 'would-install');
    const r1 = installClaudeSessionHook(tmp, { slot: '2', scriptPath: '/opt/cd.mjs', dryRun: false });
    assert.equal(r1.status, 'installed');
    const saved = JSON.parse(fs.readFileSync(file, 'utf8'));
    assert.equal(saved.hooks.PreToolUse.length, 1);
    assert.equal(saved.hooks.SessionStart.length, 1);
    assert.match(saved.hooks.SessionStart[0].hooks[0].command, /session-guard --slot 2/);
    const r2 = installClaudeSessionHook(tmp, { slot: '2', scriptPath: '/opt/cd.mjs', dryRun: false });
    assert.equal(r2.status, 'already-installed');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('buildSshTunnelArgs produces safe dynamic SOCKS5 tunnel flags', () => {
  const args = buildSshTunnelArgs({ host: 'ubuntu@203.0.113.10', port: 7901, sshPort: 2222, key: '~/.ssh/id_ed25519' });
  assert.ok(args.includes('-N'));
  assert.ok(args.includes('127.0.0.1:7901'));
  assert.ok(args.includes('2222'));
  assert.ok(args.includes('ExitOnForwardFailure=yes'));
  assert.equal(args.at(-1), 'ubuntu@203.0.113.10');
});

test('generateClashScript supports dual-branch SSH whitelist failover, high-speed split, and override-destination false', () => {
  const { script, mappings } = generateClashScript('socks5://u1:p1@198.51.100.10:17301', {
    startPort: 7898,
    whitelist: {
      hop1: { server: '198.51.100.11', port: 443, username: 'sshuser', privateKey: 'keys/node1.key', hostKey: 'ssh-ed25519 AAA1' },
      hop2: { server: '198.51.100.22', port: 443, username: 'sshuser', privateKey: 'keys/node2.key', hostKey: 'ssh-ed25519 AAA2' },
      localPort: 7904,
      rawPort: 17904,
    },
  });
  assert.equal(mappings.length, 2);
  assert.equal(mappings[1].slot, 'whitelist');
  assert.equal(mappings[1].rawPort, 17904);

  const sandbox = {};
  vm.runInNewContext(`${script}\nthis.main = main;`, sandbox);
  const out = sandbox.main({
    proxies: [{ name: '美国-高速01', type: 'ss', server: 'example.com', port: 443 }],
    'proxy-groups': [],
    rules: ['MATCH,DIRECT'],
  });
  assert.equal(out.sniffer['override-destination'], false);
  assert.ok(out.proxies.some((p) => p.name === 'US-Whitelist-Direct' && p['dialer-proxy'] === 'US-Whitelist-Hop1-Direct'));
  assert.ok(out.proxies.some((p) => p.name === 'US-Whitelist-Relay' && p['dialer-proxy'] === 'US-Whitelist-Hop1-Relay'));
  assert.ok(out['proxy-groups'].some((g) => g.name === 'US白名单-自动优选' && g.type === 'fallback'));
  assert.ok(out['proxy-groups'].some((g) => g.name === '高速冲浪-自动测速' && g.type === 'url-test'));
  assert.ok(out['proxy-groups'].some((g) => g.name === 'GITHUB-EXIT'));
  assert.ok(out.listeners.some((l) => l.port === 17904 && l.proxy === 'US-WHITELIST-EXIT'));
  assert.ok(out.rules.includes('DOMAIN-SUFFIX,youtube.com,高速冲浪'));
  assert.ok(out.rules.includes('DOMAIN-SUFFIX,github.com,GITHUB-EXIT'));
});

test('discoverClaudeSlots skips plugin/archive folders (defender, history-archive, mem)', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-slots-'));
  try {
    for (const d of ['.claude', '.claude-2', '.claude-defender', '.claude-history-archive', '.claude-mem']) {
      fs.mkdirSync(path.join(tmp, d), { recursive: true });
    }
    const slots = discoverClaudeSlots(tmp).map((x) => x.slot).sort();
    assert.deepEqual(slots, ['2', 'default']);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('sync-tier-whitelist assigns highest Max tier exclusively and prevents flapping', () => {
  assert.ok(scoreTier('max', 'default_claude_max_20x').score > scoreTier('max', 'default_claude_max_5x').score);
  assert.ok(scoreTier('max', 'default_claude_max_5x').score > scoreTier('pro', 'default_claude_ai').score);

  const plan = computeTierAllocation({
    slots: ['default', '2', '3', '4'],
    tierInfo: {
      default: scoreTier('pro', 'default_claude_ai'),
      '2': scoreTier('pro', 'default_claude_ai'),
      '3': scoreTier('max', 'default_claude_max_20x'),
      '4': scoreTier('pro', 'default_claude_ai'),
    },
    currentPorts: { default: 7898, '2': 7901, '3': 7902, '4': 7903 },
    whitelistPort: 7904,
    ispPool: [7898, 7901, 7902, 7903],
  });
  assert.equal(plan.winner, '3');
  assert.deepEqual(plan.desired, { default: 7898, '2': 7901, '3': 7904, '4': 7903 });
  assert.deepEqual(plan.sparePorts, [7902]);

  // Anti-flapping when credentials are temporarily unreadable
  const kept = computeTierAllocation({
    slots: ['default', '3'],
    tierInfo: { default: scoreTier('pro', ''), '3': scoreTier(null, null) },
    currentPorts: { default: 7898, '3': 7904 },
    whitelistPort: 7904,
    ispPool: [7898, 7901],
  });
  assert.equal(kept.winner, '3');
  assert.equal(kept.desired['3'], 7904);
});

test('socks5-http-bridge validates targets strictly (blocks IPv6, private/non-canonical IPv4, mail ports)', () => {
  assert.deepEqual(validateUpstreamTarget('api.anthropic.com:443'), { host: 'api.anthropic.com', port: 443 });
  assert.deepEqual(validateUpstreamTarget('1.1.1.1:443'), { host: '1.1.1.1', port: 443 });

  assert.throws(() => validateUpstreamTarget('[2606:4700::1]:443'), /IPv6/);
  assert.throws(() => validateUpstreamTarget('127.0.0.1:443'), /Private|reserved/);
  assert.throws(() => validateUpstreamTarget('169.254.169.254:80'), /Private|reserved/);
  assert.throws(() => validateUpstreamTarget('10.0.0.1:443'), /Private|reserved/);
  assert.throws(() => validateUpstreamTarget('127.1:443'), /Disallowed/);
  assert.throws(() => validateUpstreamTarget('2130706433:443'), /Disallowed/);
  assert.throws(() => validateUpstreamTarget('0x7f.1:443'), /Disallowed/);
  assert.throws(() => validateUpstreamTarget('foo.local:443'), /Disallowed/);
  assert.throws(() => validateUpstreamTarget('smtp.example.com:25'), /Mail port/);
  assert.throws(() => validateUpstreamTarget('smtp.example.com:587'), /Mail port/);
  assert.equal(parseUpstreamUrl('socks5h://u%401:p%3A1@198.51.100.10:17301').username, 'u@1');
});

test('socks5-http-bridge tunnels over authenticated SOCKS5H (ATYP=0x03) and HTTP CONNECT, and fails closed', async () => {
  const httpMod = await import('node:http');

  // 1. Mock echo target server
  const echo = net.createServer((s) => s.on('data', (d) => s.write(Buffer.concat([Buffer.from('ECHO:'), d]))));
  await new Promise((r) => echo.listen(0, '127.0.0.1', r));
  const echoPort = echo.address().port;

  // 2. Mock SOCKS5 server requiring RFC 1929 user/pass ("alice"/"s3cr3t") and asserting ATYP=0x03 domain name
  let observedSocksDomain = '';
  let observedSocksAuth = '';
  const mockSocks = net.createServer((c) => {
    let stage = 'greeting';
    let buf = Buffer.alloc(0);
    c.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'greeting' && buf.length >= 2) {
        const n = buf[1];
        if (buf.length < 2 + n) return;
        buf = buf.subarray(2 + n);
        stage = 'auth';
        c.write(Buffer.from([0x05, 0x02])); // select user/pass
      }
      if (stage === 'auth' && buf.length >= 2) {
        const ulen = buf[1];
        if (buf.length < 3 + ulen) return;
        const plen = buf[2 + ulen];
        if (buf.length < 3 + ulen + plen) return;
        const user = buf.subarray(2, 2 + ulen).toString('utf8');
        const pass = buf.subarray(3 + ulen, 3 + ulen + plen).toString('utf8');
        buf = buf.subarray(3 + ulen + plen);
        observedSocksAuth = `${user}:${pass}`;
        if (user === 'alice' && pass === 's3cr3t') {
          stage = 'connect';
          c.write(Buffer.from([0x01, 0x00]));
        } else {
          c.end(Buffer.from([0x01, 0x01]));
          return;
        }
      }
      if (stage === 'connect' && buf.length >= 5) {
        const atyp = buf[3];
        if (atyp !== 0x03) {
          c.end(Buffer.from([0x05, 0x08, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
          return;
        }
        const dlen = buf[4];
        if (buf.length < 7 + dlen) return;
        observedSocksDomain = buf.subarray(5, 5 + dlen).toString('utf8');
        buf = buf.subarray(7 + dlen);
        stage = 'piped';
        const up = net.createConnection({ host: '127.0.0.1', port: echoPort }, () => {
          c.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, 0, 0]));
          if (buf.length) up.write(buf);
          c.pipe(up).pipe(c);
        });
        c.once('close', () => up.destroy());
        up.once('close', () => c.destroy());
      }
    });
  });
  await new Promise((r) => mockSocks.listen(0, '127.0.0.1', r));
  const socksPort = mockSocks.address().port;

  // 3. Mock HTTP CONNECT proxy requiring Proxy-Authorization
  let observedHttpAuth = '';
  const mockHttp = httpMod.createServer((_req, res) => { res.writeHead(405); res.end(); });
  mockHttp.on('connect', (req, client, head) => {
    observedHttpAuth = String(req.headers['proxy-authorization'] || '');
    if (observedHttpAuth !== `Basic ${Buffer.from('bob:pass123').toString('base64')}`) {
      client.end('HTTP/1.1 407 Proxy Authentication Required\r\n\r\n');
      return;
    }
    const up = net.createConnection({ host: '127.0.0.1', port: echoPort }, () => {
      client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
      if (head.length) up.write(head);
      client.pipe(up).pipe(client);
    });
    client.once('close', () => up.destroy());
    up.once('close', () => client.destroy());
  });
  await new Promise((r) => mockHttp.listen(0, '127.0.0.1', r));
  const httpUpPort = mockHttp.address().port;

  const socksBridge = createSocks5HttpBridge(`socks5h://alice:s3cr3t@127.0.0.1:${socksPort}`);
  const httpBridge = createSocks5HttpBridge(`http://bob:pass123@127.0.0.1:${httpUpPort}`);
  const badBridge = createSocks5HttpBridge(`socks5h://alice:wrong@127.0.0.1:${socksPort}`);
  const b1 = await socksBridge.listen(0, '127.0.0.1');
  const b2 = await httpBridge.listen(0, '127.0.0.1');
  const b3 = await badBridge.listen(0, '127.0.0.1');

  const doConnect = (bridgePort, authority, payload = 'hi', authToken = '') => new Promise((resolve, reject) => {
    const headers = authToken
      ? { 'Proxy-Authorization': `Basic ${Buffer.from(`bridge:${authToken}`, 'utf8').toString('base64')}` }
      : {};
    const req = httpMod.request({ host: '127.0.0.1', port: bridgePort, method: 'CONNECT', path: authority, headers });
    req.once('error', reject);
    req.once('connect', (res, sock) => {
      if (res.statusCode !== 200) {
        sock.destroy();
        return resolve({ statusCode: res.statusCode, body: '' });
      }
      sock.once('data', (chunk) => {
        sock.destroy();
        resolve({ statusCode: res.statusCode, body: chunk.toString('utf8') });
      });
      sock.write(payload);
    });
    req.end();
  });

  try {
    const unauthenticated = await doConnect(b1.port, `api.anthropic.com:${echoPort}`, 'nope');
    assert.equal(unauthenticated.statusCode, 407);

    // SOCKS5H happy path (domain passed via ATYP=0x03, zero local DNS)
    const r1 = await doConnect(b1.port, `api.anthropic.com:${echoPort}`, 'ping-socks', b1.authToken);
    assert.equal(r1.statusCode, 200);
    assert.equal(r1.body, 'ECHO:ping-socks');
    assert.equal(observedSocksAuth, 'alice:s3cr3t');
    assert.equal(observedSocksDomain, 'api.anthropic.com');

    // HTTP CONNECT happy path
    const r2 = await doConnect(b2.port, `api.anthropic.com:${echoPort}`, 'ping-http', b2.authToken);
    assert.equal(r2.statusCode, 200);
    assert.equal(r2.body, 'ECHO:ping-http');
    assert.ok(observedHttpAuth.startsWith('Basic '));

    // Fail-Closed on bad credentials -> 502 (never direct)
    const r3 = await doConnect(b3.port, `api.anthropic.com:${echoPort}`, 'nope', b3.authToken);
    assert.equal(r3.statusCode, 502);

    // Blocked IPv6 literal -> 403
    const r4 = await doConnect(b1.port, '[2606:4700::1]:443', 'nope', b1.authToken);
    assert.equal(r4.statusCode, 403);

    // Non-CONNECT plain HTTP -> 405
    const plainStatus = await new Promise((resolve, reject) => {
      const req = httpMod.request({ host: '127.0.0.1', port: b1.port, method: 'GET', path: 'http://example.com/' }, (res) => {
        res.resume();
        resolve(res.statusCode);
      });
      req.once('error', reject);
      req.end();
    });
    assert.equal(plainStatus, 405);
  } finally {
    await socksBridge.close();
    await httpBridge.close();
    await badBridge.close();
    await new Promise((r) => mockSocks.close(r));
    await new Promise((r) => mockHttp.close(r));
    await new Promise((r) => echo.close(r));
  }
});

test('vps-exit-audit detects duplicate normalized proxies, B5/B7 settings traps, Docker mount leaks, and nftables conflicts', () => {
  // B9 normalization: localhost vs 127.0.0.1, trailing slash, socks5 vs socks5h
  assert.equal(normalizeProxyKey('http://localhost:7898/'), 'http://127.0.0.1:7898');
  assert.equal(normalizeProxyKey('socks5://u:p@198.51.100.10:17301/'), 'socks5h://198.51.100.10:17301');

  const dups = detectDuplicateSlotProxies({
    'claude/default': 'http://127.0.0.1:7898',
    'claude/2': 'http://localhost:7898/',
    'codex/default': 'http://u:p@198.51.100.11:26872',
  });
  assert.equal(dups.length, 1);
  assert.deepEqual(dups[0].slots, ['claude/default', 'claude/2']);

  // B5 proxy override & B7 broken JSON / BOM detection
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-vps-audit-'));
  try {
    const slotBad = path.join(tmp, '.claude-bad');
    fs.mkdirSync(slotBad, { recursive: true });
    fs.writeFileSync(path.join(slotBad, 'settings.json'), '\uFEFF{ broken json', 'utf8');
    const repBad = auditClaudeSlotSettings(slotBad);
    assert.equal(repBad.validJson, false);
    assert.equal(repBad.hasBom, true);
    assert.ok(repBad.issues.some((i) => i.code === 'SETTINGS_INVALID_JSON'));

    const slotOverride = path.join(tmp, '.claude-b5');
    fs.mkdirSync(slotOverride, { recursive: true });
    fs.writeFileSync(
      path.join(slotOverride, 'settings.json'),
      JSON.stringify({
        env: {
          HTTPS_PROXY: 'http://user:pass@198.51.100.99:8080',
          DISABLE_TELEMETRY: '1',
          DISABLE_ERROR_REPORTING: '1',
          DISABLE_BUG_COMMAND: '1',
        },
      }),
      'utf8',
    );
    const repB5 = auditClaudeSlotSettings(slotOverride);
    assert.equal(repB5.validJson, true);
    assert.equal(repB5.proxyOverrides.length, 1);
    assert.equal(repB5.proxyOverrides[0].masked, 'http://198.51.100.99:8080');
    assert.ok(repB5.issues.some((i) => i.code === 'SETTINGS_PROXY_OVERRIDE'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }

  // Docker container mount leak check
  const leaks = auditDockerInspectMounts([
    { Name: '/ffmpeg-worker', Mounts: [{ Source: '/srv/videos', Destination: '/work' }] },
    { Name: '/leaky-bot', Mounts: [{ Source: '/home/worker/.claude-2', Destination: '/root/.claude' }] },
    { Name: '/leaky-codex', Mounts: [{ Source: '/root/.codex', Destination: '/data/.codex' }] },
  ]);
  assert.equal(leaks.length, 2);
  assert.deepEqual(leaks.map((l) => l.container).sort(), ['leaky-bot', 'leaky-codex']);

  // nftables flush ruleset + Docker coexistence check
  const nftBad = auditNftablesDockerCoexistence('flush ruleset\ntable inet filter {}\n', { dockerInstalled: true });
  assert.equal(nftBad.hasFlushRuleset, true);
  assert.ok(nftBad.issues.some((i) => i.code === 'NFTABLES_FLUSH_RULESET_WITH_DOCKER'));

  const nftGood = auditNftablesDockerCoexistence('table inet claude_defender_aux {}\nflush table inet claude_defender_aux\n', { dockerInstalled: true });
  assert.equal(nftGood.hasFlushRuleset, false);
  assert.equal(nftGood.issues.length, 0);
});

test('vps-exit-audit without proxy evidence never reports PASS and emits NO_PROXY_EVIDENCE', () => {
  const home = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-vps-audit-empty-'));
  try {
    const run = spawnSync(process.execPath, [AUDIT_PATH, '--json', '--home', home], { encoding: 'utf8' });
    assert.ok([0, 2].includes(run.status), `unexpected exit ${run.status}: ${run.stderr}`);
    const report = JSON.parse(run.stdout);
    assert.notEqual(report.verdict, 'PASS');
    assert.ok(report.findings.some((finding) => finding.code === 'NO_PROXY_EVIDENCE'));
    if (report.blockers === 0) {
      assert.equal(run.status, 0);
      assert.equal(report.verdict, 'WARN');
    } else {
      assert.equal(run.status, 2);
      assert.equal(report.verdict, 'BLOCK');
    }
  } finally {
    fs.rmSync(home, { recursive: true, force: true });
  }
});

test('workspace-sandbox-guard enforces folder confinement, read-only skills, cross-slot/secret blocking, and Bash escapes', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-sandbox-'));
  try {
    const fakeHome = path.join(tmp, 'home');
    const workA = path.join(tmp, 'proj-a');
    const workB = path.join(tmp, 'proj-b');
    const ownClaude = path.join(fakeHome, '.claude');
    const ownSkill = path.join(ownClaude, 'skills', 'demo');
    const sharedSkill = path.join(fakeHome, '.agents', 'skills', 'claude-defender');
    const otherClaude = path.join(fakeHome, '.claude-2');
    const sshDir = path.join(fakeHome, '.ssh');

    for (const d of [workA, workB, ownSkill, sharedSkill, otherClaude, sshDir]) {
      fs.mkdirSync(d, { recursive: true });
    }
    fs.writeFileSync(path.join(workA, 'index.js'), 'console.log(1);\n', 'utf8');
    fs.mkdirSync(path.join(workA, 'nested'), { recursive: true });
    fs.writeFileSync(path.join(workB, 'secret.txt'), 'nope\n', 'utf8');
    fs.writeFileSync(path.join(ownSkill, 'SKILL.md'), '# skill\n', 'utf8');
    fs.writeFileSync(path.join(sharedSkill, 'SKILL.md'), '# shared\n', 'utf8');
    fs.writeFileSync(path.join(ownClaude, '.credentials.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(otherClaude, 'settings.json'), '{}', 'utf8');
    fs.writeFileSync(path.join(sshDir, 'id_ed25519'), 'key', 'utf8');

    const policyCwd = { version: 1, mode: 'cwd', allowSkillDirs: true, extraReadOnlyRoots: [], trustedMcpTools: ['mcp__playwright__*'], slots: {} };
    const ctx = { env: { CLAUDE_CONFIG_DIR: ownClaude }, homeDir: fakeHome };
    const pinnedCtx = { env: { CLAUDE_CONFIG_DIR: ownClaude, CLAUDE_PROJECT_DIR: workA }, homeDir: fakeHome };

    // 1. Inside workspace & CLAUDE_PROJECT_DIR anchor
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(workA, 'index.js') } }, policyCwd, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: path.join(workA, 'nested'), tool_input: { file_path: '../index.js' } }, policyCwd, pinnedCtx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workB, tool_input: { file_path: path.join(workB, 'secret.txt') } }, policyCwd, pinnedCtx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Write', cwd: workA, tool_input: { file_path: path.join(workA, 'new.js') } }, policyCwd, ctx).allow, true);

    // 2. Skill / trusted MCP vs untrusted MCP / ReadMcpResourceTool / WebFetch file:// / unknown future tools
    assert.equal(evaluateToolCall({ tool_name: 'Skill', cwd: workA, tool_input: { skill: 'claude-defender' } }, policyCwd, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Skill', cwd: workA, tool_input: {} }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'mcp__playwright__browser_navigate', cwd: workA, tool_input: {} }, policyCwd, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'mcp__filesystem__read_file', cwd: workA, tool_input: {} }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'ReadMcpResourceTool', cwd: workA, tool_input: { uri: 'file:///outside/secret' } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'ReadMcpResourceTool', cwd: workA, tool_input: { uri: 'https://example.com/resource' } }, { ...policyCwd, trustedMcpTools: ['ReadMcpResourceTool'] }, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url: 'file:///outside/secret' } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url: 'https://example.com' } }, policyCwd, ctx).allow, true);
    for (const url of [
      'http://example.com',
      'https://localhost',
      'https://foo.localhost',
      'https://foo.internal',
      'https://metadata.google.internal',
      'https://127.0.0.1',
      'https://127.1',
      'https://2130706433',
      'https://0x7f000001',
      'https://10.0.0.1',
      'https://100.64.0.1',
      'https://169.254.169.254',
      'https://168.63.129.16',
      'https://[::1]',
      'https://[::ffff:127.0.0.1]',
      'https://[fe80::1]',
      'https://[fc00::1]',
    ]) {
      assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url } }, policyCwd, ctx).allow, false, url);
    }
    const allowlisted = { ...policyCwd, webFetchAllowedHosts: ['api.anthropic.com', '*.claude.ai'], webFetchAllowHttp: true };
    assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url: 'https://api.anthropic.com/v1' } }, allowlisted, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url: 'https://console.claude.ai' } }, allowlisted, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url: 'http://api.anthropic.com' } }, allowlisted, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'WebFetch', cwd: workA, tool_input: { url: 'https://example.com' } }, allowlisted, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'FutureFileTool', cwd: workA, tool_input: { file_path: path.join(workA, 'index.js') } }, policyCwd, ctx).allow, false);

    // 3. Read-only access to own skills & ~/.agents/skills allowed; Write to skills BLOCKED
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(ownSkill, 'SKILL.md') } }, policyCwd, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(sharedSkill, 'SKILL.md') } }, policyCwd, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Write', cwd: workA, tool_input: { file_path: path.join(sharedSkill, 'SKILL.md') } }, policyCwd, ctx).allow, false);

    // 4. Outside project folder, ../ traversal, Glob/Grep escape patterns BLOCKED
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(workB, 'secret.txt') } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: '../proj-b/secret.txt' } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Glob', cwd: workA, tool_input: { path: workB, pattern: '**/*' } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Glob', cwd: workA, tool_input: { path: workA, pattern: '../proj-b/**' } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Grep', cwd: workA, tool_input: { path: workA, pattern: 'secret', glob: '../proj-b/**' } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Glob', cwd: workA, tool_input: { path: workA } }, policyCwd, ctx).allow, false);

    // 5. Cross-slot (.claude-2), own .credentials.json, .ssh, Clash Script.js BLOCKED
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(otherClaude, 'settings.json') } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(ownClaude, '.credentials.json') } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(sshDir, 'id_ed25519') } }, policyCwd, ctx).allow, false);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: path.join(fakeHome, 'AppData', 'Roaming', 'io.github.clash-verge-rev.clash-verge-rev', 'profiles', 'Script.js') } }, policyCwd, ctx).allow, false);

    // 6. Bash & PowerShell escapes (env expansion, git -C/--work-tree/--git-dir, node -e/-p, @file, [IO.File]) BLOCKED
    assert.equal(evaluateToolCall({ tool_name: 'Bash', cwd: workA, tool_input: { command: 'git status && npm test' } }, policyCwd, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Bash', cwd: workA, tool_input: {} }, policyCwd, ctx).allow, false);
    for (const command of [
      'cd ../proj-b && ls',
      'cat ~/.ssh/id_ed25519',
      'cat ~/.claude-2/settings.json',
      `cat "${path.join(workB, 'secret.txt')}"`,
      'cat $HOME/secret.txt',
      'node -e "require(\'fs\').readFileSync(\'../proj-b/secret.txt\')"',
      `git -C${workB} status`,
      `git --work-tree=${workB} status`,
      `git --git-dir=${workB} status`,
      `cat @../${path.basename(workB)}/secret.txt`,
      `node -p "require('fs').readFileSync('../${path.basename(workB)}/secret.txt')"`,
    ]) {
      assert.equal(evaluateToolCall({ tool_name: 'Bash', cwd: workA, tool_input: { command } }, policyCwd, ctx).allow, false, command);
    }
    assert.equal(evaluateToolCall({ tool_name: 'PowerShell', cwd: workA, tool_input: { command: `[IO.File]::ReadAllText('${path.join(workB, 'secret.txt')}')` } }, policyCwd, ctx).allow, false);

    // 7. Static allowlist mode pins slot strictly to approved roots
    const policyPinned = { version: 1, mode: 'allowlist', allowSkillDirs: true, extraReadOnlyRoots: [], slots: { default: { mode: 'allowlist', roots: [workA] } } };
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workA, tool_input: { file_path: 'index.js' } }, policyPinned, ctx).allow, true);
    assert.equal(evaluateToolCall({ tool_name: 'Read', cwd: workB, tool_input: { file_path: 'secret.txt' } }, policyPinned, ctx).allow, false);

    // 8. Idempotent exec-form hook installation (matcher *, onFailure block, timeout 10, PreSkillShellCommand)
    fs.writeFileSync(
      path.join(ownClaude, 'settings.json'),
      JSON.stringify({ hooks: { PreToolUse: [{ matcher: 'mcp__test', hooks: [{ type: 'command', command: 'echo ok' }] }] } }),
      'utf8',
    );
    const nodeBin = path.posix.join('/', 'usr', 'bin', 'node');
    const r1 = installSandboxHookInSlot(ownClaude, { nodeBin, scriptPath: '/usr/local/lib/claude-defender/workspace-sandbox-guard.mjs', apply: true });
    assert.equal(r1.status, 'installed');
    const saved = JSON.parse(fs.readFileSync(path.join(ownClaude, 'settings.json'), 'utf8'));
    assert.equal(saved.hooks.PreToolUse.length, 2);
    assert.equal(saved.hooks.PreToolUse[0].matcher, 'mcp__test');
    const pre = saved.hooks.PreToolUse[1];
    assert.equal(pre.matcher, '*');
    assert.equal(pre.hooks[0].command, nodeBin);
    assert.deepEqual(pre.hooks[0].args, ['/usr/local/lib/claude-defender/workspace-sandbox-guard.mjs', '--hook']);
    assert.equal(pre.hooks[0].onFailure, 'block');
    assert.equal(pre.hooks[0].timeout, 10);
    assert.equal(Array.isArray(saved.hooks.PreSkillShellCommand), true);
    const r2 = installSandboxHookInSlot(ownClaude, { nodeBin, scriptPath: '/usr/local/lib/claude-defender/workspace-sandbox-guard.mjs', apply: true });
    assert.equal(r2.status, 'unchanged');
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.4.1 audit hardening: sanitized proxy errors, BOM/corrupted settings protection, whitelist port reservation, and open-browser exit guard', () => {
  // B11: invalid proxy line error MUST NOT echo credentials
  assert.throws(
    () => parseProxyLine('http://secretUser:SuperSecretPass@198.51.100.10:99999', 2),
    (err) => err.message.includes('第 2 行') && !err.message.includes('SuperSecretPass') && !err.message.includes('secretUser'),
  );
  // https:// proxy sets tls: true
  assert.equal(parseProxyLine('https://u:p@198.51.100.10:443').tls, true);
  // allocatePorts skips whitelist ports when passed
  assert.deepEqual(allocatePorts(5, 7898, [7904, 17904]), [7898, 7901, 7902, 7903, 7905]);

  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-v141-'));
  try {
    // B7: UTF-8 BOM parses cleanly; corrupted JSON refuses to overwrite
    const bomDir = path.join(tmp, 'bom');
    fs.mkdirSync(bomDir, { recursive: true });
    fs.writeFileSync(path.join(bomDir, 'settings.json'), '\uFEFF{"keep":true}', 'utf8');
    const rBom = hardenClaudeSettings(bomDir, false);
    assert.equal(rBom.status, 'updated');
    assert.equal(JSON.parse(fs.readFileSync(path.join(bomDir, 'settings.json'), 'utf8')).keep, true);

    const badDir = path.join(tmp, 'bad');
    fs.mkdirSync(badDir, { recursive: true });
    fs.writeFileSync(path.join(badDir, 'settings.json'), '{broken json', 'utf8');
    const rBad = hardenClaudeSettings(badDir, false);
    assert.equal(rBad.status, 'error');
    assert.equal(fs.readFileSync(path.join(badDir, 'settings.json'), 'utf8'), '{broken json');

    // Browser profile JSON corruption is backed up and never replaced by an empty object.
    const badBrowser = path.join(tmp, 'bad-browser');
    fs.mkdirSync(path.join(badBrowser, 'Default'), { recursive: true });
    fs.writeFileSync(path.join(badBrowser, 'Local State'), '{broken local state', 'utf8');
    assert.throws(() => hardenChromeProfileDir(badBrowser), /拒绝覆盖原文件/);
    assert.equal(fs.readFileSync(path.join(badBrowser, 'Local State'), 'utf8'), '{broken local state');
    assert.ok(fs.readdirSync(badBrowser).some((name) => name.startsWith('Local State.corrupt-')));

    const badPreferences = path.join(tmp, 'bad-preferences');
    fs.mkdirSync(path.join(badPreferences, 'Default'), { recursive: true });
    fs.writeFileSync(path.join(badPreferences, 'Local State'), '{}', 'utf8');
    fs.writeFileSync(path.join(badPreferences, 'Default', 'Preferences'), '{broken preferences', 'utf8');
    assert.throws(() => hardenChromeProfileDir(badPreferences), /拒绝覆盖原文件/);
    assert.equal(fs.readFileSync(path.join(badPreferences, 'Default', 'Preferences'), 'utf8'), '{broken preferences');
    assert.ok(fs.readdirSync(path.join(badPreferences, 'Default')).some((name) => name.startsWith('Preferences.corrupt-')));

    // B4: open isolated browser blocks switching to a different exit without closing first
    const profDir = path.join(tmp, 'profile-2');
    fs.mkdirSync(profDir, { recursive: true });
    const g1 = checkIsolatedBrowserExitGuard(profDir, 'http://127.0.0.1:7901', { isOpen: () => false });
    assert.equal(g1.ok, true);
    fs.writeFileSync(g1.exitFile, JSON.stringify(g1.record), 'utf8');
    // Same exit while open -> allowed
    assert.equal(checkIsolatedBrowserExitGuard(profDir, 'http://127.0.0.1:7901', { isOpen: () => true }).ok, true);
    // Different exit while open -> BLOCKED (no credentials saved in defender-exit.json)
    const g2 = checkIsolatedBrowserExitGuard(profDir, 'http://127.0.0.1:7902', { isOpen: () => true });
    assert.equal(g2.ok, false);
    assert.match(g2.reason, /旧出口/);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('skill mirror scripts stay byte-for-byte identical for all companion tools', () => {
  for (const name of ['claude-defender.mjs', 'whitelist-ipv4-guard.mjs', 'sync-tier-whitelist.mjs', 'socks5-http-bridge.mjs', 'vps-exit-audit.mjs', 'workspace-sandbox-guard.mjs']) {
    const a = fs.readFileSync(path.join(__dirname, name), 'utf8');
    const b = fs.readFileSync(path.resolve(__dirname, '../skills/claude-defender/scripts', name), 'utf8');
    assert.equal(a, b, `Mirror mismatch for ${name}`);
  }
});

test('WebFetch rejects ambiguous public numbers and internal hosts before DNS', () => {
  const allowed = (url, policy = {}) => evaluateToolCall({ tool_name: 'WebFetch', tool_input: { url } }, policy).allow;
  for (const host of ['0x08080808', '134744072', '010.010.010.010', '8.526344', '8.8.8.8.', '240.0.0.1', '255.255.255.255', 'metadata.google.internal..', 'x.local.', 'a..example', 'host.home', 'x.corp', 'x.arpa', 'x.lan', '[::ffff:8.8.8.8]']) {
    assert.equal(allowed('https://' + host + '/'), false, host);
  }
  const scoped = { webFetchAllowedHosts: ['*.example.org'] };
  assert.equal(allowed('https://example.org', scoped), false);
  assert.equal(allowed('https://docs.example.org', scoped), true);
  assert.equal(allowed('https://8.8.8.8/'), true);
});

test('CONNECT rejects cross-instance credentials, bounds waiting and idle time, and stops children on failure', { timeout: 15000 }, async t => {
  const { once, EventEmitter } = await import('node:events');
  const { PassThrough } = await import('node:stream');
  let resolveDial;
  const late = new PassThrough();
  let calls = 0;
  const dial = async () => (++calls === 1 ? new Promise(resolve => { resolveDial = resolve; }) : new PassThrough());
  const options = { connectTimeoutMs: 250, idleTimeoutMs: 170, maxConnections: 1 };
  const bridge = createSocks5HttpBridge('socks5h://127.0.0.1:9', { ...options, dial });
  const other = createSocks5HttpBridge('socks5h://127.0.0.1:9', { ...options, dial });
  t.after(() => bridge.close());
  t.after(() => other.close());
  await assert.rejects(bridge.listen({ host: '0.0.0.0', port: 0 }), /loopback port/);
  const bound = await bridge.listen();
  assert.equal(bound.host, '127.0.0.1');
  assert.notEqual(bridge.authToken, other.authToken);
  const connect = async (token = bridge.authToken) => {
    const client = net.connect(bound.port, '127.0.0.1');
    t.after(() => client.destroy());
    const auth = Buffer.from('bridge:' + token).toString('base64');
    client.write('CONNECT api.example.org:443 HTTP/1.1\r\nHost: api.example.org\r\nProxy-Authorization: Basic ' + auth + '\r\n\r\n');
    const [data] = await once(client, 'data');
    return { client, status: Number(data.toString().split(' ')[1]) };
  };
  assert.equal((await connect(other.authToken)).status, 407);
  assert.equal(calls, 0);
  assert.equal((await connect()).status, 504);
  resolveDial(late);
  await new Promise(resolve => setImmediate(resolve));
  assert.equal(late.destroyed, true);
  const tunnel = await connect();
  assert.equal(tunnel.status, 200);
  const tail = [];
  tunnel.client.on('data', d => tail.push(d));
  const closed = once(tunnel.client, 'close');
  assert.equal((await connect()).status, 503);
  await closed;
  assert.equal(tail.length, 0, 'idle shutdown must not inject HTTP into a tunnel');
  const signals = [];
  const child = Object.assign(new EventEmitter(), { kill: sig => signals.push(sig) });
  bridge.attachChild(child);
  bridge.server.emit('error', Error('simulated listener failure'));
  assert.ok(signals.length);
  assert.equal(bridge.server.listening, false);
});

test('Unexpected listener close terminates only attached children', async t => {
  const { EventEmitter, once } = await import('node:events');
  const bridge = createSocks5HttpBridge('socks5h://127.0.0.1:9');
  t.after(() => bridge.close());
  await bridge.listen();
  const killed = [];
  const child = id => Object.assign(new EventEmitter(), { kill: () => killed.push(id) });
  const done = child(1);
  bridge.attachChild(done);
  done.emit('exit', 0);
  bridge.attachChild(child(2));
  const closed = once(bridge.server, 'close');
  bridge.server.close();
  await closed;
  assert.deepEqual(killed, [2]);
});


test('bootstrap validates private file input, uses remote DNS and sends curl config only to stdin', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'defender-shell-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const boot = fs.readFileSync(path.join(__dirname, '../install/vps-bootstrap.sh'), 'utf8');
  assert.doesNotMatch(boot, /\r/);
  const bash = process.platform === 'win32' ? (process.env.PATH || '').split(';')
    .map(d => path.resolve(d, '../bin/bash.exe')).find(file => fs.existsSync(file)) || 'bash' : 'bash';
  const syntax = spawnSync(bash, ['-n'], { input: boot, cwd: dir, encoding: 'utf8' });
  if (syntax.error?.code === 'ENOENT' && process.platform === 'win32') return t.skip('Git Bash unavailable');
  assert.equal(syntax.status, 0, syntax.stderr);
  // 仅跑参数读取和模拟探测，不执行任何系统装机步骤。
  const validate = boot.slice(boot.indexOf('set +x'), boot.indexOf('SCRIPT_DIR='));
  const probe = boot.slice(boot.indexOf('DETECTED_TZ=""'), boot.indexOf('# 2. 防 OOM'));
  assert.ok(validate.includes('PROXY_FILE') && probe.includes('curl -q'));
  fs.writeFileSync(path.join(dir, 'proxy.txt'), '# fixture\nsocks5://unit:sentinel@127.0.0.1:1080\n', { mode: 0o600 });
  const fake = [
    'stat() { echo 600; }',
    'ok() { echo "$*"; }', 'warn() { echo "$*"; }', 'die() { exit 11; }',
    'curl() {',
    '  [[ "$*" != *sentinel* && "$*" == *"--noproxy"* && "$*" == *"-K -"* ]] || return 1',
    '  read -r cfg',
    '  [[ "$cfg" == *socks5h://*@127.0.0.1:1080* ]] || return 1',
    '  echo \'{"ip":"192.0.2.1"}\'',
    '}',
  ].join('\n');
  const run = (args, script = fake) => spawnSync(bash, ['-s', '--', '--mode', 'isp', ...args],
    { cwd: dir, input: script + '\n' + validate + '\n' + probe, encoding: 'utf8', timeout: 10000 });
  const result = run(['--proxy-file', 'proxy.txt']);
  assert.equal(result.status, 0);
  assert.match(result.stdout, /出口探测完成/);
  assert.doesNotMatch(result.stdout + result.stderr, /unit|sentinel|192\.0\.2\.1/);
  assert.equal(run(['--proxy-file', 'proxy.txt'], fake + '\ncurl() { return 1; }').status, 11);
  assert.notEqual(run(['--proxy-file', 'proxy.txt'], fake.replace('echo 600', 'echo 644')).status, 0);
});

test('bridge --exec passes working Basic credentials only in the child environment', (t) => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'defender-child-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'proxy');
  fs.writeFileSync(file, 'socks5h://fixture:sentinel@127.0.0.1:9', { mode: 0o600 });
  const script = path.join(__dirname, 'socks5-http-bridge.mjs');
  const child = [
    'const p = new URL(process.env.HTTPS_PROXY);',
    'if (p.username !== "bridge" || !/^[a-f0-9]{64}$/.test(p.password) || p.hostname !== "127.0.0.1") process.exit(2);',
    'if (process.env.DEFENDER_UPSTREAM_PROXY || process.argv.join(" ").includes(p.password)) process.exit(3);',
    'if (process.env.NO_PROXY.includes("*") || process.env.ALL_PROXY !== process.env.HTTPS_PROXY) process.exit(4);',
    'process.exit(7);',
  ].join('\n');
  const run = spawnSync(process.execPath, [script, '--upstream-file', file, '--exec', '--', process.execPath, '-e', child],
    { encoding: 'utf8', timeout: 15000, env: { ...process.env, DEFENDER_UPSTREAM_PROXY: 'sentinel', NO_PROXY: '*' } });
  assert.equal(run.status, 7);
  assert.doesNotMatch(run.stdout + run.stderr, /sentinel|[0-9a-f]{64}/);
});

test('gate denies invalid addresses, missing and expired peer evidence, and expiry during peer checks', async () => {
  const url = 'http://127.0.0.1:7898', peer = 'http://127.0.0.1:7899';
  const start = Date.now();
  const good = { ok: true, ip: '203.0.113.11', observedAt: new Date(start).toISOString() };
  for (const bad of [null, { ...good, ip: 'bad ip' }, { ...good, observedAt: '' }, { ...good, observedAt: new Date(start + 60000).toISOString() }]) {
    const r = await runGate(url, { peers: [peer], ipv6Fn: () => [], now: () => start, probeFn: async p => p === peer ? bad : good });
    assert.equal(r.ok, false);
  }
  let now = start;
  const r = await runGate(url, { peers: [peer], ipv6Fn: () => [], now: () => now, probeFn: async p => {
    if (p === url) return good;
    now += 61000;
    return { ...good, ip: '203.0.113.12', observedAt: new Date(now).toISOString() };
  } });
  assert.equal(r.ok, false);
});

test('invalid settings are preserved by the session hook and never echoed by the auditor', t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'defender-json-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const file = path.join(dir, 'settings.json');
  fs.writeFileSync(file, 'sentinel-proxy-detail{');
  assert.throws(() => installClaudeSessionHook(dir), /拒绝覆盖/);
  assert.equal(fs.readFileSync(file, 'utf8'), 'sentinel-proxy-detail{');
  assert.equal(fs.readdirSync(dir).filter(f => f.startsWith('settings.json.corrupt-')).length, 1);
  assert.doesNotMatch(JSON.stringify(auditClaudeSlotSettings(dir)), /sentinel/);
});

test('Guard preserves malformed settings and hook checks hosts without local DNS', async t => {
  const dir = fs.mkdtempSync(path.join(os.tmpdir(), 'guard-egress-'));
  t.after(() => fs.rmSync(dir, { recursive: true, force: true }));
  const settings = path.join(dir, 'settings.json');
  const scriptPath = fileURLToPath(new URL('./workspace-sandbox-guard.mjs', import.meta.url));
  const raw = 'private-sentinel{';
  fs.writeFileSync(settings, raw);
  const res = installSandboxHookInSlot(dir, { scriptPath, apply: true });
  assert.equal(res.status, 'error');
  assert.doesNotMatch(JSON.stringify(res), /private-sentinel/);
  assert.equal(fs.readFileSync(settings, 'utf8'), raw);
  const backup = fs.readdirSync(dir).filter(f => f.startsWith('settings.json.corrupt-'));
  assert.equal(backup.length, 1);
  assert.equal(fs.readFileSync(path.join(dir, backup[0]), 'utf8'), raw);
  const preload = path.join(dir, 'block-dns.cjs');
  fs.writeFileSync(preload, [
    "const dns = require('node:dns');",
    "for (const api of [dns, dns.promises]) for (const k of Object.keys(api)) {",
    "  if (/^(lookup|resolve|reverse)/.test(k)) api[k] = () => process.exit(91);",
    "}",
    "require('node:module').syncBuiltinESMExports();",
  ].join('\n'));
  for (const [url, status] of [['https://api.example.org/', 0], ['https://metadata.google.internal/', 2], ['https://127.1/', 2]]) {
    const result = spawnSync(process.execPath, ['--require', preload, scriptPath, '--hook'], {
      input: JSON.stringify({ tool_name: 'WebFetch', tool_input: { url }, cwd: dir }),
      env: { ...process.env, HOME: dir, USERPROFILE: dir, CLAUDE_CONFIG_DIR: dir },
      encoding: 'utf8', windowsHide: true, timeout: 15000,
    });
    assert.equal(result.status, status, url);
    if (status === 2) assert.equal(JSON.parse(result.stdout).hookSpecificOutput.permissionDecision, 'deny');
  }
});

test('Diagnostic output hides endpoints and credentials without changing comparison data', () => {
  const report = { ip: '192.0.2.9', endpoints: ['socks5h://test:sentinel@203.0.113.8:1080', 'http://[2001:db8::2]:8080'],
    error: 'Proxy-Authorization: Basic sentinel', success: true };
  const copy = diagnosticView(report);
  assert.doesNotMatch(JSON.stringify(copy), /sentinel|192\.0\.2|203\.0\.113|2001:db8/);
  assert.equal(report.ip, '192.0.2.9');
  assert.equal(copy.success, true);
  assert.equal(normalizeProxyKey('invalid-sentinel'), '');
});

test('v1.5.3 isolated browser hardening: background_mode, launch spec, exit guard Fail-Closed, and CDP recursive OOPIF auth + timezone', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-v153-'));
  try {
    // 1. hardenChromeProfileDir writes background_mode.enabled = false and startup_boost.enabled = false
    const { localState } = hardenChromeProfileDir(tmp, { acceptLanguages: 'en-US,en' });
    const ls = JSON.parse(fs.readFileSync(localState, 'utf8'));
    assert.equal(ls.background_mode.enabled, false);
    assert.equal(ls.startup_boost.enabled, false);

    // 2. isProfileLockActive does not false-positive on a stale unlocked lockfile
    fs.writeFileSync(path.join(tmp, 'lockfile'), '');
    assert.equal(isProfileLockActive(tmp), false);

    // 3. checkIsolatedBrowserExitGuard fails closed when open window lacks defender-exit.json or has stale bridge session
    const gMissing = checkIsolatedBrowserExitGuard(tmp, 'http://127.0.0.1:7901', { isOpen: () => true });
    assert.equal(gMissing.ok, false);
    assert.match(gMissing.reason, /缺少有效的出口记录/);

    const gDirect = checkIsolatedBrowserExitGuard(tmp, 'http://127.0.0.1:7901', { isOpen: () => false });
    fs.writeFileSync(gDirect.exitFile, JSON.stringify(gDirect.record), 'utf8');
    const gStaleBridge = checkIsolatedBrowserExitGuard(tmp, 'http://127.0.0.1:7901', {
      isOpen: () => true,
      bridged: true,
      bridgeUrl: 'http://127.0.0.1:45678',
    });
    assert.equal(gStaleBridge.ok, false);
    assert.match(gStaleBridge.reason, /旧桥接会话/);

    // 4. buildIsolatedBrowserLaunchSpec enforces EXCLUDE ::1, WebRTC/sync/background flags, TZ validation, and zero-CDP default on Windows
    const winDefaultSpec = buildIsolatedBrowserLaunchSpec({
      userDataDir: tmp,
      proxyServer: 'http://127.0.0.1:7904',
      isLoopbackProxy: true,
      bridged: true,
      url: 'https://claude.ai',
      timezone: 'America/Los_Angeles',
      acceptLang: 'en-US,en',
      platform: 'win32',
      baseEnv: { HTTP_PROXY: 'http://leak:1', DEFENDER_UPSTREAM_PROXY: 'socks5://u:p@1.2.3.4:1', KEEP_ME: '1' },
    });
    assert.equal(winDefaultSpec.useCdp, false, 'Windows defaults to zero-CDP so Google OAuth never blocks login');
    assert.equal(winDefaultSpec.cleanTz, 'America/Los_Angeles');
    assert.equal(winDefaultSpec.env.TZ, 'America/Los_Angeles');
    assert.equal(winDefaultSpec.env.HTTP_PROXY, undefined);
    assert.equal(winDefaultSpec.env.DEFENDER_UPSTREAM_PROXY, undefined);
    assert.equal(winDefaultSpec.env.KEEP_ME, '1');
    assert.ok(winDefaultSpec.args.includes('--host-resolver-rules=MAP * ~NOTFOUND , EXCLUDE 127.0.0.1, EXCLUDE localhost, EXCLUDE ::1'));
    assert.ok(winDefaultSpec.args.includes('--force-webrtc-ip-handling-policy=disable_non_proxied_udp'));
    assert.ok(winDefaultSpec.args.includes('--disable-background-mode'));
    assert.ok(winDefaultSpec.args.includes('--disable-features=msEdgeStartupBoost'));
    assert.ok(winDefaultSpec.args.includes('--disable-sync'));
    assert.ok(winDefaultSpec.args.includes('--lang=en-US'));
    assert.equal(winDefaultSpec.args.includes('--remote-debugging-pipe'), false);
    assert.equal(winDefaultSpec.args.at(-1), 'https://claude.ai');

    // Opt-in --cdp-tz on Windows activates CDP pipe for non-Google sites
    const winCdpOptIn = buildIsolatedBrowserLaunchSpec({
      userDataDir: tmp,
      proxyServer: 'http://127.0.0.1:7904',
      isLoopbackProxy: true,
      bridged: false,
      url: 'https://claude.ai',
      timezone: 'America/Los_Angeles',
      platform: 'win32',
      cdpTz: true,
      baseEnv: {},
    });
    assert.equal(winCdpOptIn.useCdp, true);
    assert.ok(winCdpOptIn.args.includes('--remote-debugging-pipe'));
    assert.equal(winCdpOptIn.args.at(-1), 'about:blank');

    const linuxNoBridge = buildIsolatedBrowserLaunchSpec({
      userDataDir: tmp,
      proxyServer: 'http://127.0.0.1:7904',
      isLoopbackProxy: true,
      bridged: false,
      url: 'https://claude.ai',
      timezone: 'bad;rm -rf /',
      platform: 'linux',
      baseEnv: {},
    });
    assert.equal(linuxNoBridge.useCdp, false);
    assert.equal(linuxNoBridge.cleanTz, '');
    assert.equal(linuxNoBridge.env.TZ, undefined);
    assert.equal(linuxNoBridge.args.at(-1), 'https://claude.ai');

    // 5. attachBrowserCdp: recursive OOPIF/worker autoAttach, normalized Fetch auth, timezone override, fault tolerance + Fail-Closed framing
    const pipeIn = new PassThrough();
    const pipeOut = new PassThrough();
    const sent = [];
    let killed = 0;
    pipeIn.on('data', (chunk) => {
      for (const frame of chunk.toString('utf8').split('\0').filter(Boolean)) sent.push(JSON.parse(frame));
    });
    const fakeChild = {
      exitCode: null,
      signalCode: null,
      stdio: [null, null, null, pipeIn, pipeOut],
      kill() { killed++; },
    };
    attachBrowserCdp(fakeChild, {
      origin: 'http://127.0.0.1:43210',
      authToken: 'a'.repeat(64),
      targetUrl: 'https://claude.ai',
      timezone: 'America/Los_Angeles',
    });
    assert.equal(sent[0].method, 'Target.setAutoAttach');
    assert.deepEqual(sent[0].params.filter.map((f) => f.type), ['page', 'iframe', 'service_worker', 'worker']);

    for (const [sid, type] of [['p1', 'page'], ['f1', 'iframe'], ['sw1', 'service_worker'], ['w1', 'worker']]) {
      pipeOut.write(JSON.stringify({ method: 'Target.attachedToTarget', params: { sessionId: sid, targetInfo: { type } } }) + '\0');
    }
    assert.ok(sent.some((m) => m.sessionId === 'p1' && m.method === 'Page.navigate' && m.params.url === 'https://claude.ai'));
    assert.ok(sent.some((m) => m.sessionId === 'p1' && m.method === 'Target.setAutoAttach'));
    assert.ok(sent.some((m) => m.sessionId === 'f1' && m.method === 'Target.setAutoAttach'));
    assert.ok(sent.some((m) => m.sessionId === 'f1' && m.method === 'Fetch.enable'));
    assert.ok(sent.some((m) => m.sessionId === 'sw1' && m.method === 'Fetch.enable'));
    assert.ok(sent.some((m) => m.sessionId === 'w1' && m.method === 'Fetch.enable'));
    assert.ok(sent.some((m) => m.sessionId === 'f1' && m.method === 'Emulation.setTimezoneOverride' && m.params.timezoneId === 'America/Los_Angeles'));

    // iframe Proxy authChallenge with uppercase + trailing slash matches loopback bridge origin
    pipeOut.write(JSON.stringify({
      method: 'Fetch.authRequired',
      sessionId: 'f1',
      params: {
        requestId: 'req-if',
        authChallenge: { source: 'Proxy', origin: 'HTTP://127.0.0.1:43210/', scheme: 'Basic', realm: 'claude-defender-loopback' },
      },
    }) + '\0');
    const authReply = sent.find((m) => m.method === 'Fetch.continueWithAuth' && m.params.requestId === 'req-if');
    assert.equal(authReply.params.authChallengeResponse.response, 'ProvideCredentials');
    assert.equal(authReply.params.authChallengeResponse.password, 'a'.repeat(64));

    // Wrong proxy origin -> CancelAuth; Server auth -> Default
    pipeOut.write(JSON.stringify({
      method: 'Fetch.authRequired',
      sessionId: 'f1',
      params: { requestId: 'req-wrong', authChallenge: { source: 'Proxy', origin: 'http://127.0.0.1:9999', scheme: 'Basic', realm: 'claude-defender-loopback' } },
    }) + '\0');
    assert.equal(sent.find((m) => m.params?.requestId === 'req-wrong').params.authChallengeResponse.response, 'CancelAuth');

    // Transient malformed event (valid JSON) does not kill Chrome, corrupted JSON frame still kills Chrome (Fail-Closed)
    pipeOut.write(JSON.stringify({ method: 'Fetch.authRequired', sessionId: 'gone', params: null }) + '\0');
    assert.equal(killed, 0);
    pipeOut.write('{corrupt-json\0');
    assert.equal(killed, 1);

    // 6. Timezone-only CDP mode (no bridge authToken): skips Fetch.enable, still sets Emulation.setTimezoneOverride + Page.navigate
    const tzIn = new PassThrough(), tzOut = new PassThrough();
    const tzSent = [];
    tzIn.on('data', (chunk) => {
      for (const frame of chunk.toString('utf8').split('\0').filter(Boolean)) tzSent.push(JSON.parse(frame));
    });
    attachBrowserCdp({ exitCode: null, signalCode: null, stdio: [null, null, null, tzIn, tzOut], kill() {} }, {
      targetUrl: 'https://claude.ai',
      timezone: 'America/New_York',
    });
    tzOut.write(JSON.stringify({ method: 'Target.attachedToTarget', params: { sessionId: 'p-tz', targetInfo: { type: 'page' } } }) + '\0');
    assert.equal(tzSent.some((m) => m.method === 'Fetch.enable'), false);
    assert.ok(tzSent.some((m) => m.sessionId === 'p-tz' && m.method === 'Emulation.setTimezoneOverride' && m.params.timezoneId === 'America/New_York'));
    assert.ok(tzSent.some((m) => m.sessionId === 'p-tz' && m.method === 'Page.navigate' && m.params.url === 'https://claude.ai'));
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.5.4 createWindowsBrowserPeerGuard & bridge authorize: allows browser descendants, blocks unrelated/PID-reused processes with 403', async (t) => {
  let clock = 100_000;
  const conns = new Map([
    ['127.0.0.1:50001>127.0.0.1:41000', 2002], // child of browser root 2000
    ['127.0.0.1:50002>127.0.0.1:41000', 3000], // unrelated process
    ['127.0.0.1:50003>127.0.0.1:41000', 4000], // PID reuse: child created BEFORE parent
  ]);
  const procs = new Map([
    [2000, { parent: 100, at: 100_100 }],
    [2001, { parent: 2000, at: 100_200 }],
    [2002, { parent: 2001, at: 100_300 }],
    [3000, { parent: 100, at: 100_250 }],
    [4000, { parent: 2000, at: 90_000 }], // earlier than root 2000 -> reject
  ]);
  const guard = createWindowsBrowserPeerGuard({
    connections: async () => conns,
    processes: async () => procs,
    now: () => clock,
  });

  // Before any browser is registered -> Fail-Closed false
  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50001, localAddress: '127.0.0.1', localPort: 41000 }), false);

  let exitCb = null;
  guard.add({ pid: 2000, once: (ev, fn) => { if (ev === 'exit') exitCb = fn; } });

  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50001, localAddress: '127.0.0.1', localPort: 41000 }), true);
  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50002, localAddress: '127.0.0.1', localPort: 41000 }), false);
  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50003, localAddress: '127.0.0.1', localPort: 41000 }), false);

  // Browser self-restart spawned before root exits (and root PID not reused) -> allowed within 15s grace, pruned after 15s
  clock = 101_000;
  exitCb();
  procs.delete(2000);
  procs.set(2500, { parent: 2000, at: 100_900 });
  conns.set('127.0.0.1:50004>127.0.0.1:41000', 2500);
  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50004, localAddress: '127.0.0.1', localPort: 41000 }), true);

  // PID reuse on cached PID 2500 with a newer creation timestamp -> REJECTED even within 5-minute cache window
  procs.set(2500, { parent: 100, at: 102_000 });
  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50004, localAddress: '127.0.0.1', localPort: 41000 }), false);

  // After 15s grace expires, ended root record is pruned and no longer authorizes children
  clock = 117_000;
  procs.set(2500, { parent: 2000, at: 100_900 });
  assert.equal(await guard.allow({ remoteAddress: '127.0.0.1', remotePort: 50004, localAddress: '127.0.0.1', localPort: 41000 }), false);

  // Bridge authorize integration: allowed socket gets 200, rejected socket gets 403 (no 407 Basic auth prompt)
  let allowSocket = false;
  const bridge = createSocks5HttpBridge('http://127.0.0.1:9', {
    requireAuth: false,
    authorize: async () => allowSocket,
    dial: async () => {
      const a = new PassThrough();
      a.setTimeout = () => {};
      queueMicrotask(() => a.end('OK'));
      return a;
    },
  });
  t.after(() => bridge.close());
  const bound = await bridge.listen(0, '127.0.0.1');

  const ask = () => new Promise((resolve, reject) => {
    const sock = net.connect(bound.port, '127.0.0.1', () => {
      sock.write('CONNECT claude.ai:443 HTTP/1.1\r\nHost: claude.ai:443\r\n\r\n');
    });
    let out = '';
    sock.on('data', (d) => { out += d.toString('utf8'); });
    sock.on('end', () => resolve(out));
    sock.on('error', reject);
  });
  assert.match(await ask(), /^HTTP\/1\.1 403 Forbidden/);
  allowSocket = true;
  assert.match(await ask(), /^HTTP\/1\.1 200 Connection Established/);
});

test('v1.5.5 deep browser env sanitization and sandbox cross-account .codex-*/.agy-homes protection', () => {
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-v155-'));
  try {
    // 1. Browser launch spec strips sensitive host env vars while preserving benign vars
    const spec = buildIsolatedBrowserLaunchSpec({
      userDataDir: tmp,
      proxyServer: 'http://127.0.0.1:7904',
      isLoopbackProxy: true,
      url: 'https://claude.ai',
      platform: 'win32',
      baseEnv: {
        ANTHROPIC_API_KEY: 'sk-ant-secret',
        OPENAI_API_KEY: 'sk-openai-secret',
        CLAUDE_CODE_OAUTH_TOKEN: 'tok',
        CODEX_HOME: '/tmp/codex',
        SSH_AUTH_SOCK: '/tmp/ssh.sock',
        MY_CUSTOM_SECRET: 'hidden',
        NODE_OPTIONS: '--require /tmp/inject.js',
        SYSTEMROOT: 'C:\\Windows',
      },
    });
    for (const k of ['ANTHROPIC_API_KEY', 'OPENAI_API_KEY', 'CLAUDE_CODE_OAUTH_TOKEN', 'CODEX_HOME', 'SSH_AUTH_SOCK', 'MY_CUSTOM_SECRET', 'NODE_OPTIONS']) {
      assert.equal(spec.env[k], undefined, `expected ${k} to be stripped`);
    }
    assert.equal(spec.env.SYSTEMROOT, 'C:\\Windows');

    // 2. Workspace sandbox blocks named ~/.codex-* and ~/.agy-homes even under a broad read-only allowlist
    const work = path.join(tmp, 'proj');
    const codex2 = path.join(tmp, '.codex-work');
    const agyHomes = path.join(tmp, '.agy-homes', 'slot2');
    for (const d of [work, codex2, agyHomes]) fs.mkdirSync(d, { recursive: true });
    fs.writeFileSync(path.join(codex2, 'auth.json'), '{}');
    fs.writeFileSync(path.join(agyHomes, 'token'), '{}');

    const policy = { version: 1, mode: 'cwd', allowSkillDirs: true, extraReadOnlyRoots: [tmp] };
    const evalRead = (file) => evaluateToolCall(
      { tool_name: 'Read', tool_input: { file_path: file }, cwd: work },
      policy,
      { env: { CLAUDE_CONFIG_DIR: path.join(tmp, '.claude') }, homeDir: tmp },
    );
    assert.equal(evalRead(path.join(codex2, 'auth.json')).allow, false);
    assert.equal(evalRead(path.join(agyHomes, 'token')).allow, false);
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});

test('v1.6.0 dedicated AI-front double-hop rejects daily/slot ports and tunnels second-hop SOCKS5H without fallback', async (t) => {
  const http = await import('node:http');
  // 1. Port validation: forbids Clash daily 7890-7897, slot 7898-7904, 17904, and accepts 17897
  for (const bad of [0, 80, 7890, 7897, 7898, 7904, 17904, 70000]) assert.equal(canUseFrontPort(bad), false, String(bad));
  assert.equal(canUseFrontPort(17897), true);
  assert.throws(() => createSocks5HttpBridge('socks5h://u:p@203.0.113.10:1080', { frontPort: 7897 }), /Invalid frontPort/);
  assert.throws(() => createSocks5HttpBridge('socks5h://u:p@127.0.0.1:1080', { frontPort: 17897 }), /loopback upstream/);

  // 2. Live 2-hop test: dedicated local AI-front HTTP CONNECT -> mock second-hop authenticated SOCKS5H -> target
  const frontSeen = [];
  const socksSeen = [];
  let rejectSocksAuth = false;

  const frontSrv = http.default.createServer();
  frontSrv.on('connect', (req, clientSock) => {
    frontSeen.push(req.url);
    clientSock.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    // Inside the first-hop tunnel, act as the second-hop authenticated SOCKS5H residential proxy!
    let stage = 'greet';
    let buf = Buffer.alloc(0);
    clientSock.on('data', (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      if (stage === 'greet' && buf.length >= 3) {
        buf = Buffer.alloc(0);
        stage = 'auth';
        clientSock.write(Buffer.from([0x05, 0x02]));
      } else if (stage === 'auth' && buf.length >= 2) {
        const uLen = buf[1];
        if (buf.length < 3 + uLen) return;
        const pLen = buf[2 + uLen];
        if (buf.length < 3 + uLen + pLen) return;
        const u = buf.subarray(2, 2 + uLen).toString('utf8');
        const p = buf.subarray(3 + uLen, 3 + uLen + pLen).toString('utf8');
        buf = Buffer.alloc(0);
        if (rejectSocksAuth || u !== 'resuser' || p !== 'respass') {
          clientSock.end(Buffer.from([0x01, 0x01]));
          return;
        }
        stage = 'connect';
        clientSock.write(Buffer.from([0x01, 0x00]));
      } else if (stage === 'connect' && buf.length >= 5) {
        const hLen = buf[4];
        if (buf.length < 7 + hLen) return;
        socksSeen.push(buf.subarray(5, 5 + hLen).toString('utf8') + ':' + buf.readUInt16BE(5 + hLen));
        buf = Buffer.alloc(0);
        stage = 'open';
        clientSock.write(Buffer.from([0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0]));
      } else if (stage === 'open' && buf.toString('utf8').includes('PING')) {
        clientSock.end('SECOND_HOP_OK');
      }
    });
  });
  await new Promise((r) => frontSrv.listen(0, '127.0.0.1', r));
  t.after(() => { frontSrv.closeAllConnections?.(); frontSrv.close(); });
  const frontPort = frontSrv.address().port;

  // Hop 1 only sees residential proxy host:port; hop 2 receives target claude.ai:443 via ATYP=0x03!
  const sock = await connectThroughUpstream('socks5h://resuser:respass@203.0.113.55:1080', 'claude.ai', 443, 5000, { frontPort });
  const payload = await new Promise((resolve, reject) => {
    let out = '';
    sock.on('data', (d) => { out += d.toString('utf8'); });
    sock.once('end', () => resolve(out));
    sock.once('error', reject);
    sock.write('PING');
  });
  sock.destroy();
  assert.equal(payload, 'SECOND_HOP_OK');
  assert.deepEqual(frontSeen, ['203.0.113.55:1080']);
  assert.deepEqual(socksSeen, ['claude.ai:443']);

  // Second-hop auth failure MUST fail closed (never falls back to front exit)
  rejectSocksAuth = true;
  await assert.rejects(
    () => connectThroughUpstream('socks5h://resuser:respass@203.0.113.55:1080', 'claude.ai', 443, 5000, { frontPort }),
    /SOCKS5 username\/password auth failed/,
  );
});

test('v1.6.1 domestic DNS hard-isolation: #DIRECT pure-IP DoH, stale US1/bridge scrubbing, CN fallback, and layered browser DoH', () => {
  // 1. generateClashScript scrubs dead local bridge / non-DIRECT policies and enforces #DIRECT pure-IP domestic DoH
  const { script } = generateClashScript('socks5://u1:p1@198.51.100.10:20001');
  const sandbox = {};
  vm.runInNewContext(`${script}\nthis.main = main;`, sandbox);
  const out = sandbox.main({
    proxies: [
      { name: '香港800', type: 'ss', server: 'hk1.example.com', port: 443 },
      { name: '香港300', type: 'ss', server: 'hk2.example.com', port: 443 },
      { name: '日本621', type: 'ss', server: 'jp1.example.com', port: 443 },
      { name: '美国633', type: 'ss', server: 'us1.example.com', port: 443 },
      { name: '美国-中继01', type: 'ss', server: 'example.com', port: 443 },
    ],
    'proxy-groups': [],
    rules: ['MATCH,US1'],
    dns: {
      'direct-nameserver': ['http://127.0.0.1:17892'],
      'direct-nameserver-follow-policy': true,
      fallback: ['https://1.1.1.1/dns-query#US1'],
      'fallback-filter': { geoip: true },
      'nameserver-policy': {
        'geosite:cn': ['127.0.0.1:17892'],
        '*.dead.local': ['https://dns.google/dns-query#US1'],
        '*.xmrthnode.com': ['https://118.128.63.250/0x3f'],
      },
    },
  });

  assert.equal(out.dns['direct-nameserver-follow-policy'], false);
  assert.deepEqual([...out.dns['direct-nameserver']], [
    'https://223.5.5.5/dns-query#DIRECT',
    'https://1.12.12.12/dns-query#DIRECT',
  ]);
  assert.deepEqual([...out.dns['proxy-server-nameserver']], [
    'https://223.5.5.5/dns-query#DIRECT',
    'https://1.12.12.12/dns-query#DIRECT',
  ]);
  assert.deepEqual([...out.dns['nameserver-policy']['geosite:cn,private']], [
    'https://223.5.5.5/dns-query#DIRECT',
    'https://1.12.12.12/dns-query#DIRECT',
  ]);
  assert.equal(out.dns['nameserver-policy']['geosite:cn'], undefined);
  assert.equal(out.dns['nameserver-policy']['*.dead.local'], undefined);
  assert.deepEqual([...out.dns['nameserver-policy']['*.xmrthnode.com']], ['https://118.128.63.250/0x3f']);
  assert.equal(out.dns.fallback, undefined);
  assert.equal(out.dns['fallback-filter'], undefined);
  assert.ok(out.rules.includes('IP-CIDR,223.5.5.5/32,DIRECT,no-resolve'));
  assert.ok(out.rules.includes('DOMAIN,dns.alidns.com,DIRECT'));
  assert.ok(out.rules.includes('DOMAIN-SUFFIX,deepseek.com,DIRECT'));
  const cnQuicIdx = out.rules.indexOf('AND,((NETWORK,UDP),(DST-PORT,443),(GEOSITE,cn)),DIRECT');
  const globalQuicRejectIdx = out.rules.indexOf('AND,((NETWORK,UDP),(DST-PORT,443)),REJECT');
  assert.ok(cnQuicIdx > 0 && cnQuicIdx < globalQuicRejectIdx);
  const cnGeoIdx = out.rules.indexOf('GEOSITE,cn,DIRECT');
  const matchIdx = out.rules.indexOf('MATCH,US1');
  assert.ok(cnGeoIdx > 0 && cnGeoIdx < matchIdx);
  const ispNode = out.proxies.find((p) => p.name === 'Static-ISP');
  assert.equal(ispNode['ip-version'], 'ipv4');
  assert.equal(ispNode.udp, false);
  // AI前置-自动故障转移 must prioritize US -> JP and exclude HK nodes when non-HK overseas nodes exist
  const relayFb = out['proxy-groups'].find((g) => g.name === 'AI前置-自动故障转移');
  assert.deepEqual([...relayFb.proxies], ['美国633', '美国-中继01', '日本621']);
  // 高速冲浪 still retains HK nodes for fast non-AI browsing/downloads
  const fastAuto = out['proxy-groups'].find((g) => g.name === '高速冲浪-自动测速');
  assert.ok(fastAuto.proxies.includes('香港800'));

  // Cloud desktop / VPN TUN route-exclude-address overlap protection (198.18.0.0/20 vs 198.18.0.1/16)
  const outCloudDesktop = sandbox.main({
    proxies: [{ name: '美国633', type: 'ss', server: 'us1.example.com', port: 443 }],
    'proxy-groups': [],
    rules: ['MATCH,DIRECT'],
    tun: { enable: true, 'route-exclude-address': ['198.18.0.0/20'] },
    dns: { 'fake-ip-range': '198.18.0.1/16' },
  });
  assert.equal(outCloudDesktop.dns['fake-ip-range'], '198.18.128.1/18');
  assert.ok(outCloudDesktop.dns['fake-ip-filter'].includes('*.baidupcs.com'));
  assert.ok(outCloudDesktop.dns['fake-ip-filter'].includes('localhost.ptlogin2.qq.com'));
  assert.ok(!outCloudDesktop.dns['fake-ip-filter'].some((x) => /anthropic|claude|openai|chatgpt/i.test(x)));

  // 2. auditClashDnsConfig flags dead local bridge / non-DIRECT domestic DNS as BLOCK, and passes clean #DIRECT config
  const badBridgeYaml = [
    'dns:',
    '  enable: true',
    '  respect-rules: true',
    '  direct-nameserver-follow-policy: true',
    '  direct-nameserver:',
    '    - 127.0.0.1:17892',
    '  nameserver-policy:',
    '    geosite:cn,private:',
    '      - https://dns.alidns.com/dns-query#US1',
    'rules:',
    '  - MATCH,DIRECT',
  ].join('\n');
  const badAudit = auditClashDnsConfig(badBridgeYaml);
  assert.equal(badAudit.checked, true);
  assert.ok(badAudit.findings.some((f) => f.level === 'BLOCK' && f.message.includes('127.0.0.1:17892')));
  assert.ok(badAudit.findings.some((f) => f.level === 'BLOCK' && f.message.includes('#US1')));
  assert.ok(badAudit.findings.some((f) => f.level === 'WARN' && f.message.includes('direct-nameserver-follow-policy')));

  const goodYaml = [
    'dns:',
    '  enable: true',
    '  respect-rules: true',
    '  direct-nameserver-follow-policy: false',
    '  direct-nameserver:',
    '    - https://223.5.5.5/dns-query#DIRECT',
    '    - https://1.12.12.12/dns-query#DIRECT',
    '  proxy-server-nameserver:',
    '    - https://223.5.5.5/dns-query#DIRECT',
    '  nameserver-policy:',
    '    geosite:cn,private:',
    '      - https://223.5.5.5/dns-query#DIRECT',
  ].join('\n');
  const goodAudit = auditClashDnsConfig(goodYaml);
  assert.equal(goodAudit.checked, true);
  assert.equal(goodAudit.findings.length, 0);

  // 3. Layered browser hardening: daily browser (doh: false) keeps DNS intact; restoreDoh resets locked Cloudflare DoH
  const tmp = fs.mkdtempSync(path.join(os.tmpdir(), 'cd-doh-layer-'));
  try {
    fs.mkdirSync(path.join(tmp, 'Default'), { recursive: true });
    fs.writeFileSync(path.join(tmp, 'Local State'), JSON.stringify({ dns_over_https: { mode: 'automatic' } }), 'utf8');
    hardenChromeProfileDir(tmp, { allProfiles: true, doh: false });
    const ls1 = JSON.parse(fs.readFileSync(path.join(tmp, 'Local State'), 'utf8'));
    assert.deepEqual(ls1.dns_over_https, { mode: 'automatic' });
    const pr1 = JSON.parse(fs.readFileSync(path.join(tmp, 'Default', 'Preferences'), 'utf8'));
    assert.equal(pr1.webrtc.ip_handling_policy, 'disable_non_proxied_udp');

    // Simulate previously locked overseas Cloudflare DoH and restore
    fs.writeFileSync(path.join(tmp, 'Local State'), JSON.stringify({ dns_over_https: { mode: 'secure', templates: DOH_TEMPLATE } }), 'utf8');
    hardenChromeProfileDir(tmp, { allProfiles: true, doh: false, restoreDoh: true });
    const ls2 = JSON.parse(fs.readFileSync(path.join(tmp, 'Local State'), 'utf8'));
    assert.deepEqual(ls2.dns_over_https, { mode: 'automatic' });
  } finally {
    fs.rmSync(tmp, { recursive: true, force: true });
  }
});
