#!/usr/bin/env node
/**
 * socks5-http-bridge.mjs — Zero-dependency Fail-Closed local HTTP CONNECT bridge
 * for upstream http://, socks5://, and socks5h:// residential proxies (with auth).
 *
 * Why this exists:
 *   1. Many clean residential ISP proxies use SOCKS5 with username/password auth,
 *      while Claude Code CLI / Node.js undici throws `UnsupportedProtocol` when given
 *      `HTTPS_PROXY=socks5://...` directly.
 *   2. Passing a credentialed proxy into child process env vars exposes
 *      proxy credentials to subprocesses, logs, and crash dumps.
 *   3. Resolving DNS on a datacenter VPS leaks datacenter location/DNS; this bridge
 *      passes domain names straight to the upstream residential proxy (HTTP CONNECT
 *      or SOCKS5 ATYP=0x03) so DNS resolves exclusively at the residential exit.
 *
 * Security guardrails:
 *   - Listens strictly on loopback (127.0.0.1)
 *   - Blocks IPv6 literal destinations (HTTP 403)
 *   - Blocks private/loopback/link-local/metadata IPv4 and non-canonical IP tricks (HTTP 403)
 *   - Blocks mail ports 25 / 465 / 587 (HTTP 403)
 *   - Rejects non-CONNECT plain HTTP proxy requests (HTTP 405)
 *   - Strict Fail-Closed: returns 502 Bad Gateway if upstream fails; NEVER falls back to direct
 *
 * Usage:
 *   # Standalone daemon on fixed port
 *   node scripts/socks5-http-bridge.mjs --upstream-file ~/.claude-defender/slot-default.proxy --port 18080
 *
 *   # Read upstream URL from 0600 file (keeps secrets out of process args / history)
 *   node scripts/socks5-http-bridge.mjs --upstream-file ~/.claude-defender/slot-default.proxy --port 18080
 *
 *   # Ephemeral wrapper mode: spin up 127.0.0.1:0 bridge, run command cleanly, tear down on exit
 *   node scripts/socks5-http-bridge.mjs --upstream-file ~/.claude-defender/slot-default.proxy --exec -- claude login
 */

import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import os from 'node:os';
import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { spawn, spawnSync, execFile } from 'node:child_process';
import { promisify } from 'node:util';
import { fileURLToPath } from 'node:url';

const execFileAsync = promisify(execFile);

// 可执行程序直接启动。仅批处理入口需要 cmd，禁止二次展开参数。
export function spawnSafeCommand(bin, args, options = {}) {
  const opts = { ...options, shell: false };
  if (process.platform !== 'win32') return spawn(bin, args, opts);
  let file = bin;
  if (!path.extname(bin)) {
    const env = options.env || process.env;
    const dirs = /[\\/]/.test(bin) ? [''] : String(env.Path || env.PATH || '').split(';').filter(Boolean);
    outer: for (const dir of dirs) {
      for (const ext of ['.exe', '.com', '.cmd', '.bat']) {
        const full = path.resolve(dir.replace(/^"|"$/g, ''), bin + ext);
        if (fs.statSync(full, { throwIfNoEntry: false })?.isFile()) { file = full; break outer; }
      }
    }
  }
  if (!/\.(?:cmd|bat)$/i.test(file)) return spawn(file, args, opts);
  const quote = value => {
    if (/["%!\r\n\0]/.test(value)) throw Error('Unsafe batch argument. Use the native executable or JS entry point.');
    return '"' + String(value).replace(/(\\+)$/, '$1$1') + '"';
  };
  const line = '"' + [file, ...args].map(quote).join(' ') + '"';
  const cmd = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'cmd.exe');
  return spawn(cmd, ['/d', '/v:off', '/s', '/c', line], { ...opts, windowsVerbatimArguments: true });
}

export const MAIL_PORTS = new Set([25, 465, 587]);

export const CLAUDE_PRIVACY_ENV = Object.freeze({
  DISABLE_TELEMETRY: '1',
  DISABLE_ERROR_REPORTING: '1',
  DISABLE_BUG_COMMAND: '1',
});

const FORBIDDEN_V4 = new net.BlockList();
for (const [ip, bits] of [
  ['0.0.0.0', 8],
  ['10.0.0.0', 8],
  ['100.64.0.0', 10],
  ['127.0.0.0', 8],
  ['169.254.0.0', 16],
  ['172.16.0.0', 12],
  ['192.0.0.0', 24],
  ['192.0.2.0', 24],
  ['192.88.99.0', 24],
  ['192.168.0.0', 16],
  ['198.18.0.0', 15],
  ['198.51.100.0', 24],
  ['203.0.113.0', 24],
  ['224.0.0.0', 3],
  ['168.63.129.16', 32],
]) {
  FORBIDDEN_V4.addSubnet(ip, bits, 'ipv4');
}

export function maskProxyUrl(raw) {
  try {
    const u = new URL(String(raw || '').trim());
    const port = u.port || (u.protocol.startsWith('socks') ? '1080' : '80');
    return `${u.protocol}//${u.hostname}:${port}`;
  } catch {
    return '<invalid-proxy>';
  }
}

export function parseUpstreamUrl(raw) {
  const s = String(raw || '').trim();
  if (!s) throw new Error('Upstream proxy URL is empty');
  let u;
  try {
    u = new URL(s);
  } catch {
    throw new Error('Invalid upstream proxy URL format');
  }
  if (!['http:', 'https:', 'socks5:', 'socks5h:'].includes(u.protocol)) {
    throw new Error('Unsupported upstream protocol');
  }
  if ((u.pathname && u.pathname !== '/') || u.search || u.hash || u.port === '0') throw Error('Invalid upstream URL');
  const host = u.hostname;
  const port = Number(u.port) || (u.protocol.startsWith('socks') ? 1080 : u.protocol === 'https:' ? 443 : 80);
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid upstream proxy host or port');
  }
  return {
    protocol: u.protocol,
    host,
    port,
    username: decodeURIComponent(u.username || ''),
    password: decodeURIComponent(u.password || ''),
    masked: `${u.protocol}//${host}:${port}`,
  };
}

function makeBridgeToken() {
  return crypto.randomBytes(32).toString('hex');
}

function proxyAuthValue(token) {
  return `Basic ${Buffer.from(`bridge:${token}`, 'utf8').toString('base64')}`;
}

function bridgeAuthUrl(host, port, token) {
  if (!token) return `http://${host}:${port}`;
  const u = new URL(`http://${host}:${port}`);
  u.username = 'bridge';
  u.password = token;
  return u.toString().replace(/\/$/, '');
}

function authMatches(header, token) {
  if (!token || typeof header !== 'string') return false;
  const expected = Buffer.from(proxyAuthValue(token));
  const actual = Buffer.from(header.trim());
  return expected.length === actual.length && crypto.timingSafeEqual(expected, actual);
}

/**
 * Validate CONNECT authority without performing local DNS resolution (zero VPS DNS leak).
 * Rejects IPv6 literals, private/reserved IPv4, non-canonical numeric/hex IPs, local domains, and mail ports.
 */
export function validateUpstreamTarget(authority, { allowPrivate = false } = {}) {
  const raw = String(authority || '').trim();
  const m = /^(?:\[([a-fA-F0-9:._]+)\]|([a-zA-Z0-9.-]{1,253})):(\d{1,5})$/.exec(raw);
  const port = m ? Number(m[3]) : 0;
  if (!m || !Number.isInteger(port) || port < 1 || port > 65535) {
    throw new Error('Invalid target authority');
  }
  if (m[1]) {
    throw new Error('IPv6 destinations are blocked (IPv4-Only policy)');
  }
  if (MAIL_PORTS.has(port)) {
    throw new Error(`Mail port ${port} is blocked`);
  }
  const host = m[2].toLowerCase().replace(/\.$/, '');
  if (net.isIPv4(host)) {
    if (!allowPrivate && FORBIDDEN_V4.check(host, 'ipv4')) {
      throw new Error(`Private or reserved IPv4 target blocked: ${host}`);
    }
    return { host, port };
  }
  // Reject non-canonical IP tricks (e.g. 127.1, 2130706433, 0x7f.1) and internal suffixes
  const labels = host.split('.');
  if (
    labels.length < 2 ||
    labels.some((l) => !/^[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?$/.test(l)) ||
    /^\d+$/.test(labels[labels.length - 1]) ||
    labels.some((l) => /^0x[0-9a-f]*$/.test(l)) ||
    (!allowPrivate && /(?:^|\.)(?:localhost|local|internal|intranet|lan|home|corp|arpa)$/.test(host))
  ) {
    throw new Error(`Disallowed or non-public target host: ${host}`);
  }
  return { host, port };
}

export const RESERVED_FRONT_PORTS = new Set([...Array.from({ length: 15 }, (_, i) => 7890 + i), 17904]);
const LOOPBACK_HOST_RE = /^(?:localhost|\[?::1\]?|127(?:\.\d{1,3}){3}|0\.0\.0\.0|\[?::(?:ffff:.*)?\]?)$/i;

export function canUseFrontPort(port) {
  const n = Number(port);
  return Number.isInteger(n) && n >= 1024 && n <= 65535 && !RESERVED_FRONT_PORTS.has(n);
}

/**
 * Open a first-hop CONNECT tunnel through a dedicated local AI-front port (e.g., 17897)
 * to the user's dedicated residential upstream proxy. Never allows Clash daily ports (7890–7897)
 * or slot line ports (7898–7904, 17904), and refuses loopback upstream targets to prevent loops.
 */
export function connectViaFrontPort(frontPort, upstreamHost, upstreamPort, timeoutMs = 15000) {
  const port = Number(frontPort);
  if (!canUseFrontPort(port)) {
    return Promise.reject(new Error(`Invalid or reserved AI-front port: ${frontPort} (Clash daily/slot ports 7890-7904 & 17904 are forbidden)`));
  }
  if (!upstreamHost || LOOPBACK_HOST_RE.test(String(upstreamHost))) {
    return Promise.reject(new Error('Refusing double-hop front relay to a loopback upstream address'));
  }
  return new Promise((resolve, reject) => {
    const cleanHost = String(upstreamHost).replace(/^\[|\]$/g, '');
    const target = `${net.isIPv6(cleanHost) ? `[${cleanHost}]` : cleanHost}:${upstreamPort}`;
    let settled = false;
    const req = http.request({
      host: '127.0.0.1',
      port,
      method: 'CONNECT',
      path: target,
      headers: { Host: target },
      agent: false,
    });
    const finish = (err, sock) => {
      if (settled) {
        if (sock) try { sock.destroy(); } catch { /* ignore */ }
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { req.destroy(); } catch { /* ignore */ }
        reject(err);
      } else {
        resolve(sock);
      }
    };
    const timer = setTimeout(() => finish(new Error(`Dedicated AI-front 127.0.0.1:${port} CONNECT timeout`)), timeoutMs);
    req.once('error', (err) => finish(new Error(`Dedicated AI-front 127.0.0.1:${port} unreachable: ${err.code || err.message}`)));
    req.once('response', (res) => {
      res.destroy();
      finish(new Error(`Dedicated AI-front 127.0.0.1:${port} refused relay (HTTP ${res.statusCode})`));
    });
    req.once('connect', (res, sock, head) => {
      if (res.statusCode !== 200) {
        try { sock.destroy(); } catch { /* ignore */ }
        return finish(new Error(`Dedicated AI-front 127.0.0.1:${port} rejected CONNECT (HTTP ${res.statusCode})`));
      }
      if (head && head.length) sock.unshift(head);
      finish(null, sock);
    });
    req.end();
  });
}

function connectViaHttpUpstream(up, targetHost, targetPort, timeoutMs = 15000, preSock = null) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const headers = {
      Host: `${targetHost}:${targetPort}`,
      'Proxy-Connection': 'keep-alive',
    };
    if (up.username || up.password) {
      const token = Buffer.from(`${up.username}:${up.password}`, 'utf8').toString('base64');
      headers['Proxy-Authorization'] = `Basic ${token}`;
    }
    const reqOpts = {
      host: up.host,
      port: up.port,
      method: 'CONNECT',
      path: `${targetHost}:${targetPort}`,
      headers,
      agent: false,
      ...(preSock ? {
        createConnection: () => (up.protocol === 'https:'
          ? tls.connect({ socket: preSock, servername: up.host })
          : preSock),
      } : {}),
    };
    const req = (up.protocol === 'https:' ? https : http).request(reqOpts);
    const finish = (err, socket, head) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { req.destroy(); } catch { /* ignore */ }
        reject(err);
      } else {
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 15000);
        if (head && head.length) socket.unshift(head);
        resolve(socket);
      }
    };
    const timer = setTimeout(() => finish(new Error('HTTP upstream CONNECT timeout')), timeoutMs);
    req.once('error', (err) => finish(err));
    req.once('connect', (res, socket, head) => {
      if (res.statusCode !== 200) {
        try { socket.destroy(); } catch { /* ignore */ }
        return finish(new Error(`HTTP upstream rejected CONNECT: ${res.statusCode}`));
      }
      finish(null, socket, head);
    });
    req.end();
  });
}

/**
 * Connect through a SOCKS5 / SOCKS5H upstream proxy using RFC 1928 + RFC 1929 auth.
 * Always sends ATYP=0x03 (domain name) for hostnames so DNS resolves remotely at the proxy.
 */
function connectViaSocks5Upstream(up, targetHost, targetPort, timeoutMs = 15000, preSock = null) {
  return new Promise((resolve, reject) => {
    const hasAuth = Boolean(up.username || up.password);
    const userBuf = Buffer.from(up.username || '', 'utf8');
    const passBuf = Buffer.from(up.password || '', 'utf8');
    const hostBuf = Buffer.from(targetHost, 'utf8');
    if (userBuf.length > 255 || passBuf.length > 255 || hostBuf.length > 255) {
      return reject(new Error('SOCKS5 credential or hostname exceeds 255 bytes'));
    }

    let settled = false;
    let stage = 'greeting';
    let buf = Buffer.alloc(0);
    const sock = preSock || net.createConnection({ host: up.host, port: up.port });

    const cleanup = () => {
      clearTimeout(timer);
      sock.removeListener('data', onData);
      sock.removeListener('error', onErr);
      sock.removeListener('close', onClose);
    };
    const fail = (err) => {
      if (settled) return;
      settled = true;
      cleanup();
      try { sock.destroy(); } catch { /* ignore */ }
      reject(err);
    };
    const succeed = (leftover) => {
      if (settled) return;
      settled = true;
      cleanup();
      sock.setNoDelay(true);
      sock.setKeepAlive(true, 15000);
      if (leftover && leftover.length) sock.unshift(leftover);
      resolve(sock);
    };

    const sendConnect = () => {
      stage = 'connect';
      let req;
      if (net.isIPv4(targetHost)) {
        req = Buffer.alloc(10);
        req[0] = 0x05;
        req[1] = 0x01; // CONNECT
        req[2] = 0x00;
        req[3] = 0x01; // IPv4
        const octets = targetHost.split('.').map(Number);
        req[4] = octets[0];
        req[5] = octets[1];
        req[6] = octets[2];
        req[7] = octets[3];
        req.writeUInt16BE(targetPort, 8);
      } else {
        req = Buffer.alloc(7 + hostBuf.length);
        req[0] = 0x05;
        req[1] = 0x01; // CONNECT
        req[2] = 0x00;
        req[3] = 0x03; // DOMAINNAME (remote DNS resolution)
        req[4] = hostBuf.length;
        hostBuf.copy(req, 5);
        req.writeUInt16BE(targetPort, 5 + hostBuf.length);
      }
      sock.write(req);
    };

    const onData = (chunk) => {
      buf = Buffer.concat([buf, chunk]);
      while (!settled) {
        if (stage === 'greeting') {
          if (buf.length < 2) return;
          const ver = buf[0];
          const method = buf[1];
          buf = buf.subarray(2);
          if (ver !== 0x05) return fail(new Error(`Invalid SOCKS5 version: ${ver}`));
          if (method === 0x00) {
            sendConnect();
            continue;
          }
          if (method === 0x02 && hasAuth) {
            stage = 'auth';
            const authReq = Buffer.alloc(3 + userBuf.length + passBuf.length);
            authReq[0] = 0x01; // RFC 1929 subnegotiation v1
            authReq[1] = userBuf.length;
            userBuf.copy(authReq, 2);
            authReq[2 + userBuf.length] = passBuf.length;
            passBuf.copy(authReq, 3 + userBuf.length);
            sock.write(authReq);
            continue;
          }
          return fail(new Error(`SOCKS5 upstream rejected auth methods (selected 0x${method.toString(16)})`));
        }

        if (stage === 'auth') {
          if (buf.length < 2) return;
          const status = buf[1];
          buf = buf.subarray(2);
          if (status !== 0x00) return fail(new Error(`SOCKS5 username/password auth failed (status ${status})`));
          sendConnect();
          continue;
        }

        if (stage === 'connect') {
          if (buf.length < 4) return;
          const ver = buf[0];
          const rep = buf[1];
          const atyp = buf[3];
          if (ver !== 0x05) return fail(new Error(`Invalid SOCKS5 reply version: ${ver}`));
          if (rep !== 0x00) return fail(new Error(`SOCKS5 CONNECT failed with code 0x${rep.toString(16)}`));

          let need = 0;
          if (atyp === 0x01) need = 4 + 4 + 2;
          else if (atyp === 0x04) need = 4 + 16 + 2;
          else if (atyp === 0x03) {
            if (buf.length < 5) return;
            need = 4 + 1 + buf[4] + 2;
          } else {
            return fail(new Error(`Unsupported SOCKS5 reply ATYP: 0x${atyp.toString(16)}`));
          }
          if (buf.length < need) return;
          const leftover = buf.subarray(need);
          return succeed(leftover);
        }
      }
    };

    const onErr = (err) => fail(err);
    const onClose = () => fail(new Error('SOCKS5 upstream closed unexpectedly'));
    const timer = setTimeout(() => fail(new Error('SOCKS5 upstream timeout')), timeoutMs);

    const sendGreeting = () => {
      const methods = hasAuth ? [0x00, 0x02] : [0x00];
      sock.write(Buffer.from([0x05, methods.length, ...methods]));
    };
    sock.on('data', onData);
    sock.once('error', onErr);
    sock.once('close', onClose);
    if (preSock) sendGreeting();
    else sock.once('connect', sendGreeting);
  });
}

export function connectThroughUpstream(upstreamUrl, targetHost, targetPort, timeoutMs = 15000, { frontPort = 0 } = {}) {
  const up = typeof upstreamUrl === 'string' ? parseUpstreamUrl(upstreamUrl) : upstreamUrl;
  const secondHop = (sock) => (up.protocol === 'http:' || up.protocol === 'https:')
    ? connectViaHttpUpstream(up, targetHost, targetPort, timeoutMs, sock)
    : connectViaSocks5Upstream(up, targetHost, targetPort, timeoutMs, sock);
  if (!frontPort) return secondHop(null);
  const deadline = Date.now() + timeoutMs;
  return connectViaFrontPort(frontPort, up.host, up.port, timeoutMs).then((preSock) => {
    preSock.on('error', () => { /* handled by second-hop listeners */ });
    const left = Math.max(1, deadline - Date.now());
    return secondHop(preSock).catch((err) => {
      try { preSock.destroy(); } catch { /* ignore */ }
      throw err;
    });
  });
}

export function createSocks5HttpBridge(upstreamUrl, opts = {}) {
  const up = parseUpstreamUrl(upstreamUrl);
  const frontPort = opts.frontPort ? Number(opts.frontPort) : 0;
  if (frontPort && (!canUseFrontPort(frontPort) || LOOPBACK_HOST_RE.test(up.host))) {
    throw new Error('Invalid frontPort or loopback upstream for double-hop bridge');
  }
  const timeoutMs = Number.isInteger(Number(opts.timeoutMs)) && Number(opts.timeoutMs) > 0 ? Number(opts.timeoutMs) : 15000;
  const connectTimeoutMs = Number.isInteger(Number(opts.connectTimeoutMs)) && Number(opts.connectTimeoutMs) > 0 ? Number(opts.connectTimeoutMs) : timeoutMs;
  const idleTimeoutMs = Number.isInteger(Number(opts.idleTimeoutMs)) && Number(opts.idleTimeoutMs) > 0 ? Number(opts.idleTimeoutMs) : 60_000;
  const maxConnections = Number.isInteger(Number(opts.maxConnections)) && Number(opts.maxConnections) > 0 ? Number(opts.maxConnections) : 64;
  const allowedHosts = opts.allowedHosts ?? String(process.env.DEFENDER_EGRESS_ALLOWED_HOSTS || '').split(',').map(v => v.trim()).filter(Boolean);
  if (!Array.isArray(allowedHosts) || allowedHosts.some(v => typeof v !== 'string' || !/^(?:\*\.)?[a-z0-9.-]+$/i.test(v))) throw Error('Invalid allowed hosts');
  const dialFn = opts.dial || ((t) => connectThroughUpstream(up, t.host, t.port, connectTimeoutMs, { frontPort }));
  const authorizeFn = typeof opts.authorize === 'function' ? opts.authorize : null;
  const requireAuth = authorizeFn ? opts.requireAuth === true : opts.requireAuth !== false;
  const authToken = requireAuth ? makeBridgeToken() : '';

  const clients = new Set();
  const activeTunnels = new Set();
  const attachedChildren = new Set();
  let expectedClose = false, failed = false;
  const killChild = child => {
    if (child.exitCode != null || child.signalCode != null) return;
    if (process.platform === 'win32' && child.pid) {
      const taskkill = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'taskkill.exe');
      const result = spawnSync(taskkill, ['/T', '/F', '/PID', String(child.pid)], { windowsHide: true, stdio: 'ignore', timeout: 2000 });
      if (result.status === 0) return;
    }
    try { child.kill('SIGKILL'); } catch { /* 已退出 */ }
  };
  const bridgeFailure = (err) => {
    if (expectedClose || failed) return;
    failed = true;
    for (const socket of clients) socket.destroy();
    if (server.listening) server.close();
    for (const child of attachedChildren) killChild(child);
    attachedChildren.clear();
    try { opts.onFatal?.(err instanceof Error ? err : new Error(String(err || 'bridge-closed'))); } catch { /* ignore */ }
  };
  const server = http.createServer((_req, res) => {
    res.writeHead(405, { Connection: 'close', 'Content-Type': 'text/plain' });
    res.end('Method Not Allowed: CONNECT only\n');
  });
  server.maxConnections = maxConnections + 8;
  server.headersTimeout = connectTimeoutMs;
  server.setTimeout(connectTimeoutMs);
  server.on('error', bridgeFailure);
  server.on('close', () => bridgeFailure(new Error('local bridge closed unexpectedly')));

  server.on('connection', (socket) => {
    clients.add(socket);
    socket.on('error', () => socket.destroy());
    socket.on('close', () => clients.delete(socket));
  });

  server.on('connect', async (req, client, head) => {
    if (expectedClose || failed || activeTunnels.size >= maxConnections) {
      client.end('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\nRetry-After: 1\r\n\r\n');
      return;
    }
    if (requireAuth && !authMatches(req.headers['proxy-authorization'], authToken)) {
      client.end('HTTP/1.1 407 Proxy Authentication Required\r\nProxy-Authenticate: Basic realm="claude-defender-loopback"\r\nConnection: close\r\n\r\n');
      return;
    }
    if (authorizeFn) {
      let allowed = false;
      try { allowed = (await authorizeFn(client)) === true; } catch { /* Fail-Closed */ }
      if (client.destroyed || client.writableEnded) return;
      if (!allowed) {
        client.end('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
        return;
      }
    }
    let target;
    try {
      target = validateUpstreamTarget(req.url);
      if (allowedHosts.length && !allowedHosts.some(entry => {
        const rule = entry.toLowerCase().replace(/\.$/, '');
        return rule.startsWith('*.') ? target.host.endsWith(rule.slice(1)) : target.host === rule;
      })) throw Error('Target not allowed');
    } catch (err) {
      if (!client.destroyed) {
        client.end(`HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n${err.message}\n`);
      }
      return;
    }
    if (client.destroyed) return;

    activeTunnels.add(client);
    client.once('close', () => activeTunnels.delete(client));
    let upSock;
    let dialTimer, timedOut = false;
    try {
      upSock = await new Promise((resolve, reject) => {
        let settled = false;
        const finish = (fn, value) => { if (settled) return; settled = true; clearTimeout(dialTimer); fn(value); };
        dialTimer = setTimeout(() => { timedOut = true; finish(reject, new Error('upstream connect timeout')); }, connectTimeoutMs);
        Promise.resolve().then(() => dialFn(target)).then((sock) => {
          if (settled) { try { sock?.destroy?.(); } catch { /* ignore */ } return; }
          finish(resolve, sock);
        }, (err) => finish(reject, err));
      });
    } catch {
      // An unsuccessful dial no longer occupies a tunnel slot, even if TCP is still closing.
      activeTunnels.delete(client);
      if (!client.destroyed) {
        client.end('HTTP/1.1 ' + (timedOut ? '504 Gateway Timeout' : '502 Bad Gateway') + '\r\nConnection: close\r\n\r\n');
      }
      return;
    }
    if (client.destroyed) {
      try { upSock.destroy(); } catch { /* ignore */ }
      return;
    }

    client.setTimeout(idleTimeoutMs, () => client.destroy());
    upSock.setTimeout?.(idleTimeoutMs, () => upSock.destroy());
    client.once('close', () => { try { upSock.destroy(); } catch { /* ignore */ } });
    upSock.once('close', () => { try { client.destroy(); } catch { /* ignore */ } });
    upSock.on('error', () => { try { client.destroy(); } catch { /* ignore */ } });

    client.write('HTTP/1.1 200 Connection Established\r\n\r\n');
    if (head && head.length) upSock.write(head);
    client.pipe(upSock).pipe(client);
  });

  return {
    server,
    upstream: up,
    authToken,
    maxConnections,
    connectTimeoutMs,
    idleTimeoutMs,
    attachChild(child) {
      if (!child || typeof child.kill !== 'function') return () => {};
      if (failed || expectedClose) { killChild(child); return () => {}; }
      attachedChildren.add(child);
      const remove = () => attachedChildren.delete(child);
      child.once?.('exit', remove);
      child.once?.('error', remove);
      return remove;
    },
    listen(port = 0, host = '127.0.0.1') {
      if (failed || expectedClose) return Promise.reject(new Error('Local bridge is closed'));
      if (!Number.isInteger(port) || port < 0 || port > 65535) return Promise.reject(new Error('Invalid loopback port'));
      if (!['127.0.0.1', 'localhost'].includes(host)) {
        return Promise.reject(new Error(`Bridge must bind to loopback only, got: ${host}`));
      }
      return new Promise((resolve, reject) => {
        server.once('error', reject);
        server.listen(port, '127.0.0.1', () => {
          server.removeListener('error', reject);
          const addr = server.address();
          resolve({
            host: addr.address,
            port: addr.port,
            url: `http://${addr.address}:${addr.port}`,
            authUrl: bridgeAuthUrl(addr.address, addr.port, authToken),
            authToken,
          });
        });
      });
    },
    close() {
      expectedClose = true;
      for (const s of clients) {
        try { s.destroy(); } catch { /* ignore */ }
      }
      for (const child of attachedChildren) killChild(child);
      attachedChildren.clear();
      return new Promise((resolve) => {
        if (!server.listening) return resolve();
        server.close(() => resolve());
      });
    },
  };
}

export const IANA_TZ_RE = /^[A-Za-z0-9_+-]+(?:\/[A-Za-z0-9_+-]+){1,2}$/;

const WIN_PEER_KNOWN_MS = 5 * 60_000;
const WIN_PEER_SLACK_MS = 5000;
const WIN_PEER_GRACE_MS = 15_000;

async function winTcpConnections() {
  const netstat = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'netstat.exe');
  const { stdout } = await execFileAsync(netstat, ['-ano', '-p', 'TCP'], {
    windowsHide: true,
    timeout: 10000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const table = new Map();
  for (const m of stdout.matchAll(/^\s*TCP\s+(\S+)\s+(\S+)\s.*?(\d+)\s*$/gm)) {
    table.set(`${m[1]}>${m[2]}`, Number(m[3]));
  }
  return table;
}

async function winProcessTree() {
  const psExe = path.join(process.env.SystemRoot || 'C:\\Windows', 'System32', 'WindowsPowerShell', 'v1.0', 'powershell.exe');
  const script = "$ErrorActionPreference='Stop'; Get-CimInstance Win32_Process -Property ProcessId,ParentProcessId,CreationDate | " +
    "Where-Object { $_.CreationDate } | ForEach-Object { '{0} {1} {2}' -f $_.ProcessId,$_.ParentProcessId,([DateTimeOffset]$_.CreationDate).ToUnixTimeMilliseconds() }";
  const { stdout } = await execFileAsync(psExe, ['-NoProfile', '-NonInteractive', '-Command', script], {
    windowsHide: true,
    timeout: 25000,
    maxBuffer: 16 * 1024 * 1024,
  });
  const table = new Map();
  for (const m of stdout.matchAll(/^(\d+) (\d+) (\d+)\s*$/gm)) {
    table.set(Number(m[1]), { parent: Number(m[2]), at: Number(m[3]) });
  }
  return table;
}

function coalesceAsync(query) {
  let running = null;
  let next = null;
  const start = () => {
    const job = query();
    running = job;
    const clear = () => { if (running === job) running = null; };
    job.then(clear, clear);
    return job;
  };
  return () => {
    if (!running) return start();
    next ||= running.then(() => {}, () => {}).then(() => { next = null; return start(); });
    return next;
  };
}

/**
 * Windows zero-CDP loopback peer verifier (Fail-Closed):
 * Authorizes ONLY connections originating from browser process trees spawned by claude-defender,
 * verified via Windows TCP table (`netstat -ano -p TCP`) + `Win32_Process` parent chain and
 * monotonic `CreationDate` checks (defeating PID reuse). Allows Chrome/Edge to run without
 * `--remote-debugging-pipe` so Google OAuth (`accounts.google.com`) sees a 100% normal browser.
 */
export function createWindowsBrowserPeerGuard({
  connections = winTcpConnections,
  processes = winProcessTree,
  now = Date.now,
} = {}) {
  const roots = new Map(); // pid -> { at, started, ended }
  const known = new Map(); // pid -> { at, until }
  const getTable = coalesceAsync(connections);
  const getTree = coalesceAsync(processes);

  function retire(pid, own) {
    if (roots.get(pid) !== own) return;
    roots.delete(pid);
    known.clear();
  }

  function prune() {
    const t = now();
    for (const [pid, own] of roots) {
      if (own.ended && t - own.ended >= WIN_PEER_GRACE_MS) retire(pid, own);
    }
    for (const [pid, item] of known) {
      if (item.until <= t) known.delete(pid);
    }
  }

  function belongs(all, pid) {
    for (let me = all.get(pid), id = pid, hops = 0; me && hops < 16; hops++) {
      const own = roots.get(id);
      if (own) {
        if (own.ended || Math.abs(me.at - own.at) > WIN_PEER_SLACK_MS) return false;
        own.started ??= me.at;
        return own.started === me.at;
      }
      const up = roots.get(me.parent);
      const parent = all.get(me.parent);
      // Tolerate Chromium self-restart / updater handoff only when original root exited and its PID was not reused
      if (up?.ended) return !parent && me.at >= (up.started ?? up.at - WIN_PEER_SLACK_MS) && me.at <= up.ended;
      if (!parent || parent.at > me.at) return false;
      id = me.parent;
      me = parent;
    }
    return false;
  }

  return {
    add(child) {
      if (!Number.isSafeInteger(child?.pid) || child.pid <= 0) return;
      const own = { at: now(), started: undefined, ended: 0 };
      roots.set(child.pid, own);
      known.clear();
      child.once?.('exit', () => {
        own.ended = now();
        known.clear();
        setTimeout(() => retire(child.pid, own), WIN_PEER_GRACE_MS).unref();
      });
    },
    async allow(socket) {
      prune();
      const { remoteAddress, remotePort, localAddress, localPort } = socket || {};
      if (!roots.size || !remotePort || !localPort) return false;
      const key = `${remoteAddress}:${remotePort}>${localAddress}:${localPort}`;
      const pid = (await getTable()).get(key);
      if (!pid) return false;
      // Always verify the live process creation timestamp against cached { at, until } to defeat PID reuse
      const all = await getTree();
      prune();
      const at = all.get(pid)?.at;
      const saved = known.get(pid);
      if (!Number.isFinite(at) || at <= 0 || !roots.size) return false;
      if (saved && saved.until > now()) return saved.at === at;
      known.delete(pid);
      if (!belongs(all, pid)) return false;
      known.set(pid, { at, until: now() + WIN_PEER_KNOWN_MS });
      return true;
    },
  };
}

/**
 * Attach to an isolated Chromium/Chrome/Edge process launched with `--remote-debugging-pipe`
 * (stdio[3] = write to browser, stdio[4] = read from browser):
 *  - Recursively auto-attaches `page`, `iframe` (OOPIFs such as Cloudflare Turnstile / Google OAuth),
 *    `service_worker`, and `worker` targets so sub-targets never stall on HTTP 407.
 *  - Supplies Basic credentials ONLY for the exact loopback bridge origin and realm.
 *  - Applies `Emulation.setTimezoneOverride` per target so Windows Chrome aligns `Intl` / `Date`
 *    timezone with the exit IP even though Chromium on Windows ignores `env.TZ`.
 *  - Fail-Closed on corrupted JSON framing or pipe close; fault-tolerant on transient detached-session
 *    events during OAuth `COOP: same-origin` process swaps.
 */
export function attachBrowserCdp(child, {
  origin = '',
  authToken = '',
  realm = 'claude-defender-loopback',
  targetUrl = '',
  timezone = '',
  attachChild = null,
} = {}) {
  const input = child?.stdio?.[3];
  const output = child?.stdio?.[4];
  const stop = () => {
    if (child && child.exitCode == null && child.signalCode == null) {
      try { child.kill?.('SIGKILL'); } catch { /* already exited */ }
    }
  };
  if (!input || !output) {
    stop();
    throw new Error('无法建立隔离浏览器 CDP 认证管道（缺少 stdio[3]/stdio[4]）');
  }
  attachChild?.(child);
  const normalizedOrigin = String(origin || '').replace(/\/$/, '').toLowerCase();
  const handleAuth = Boolean(authToken && normalizedOrigin);
  const cleanTz = typeof timezone === 'string' && IANA_TZ_RE.test(timezone.trim()) ? timezone.trim() : '';
  const authTypes = new Set(['page', 'iframe', 'service_worker', 'worker']);
  let id = 0;
  let buf = '';
  let firstPage = Boolean(targetUrl);

  const send = (method, params, sessionId) => {
    if (input.destroyed || input.writableEnded || !input.writable) return false;
    try {
      input.write(JSON.stringify({ id: ++id, method, params, ...(sessionId ? { sessionId } : {}) }) + '\0');
      return true;
    } catch {
      return false;
    }
  };

  const onMessage = (msg) => {
    if (!msg || typeof msg !== 'object' || !msg.method) return;
    const { method, params = {}, sessionId } = msg;
    if (method === 'Target.attachedToTarget') {
      const session = params.sessionId;
      const type = params.targetInfo?.type;
      if (session && authTypes.has(type)) {
        if (handleAuth) send('Fetch.enable', { handleAuthRequests: true }, session);
        if (cleanTz) send('Emulation.setTimezoneOverride', { timezoneId: cleanTz }, session);
        if (type === 'page' || type === 'iframe') {
          send('Target.setAutoAttach', {
            autoAttach: true,
            waitForDebuggerOnStart: true,
            flatten: true,
            filter: [{ type: 'iframe' }, { type: 'worker' }, { type: 'service_worker' }],
          }, session);
        }
        if (firstPage && type === 'page') {
          firstPage = false;
          send('Page.navigate', { url: targetUrl }, session);
        }
      }
      if (session) send('Runtime.runIfWaitingForDebugger', {}, session);
    } else if (method === 'Fetch.requestPaused') {
      if (params.requestId) send('Fetch.continueRequest', { requestId: params.requestId }, sessionId);
    } else if (method === 'Fetch.authRequired') {
      const a = params.authChallenge;
      if (!params.requestId || !a || typeof a !== 'object') return;
      const challengeOrigin = String(a.origin || '').replace(/\/$/, '').toLowerCase();
      const local = handleAuth &&
        a.source === 'Proxy' &&
        challengeOrigin === normalizedOrigin &&
        String(a.scheme || '').toLowerCase() === 'basic' &&
        a.realm === realm;
      const authChallengeResponse = local
        ? { response: 'ProvideCredentials', username: 'bridge', password: authToken }
        : { response: a.source === 'Proxy' ? 'CancelAuth' : 'Default' };
      send('Fetch.continueWithAuth', { requestId: params.requestId, authChallengeResponse }, sessionId);
    }
  };

  for (const stream of [input, output]) {
    stream.on('error', stop);
    stream.once('close', stop);
  }
  output.setEncoding('utf8');
  output.on('data', (chunk) => {
    buf += chunk;
    if (buf.length > 8 * 1024 * 1024) return stop();
    let end;
    while ((end = buf.indexOf('\0')) >= 0) {
      const frame = buf.slice(0, end);
      buf = buf.slice(end + 1);
      let parsed;
      try { parsed = JSON.parse(frame); } catch { return stop(); }
      try { onMessage(parsed); } catch { /* 单个已销毁会话事件不误杀整个隔离浏览器 */ }
    }
  });

  send('Target.setAutoAttach', {
    autoAttach: true,
    waitForDebuggerOnStart: true,
    flatten: true,
    filter: [{ type: 'page' }, { type: 'iframe' }, { type: 'service_worker' }, { type: 'worker' }],
  });
}

function parseCliArgs(argv) {
  const args = {
    upstream: process.env.DEFENDER_UPSTREAM_PROXY || '',
    upstreamArg: false,
    upstreamFile: '',
    authFile: '',
    host: '127.0.0.1',
    port: 0,
    frontPort: 0,
    timeoutMs: 15000,
    connectTimeoutMs: 15000,
    idleTimeoutMs: 60000,
    maxConnections: 64,
    injectPrivacy: true,
    printPort: false,
    exec: false,
    cmd: [],
    help: false,
  };
  for (let i = 0; i < argv.length; i++) {
    const a = argv[i];
    if (a === '--') {
      args.cmd = argv.slice(i + 1);
      break;
    }
    if (a === '-h' || a === '--help') args.help = true;
    else if (a === '--upstream') { args.upstream = argv[++i] || ''; args.upstreamArg = true; }
    else if (a === '--upstream-file') args.upstreamFile = argv[++i] || '';
    else if (a === '--auth-file') args.authFile = argv[++i] || '';
    else if (a === '--host') args.host = argv[++i] || '127.0.0.1';
    else if (a === '--port') args.port = Number(argv[++i] || 0);
    else if (a === '--front-port') args.frontPort = Number(argv[++i] || 0);
    else if (a === '--timeout-ms') args.timeoutMs = Number(argv[++i] || 15000);
    else if (a === '--connect-timeout-ms') args.connectTimeoutMs = Number(argv[++i] || args.timeoutMs);
    else if (a === '--idle-timeout-ms') args.idleTimeoutMs = Number(argv[++i] || 60000);
    else if (a === '--max-connections') args.maxConnections = Number(argv[++i] || 64);
    else if (a === '--no-privacy-env') args.injectPrivacy = false;
    else if (a === '--print-port') args.printPort = true;
    else if (a === '--exec') args.exec = true;
    else throw new Error('Unknown option');
  }
  return args;
}

function printHelp() {
  console.log(`Claude Defender · Zero-Dependency SOCKS5H/HTTP Fail-Closed Local Bridge

Usage:
  node scripts/socks5-http-bridge.mjs --upstream <url-without-credentials> [--port 18080]
  node scripts/socks5-http-bridge.mjs --upstream-file <0600-file> [--port 18080]
  DEFENDER_UPSTREAM_PROXY="<url>" node scripts/socks5-http-bridge.mjs --exec -- <command> [args...]

Options:
  --upstream <url>       Upstream proxy URL without credentials
  --upstream-file <path> Read upstream URL from first non-comment line of a private 0600 file
  --port <num>           Local loopback port to bind (default: 0 = ephemeral in --exec mode, 18080 in daemon)
  --front-port <num>     Dedicated local AI-front loopback port (e.g. 17897) for double-hop dial (forbids 7890-7904/17904)
  --host <addr>          Loopback bind host (default: 127.0.0.1)
  --timeout-ms <ms>      Upstream dial timeout in ms (default: 15000)
  --connect-timeout-ms <ms>  Local/upstream connection timeout (default: 15000)
  --idle-timeout-ms <ms>     Tunnel idle timeout (default: 60000)
  --max-connections <num>    Maximum concurrent tunnels (default: 64)
  --auth-file <file>     Write the daemon token to a new private file (Basic username bridge)
  --print-port           Print only the bound local HTTP URL (http://127.0.0.1:<port>) to stdout
  --exec                 Start ephemeral bridge, run command after -- with HTTP_PROXY/HTTPS_PROXY, then exit
  --no-privacy-env       Do not inject DISABLE_TELEMETRY / DISABLE_ERROR_REPORTING / DISABLE_BUG_COMMAND
`);
}

async function main() {
  const args = parseCliArgs(process.argv.slice(2));
  if (args.help) {
    printHelp();
    process.exit(0);
  }
  let upstream = args.upstream;
  if (args.upstreamFile) {
    if (args.upstreamArg) throw new Error('--upstream 与 --upstream-file 只能二选一');
    const file = path.resolve(args.upstreamFile);
    const stat = fs.lstatSync(file);
    if (!stat.isFile()) throw new Error('--upstream-file 不是普通文件');
    if (process.platform !== 'win32' && (stat.mode & 0o077) !== 0) throw new Error('--upstream-file 权限必须为 0600');
    const content = fs.readFileSync(file, 'utf8');
    const line = content.split(/\r?\n/).map((l) => l.trim()).find((l) => l && !l.startsWith('#'));
    upstream = line || '';
  } else if (args.upstreamArg) {
    const parsed = parseUpstreamUrl(upstream);
    if (parsed.username || parsed.password) throw new Error('含凭据代理不得放在命令行，请写入权限为 0600 的文件后使用 --upstream-file');
  }
  if (!upstream) {
    console.error('[socks5-http-bridge] Missing --upstream, --upstream-file, or DEFENDER_UPSTREAM_PROXY');
    process.exit(2);
  }

  let child = null;
  let fatal = false;
  const bridge = createSocks5HttpBridge(upstream, {
    frontPort: args.frontPort,
    timeoutMs: args.timeoutMs, connectTimeoutMs: args.connectTimeoutMs,
    idleTimeoutMs: args.idleTimeoutMs, maxConnections: args.maxConnections,
    onFatal: () => { fatal = true; process.exitCode = 1; },
  });
  const bindPort = args.exec ? args.port : (args.port || 18080);
  const bound = await bridge.listen(bindPort, args.host);

  if (args.exec) {
    if (!args.cmd.length) {
      await bridge.close();
      console.error('[socks5-http-bridge] --exec requires a command after --');
      process.exit(2);
    }
    const childEnv = { ...process.env };
    for (const k of Object.keys(childEnv)) {
      if (/^(?:(?:http|https|all|no)_proxy|DEFENDER_UPSTREAM_PROXY)$/i.test(k)) delete childEnv[k];
    }
    childEnv.ALL_PROXY = childEnv.all_proxy = bound.authUrl;
    childEnv.HTTP_PROXY = bound.authUrl;
    childEnv.HTTPS_PROXY = bound.authUrl;
    childEnv.http_proxy = bound.authUrl;
    childEnv.https_proxy = bound.authUrl;
    childEnv.NO_PROXY = '127.0.0.1,localhost';
    childEnv.no_proxy = '127.0.0.1,localhost';
    if (args.injectPrivacy) {
      Object.assign(childEnv, CLAUDE_PRIVACY_ENV);
    }

    const [bin, ...cmdArgs] = args.cmd;
    child = spawnSafeCommand(bin, cmdArgs, { stdio: 'inherit', env: childEnv });
    bridge.attachChild(child);
    const forwardSig = (sig) => {
      try { child.kill(sig); } catch { /* ignore */ }
    };
    process.on('SIGINT', () => forwardSig('SIGINT'));
    process.on('SIGTERM', () => forwardSig('SIGTERM'));

    child.once('error', async (err) => {
      console.error(`[socks5-http-bridge] Failed to launch ${bin}: ${err.message}`);
      await bridge.close();
      process.exit(1);
    });
    child.once('exit', async (code, signal) => {
      await bridge.close();
      process.exit(fatal ? 1 : code ?? (signal ? 128 : 0));
    });
    return;
  }

  // 常驻模式通过专用文件交付令牌，不在日志中显示带认证的 URL。
  const authFile = path.resolve(args.authFile || path.join(os.homedir(), '.claude-defender', 'bridge-' + bound.port + '.token'));
  fs.mkdirSync(path.dirname(authFile), { recursive: true, mode: 0o700 });
  fs.writeFileSync(authFile, bound.authToken, { flag: 'wx', mode: 0o600 });
  const cleanup = () => {
    try { if (fs.readFileSync(authFile, 'utf8') === bound.authToken) fs.unlinkSync(authFile); } catch { /* already removed */ }
  };
  process.once('exit', cleanup);
  if (args.printPort) {
    console.log(bound.url);
  } else {
    console.log(
      `[socks5-http-bridge] Listening on ${bound.url} (Fail-Closed, IPv4-Only, Remote DNS)`,
    );
  }
  const shutdown = async () => {
    await bridge.close();
    process.exit(0);
  };
  process.on('SIGINT', shutdown);
  process.on('SIGTERM', shutdown);
}

const isEntry =
  process.argv[1] &&
  path.resolve(process.argv[1]) === path.resolve(fileURLToPath(import.meta.url));
if (isEntry) {
  main().catch((err) => {
    console.error(`[socks5-http-bridge] Fatal: ${err.message}`);
    process.exit(1);
  });
}
