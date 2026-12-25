#!/usr/bin/env node
/**
 * whitelist-ipv4-guard.mjs — Zero-dependency local IPv4-Only HTTP CONNECT + SOCKS5 guard
 *
 * Solves the dual-stack remote SSH outbound IPv6 trap:
 *   When a remote SSH VPS (e.g. Linode/Akamai US Whitelist IPv4) is dual-stack, sending a domain name
 *   (e.g. claude.ai / api.anthropic.com / cloudflare.com) causes remote sshd to resolve AAAA first and
 *   exit via IPv6 (often a RIPE/EU-allocated block like 2a01:7e03::) instead of the whitelisted IPv4!
 *
 * How it works:
 *   1. Listens on 127.0.0.1:7904 (auto-detects HTTP/HTTPS CONNECT and SOCKS5 on the same port).
 *   2. Resolves domain targets to IPv4 ONLY (Type A) via Cloudflare DoH (1.1.1.1) / Google DoH (8.8.8.8),
 *      STRICTLY tunneled through upstream Clash raw port (default 127.0.0.1:17904) — zero local DNS leak.
 *   3. Rejects raw IPv6 literal destinations (HTTP 403 / SOCKS5 0x02).
 *   4. Sends CONNECT <resolved-ipv4>:<port> to upstream so remote sshd MUST exit via IPv4.
 *      (Requires Clash sniffer override-destination: false so Mihomo doesn't rewrite IPv4 back to hostname.)
 *   5. Strictly Fail-Closed: never connects to external hosts directly.
 *
 * Env vars:
 *   WHITELIST_GUARD_HOST=127.0.0.1
 *   WHITELIST_GUARD_PORT=7904
 *   WHITELIST_UPSTREAM_HOST=127.0.0.1
 *   WHITELIST_UPSTREAM_PORT=17904
 */

import net from 'node:net';
import tls from 'node:tls';
import http from 'node:http';
import https from 'node:https';
import fs from 'node:fs';
import path from 'node:path';
import os from 'node:os';

const LISTEN_HOST = process.env.WHITELIST_GUARD_HOST || '127.0.0.1';
const LISTEN_PORT = Number(process.env.WHITELIST_GUARD_PORT || 7904);
const UPSTREAM_HOST = process.env.WHITELIST_UPSTREAM_HOST || '127.0.0.1';
const UPSTREAM_PORT = Number(process.env.WHITELIST_UPSTREAM_PORT || 17904);
const DOH_SERVERS = [
  { ip: '1.1.1.1', servername: 'cloudflare-dns.com', pathPrefix: '/dns-query' },
  { ip: '8.8.8.8', servername: 'dns.google', pathPrefix: '/resolve' },
];

const DNS_CACHE = new Map();
const INFLIGHT_DNS = new Map();
const LOG_FILE = path.join(os.homedir(), '.claude-defender', 'whitelist-ipv4-guard.log');

function logGuard(level, msg) {
  const line = `[${new Date().toISOString()}] [${level}] ${msg}\n`;
  try {
    fs.mkdirSync(path.dirname(LOG_FILE), { recursive: true });
    try {
      const st = fs.statSync(LOG_FILE);
      if (st.size > 512 * 1024) fs.truncateSync(LOG_FILE, 0);
    } catch { /* file may not exist yet */ }
    fs.appendFileSync(LOG_FILE, line, 'utf8');
  } catch { /* ignore logging failure */ }
  if (level === 'ERROR') console.error(line.trimEnd());
}

function safeDestroy(sock) {
  if (!sock) return;
  try {
    if (!sock.destroyed) sock.destroy();
  } catch { /* ignore */ }
}

function attachNoopError(sock) {
  if (!sock || typeof sock.on !== 'function') return;
  if (sock.listenerCount('error') === 0) {
    sock.on('error', () => { /* prevent unhandled socket error crash */ });
  }
}

function isIPv4(host) {
  return net.isIP(host) === 4;
}

function isIPv6(host) {
  return net.isIP(String(host || '').replace(/^\[|\]$/g, '')) === 6;
}

function connectUpstream(targetIp, targetPort, timeoutMs = 15000) {
  return new Promise((resolve, reject) => {
    let settled = false;
    const req = http.request({
      host: UPSTREAM_HOST,
      port: UPSTREAM_PORT,
      method: 'CONNECT',
      path: `${targetIp}:${targetPort}`,
      headers: { Host: `${targetIp}:${targetPort}` },
    });
    const finish = (err, socket, head) => {
      if (settled) {
        if (socket) {
          attachNoopError(socket);
          safeDestroy(socket);
        }
        return;
      }
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { req.destroy(); } catch { /* ignore */ }
        if (socket) {
          attachNoopError(socket);
          safeDestroy(socket);
        }
        reject(err);
      } else {
        attachNoopError(socket);
        socket.setNoDelay(true);
        socket.setKeepAlive(true, 15000);
        if (head && head.length) socket.unshift(head);
        resolve(socket);
      }
    };
    const timer = setTimeout(() => finish(new Error('Upstream CONNECT timeout')), timeoutMs);
    req.once('error', (err) => finish(err));
    req.once('connect', (res, socket, head) => {
      attachNoopError(socket);
      if (res.statusCode !== 200) {
        safeDestroy(socket);
        return finish(new Error(`Upstream rejected CONNECT: HTTP ${res.statusCode}`));
      }
      finish(null, socket, head);
    });
    req.end();
  });
}

async function queryDohOverUpstream(doh, hostname, timeoutMs = 10000) {
  const tunnel = await connectUpstream(doh.ip, 443, timeoutMs);
  return new Promise((resolve, reject) => {
    let settled = false;
    let req = null;
    let tlsSock = null;
    const finish = (err, data) => {
      if (settled) return;
      settled = true;
      clearTimeout(timer);
      if (err) {
        try { req?.destroy(); } catch { /* ignore */ }
        safeDestroy(tlsSock);
        safeDestroy(tunnel);
        reject(err);
      } else {
        safeDestroy(tlsSock);
        safeDestroy(tunnel);
        resolve(data);
      }
    };
    tunnel.on('error', (e) => finish(e));
    const timer = setTimeout(() => finish(new Error('DoH query timeout')), timeoutMs);
    req = https.request(
      {
        host: doh.servername,
        port: 443,
        path: `${doh.pathPrefix}?name=${encodeURIComponent(hostname)}&type=A`,
        method: 'GET',
        headers: {
          Host: doh.servername,
          Accept: 'application/dns-json',
          'User-Agent': 'curl/8.7.1',
          Connection: 'close',
        },
        createConnection: () => {
          tlsSock = tls.connect({ socket: tunnel, servername: doh.servername, ALPNProtocols: ['http/1.1'] });
          tlsSock.on('error', (e) => finish(e));
          return tlsSock;
        },
      },
      (res) => {
        const chunks = [];
        let total = 0;
        res.on('data', (c) => {
          total += c.length;
          if (total <= 65536) chunks.push(c);
        });
        res.on('end', () => {
          if ((res.statusCode || 0) < 200 || (res.statusCode || 0) >= 300) {
            return finish(new Error(`DoH HTTP ${res.statusCode}`));
          }
          try {
            const parsed = JSON.parse(Buffer.concat(chunks).toString('utf8'));
            const answers = Array.isArray(parsed.Answer) ? parsed.Answer : [];
            const v4 = answers
              .filter((a) => a && a.type === 1 && typeof a.data === 'string' && isIPv4(a.data.trim()))
              .map((a) => ({ ip: a.data.trim(), ttl: Number(a.TTL) || 60 }));
            if (!v4.length) return finish(new Error(`No IPv4 A record for ${hostname}`));
            const minTtl = Math.max(30, Math.min(300, Math.min(...v4.map((x) => x.ttl))));
            finish(null, { ips: v4.map((x) => x.ip), ttl: minTtl });
          } catch (e) {
            finish(e);
          }
        });
        res.on('error', (e) => finish(e));
      },
    );
    req.on('error', (e) => finish(e));
    req.end();
  });
}

async function resolveIPv4Strict(rawHost) {
  const host = String(rawHost || '').trim().replace(/^\[|\]$/g, '').toLowerCase();
  if (!host) throw new Error('Empty host');
  if (isIPv4(host)) return host;
  if (isIPv6(host)) {
    const err = new Error(`IPv6 destination blocked by IPv4-Only guard: ${host}`);
    err.code = 'IPV6_BLOCKED';
    throw err;
  }
  if (host === 'localhost') return '127.0.0.1';

  const now = Date.now();
  const cached = DNS_CACHE.get(host);
  if (cached && cached.expiresAt > now && cached.ips.length > 0) return cached.ips[0];

  let promise = INFLIGHT_DNS.get(host);
  if (!promise) {
    promise = (async () => {
      let lastErr = null;
      for (const doh of DOH_SERVERS) {
        try {
          const res = await queryDohOverUpstream(doh, host);
          DNS_CACHE.set(host, { ips: res.ips, expiresAt: Date.now() + res.ttl * 1000 });
          if (DNS_CACHE.size > 2000) {
            const firstKey = DNS_CACHE.keys().next().value;
            if (firstKey) DNS_CACHE.delete(firstKey);
          }
          return res.ips;
        } catch (err) {
          lastErr = err;
        }
      }
      throw lastErr || new Error(`Failed to resolve IPv4 for ${host}`);
    })().finally(() => INFLIGHT_DNS.delete(host));
    INFLIGHT_DNS.set(host, promise);
  }
  const ips = await promise;
  return ips[0];
}

function parseAuthority(authority, defaultPort = 443) {
  const str = String(authority || '').trim();
  if (str.startsWith('[')) {
    const end = str.indexOf(']');
    if (end === -1) return null;
    const host = str.slice(1, end);
    const port = str[end + 1] === ':' ? Number(str.slice(end + 2)) : defaultPort;
    return { host, port };
  }
  const idx = str.lastIndexOf(':');
  if (idx === -1) return { host: str, port: defaultPort };
  const host = str.slice(0, idx);
  const port = Number(str.slice(idx + 1));
  if (!host || !Number.isInteger(port) || port < 1 || port > 65535) return null;
  return { host, port };
}

function pipeBidirectional(a, b) {
  if (a.destroyed || b.destroyed) {
    safeDestroy(a);
    safeDestroy(b);
    return;
  }
  a.setNoDelay(true);
  b.setNoDelay(true);
  a.setKeepAlive(true, 15000);
  b.setKeepAlive(true, 15000);
  const closeBoth = () => {
    safeDestroy(a);
    safeDestroy(b);
  };
  a.on('error', closeBoth);
  b.on('error', closeBoth);
  a.once('close', closeBoth);
  b.once('close', closeBoth);
  a.pipe(b);
  b.pipe(a);
}

function handleHttpSocket(clientSock, initialChunk) {
  let buf = initialChunk;
  let handled = false;
  const onData = async (chunk) => {
    if (handled) return;
    buf = Buffer.concat([buf, chunk]);
    if (buf.length > 65536) {
      handled = true;
      clientSock.end('HTTP/1.1 431 Request Header Fields Too Large\r\n\r\n');
      return;
    }
    const headerEnd = buf.indexOf('\r\n\r\n');
    if (headerEnd === -1) return;
    handled = true;
    clientSock.removeListener('data', safeOnData);

    const headerStr = buf.subarray(0, headerEnd).toString('latin1');
    const rest = buf.subarray(headerEnd + 4);
    const lines = headerStr.split('\r\n');
    const m = /^([A-Z]+)\s+(\S+)\s+HTTP\/(1\.[01])$/.exec(lines[0] || '');
    if (!m) {
      clientSock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    const [, method, target, httpVer] = m;
    if (method === 'CONNECT') {
      const auth = parseAuthority(target, 443);
      if (!auth) {
        clientSock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
        return;
      }
      try {
        const ipv4 = await resolveIPv4Strict(auth.host);
        if (clientSock.destroyed) return;
        const upstreamSock = await connectUpstream(ipv4, auth.port);
        if (clientSock.destroyed) {
          safeDestroy(upstreamSock);
          return;
        }
        clientSock.write(`HTTP/${httpVer} 200 Connection Established\r\n\r\n`);
        if (rest.length) upstreamSock.write(rest);
        pipeBidirectional(clientSock, upstreamSock);
      } catch (err) {
        const status = err?.code === 'IPV6_BLOCKED' ? '403 Forbidden' : '502 Bad Gateway';
        try {
          if (!clientSock.destroyed) {
            clientSock.end(`HTTP/${httpVer} ${status}\r\nConnection: close\r\n\r\n${err?.message || 'Proxy error'}\n`);
          }
        } catch { /* ignore */ }
      }
      return;
    }

    let parsedUrl;
    try { parsedUrl = new URL(target); } catch {
      clientSock.end('HTTP/1.1 400 Bad Request\r\n\r\n');
      return;
    }
    const targetPort = Number(parsedUrl.port) || (parsedUrl.protocol === 'https:' ? 443 : 80);
    const relPath = (parsedUrl.pathname || '/') + (parsedUrl.search || '');
    const outHeaders = lines.slice(1).filter((l) => l && !/^proxy-connection:/i.test(l) && !/^proxy-authorization:/i.test(l));
    if (!outHeaders.some((l) => /^host:/i.test(l))) outHeaders.unshift(`Host: ${parsedUrl.host}`);
    const rebuiltHead = Buffer.from(`${method} ${relPath} HTTP/${httpVer}\r\n${outHeaders.join('\r\n')}\r\n\r\n`, 'latin1');

    try {
      const ipv4 = await resolveIPv4Strict(parsedUrl.hostname);
      if (clientSock.destroyed) return;
      const upstreamSock = await connectUpstream(ipv4, targetPort);
      if (clientSock.destroyed) {
        safeDestroy(upstreamSock);
        return;
      }
      upstreamSock.write(rebuiltHead);
      if (rest.length) upstreamSock.write(rest);
      pipeBidirectional(clientSock, upstreamSock);
    } catch (err) {
      const status = err?.code === 'IPV6_BLOCKED' ? '403 Forbidden' : '502 Bad Gateway';
      try {
        if (!clientSock.destroyed) {
          clientSock.end(`HTTP/${httpVer} ${status}\r\nConnection: close\r\n\r\n${err?.message || 'Proxy error'}\n`);
        }
      } catch { /* ignore */ }
    }
  };
  const safeOnData = (chunk) => {
    void onData(chunk).catch(() => safeDestroy(clientSock));
  };
  clientSock.on('data', safeOnData);
  safeOnData(Buffer.alloc(0));
}

function handleSocks5Socket(clientSock, initialChunk) {
  let buf = initialChunk;
  let stage = 'greeting';
  const sendSocksReply = (rep) => {
    try { clientSock.write(Buffer.from([0x05, rep, 0x00, 0x01, 0, 0, 0, 0, 0, 0])); } catch { /* ignore */ }
  };
  const onData = async (chunk) => {
    buf = Buffer.concat([buf, chunk]);
    if (stage === 'greeting') {
      if (buf.length < 2) return;
      const nmethods = buf[1];
      if (buf.length < 2 + nmethods) return;
      buf = buf.subarray(2 + nmethods);
      stage = 'request';
      clientSock.write(Buffer.from([0x05, 0x00]));
    }
    if (stage === 'request') {
      if (buf.length < 4) return;
      const [ver, cmd, , atyp] = buf;
      if (ver !== 0x05 || cmd !== 0x01) { sendSocksReply(0x07); clientSock.end(); return; }
      let host = '';
      let need = 0;
      if (atyp === 0x01) {
        need = 10;
        if (buf.length < need) return;
        host = `${buf[4]}.${buf[5]}.${buf[6]}.${buf[7]}`;
      } else if (atyp === 0x03) {
        if (buf.length < 5) return;
        const len = buf[4];
        need = 7 + len;
        if (buf.length < need) return;
        host = buf.subarray(5, 5 + len).toString('utf8');
      } else if (atyp === 0x04) {
        sendSocksReply(0x02);
        clientSock.end();
        return;
      } else {
        sendSocksReply(0x08);
        clientSock.end();
        return;
      }
      const port = buf.readUInt16BE(need - 2);
      const rest = buf.subarray(need);
      stage = 'bridged';
      clientSock.removeListener('data', safeOnData);
      try {
        const ipv4 = await resolveIPv4Strict(host);
        if (clientSock.destroyed) return;
        const upstreamSock = await connectUpstream(ipv4, port);
        if (clientSock.destroyed) {
          safeDestroy(upstreamSock);
          return;
        }
        sendSocksReply(0x00);
        if (rest.length) upstreamSock.write(rest);
        pipeBidirectional(clientSock, upstreamSock);
      } catch (err) {
        sendSocksReply(err?.code === 'IPV6_BLOCKED' ? 0x02 : 0x04);
        try {
          if (!clientSock.destroyed) clientSock.end();
        } catch { /* ignore */ }
      }
    }
  };
  const safeOnData = (chunk) => {
    void onData(chunk).catch(() => safeDestroy(clientSock));
  };
  clientSock.on('data', safeOnData);
  safeOnData(Buffer.alloc(0));
}

process.on('uncaughtException', (err) => {
  logGuard('ERROR', `uncaughtException: ${err?.stack || err?.message || err}`);
});

process.on('unhandledRejection', (reason) => {
  logGuard('ERROR', `unhandledRejection: ${reason?.stack || reason?.message || reason}`);
});

const server = net.createServer((clientSock) => {
  clientSock.setNoDelay(true);
  clientSock.on('error', () => { /* ignore client reset/broken pipe */ });
  clientSock.once('data', (firstChunk) => {
    if (!firstChunk || !firstChunk.length) return;
    if (firstChunk[0] === 0x05) handleSocks5Socket(clientSock, firstChunk);
    else handleHttpSocket(clientSock, firstChunk);
  });
});

server.on('error', (err) => {
  if (err?.code === 'EADDRINUSE') {
    console.error(`[whitelist-ipv4-guard] ${LISTEN_HOST}:${LISTEN_PORT} already in use; exiting.`);
    process.exit(0);
  }
  logGuard('ERROR', `server error: ${err?.stack || err?.message || err}`);
  process.exit(1);
});

server.listen(LISTEN_PORT, LISTEN_HOST, () => {
  try {
    const pidFile = path.join(os.homedir(), '.claude-defender', 'whitelist-ipv4-guard.pid');
    fs.mkdirSync(path.dirname(pidFile), { recursive: true });
    fs.writeFileSync(pidFile, String(process.pid), 'utf8');
  } catch { /* ignore */ }
  console.log(`[whitelist-ipv4-guard] ${LISTEN_HOST}:${LISTEN_PORT} -> ${UPSTREAM_HOST}:${UPSTREAM_PORT} (IPv4-Only)`);
});
