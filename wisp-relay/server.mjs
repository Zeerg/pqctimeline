import crypto from 'node:crypto';
import dns from 'node:dns/promises';
import http from 'node:http';
import net from 'node:net';
import { WebSocketServer } from 'ws';

const PORT = Number(process.env.PORT || 8080);
const REGION = process.env.FLY_REGION || 'local';
const ALLOWED_PORTS = new Set(
  (process.env.ALLOWED_PORTS || '443')
    .split(',')
    .map((s) => Number(s.trim()))
    .filter((n) => Number.isInteger(n) && n > 0 && n <= 65535)
);
const ALLOWED_ORIGINS = (
  process.env.ALLOWED_ORIGINS || 'https://pqctimeline.com,http://localhost,http://127.0.0.1'
)
  .split(',')
  .map((s) => s.trim().toLowerCase())
  .filter(Boolean);

const REQUIRE_POW = process.env.REQUIRE_POW !== '0';
const POW_DIFFICULTY = Math.max(8, Math.min(24, Number(process.env.POW_DIFFICULTY || 18)));
const REQUIRE_TLS = process.env.REQUIRE_TLS !== '0';
const ALLOW_PRIVATE_TARGETS = process.env.ALLOW_PRIVATE_TARGETS === '1'; // local test harness only

const TOKEN_SECRET = process.env.TOKEN_SECRET
  ? Buffer.from(process.env.TOKEN_SECRET, 'utf8')
  : crypto.randomBytes(32);

const CHALLENGE_TTL_MS = 2 * 60 * 1000;
const SESSION_TTL_MS = Number(process.env.SESSION_TTL_MS || 45 * 60 * 1000);

const INITIAL_BUFFER = 128;
const MAX_GLOBAL_WS = Number(process.env.MAX_GLOBAL_WS || 40);
const MAX_WS_PER_IP = Number(process.env.MAX_WS_PER_IP || 3);
const MAX_STREAMS_PER_WS = Number(process.env.MAX_STREAMS_PER_WS || 16);
const MAX_STREAMS_PER_MIN = Number(process.env.MAX_STREAMS_PER_MIN || 60);
const MAX_STREAMS_PER_TARGET_MIN = Number(process.env.MAX_STREAMS_PER_TARGET_MIN || 20);
const MAX_CHALLENGES_PER_MIN = Number(process.env.MAX_CHALLENGES_PER_MIN || 30);
const MAX_BYTES_PER_STREAM = Number(process.env.MAX_BYTES_PER_STREAM || 2 * 1024 * 1024);
const MAX_DAILY_BYTES = Number(process.env.MAX_DAILY_BYTES || 1024 * 1024 * 1024); // 1 GiB/day global cap
const CONNECT_TIMEOUT_MS = 12_000;
const STREAM_IDLE_MS = 25_000;
const STREAM_MAX_LIFE_MS = Number(process.env.STREAM_MAX_LIFE_MS || 90_000);

// Wisp v1 packet types & close reasons
const PKT_CONNECT = 0x01;
const PKT_DATA = 0x02;
const PKT_CONTINUE = 0x03;
const PKT_CLOSE = 0x04;
const TYPE_TCP = 0x01;

const CLOSE_VOLUNTARY = 0x02;
const CLOSE_NET_ERR = 0x03;
const CLOSE_INVALID = 0x41;
const CLOSE_UNREACHABLE = 0x42;
const CLOSE_TIMEOUT = 0x43;
const CLOSE_REFUSED = 0x44;
const CLOSE_BLOCKED = 0x48;
const CLOSE_THROTTLED = 0x49;

let egressIp = process.env.EGRESS_IP || '';
async function detectEgressIp() {
  if (egressIp || process.env.SKIP_EGRESS_DETECT === '1') return;
  try {
    const res = await fetch('https://api.ipify.org?format=text', { signal: AbortSignal.timeout(4000) });
    if (res.ok) egressIp = (await res.text()).trim();
  } catch {}
}
detectEgressIp();

function originAllowed(origin) {
  if (!origin) return false;
  const o = String(origin).trim().toLowerCase();
  return ALLOWED_ORIGINS.some(
    (allowed) =>
      o === allowed ||
      ((allowed === 'http://localhost' || allowed === 'http://127.0.0.1') && o.startsWith(`${allowed}:`))
  );
}

function clientIp(req) {
  const fly = req.headers['fly-client-ip'];
  if (typeof fly === 'string' && fly.trim()) return fly.trim();
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

// HMAC helpers for stateless IP-bound PoW challenges & session tokens
function signHmac(msg) {
  return crypto.createHmac('sha256', TOKEN_SECRET).update(msg).digest('base64url');
}

function timingSafeEq(a, b) {
  const ba = Buffer.from(String(a || ''), 'utf8');
  const bb = Buffer.from(String(b || ''), 'utf8');
  if (ba.length !== bb.length) return false;
  return crypto.timingSafeEqual(ba, bb);
}

function createChallenge(ip) {
  const id = crypto.randomBytes(12).toString('base64url');
  const exp = Date.now() + CHALLENGE_TTL_MS;
  const sig = signHmac(`ch|${id}|${exp}|${POW_DIFFICULTY}|${ip}`);
  return { nonce: `${id}.${exp}.${sig}`, difficulty: POW_DIFFICULTY, expiresAt: exp };
}

function verifyLeadingZeroBits(digest, bits) {
  const fullBytes = Math.floor(bits / 8);
  for (let i = 0; i < fullBytes; i++) {
    if (digest[i] !== 0) return false;
  }
  const rem = bits % 8;
  if (rem > 0) {
    const mask = 0xff << (8 - rem);
    if ((digest[fullBytes] & mask) !== 0) return false;
  }
  return true;
}

const usedNonces = new Map(); // nonceId -> expiresAt

function verifyChallengeAndPow(nonce, counter, ip) {
  if (typeof nonce !== 'string' || nonce.length > 200) return false;
  if (typeof counter !== 'number' && typeof counter !== 'string') return false;
  const counterStr = String(counter);
  if (!/^\d{1,16}$/.test(counterStr)) return false;

  const parts = nonce.split('.');
  if (parts.length !== 3) return false;
  const [id, expStr, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  if (usedNonces.has(id)) return false;

  const expectedSig = signHmac(`ch|${id}|${expStr}|${POW_DIFFICULTY}|${ip}`);
  if (!timingSafeEq(sig, expectedSig)) return false;

  const digest = crypto.createHash('sha256').update(`${nonce}:${counterStr}`).digest();
  if (!verifyLeadingZeroBits(digest, POW_DIFFICULTY)) return false;

  usedNonces.set(id, exp);
  return true;
}

function mintSessionToken(ip) {
  const exp = Date.now() + SESSION_TTL_MS;
  const sig = signHmac(`tok|${exp}|${ip}`);
  return { token: `${exp}.${sig}`, expiresAt: exp };
}

function verifySessionToken(token, ip) {
  if (typeof token !== 'string' || token.length > 200) return false;
  const parts = token.split('.');
  if (parts.length !== 2) return false;
  const [expStr, sig] = parts;
  const exp = Number(expStr);
  if (!Number.isFinite(exp) || exp < Date.now()) return false;
  const expectedSig = signHmac(`tok|${expStr}|${ip}`);
  return timingSafeEq(sig, expectedSig);
}

// Block private, loopback, link-local, CGNAT, ULA (incl. Fly internal fdaa::/16), multicast, reserved
function isPrivateOrReserved(ip) {
  if (ALLOW_PRIVATE_TARGETS) return false;
  const fam = net.isIP(ip);
  if (fam === 4) {
    const p = ip.split('.').map(Number);
    if (p.length !== 4 || p.some((n) => !Number.isInteger(n) || n < 0 || n > 255)) return true;
    const [a, b] = p;
    if (a === 0 || a === 10 || a === 127) return true;
    if (a === 100 && b >= 64 && b <= 127) return true;
    if (a === 169 && b === 254) return true;
    if (a === 172 && b >= 16 && b <= 31) return true;
    if (a === 192 && b === 168) return true;
    if (a === 192 && b === 0 && (p[2] === 0 || p[2] === 2)) return true;
    if (a === 198 && (b === 18 || b === 19)) return true;
    if (a === 198 && b === 51 && p[2] === 100) return true;
    if (a === 203 && b === 0 && p[2] === 113) return true;
    if (a >= 224) return true;
    return false;
  }
  if (fam === 6) {
    const lower = ip.toLowerCase();
    if (lower.startsWith('::ffff:')) return isPrivateOrReserved(lower.slice(7));
    if (lower === '::' || lower === '::1') return true;
    const head = parseInt(lower.split(':')[0] || '0', 16);
    if (Number.isNaN(head)) return true;
    if ((head & 0xfe00) === 0xfc00) return true; // fc00::/7 (ULA + Fly fdaa::/16)
    if ((head & 0xffc0) === 0xfe80) return true; // fe80::/10 link-local
    if ((head & 0xff00) === 0xff00) return true; // ff00::/8 multicast
    if (lower.startsWith('2001:db8:')) return true; // documentation
    return false;
  }
  return true;
}

function makePacket(type, streamId, payload) {
  const len = payload ? payload.length : 0;
  const buf = Buffer.allocUnsafe(5 + len);
  buf[0] = type;
  buf.writeUInt32LE(streamId >>> 0, 1);
  if (payload && len > 0) buf.set(payload, 5);
  return buf;
}

function makeContinue(streamId, remaining) {
  const p = Buffer.allocUnsafe(4);
  p.writeUInt32LE(remaining >>> 0, 0);
  return makePacket(PKT_CONTINUE, streamId, p);
}

function makeClose(streamId, reason) {
  return makePacket(PKT_CLOSE, streamId, Buffer.from([reason & 0xff]));
}

// Rate limiters & global daily egress circuit breaker
let activeGlobalWs = 0;
const wsCountByIp = new Map();
const rateByIp = new Map();
const rateByTargetIp = new Map();
const challengeRateByIp = new Map();

let dailyDayKey = new Date().toISOString().slice(0, 10);
let dailyBytesUsed = 0;

function checkDailyBudget(addBytes = 0) {
  const today = new Date().toISOString().slice(0, 10);
  if (today !== dailyDayKey) {
    dailyDayKey = today;
    dailyBytesUsed = 0;
  }
  if (dailyBytesUsed + addBytes > MAX_DAILY_BYTES) return false;
  dailyBytesUsed += addBytes;
  return true;
}

function checkWindowRate(map, key, maxPerMin) {
  const now = Date.now();
  const arr = (map.get(key) || []).filter((t) => now - t < 60_000);
  if (arr.length >= maxPerMin) {
    map.set(key, arr);
    return false;
  }
  arr.push(now);
  map.set(key, arr);
  return true;
}

// Periodic cleanup so maps never leak memory on 256 MB Fly VM
setInterval(() => {
  const now = Date.now();
  for (const [id, exp] of usedNonces) {
    if (exp < now) usedNonces.delete(id);
  }
  for (const m of [rateByIp, rateByTargetIp, challengeRateByIp]) {
    for (const [k, arr] of m) {
      const kept = arr.filter((t) => now - t < 60_000);
      if (kept.length) m.set(k, kept);
      else m.delete(k);
    }
  }
}, 60_000).unref();

function corsHeaders(origin) {
  const h = {
    'Content-Type': 'application/json; charset=utf-8',
    'Cache-Control': 'no-store',
    Vary: 'Origin'
  };
  if (originAllowed(origin)) {
    h['Access-Control-Allow-Origin'] = origin;
    h['Access-Control-Allow-Methods'] = 'GET, POST, OPTIONS';
    h['Access-Control-Allow-Headers'] = 'Content-Type';
  }
  return h;
}

function readJsonBody(req, maxBytes = 4096) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(new Error('Body too large'));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8') || '{}'));
      } catch {
        reject(new Error('Invalid JSON'));
      }
    });
    req.on('error', reject);
  });
}

const server = http.createServer(async (req, res) => {
  const url = (req.url || '/').split('?')[0];
  const origin = req.headers.origin;

  if (req.method === 'OPTIONS' && (url === '/challenge' || url === '/session')) {
    if (!originAllowed(origin)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Origin not allowed' }));
      return;
    }
    res.writeHead(204, corsHeaders(origin));
    res.end();
    return;
  }

  if (url === '/health' || url === '/info') {
    checkDailyBudget(0);
    res.writeHead(200, {
      'Content-Type': 'application/json; charset=utf-8',
      'Access-Control-Allow-Origin': '*',
      'Cache-Control': 'no-store'
    });
    res.end(
      JSON.stringify({
        ok: true,
        service: 'pqctimeline-wisp',
        region: REGION,
        egressIp: egressIp || null,
        allowedPorts: [...ALLOWED_PORTS],
        powRequired: REQUIRE_POW,
        powDifficulty: REQUIRE_POW ? POW_DIFFICULTY : 0,
        tlsOnly: REQUIRE_TLS,
        activeWs: activeGlobalWs,
        maxGlobalWs: MAX_GLOBAL_WS,
        dailyBytesUsed,
        dailyBytesLimit: MAX_DAILY_BYTES,
        docs: 'https://pqctimeline.com/#tools'
      })
    );
    return;
  }

  if (url === '/challenge' && req.method === 'GET') {
    if (!originAllowed(origin)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Origin not allowed' }));
      return;
    }
    const ip = clientIp(req);
    if (!checkWindowRate(challengeRateByIp, ip, MAX_CHALLENGES_PER_MIN)) {
      res.writeHead(429, corsHeaders(origin));
      res.end(JSON.stringify({ error: 'Too many challenges' }));
      return;
    }
    res.writeHead(200, corsHeaders(origin));
    res.end(JSON.stringify(createChallenge(ip)));
    return;
  }

  if (url === '/session' && req.method === 'POST') {
    if (!originAllowed(origin)) {
      res.writeHead(403, { 'Content-Type': 'application/json' });
      res.end(JSON.stringify({ error: 'Origin not allowed' }));
      return;
    }
    const ip = clientIp(req);
    if (!checkWindowRate(challengeRateByIp, ip, MAX_CHALLENGES_PER_MIN)) {
      res.writeHead(429, corsHeaders(origin));
      res.end(JSON.stringify({ error: 'Too many session requests' }));
      return;
    }
    let body;
    try {
      body = await readJsonBody(req);
    } catch (err) {
      res.writeHead(400, corsHeaders(origin));
      res.end(JSON.stringify({ error: err.message }));
      return;
    }
    if (!verifyChallengeAndPow(body.nonce, body.counter, ip)) {
      res.writeHead(403, corsHeaders(origin));
      res.end(JSON.stringify({ error: 'Invalid or expired Proof-of-Work' }));
      return;
    }
    res.writeHead(200, corsHeaders(origin));
    res.end(JSON.stringify(mintSessionToken(ip)));
    return;
  }

  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(
    `pqctimeline.com Wisp v1 relay (region=${REGION}${egressIp ? `, egress=${egressIp}` : ''}).\n` +
      `Port 443 TLS scanning only for https://pqctimeline.com/#tools (PoW=${REQUIRE_POW ? `SHA256/${POW_DIFFICULTY}b` : 'off'}).\n` +
      `Source & abuse reporting: https://github.com/Zeerg/pqctimeline/issues\n`
  );
});

const wss = new WebSocketServer({ noServer: true, maxPayload: 128 * 1024 });

server.on('upgrade', (req, socket, head) => {
  const origin = req.headers.origin;
  if (!originAllowed(origin)) {
    socket.write('HTTP/1.1 403 Forbidden\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const ip = clientIp(req);
  if (REQUIRE_POW) {
    let token = '';
    try {
      token = new URL(req.url || '/', 'http://localhost').searchParams.get('token') || '';
    } catch {}
    if (!verifySessionToken(token, ip)) {
      socket.write('HTTP/1.1 401 Unauthorized\r\nConnection: close\r\n\r\n');
      socket.destroy();
      return;
    }
  }
  if (!checkDailyBudget(0)) {
    socket.write('HTTP/1.1 503 Service Unavailable\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  const cur = wsCountByIp.get(ip) || 0;
  if (cur >= MAX_WS_PER_IP || activeGlobalWs >= MAX_GLOBAL_WS) {
    socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit('connection', ws, req, ip);
  });
});

wss.on('connection', (ws, _req, ip) => {
  activeGlobalWs++;
  wsCountByIp.set(ip, (wsCountByIp.get(ip) || 0) + 1);
  const streams = new Map();

  const sendBin = (buf) => {
    if (ws.readyState === ws.OPEN) ws.send(buf);
  };

  const closeStream = (id, reason = CLOSE_VOLUNTARY, notify = true) => {
    const st = streams.get(id);
    if (!st) return;
    streams.delete(id);
    if (st.timer) clearTimeout(st.timer);
    if (st.lifeTimer) clearTimeout(st.lifeTimer);
    if (st.sock) {
      st.sock.removeAllListeners();
      st.sock.destroy();
    }
    if (notify) sendBin(makeClose(id, reason));
  };

  // Send Wisp v1 initial CONTINUE on stream 0
  sendBin(makeContinue(0, INITIAL_BUFFER));

  ws.on('message', async (raw, isBinary) => {
    if (!isBinary) return;
    const buf = Buffer.isBuffer(raw) ? raw : Buffer.from(raw);
    if (buf.length < 5) return;
    const type = buf[0];
    const id = buf.readUInt32LE(1);
    const payload = buf.subarray(5);

    if (type === PKT_CONNECT) {
      if (id === 0 || streams.has(id) || payload.length < 4) {
        sendBin(makeClose(id, CLOSE_INVALID));
        return;
      }
      if (streams.size >= MAX_STREAMS_PER_WS || !checkWindowRate(rateByIp, ip, MAX_STREAMS_PER_MIN) || !checkDailyBudget(0)) {
        sendBin(makeClose(id, CLOSE_THROTTLED));
        return;
      }
      const streamType = payload[0];
      const port = payload.readUInt16LE(1);
      const host = payload.subarray(3).toString('utf8').trim().toLowerCase();

      if (streamType !== TYPE_TCP || !ALLOWED_PORTS.has(port) || !host || host.length > 253) {
        sendBin(makeClose(id, CLOSE_BLOCKED));
        return;
      }

      const st = {
        sock: null,
        bytes: 0,
        credit: INITIAL_BUFFER,
        queue: [],
        timer: null,
        lifeTimer: null,
        tlsChecked: !REQUIRE_TLS,
        firstBytes: Buffer.alloc(0)
      };
      streams.set(id, st);

      const bumpIdle = () => {
        if (st.timer) clearTimeout(st.timer);
        st.timer = setTimeout(() => closeStream(id, CLOSE_TIMEOUT), STREAM_IDLE_MS);
      };
      bumpIdle();
      st.lifeTimer = setTimeout(() => closeStream(id, CLOSE_TIMEOUT), STREAM_MAX_LIFE_MS);

      let targetIp = '';
      let targetFamily = 4;
      try {
        if (net.isIP(host)) {
          if (isPrivateOrReserved(host)) {
            closeStream(id, CLOSE_BLOCKED);
            return;
          }
          targetIp = host;
          targetFamily = net.isIP(host);
        } else {
          const addrs = await dns.lookup(host, { all: true, verbatim: false });
          if (!addrs.length) {
            closeStream(id, CLOSE_UNREACHABLE);
            return;
          }
          if (addrs.some((a) => isPrivateOrReserved(a.address))) {
            closeStream(id, CLOSE_BLOCKED);
            return;
          }
          const preferred = addrs.find((a) => a.family === 4) || addrs[0];
          targetIp = preferred.address;
          targetFamily = preferred.family;
        }
      } catch {
        closeStream(id, CLOSE_UNREACHABLE);
        return;
      }

      if (!streams.has(id) || ws.readyState !== ws.OPEN) return;

      // Per-destination-IP rate limit (prevents hammering a single target across IPs)
      if (!checkWindowRate(rateByTargetIp, targetIp, MAX_STREAMS_PER_TARGET_MIN)) {
        closeStream(id, CLOSE_THROTTLED);
        return;
      }

      const sock = net.connect({ host: targetIp, port, family: targetFamily });
      st.sock = sock;
      sock.setNoDelay(true);
      sock.setTimeout(CONNECT_TIMEOUT_MS);

      sock.on('connect', () => {
        sock.setTimeout(0);
        bumpIdle();
        while (st.queue.length) {
          const chunk = st.queue.shift();
          sock.write(chunk);
        }
      });

      sock.on('data', (chunk) => {
        bumpIdle();
        st.bytes += chunk.length;
        if (st.bytes > MAX_BYTES_PER_STREAM || !checkDailyBudget(chunk.length)) {
          closeStream(id, CLOSE_THROTTLED);
          return;
        }
        sendBin(makePacket(PKT_DATA, id, chunk));
      });

      sock.on('timeout', () => closeStream(id, CLOSE_TIMEOUT));
      sock.on('end', () => closeStream(id, CLOSE_VOLUNTARY));
      sock.on('close', () => closeStream(id, CLOSE_VOLUNTARY));
      sock.on('error', (err) => {
        const code = err && err.code;
        const reason =
          code === 'ECONNREFUSED'
            ? CLOSE_REFUSED
            : code === 'ETIMEDOUT'
              ? CLOSE_TIMEOUT
              : code === 'ENETUNREACH' || code === 'EHOSTUNREACH'
                ? CLOSE_UNREACHABLE
                : CLOSE_NET_ERR;
        closeStream(id, reason);
      });
    } else if (type === PKT_DATA) {
      const st = streams.get(id);
      if (!st) return;

      // Require TLS Handshake record (0x16 0x03) on first outbound bytes to block raw non-TLS tunnels
      if (!st.tlsChecked && payload.length > 0) {
        st.firstBytes = Buffer.concat([st.firstBytes, payload.subarray(0, 2 - st.firstBytes.length)]);
        if (st.firstBytes.length >= 2) {
          if (st.firstBytes[0] !== 0x16 || st.firstBytes[1] !== 0x03) {
            closeStream(id, CLOSE_BLOCKED);
            return;
          }
          st.tlsChecked = true;
          st.firstBytes = Buffer.alloc(0);
        }
      }

      st.bytes += payload.length;
      if (st.bytes > MAX_BYTES_PER_STREAM || !checkDailyBudget(payload.length)) {
        closeStream(id, CLOSE_THROTTLED);
        return;
      }
      if (st.timer) {
        clearTimeout(st.timer);
        st.timer = setTimeout(() => closeStream(id, CLOSE_TIMEOUT), STREAM_IDLE_MS);
      }
      if (st.sock && !st.sock.connecting && !st.sock.destroyed) {
        st.sock.write(payload);
      } else {
        st.queue.push(Buffer.from(payload));
      }
      st.credit = Math.max(0, st.credit - 1);
      if (st.credit <= INITIAL_BUFFER / 2) {
        st.credit = INITIAL_BUFFER;
        sendBin(makeContinue(id, st.credit));
      }
    } else if (type === PKT_CLOSE) {
      closeStream(id, CLOSE_VOLUNTARY, false);
    }
  });

  ws.on('close', () => {
    activeGlobalWs = Math.max(0, activeGlobalWs - 1);
    for (const id of [...streams.keys()]) closeStream(id, CLOSE_VOLUNTARY, false);
    const next = (wsCountByIp.get(ip) || 1) - 1;
    if (next <= 0) wsCountByIp.delete(ip);
    else wsCountByIp.set(ip, next);
  });

  ws.on('error', () => {
    for (const id of [...streams.keys()]) closeStream(id, CLOSE_VOLUNTARY, false);
  });
});

server.listen(PORT, '0.0.0.0', () => {
  console.log(
    `pqctimeline-wisp listening on :${PORT} (region=${REGION}, ports=${[...ALLOWED_PORTS].join(',')}, ` +
      `pow=${REQUIRE_POW ? POW_DIFFICULTY + 'b' : 'off'}, tlsOnly=${REQUIRE_TLS}, maxWs=${MAX_GLOBAL_WS})`
  );
});
