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

const INITIAL_BUFFER = 128;
const MAX_WS_PER_IP = 3;
const MAX_STREAMS_PER_WS = 16;
const MAX_STREAMS_PER_MIN = 60;
const MAX_BYTES_PER_STREAM = 2 * 1024 * 1024;
const CONNECT_TIMEOUT_MS = 12_000;
const STREAM_IDLE_MS = 25_000;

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
  if (egressIp) return;
  try {
    const res = await fetch('https://api.ipify.org?format=text', { signal: AbortSignal.timeout(4000) });
    if (res.ok) egressIp = (await res.text()).trim();
  } catch {}
}
detectEgressIp();

function originAllowed(origin) {
  if (!origin) return false;
  const o = String(origin).trim().toLowerCase();
  return ALLOWED_ORIGINS.some((allowed) => o === allowed || ((allowed === 'http://localhost' || allowed === 'http://127.0.0.1') && o.startsWith(`${allowed}:`)));
}

function clientIp(req) {
  const fly = req.headers['fly-client-ip'];
  if (typeof fly === 'string' && fly.trim()) return fly.trim();
  const xff = req.headers['x-forwarded-for'];
  if (typeof xff === 'string' && xff.trim()) return xff.split(',')[0].trim();
  return req.socket.remoteAddress || 'unknown';
}

// Block private, loopback, link-local, CGNAT, ULA (incl. Fly internal fdaa::/16), multicast, reserved
function isPrivateOrReserved(ip) {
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

const wsCountByIp = new Map();
const rateByIp = new Map();

function checkRate(ip) {
  const now = Date.now();
  const arr = (rateByIp.get(ip) || []).filter((t) => now - t < 60_000);
  if (arr.length >= MAX_STREAMS_PER_MIN) {
    rateByIp.set(ip, arr);
    return false;
  }
  arr.push(now);
  rateByIp.set(ip, arr);
  return true;
}

const server = http.createServer((req, res) => {
  const url = (req.url || '/').split('?')[0];
  if (url === '/health' || url === '/info') {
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
        docs: 'https://pqctimeline.com/#tools'
      })
    );
    return;
  }
  res.writeHead(200, { 'Content-Type': 'text/plain; charset=utf-8' });
  res.end(
    `pqctimeline.com Wisp v1 relay (region=${REGION}${egressIp ? `, egress=${egressIp}` : ''}).\n` +
      `Port 443 TLS scanning only for https://pqctimeline.com/#tools.\n` +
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
  const cur = wsCountByIp.get(ip) || 0;
  if (cur >= MAX_WS_PER_IP) {
    socket.write('HTTP/1.1 429 Too Many Requests\r\nConnection: close\r\n\r\n');
    socket.destroy();
    return;
  }
  wss.handleUpgrade(req, socket, head, (ws) => {
    wss.emit('connection', ws, req, ip);
  });
});

wss.on('connection', (ws, _req, ip) => {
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
      if (streams.size >= MAX_STREAMS_PER_WS || !checkRate(ip)) {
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

      const st = { sock: null, bytes: 0, credit: INITIAL_BUFFER, queue: [], timer: null, closed: false };
      streams.set(id, st);

      const bumpIdle = () => {
        if (st.timer) clearTimeout(st.timer);
        st.timer = setTimeout(() => closeStream(id, CLOSE_TIMEOUT), STREAM_IDLE_MS);
      };
      bumpIdle();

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
        if (st.bytes > MAX_BYTES_PER_STREAM) {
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
      st.bytes += payload.length;
      if (st.bytes > MAX_BYTES_PER_STREAM) {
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
  console.log(`pqctimeline-wisp listening on :${PORT} (region=${REGION}, ports=${[...ALLOWED_PORTS].join(',')})`);
});
