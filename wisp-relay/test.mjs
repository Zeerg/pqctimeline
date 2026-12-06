import assert from 'node:assert/strict';
import crypto from 'node:crypto';
import net from 'node:net';
import { spawn } from 'node:child_process';
import { WebSocket } from 'ws';

const ORIGIN = 'https://pqctimeline.com';
const PORT = 18089;
const BASE_HTTP = `http://127.0.0.1:${PORT}`;
const BASE_WS = `ws://127.0.0.1:${PORT}`;

function hasLeadingZeroBits(buf, bits) {
  const fullBytes = Math.floor(bits / 8);
  for (let i = 0; i < fullBytes; i++) if (buf[i] !== 0) return false;
  const rem = bits % 8;
  if (rem > 0 && (buf[fullBytes] & (0xff << (8 - rem))) !== 0) return false;
  return true;
}

function solvePow(nonce, difficulty) {
  for (let c = 0; c < 5_000_000; c++) {
    const h = crypto.createHash('sha256').update(`${nonce}:${c}`).digest();
    if (hasLeadingZeroBits(h, difficulty)) return c;
  }
  throw new Error('PoW failed');
}

function makePacket(type, streamId, payload) {
  const len = payload ? payload.length : 0;
  const buf = Buffer.allocUnsafe(5 + len);
  buf[0] = type;
  buf.writeUInt32LE(streamId >>> 0, 1);
  if (payload && len > 0) buf.set(payload, 5);
  return buf;
}

function makeConnect(streamId, port, host) {
  const hb = Buffer.from(host, 'utf8');
  const p = Buffer.allocUnsafe(3 + hb.length);
  p[0] = 0x01; // TCP
  p.writeUInt16LE(port, 1);
  hb.copy(p, 3);
  return makePacket(0x01, streamId, p);
}

async function waitForHealth() {
  for (let i = 0; i < 40; i++) {
    try {
      const r = await fetch(`${BASE_HTTP}/health`);
      if (r.ok) return await r.json();
    } catch {}
    await new Promise((r) => setTimeout(r, 100));
  }
  throw new Error('Server did not become healthy');
}

function connectWs(url, headers = {}) {
  return new Promise((resolve, reject) => {
    const ws = new WebSocket(url, { headers });
    ws.once('open', () => resolve({ ok: true, ws }));
    ws.once('unexpected-response', (_req, res) => resolve({ ok: false, status: res.statusCode }));
    ws.once('error', (err) => reject(err));
  });
}

function nextPacket(ws, timeoutMs = 3000) {
  return new Promise((resolve, reject) => {
    const t = setTimeout(() => reject(new Error('Timed out waiting for Wisp packet')), timeoutMs);
    ws.once('message', (raw) => {
      clearTimeout(t);
      const b = Buffer.from(raw);
      resolve({ type: b[0], id: b.readUInt32LE(1), payload: b.subarray(5) });
    });
  });
}

// Local mock TLS echo server on ephemeral port so tests don't depend on external internet
const mockTarget = net.createServer((sock) => {
  sock.once('data', (chunk) => {
    // Echo back a tiny ServerHello-like response if we got TLS ClientHello bytes
    sock.write(Buffer.from([0x16, 0x03, 0x03, 0x00, 0x04, 0x02, 0x00, 0x00, 0x00]));
    sock.end();
  });
});

await new Promise((r) => mockTarget.listen(0, '127.0.0.1', r));
const MOCK_PORT = mockTarget.address().port;

const child = spawn(process.execPath, ['server.mjs'], {
  cwd: new URL('.', import.meta.url),
  env: {
    ...process.env,
    PORT: String(PORT),
    ALLOWED_ORIGINS: ORIGIN,
    ALLOWED_PORTS: `443,${MOCK_PORT}`,
    REQUIRE_POW: '1',
    POW_DIFFICULTY: '12', // fast for CI/local test; prod uses 18
    REQUIRE_TLS: '1',
    ALLOW_PRIVATE_TARGETS: '1',
    MAX_WS_PER_IP: '2',
    MAX_STREAMS_PER_TARGET_MIN: '3',
    MAX_DAILY_BYTES: '1048576',
    SKIP_EGRESS_DETECT: '1'
  },
  stdio: ['ignore', 'pipe', 'pipe']
});

try {
  const health = await waitForHealth();
  assert.equal(health.ok, true);
  assert.equal(health.powRequired, true);
  assert.equal(health.powDifficulty, 12);
  assert.equal(health.tlsOnly, true);
  console.log('✓ 1. /health reports PoW + TLS-only + caps');

  // 2. Bad origin -> 403
  const badOrigin = await connectWs(`${BASE_WS}/`, { Origin: 'https://evil.example' });
  assert.equal(badOrigin.ok, false);
  assert.equal(badOrigin.status, 403);
  console.log('✓ 2. Disallowed Origin rejected with 403');

  // 3. Spoofed origin without token -> 401
  const noTok = await connectWs(`${BASE_WS}/`, { Origin: ORIGIN });
  assert.equal(noTok.ok, false);
  assert.equal(noTok.status, 401);
  console.log('✓ 3. Spoofed Origin without PoW token rejected with 401');

  // 4. Fetch challenge & reject bad counter
  const chRes = await fetch(`${BASE_HTTP}/challenge`, { headers: { Origin: ORIGIN } });
  assert.equal(chRes.status, 200);
  const ch = await chRes.json();
  assert.ok(ch.nonce && ch.difficulty === 12);

  const badSess = await fetch(`${BASE_HTTP}/session`, {
    method: 'POST',
    headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
    body: JSON.stringify({ nonce: ch.nonce, counter: 'not-a-number' })
  });
  assert.equal(badSess.status, 403);
  console.log('✓ 4. Invalid PoW counter rejected with 403');

  // 5. Solve valid PoW -> mint session token, and verify nonce cannot be replayed
  const counter = solvePow(ch.nonce, ch.difficulty);
  const sessRes = await fetch(`${BASE_HTTP}/session`, {
    method: 'POST',
    headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
    body: JSON.stringify({ nonce: ch.nonce, counter })
  });
  assert.equal(sessRes.status, 200);
  const { token } = await sessRes.json();
  assert.ok(token);

  const replayRes = await fetch(`${BASE_HTTP}/session`, {
    method: 'POST',
    headers: { Origin: ORIGIN, 'Content-Type': 'application/json' },
    body: JSON.stringify({ nonce: ch.nonce, counter })
  });
  assert.equal(replayRes.status, 403);
  console.log('✓ 5. Valid PoW mints token & single-use nonce replay rejected (403)');

  // 6. Connect WS with valid token -> receives initial Wisp CONTINUE
  const c1 = await connectWs(`${BASE_WS}/?token=${encodeURIComponent(token)}`, { Origin: ORIGIN });
  assert.equal(c1.ok, true);
  const initPkt = await nextPacket(c1.ws);
  assert.equal(initPkt.type, 0x03); // CONTINUE
  assert.equal(initPkt.id, 0);
  console.log('✓ 6. Valid PoW token opens Wisp WS & receives CONTINUE');

  // 7. Per-IP WS cap (MAX_WS_PER_IP=2): 2nd succeeds, 3rd gets 429
  const c2 = await connectWs(`${BASE_WS}/?token=${encodeURIComponent(token)}`, { Origin: ORIGIN });
  assert.equal(c2.ok, true);
  const c3 = await connectWs(`${BASE_WS}/?token=${encodeURIComponent(token)}`, { Origin: ORIGIN });
  assert.equal(c3.ok, false);
  assert.equal(c3.status, 429);
  c2.ws.close();
  console.log('✓ 7. Per-IP WebSocket cap enforced (429 on 3rd WS)');

  // 8. Non-TLS raw HTTP payload on stream 1 -> blocked with CLOSE_BLOCKED (0x48)
  c1.ws.send(makeConnect(1, MOCK_PORT, '127.0.0.1'));
  c1.ws.send(makePacket(0x02, 1, Buffer.from('GET / HTTP/1.1\r\nHost: evil\r\n\r\n')));
  const blocked = await nextPacket(c1.ws);
  assert.equal(blocked.type, 0x04); // CLOSE
  assert.equal(blocked.id, 1);
  assert.equal(blocked.payload[0], 0x48); // CLOSE_BLOCKED
  console.log('✓ 8. Raw non-TLS payload blocked with CLOSE_BLOCKED (0x48)');

  // 9. Valid TLS ClientHello (0x16 0x03 0x01...) on stream 2 -> data flows cleanly
  c1.ws.send(makeConnect(2, MOCK_PORT, '127.0.0.1'));
  c1.ws.send(makePacket(0x02, 2, Buffer.from([0x16, 0x03, 0x01, 0x00, 0x05, 0x01, 0x00, 0x00, 0x01, 0x00])));
  const reply = await nextPacket(c1.ws);
  assert.equal(reply.type, 0x02); // DATA
  assert.equal(reply.id, 2);
  assert.equal(reply.payload[0], 0x16);
  // Drain voluntary close
  await nextPacket(c1.ws);
  console.log('✓ 9. Valid TLS ClientHello (0x16 0x03) passes and relays data');

  // 10. Per-target-IP rate limit (MAX_STREAMS_PER_TARGET_MIN=3):
  // streams 1 & 2 already hit 127.0.0.1; stream 3 is 3rd (allowed), stream 4 is 4th -> CLOSE_THROTTLED (0x49)
  c1.ws.send(makeConnect(3, MOCK_PORT, '127.0.0.1'));
  c1.ws.send(makePacket(0x02, 3, Buffer.from([0x16, 0x03, 0x01, 0x00, 0x02, 0x01, 0x00])));
  await nextPacket(c1.ws); // DATA
  await nextPacket(c1.ws); // CLOSE

  c1.ws.send(makeConnect(4, MOCK_PORT, '127.0.0.1'));
  const throttled = await nextPacket(c1.ws);
  assert.equal(throttled.type, 0x04); // CLOSE
  assert.equal(throttled.id, 4);
  assert.equal(throttled.payload[0], 0x49); // CLOSE_THROTTLED
  console.log('✓ 10. Per-target-IP rate limit enforced with CLOSE_THROTTLED (0x49)');

  c1.ws.close();
  console.log('\nALL 10 WISP RELAY SECURITY & RATE-LIMIT TESTS PASSED.');
} finally {
  child.kill('SIGTERM');
  mockTarget.close();
}
