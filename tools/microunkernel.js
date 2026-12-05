// microunkernel: a tiny in-browser Linux (unkernel) running BusyBox + OpenSSL 3.5 to probe TLS servers.
//
// - unkernel (https://github.com/pithings/unkernel) is the Linux kernel compiled to WebAssembly.
// - The guest root is Alpine 3.24 (tools/alpine.erofs, the unmodified unkernel release image).
// - tools/openssl-3.5.10-aarch64.gz is Alpine's openssl binary, mounted read-only at /opt/pqc.
// - Browsers cannot open raw TCP sockets, so the guest network goes through a Wisp proxy
//   (https://github.com/MercuryWorkshop/wisp-protocol). TLS stays end to end between the guest's
//   OpenSSL and the scanned server; the server sees the Wisp proxy's IP, not the browser's.
//
// Loaded lazily from app.js (dynamic import) so the rest of the site never pays for it.

const UNKERNEL_VERSION = '0.3.0-261202-b033dc7';
const UNKERNEL_URL = `https://cdn.jsdelivr.net/npm/unkernel@${UNKERNEL_VERSION}/dist/web.mjs`;

export const DEFAULT_WISP = 'wss://wisp.mercurywork.shop/';
export const WISP_STORAGE_KEY = 'pqclist_wisp_url_v1';
export const ENGINE = Object.freeze({
  unkernel: UNKERNEL_VERSION,
  distro: 'Alpine 3.24.4 (aarch64)',
  openssl: '3.5.10'
});

// ---------------------------------------------------------------------------
// Probe script (runs inside the guest under BusyBox sh). Host and port arrive as $1 and $2
// through exec() argv, never through a shell string.
// ---------------------------------------------------------------------------
export const SCAN_SH = String.raw`#!/bin/sh
HOST="$1"
PORT="$2"
[ -n "$PORT" ] || PORT=443
O=/opt/pqc/openssl
CA=/etc/ssl/certs/ca-certificates.crt
T=$(mktemp -d /tmp/pqc.XXXXXX) || exit 1
trap 'rm -rf "$T"' EXIT

echo "===SECTION:PRIMARY==="
printf 'HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: pqctimeline-microunkernel/1.0\r\nAccept: */*\r\nConnection: close\r\n\r\n' "$HOST" | timeout 25 $O s_client -connect "$HOST:$PORT" -servername "$HOST" -groups X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:P-256:P-384 -showcerts -ign_eof -CAfile $CA > "$T/primary.out" 2>&1
cat "$T/primary.out"

echo "===SECTION:CERTS==="
awk -v d="$T" '/^Server certificate/{exit} /BEGIN CERTIFICATE/{n++; f=d"/c"n".pem"} f{print > f} /END CERTIFICATE/{if(f)close(f); f=""}' "$T/primary.out"
n=$(ls "$T"/c*.pem 2>/dev/null | wc -l)
i=1
while [ "$i" -le "$n" ]; do
  f="$T/c$i.pem"
  echo "===CERT:$((i-1))==="
  $O x509 -in "$f" -noout -subject -issuer -dates -fingerprint -sha256 2>&1
  $O x509 -in "$f" -noout -text 2>&1 | grep -E 'Signature Algorithm|Public Key Algorithm|Public-Key:|ASN1 OID|NIST CURVE|CA:(TRUE|FALSE)|DNS:'
  i=$((i+1))
done

probe() {
  name="$1"; secs="$2"; shift 2
  echo "===SECTION:$name==="
  printf 'Q\n' | timeout "$secs" $O s_client -connect "$HOST:$PORT" -servername "$HOST" "$@" -brief 2>&1
}
probe X25519MLKEM768 12 -tls1_3 -groups X25519MLKEM768
probe SECP384R1MLKEM1024 12 -tls1_3 -groups SecP384r1MLKEM1024
probe SECP256R1MLKEM768 12 -tls1_3 -groups SecP256r1MLKEM768
probe TLS13 12 -tls1_3 -CAfile $CA
probe TLS12 12 -tls1_2 -CAfile $CA
probe TLS11 8 -tls1_1 -cipher 'ALL:@SECLEVEL=0'
echo "===SECTION:END==="
`;

// ---------------------------------------------------------------------------
// Pure parsers (no browser APIs: unit-testable from Node)
// ---------------------------------------------------------------------------
const MONTHS = { jan: 0, feb: 1, mar: 2, apr: 3, may: 4, jun: 5, jul: 6, aug: 7, sep: 8, oct: 9, nov: 10, dec: 11 };

function parseOpensslDate(s) {
  const m = String(s || '').match(/([A-Za-z]{3})\s+(\d{1,2})\s+(\d{2}):(\d{2}):(\d{2})\s+(\d{4})/);
  if (!m) return null;
  const mon = MONTHS[m[1].toLowerCase()];
  if (mon === undefined) return null;
  return new Date(Date.UTC(Number(m[6]), mon, Number(m[2]), Number(m[3]), Number(m[4]), Number(m[5]))).toISOString();
}

function dnPart(dn, key) {
  const m = String(dn || '').match(new RegExp(`(?:^|,\\s*)${key}\\s*=\\s*([^,]+)`));
  return m ? m[1].trim() : '';
}

function splitSections(raw) {
  const out = {};
  const parts = String(raw || '').split(/^===SECTION:([A-Z0-9]+)===\r?$/m);
  for (let i = 1; i < parts.length; i += 2) out[parts[i]] = parts[i + 1] || '';
  return out;
}

export function parseCerts(text) {
  const blocks = String(text || '').split(/^===CERT:(\d+)===\r?$/m);
  const certs = [];
  for (let i = 1; i < blocks.length; i += 2) {
    const depth = Number(blocks[i]);
    const body = blocks[i + 1] || '';
    const line = (re) => (body.match(re) || [])[1];
    const subject = (line(/^subject=(.*)$/m) || '').trim();
    const issuer = (line(/^issuer=(.*)$/m) || '').trim();
    const notBefore = parseOpensslDate(line(/^notBefore=(.*)$/m));
    const notAfter = parseOpensslDate(line(/^notAfter=(.*)$/m));
    const sha256 = (line(/Fingerprint=([0-9A-Fa-f:]+)/) || '').replace(/:/g, '').toLowerCase();
    const sigAlgo = (line(/Signature Algorithm:\s*([^\r\n]+)/) || '').trim();
    const pkAlgo = (line(/Public Key Algorithm:\s*([^\r\n]+)/) || '').trim();
    const bits = Number((line(/Public-Key:\s*\((\d+)\s*bit\)/) || '0'));
    const nist = (line(/NIST CURVE:\s*([^\r\n]+)/) || '').trim();
    const oid = (line(/ASN1 OID:\s*([^\r\n]+)/) || '').trim();

    let keyAlgo = pkAlgo || 'unknown';
    if (/ML-DSA|SLH-DSA|FN-DSA/i.test(pkAlgo)) keyAlgo = pkAlgo.toUpperCase();
    else if (/rsaEncryption|^RSA/i.test(pkAlgo)) keyAlgo = `RSA-${bits || '?'}`;
    else if (/ED25519/i.test(pkAlgo)) keyAlgo = 'Ed25519';
    else if (/ED448/i.test(pkAlgo)) keyAlgo = 'Ed448';
    else if (nist || /prime256v1|secp256r1|secp384r1|secp521r1/i.test(oid)) {
      const curve = nist || { prime256v1: 'P-256', secp256r1: 'P-256', secp384r1: 'P-384', secp521r1: 'P-521' }[oid.toLowerCase()] || oid;
      keyAlgo = `ECDSA ${curve}`;
    }

    const isCa = /CA:TRUE/.test(body);
    const sans = [];
    for (const m of body.matchAll(/DNS:([^\s,]+)/g)) sans.push(m[1]);
    const validityDays = notBefore && notAfter ? Math.round((Date.parse(notAfter) - Date.parse(notBefore)) / 86400000) : 0;

    certs.push({
      depth,
      subject,
      issuer,
      cn: dnPart(subject, 'CN'),
      org: dnPart(subject, 'O'),
      issuerCn: dnPart(issuer, 'CN'),
      issuerOrg: dnPart(issuer, 'O'),
      notBefore,
      notAfter,
      validityDays,
      sha256,
      sigAlgo,
      keyAlgo,
      keyBits: bits,
      isCa,
      isP256: keyAlgo === 'ECDSA P-256',
      isP256Ca: depth >= 1 && isCa && keyAlgo === 'ECDSA P-256',
      sans: [...new Set(sans)]
    });
  }
  return certs;
}

function parseHsts(value) {
  if (!value) return null;
  const maxAge = Number((String(value).match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0);
  return {
    raw: value,
    maxAge,
    includeSubDomains: /includeSubDomains/i.test(value),
    preload: /preload/i.test(value)
  };
}

export function parsePrimary(text) {
  const t = String(text || '');
  const proto = (t.match(/^\s*Protocol\s*:\s*(TLSv[\d.]+)/m) || t.match(/^New,\s*(TLSv[\d.]+)/m) || [])[1] || '';
  const cipher = (t.match(/^\s*Cipher\s*:\s*([A-Za-z0-9_-]+)/m) || t.match(/Cipher is ([A-Za-z0-9_-]+)/) || [])[1] || '';
  const group = (t.match(/Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)/) || t.match(/Server Temp Key:\s*([^,\r\n]+)/) || [])[1] || '';
  const vm = t.match(/Verify return code:\s*(\d+)\s*\(([^)]*)\)/);
  const connected = !!proto;
  const status = (t.match(/^HTTP\/[\d.]+\s+(\d{3})/m) || [])[1] || '';
  const headers = {};
  const lines = t.split(/\r?\n/);
  const hi = lines.findIndex((l) => /^HTTP\/[\d.]+\s+\d{3}/.test(l));
  if (hi >= 0) {
    for (let i = hi + 1; i < lines.length; i++) {
      const l = lines[i].trim();
      if (!l) break;
      const m = l.match(/^([A-Za-z][A-Za-z0-9-]*):\s*(.*)$/);
      if (m) headers[m[1].toLowerCase()] = m[2];
    }
  }
  let error = '';
  if (!connected) {
    const e = lines.find((l) => /errno|refused|timed out|timeout|getaddrinfo|bad address|gethostbyname|error:|unreachable|reset/i.test(l));
    error = (e || lines.find((l) => l.trim()) || 'No TLS handshake completed').trim().slice(0, 240);
  }
  return {
    connected,
    protocol: proto,
    cipher,
    group,
    hybrid: /MLKEM/i.test(group),
    verifyCode: vm ? Number(vm[1]) : null,
    verifyMessage: vm ? vm[2] : '',
    httpStatus: status ? Number(status) : null,
    headers,
    hsts: parseHsts(headers['strict-transport-security']),
    error
  };
}

export function parseProbe(text) {
  const t = String(text || '');
  const protocol = (t.match(/Protocol version:\s*(TLSv[\d.]+)/) || [])[1] || '';
  const cipher = (t.match(/Ciphersuite:\s*([A-Za-z0-9_-]+)/) || [])[1] || '';
  const group = (t.match(/Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)/) || t.match(/Server Temp Key:\s*([^,\r\n]+)/) || [])[1] || '';
  const supported = !!protocol && /CONNECTION ESTABLISHED/.test(t);
  const noClientSupport = /no protocols available|unsupported protocol.*client|wrong version number.*client|internal error/i.test(t) && !supported;
  const alert = (t.match(/(tlsv\d[\w. ]*alert[^\r\n]*|alert [a-z ]+)/i) || [])[1] || '';
  return {
    supported,
    protocol,
    cipher,
    group: group.trim(),
    hybrid: /MLKEM/i.test(group),
    clientCannotTest: noClientSupport,
    note: supported ? '' : (alert || (t.split(/\r?\n/).find((l) => /error|refused|alert|timed out|errno/i.test(l)) || '')).trim().slice(0, 200)
  };
}

export function parseScan(raw) {
  const s = splitSections(raw);
  const primary = parsePrimary(s.PRIMARY);
  const certs = parseCerts(s.CERTS);
  return {
    primary,
    certs,
    probes: {
      x25519mlkem768: parseProbe(s.X25519MLKEM768),
      secp384r1mlkem1024: parseProbe(s.SECP384R1MLKEM1024),
      secp256r1mlkem768: parseProbe(s.SECP256R1MLKEM768),
      tls13: parseProbe(s.TLS13),
      tls12: parseProbe(s.TLS12),
      tls11: parseProbe(s.TLS11)
    },
    raw: String(raw || '')
  };
}

// ---------------------------------------------------------------------------
// Wisp endpoint settings
// ---------------------------------------------------------------------------
export function validateWispUrl(input) {
  const raw = String(input || '').trim();
  if (!raw) return '';
  let u;
  try {
    u = new URL(raw);
  } catch {
    return '';
  }
  const local = u.hostname === 'localhost' || u.hostname === '127.0.0.1' || u.hostname === '[::1]';
  if (u.protocol === 'wss:' || (u.protocol === 'ws:' && local)) {
    if (u.username || u.password) return '';
    return u.href;
  }
  return '';
}

export function getWispUrl() {
  try {
    const saved = validateWispUrl(localStorage.getItem(WISP_STORAGE_KEY));
    if (saved) return saved;
  } catch {}
  return DEFAULT_WISP;
}

export function setWispUrl(input) {
  const url = validateWispUrl(input);
  if (!url) return '';
  try {
    if (url === DEFAULT_WISP) localStorage.removeItem(WISP_STORAGE_KEY);
    else localStorage.setItem(WISP_STORAGE_KEY, url);
  } catch {}
  return url;
}

// ---------------------------------------------------------------------------
// VM lifecycle (browser only)
// ---------------------------------------------------------------------------
const listeners = new Set();
const state = {
  status: 'idle', // idle | booting | ready | scanning | error
  message: '',
  bootMs: 0,
  kernel: '',
  openssl: '',
  wisp: '',
  error: ''
};
let ukPromise = null;
let opensslPromise = null;
let vm = null;
let vmWisp = '';
let booting = null;
let queue = Promise.resolve();

function setState(patch) {
  Object.assign(state, patch);
  const snap = { ...state };
  for (const fn of listeners) {
    try {
      fn(snap);
    } catch {}
  }
}

export function getState() {
  return { ...state };
}

export function onState(fn) {
  listeners.add(fn);
  return () => listeners.delete(fn);
}

function loadUnkernel() {
  if (!ukPromise) {
    ukPromise = import(/* @vite-ignore */ UNKERNEL_URL).catch((err) => {
      ukPromise = null;
      throw new Error(`Could not load unkernel from jsDelivr (${err && err.message ? err.message : err})`);
    });
  }
  return ukPromise;
}

function loadOpenssl() {
  if (!opensslPromise) {
    opensslPromise = (async () => {
      const res = await fetch(new URL('./openssl-3.5.10-aarch64.gz', import.meta.url).href);
      if (!res.ok) throw new Error(`openssl binary download failed (HTTP ${res.status})`);
      if (typeof DecompressionStream !== 'function') throw new Error('This browser has no DecompressionStream');
      const stream = res.body.pipeThrough(new DecompressionStream('gzip'));
      return new Uint8Array(await new Response(stream).arrayBuffer());
    })().catch((err) => {
      opensslPromise = null;
      throw err;
    });
  }
  return opensslPromise;
}

export async function stop() {
  const old = vm;
  vm = null;
  vmWisp = '';
  setState({ status: 'idle', message: '', error: '' });
  if (old) {
    try {
      await old.stop();
    } catch {}
  }
}

export function boot({ force = false } = {}) {
  const wisp = getWispUrl();
  if (vm && !force && vmWisp === wisp) return Promise.resolve(vm);
  if (booting) return booting;
  booting = (async () => {
    const t0 = performance.now();
    try {
      if (vm) await stop();
      setState({ status: 'booting', message: 'Loading unkernel…', error: '', wisp });
      const uk = await loadUnkernel();
      const support = await uk.checkSupport();
      if (!support.ok) {
        throw new Error(
          `This browser cannot run unkernel: ${(support.problems || []).join('; ') || 'WebAssembly JSPI is missing'}. Use Chrome or Edge 137+, Firefox 153+, or Safari 27+.`
        );
      }
      setState({ message: 'Downloading OpenSSL 3.5 (330 KB)…' });
      const opensslBin = await loadOpenssl();
      const toolsFs = new uk.MemoryFs();
      toolsFs.writeFile('/openssl', opensslBin, { mode: 0o755 });
      toolsFs.writeFile('/scan.sh', new TextEncoder().encode(SCAN_SH), { mode: 0o755 });
      setState({ message: 'Booting Linux (Alpine 3.24, 4 MB image)…' });
      const kernel = await uk.createKernel({
        worker: true,
        shared: false,
        memoryMiB: 128,
        distro: new URL('./alpine.erofs', import.meta.url).href,
        net: { kind: 'net', backend: { kind: 'wisp', servers: [wisp] } },
        mounts: { '/opt/pqc': { fs: toolsFs, readOnly: true } },
        onProgress: (p) => setState({ message: `Booting Linux (${(p && p.stage) || 'loading'})…` })
      });
      setState({ message: 'Warming OpenSSL and the CA bundle…' });
      const [ver, uname] = await Promise.all([
        kernel.exec('/opt/pqc/openssl', ['version']),
        kernel.exec('uname', ['-sr'])
      ]);
      // Page the libraries and CA bundle in (the image may be read lazily over HTTP) before the first handshake.
      await kernel.exec(
        '/bin/sh',
        ['-c', 'cat /usr/lib/libcrypto.so.3 /usr/lib/libssl.so.3 /etc/ssl/certs/ca-certificates.crt >/dev/null 2>&1; /opt/pqc/openssl list -kem-algorithms >/dev/null 2>&1; true'],
        { timeout: 60000 }
      );
      vm = kernel;
      vmWisp = wisp;
      setState({
        status: 'ready',
        message: '',
        bootMs: Math.round(performance.now() - t0),
        openssl: String(ver.stdout || '').trim(),
        kernel: String(uname.stdout || '').trim(),
        wisp
      });
      return kernel;
    } catch (err) {
      vm = null;
      vmWisp = '';
      setState({ status: 'error', message: '', error: (err && err.message) || String(err) });
      throw err;
    } finally {
      booting = null;
    }
  })();
  return booting;
}

function enqueue(task) {
  const run = queue.then(task, task);
  queue = run.catch(() => {});
  return run;
}

function validHostPort(host, port) {
  if (!/^[a-z0-9.-]{1,253}$/i.test(host)) throw new Error('Invalid host');
  const p = Number(port);
  if (!Number.isInteger(p) || p < 1 || p > 65535) throw new Error('Invalid port');
  return String(p);
}

export function scanHost(host, port = 443) {
  const p = validHostPort(host, port);
  return enqueue(async () => {
    const kernel = await boot();
    setState({ status: 'scanning', message: `Handshaking with ${host}:${p} from inside the VM…` });
    const t0 = performance.now();
    try {
      const run = async () => parseScan((await kernel.exec('/bin/sh', ['/opt/pqc/scan.sh', host, p], { timeout: 180000 })).stdout || '');
      let parsed = await run();
      if (!parsed.primary.connected && parsed.certs.length === 0) {
        setState({ message: `Retrying handshake with ${host}:${p}…` });
        await new Promise((r) => setTimeout(r, 600));
        parsed = await run();
      }
      parsed.host = host;
      parsed.port = Number(p);
      parsed.durationMs = Math.round(performance.now() - t0);
      parsed.engine = { ...getState() };
      return parsed;
    } finally {
      setState({ status: vm ? 'ready' : 'idle', message: '' });
    }
  });
}

export function runShell(cmd) {
  const command = String(cmd || '').slice(0, 600);
  return enqueue(async () => {
    const kernel = await boot();
    setState({ status: 'scanning', message: 'Running command in the VM…' });
    try {
      const res = await kernel.exec('/bin/sh', ['-c', command], {
        timeout: 90000,
        env: { PATH: '/opt/pqc:/run/kw/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin' }
      });
      return { stdout: String(res.stdout || ''), stderr: String(res.stderr || ''), exitCode: res.exitCode };
    } finally {
      setState({ status: vm ? 'ready' : 'idle', message: '' });
    }
  });
}
