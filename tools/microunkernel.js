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

export const DEFAULT_WISP = 'wss://pqctimeline-wisp.fly.dev/';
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
head_req() {
  printf 'HEAD / HTTP/1.1\r\nHost: %s\r\nUser-Agent: pqctimeline-tls-scanner/1.0 (+https://pqctimeline.com/#tools)\r\nAccept: */*\r\nConnection: close\r\n\r\n' "$HOST"
}
head_req | timeout 25 $O s_client -connect "$HOST:$PORT" -servername "$HOST" -verify_hostname "$HOST" -groups X25519MLKEM768:SecP384r1MLKEM1024:SecP256r1MLKEM768:X25519:P-256:P-384 -showcerts -ign_eof -CAfile $CA > "$T/primary.out" 2>&1
cat "$T/primary.out"

CERT_SRC="$T/primary.out"
if ! grep -Eq '(^[[:space:]]*Protocol[[:space:]]*:[[:space:]]*TLSv|^New,[[:space:]]*TLSv)' "$T/primary.out"; then
  echo "===SECTION:PRIMARY_CLASSICAL==="
  head_req | timeout 12 $O s_client -connect "$HOST:$PORT" -servername "$HOST" -verify_hostname "$HOST" -groups X25519:P-256:P-384 -showcerts -ign_eof -CAfile $CA > "$T/primary_classical.out" 2>&1
  cat "$T/primary_classical.out"
  CERT_SRC="$T/primary_classical.out"
fi

echo "===SECTION:CERTS==="
awk -v d="$T" '/^Server certificate/{exit} /BEGIN CERTIFICATE/{n++; f=d"/c"n".pem"} f{print > f} /END CERTIFICATE/{if(f)close(f); f=""}' "$CERT_SRC"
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
probe MLKEM1024 10 -tls1_3 -groups MLKEM1024
probe TLS13 12 -tls1_3 -groups X25519:P-256:P-384 -CAfile $CA
probe TLS12 12 -tls1_2 -CAfile $CA
probe TLS11 8 -tls1_1 -cipher 'ALL:@SECLEVEL=0'
probe TLS10 8 -tls1 -cipher 'ALL:@SECLEVEL=0'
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
  const parts = String(raw || '').split(/^===SECTION:([A-Z0-9_]+)===\r?$/m);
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
  const group = ((t.match(/Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)/) || t.match(/Server Temp Key:\s*([^,\r\n]+)/) || [])[1] || '').trim();
  const peerSigType = (t.match(/Peer signature type:\s*([^\r\n]+)/i) || [])[1]?.trim() || '';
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
    peerSigType,
    pq: /MLKEM/i.test(group),
    hybrid: /(?:X25519|SecP\d+r1)MLKEM/i.test(group) || (/MLKEM/i.test(group) && !/^MLKEM\d+$/i.test(group)),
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
  const group = ((t.match(/Negotiated TLS1\.3 group:\s*([A-Za-z0-9_-]+)/) || t.match(/Server Temp Key:\s*([^,\r\n]+)/) || [])[1] || '').trim();
  const supported = !!protocol && /CONNECTION ESTABLISHED/.test(t);
  const noClientSupport = /no protocols available|unsupported protocol.*client|wrong version number.*client|internal error/i.test(t) && !supported;
  const alert = (t.match(/(tlsv\d[\w. ]*alert[^\r\n]*|alert [a-z ]+)/i) || [])[1] || '';
  return {
    supported,
    protocol,
    cipher,
    group,
    pq: /MLKEM/i.test(group),
    hybrid: /(?:X25519|SecP\d+r1)MLKEM/i.test(group) || (/MLKEM/i.test(group) && !/^MLKEM\d+$/i.test(group)),
    clientCannotTest: noClientSupport,
    note: supported ? '' : (alert || (t.split(/\r?\n/).find((l) => /error|refused|alert|timed out|errno/i.test(l)) || '')).trim().slice(0, 200)
  };
}

export function parseScan(raw) {
  const s = splitSections(raw);
  const rawPrimary = parsePrimary(s.PRIMARY);
  const classical = s.PRIMARY_CLASSICAL ? parsePrimary(s.PRIMARY_CLASSICAL) : null;
  const primary = !rawPrimary.connected && classical && classical.connected
    ? { ...classical, pqClientHelloFailed: true, pqClientHelloError: rawPrimary.error || 'PQ ClientHello handshake did not complete' }
    : { ...rawPrimary, pqClientHelloFailed: false, pqClientHelloError: '' };
  const certs = parseCerts(s.CERTS);
  return {
    primary,
    certs,
    probes: {
      x25519mlkem768: parseProbe(s.X25519MLKEM768),
      secp384r1mlkem1024: parseProbe(s.SECP384R1MLKEM1024),
      secp256r1mlkem768: parseProbe(s.SECP256R1MLKEM768),
      mlkem1024: parseProbe(s.MLKEM1024),
      tls13: parseProbe(s.TLS13),
      tls12: parseProbe(s.TLS12),
      tls11: parseProbe(s.TLS11),
      tls10: parseProbe(s.TLS10)
    },
    raw: String(raw || '')
  };
}

// ---------------------------------------------------------------------------
// Pure grading & summary (unit-testable from Node, shared with app.js)
// ---------------------------------------------------------------------------
export function classifyKey(algo) {
  const a = String(algo || '');
  if (/ML-DSA|SLH-DSA|FN-DSA|Dilithium/i.test(a)) return { tier: 'pq', label: a };
  const rsa = a.match(/RSA[\s-]*(\d+)/i);
  if (rsa) return { tier: Number(rsa[1]) >= 3072 ? 'strong' : 'weak', label: a };
  const ec = a.match(/P-?(\d{3})/i);
  if (ec) return { tier: Number(ec[1]) >= 384 ? 'strong' : 'weak', label: a };
  if (/25519|Ed448/i.test(a)) return { tier: 'weak', label: a };
  return { tier: 'unknown', label: a || 'unknown' };
}

export function summarizeScan(scan, opts = {}) {
  const p = scan.primary || {};
  const probes = scan.probes || {};
  const certs = Array.isArray(scan.certs) ? scan.certs : [];
  const rawLeaf = certs[0] || null;
  const leaf = rawLeaf ? { ...rawLeaf, key: rawLeaf.key || classifyKey(rawLeaf.keyAlgo) } : null;
  const inters = certs.filter((c) => c.depth >= 1);
  const p256Cas = inters.filter((c) => c.isP256Ca);
  const hybridGroups = [];
  if (probes.x25519mlkem768?.supported) hybridGroups.push('X25519MLKEM768');
  if (probes.secp384r1mlkem1024?.supported) hybridGroups.push('SecP384r1MLKEM1024');
  if (probes.secp256r1mlkem768?.supported) hybridGroups.push('SecP256r1MLKEM768');
  const purePqGroups = probes.mlkem1024?.supported ? ['MLKEM1024'] : [];
  const pqGroups = [...new Set([...hybridGroups, ...purePqGroups])];
  const negotiatedPq = !!(p.pq || p.hybrid);
  const pqSupported = pqGroups.length > 0 || negotiatedPq;
  const pqForcedOnly = pqGroups.length > 0 && !negotiatedPq;
  const pqClientHelloFailed = !!p.pqClientHelloFailed;
  const nowMs = opts.nowMs ?? Date.now();
  const notAfterMs = leaf && leaf.notAfter ? Date.parse(leaf.notAfter) : NaN;
  const leafDaysRemaining = Number.isFinite(notAfterMs) ? Math.floor((notAfterMs - nowMs) / 86400000) : null;
  const cutoffMs = Date.parse(`${opts.chromeCutoff || '2027-03-15'}T00:00:00Z`);
  const leafPastCutoff = !!(leaf && (typeof leaf.pastCutoff === 'boolean' ? leaf.pastCutoff : (Number.isFinite(notAfterMs) && notAfterMs >= cutoffMs)));
  const sha1Certs = certs.filter((c) => /sha1/i.test(c.sigAlgo || '') && c.subject !== c.issuer);
  return {
    leaf,
    inters,
    p256Cas,
    hybridGroups,
    purePqGroups,
    pqGroups,
    negotiatedPq,
    pqSupported,
    pqForcedOnly,
    pqClientHelloFailed,
    tls13: !!(probes.tls13?.supported || p.protocol === 'TLSv1.3'),
    tls12: !!probes.tls12?.supported,
    tls11: !!probes.tls11?.supported,
    tls10: !!probes.tls10?.supported,
    hsts: p.hsts || null,
    hstsValid: !!(p.hsts && p.hsts.maxAge >= 15552000),
    verifyOk: p.verifyCode === 0,
    hostnameMismatch: p.verifyCode === 62 || /hostname mismatch/i.test(p.verifyMessage || ''),
    leafDaysRemaining,
    sha1Certs,
    leafPastCutoff
  };
}

export function buildFindings(scan, s, opts = {}) {
  const chromeCutoff = opts.chromeCutoff || '2027-03-15';
  const rolloverCliff = opts.rolloverCliff || '2026-12-15';
  const p = scan.primary;
  const f = [];
  if (p.verifyCode !== null && p.verifyCode !== 0) {
    f.push({
      tone: 'bad',
      sev: 'F',
      title: s.hostnameMismatch ? 'Certificate hostname mismatch' : 'Certificate chain did not verify',
      detail: `OpenSSL against the Mozilla CA bundle: ${p.verifyMessage || `code ${p.verifyCode}`}.`
    });
  }
  if (s.tls10 || s.tls11) {
    const vers = [s.tls10 && 'TLS 1.0', s.tls11 && 'TLS 1.1'].filter(Boolean).join(' and ');
    f.push({
      tone: 'bad',
      sev: 'F',
      title: `${vers} ${s.tls10 && s.tls11 ? 'are' : 'is'} still accepted`,
      detail: 'TLS 1.0 and 1.1 are deprecated (RFC 8996). Require TLS 1.2 or newer.'
    });
  }
  if (s.sha1Certs.length > 0) {
    f.push({
      tone: 'bad',
      sev: 'F',
      title: 'Weak SHA-1 signature in certificate chain',
      detail: `${s.sha1Certs.map((c) => c.cn || c.subject).join(', ')} uses ${s.sha1Certs[0].sigAlgo}. SHA-1 signatures are distrusted by all major browsers.`
    });
  }
  if (s.p256Cas.length && s.leafPastCutoff) {
    const names = s.p256Cas.map((c) => c.cn || c.subject).join(', ');
    f.push({
      tone: 'bad',
      sev: 'F',
      title: `Chrome will distrust this chain on ${chromeCutoff}`,
      detail: `The presented chain includes an issuing CA with an ECDSA P-256 key (${names}) and the leaf is valid past the cutoff.`
    });
  }
  if (s.leafDaysRemaining !== null && s.leafDaysRemaining < 0) {
    f.push({
      tone: 'bad',
      sev: 'F',
      title: 'Leaf certificate is expired',
      detail: `Expired ${Math.abs(s.leafDaysRemaining)} day${Math.abs(s.leafDaysRemaining) === 1 ? '' : 's'} ago (${String(s.leaf?.notAfter || '').slice(0, 10)}).`
    });
  }
  if (s.p256Cas.length && !s.leafPastCutoff) {
    const names = s.p256Cas.map((c) => c.cn || c.subject).join(', ');
    f.push({
      tone: 'warn',
      sev: 'C',
      title: 'Chains to a P-256 issuing CA',
      detail: `${names} uses an ECDSA P-256 key. This leaf expires before ${chromeCutoff}, but any 90-day renewal after ${rolloverCliff} from the same CA will be distrusted by Chrome.`
    });
  } else if (!s.p256Cas.length && s.inters.length) {
    f.push({
      tone: 'ok',
      title: 'No P-256 CA in the presented chain',
      detail: 'None of the intermediates sent by the server use an ECDSA P-256 key.'
    });
  }
  if (s.pqClientHelloFailed) {
    f.push({
      tone: 'bad',
      sev: 'C',
      title: 'Large ClientHello / PQ middlebox intolerance (tldr.fail)',
      detail: `The TLS 1.3 handshake with ML-KEM key shares failed (${p.pqClientHelloError || 'connection failed'}), while a classical ClientHello succeeded.`
    });
  }
  if (!s.tls13) {
    f.push({ tone: 'warn', sev: 'C', title: 'TLS 1.3 not negotiated', detail: 'Hybrid post-quantum key exchange requires TLS 1.3.' });
  }
  if (s.tls13 && s.pqForcedOnly) {
    f.push({
      tone: 'warn',
      sev: 'B',
      title: 'Server prefers classical key exchange over ML-KEM',
      detail: `Default handshake negotiated ${p.group || 'a classical group'}, while ${s.pqGroups.join(', ')} succeeded only when forced.`
    });
  } else if (s.tls13 && !s.pqSupported) {
    f.push({
      tone: 'warn',
      sev: 'B',
      title: 'No hybrid ML-KEM key exchange',
      detail: 'The server negotiated a classical group only. Offer X25519MLKEM768 (and SecP384r1MLKEM1024 for CNSA 2.0).'
    });
  }
  if (s.negotiatedPq) {
    f.push({
      tone: 'ok',
      title: `Live post-quantum key exchange: ${p.group}`,
      detail: 'A real ML-KEM handshake completed from inside the VM.'
    });
  }
  if (s.leaf && s.leaf.key?.tier === 'weak') {
    f.push({
      tone: 'warn',
      sev: 'A',
      title: `Leaf key is ${s.leaf.keyAlgo}`,
      detail: 'Mozilla considers P-256 and RSA-2048 the weaker tier. ECDSA P-384 or RSA-3072 is preferred.'
    });
  }
  if (s.leafDaysRemaining !== null && s.leafDaysRemaining >= 0 && s.leafDaysRemaining <= 14) {
    f.push({
      tone: 'warn',
      sev: 'A',
      title: 'Leaf certificate expires soon',
      detail: `Expires in ${s.leafDaysRemaining} day${s.leafDaysRemaining === 1 ? '' : 's'} (${String(s.leaf?.notAfter || '').slice(0, 10)}).`
    });
  }
  if (s.leaf && s.leaf.validityDays > 200) {
    f.push({
      tone: 'warn',
      sev: 'A',
      title: 'Leaf validity exceeds 200 days (SC-081v3)',
      detail: `Current validity is ${s.leaf.validityDays} days (CA/Browser Forum Ballot SC-081v3 caps public TLS leaf certificates at 200 days).`
    });
  }
  if (!s.hsts) {
    f.push({ tone: 'warn', sev: 'A', title: 'No Strict-Transport-Security header', detail: 'Add HSTS so browsers never downgrade to HTTP.' });
  } else if (s.hsts.maxAge === 0) {
    f.push({ tone: 'warn', sev: 'A', title: 'HSTS disabled (max-age=0)', detail: 'The server sent Strict-Transport-Security with max-age=0, which clears HSTS.' });
  } else if (s.hsts.maxAge < 15552000) {
    f.push({ tone: 'warn', sev: 'A', title: 'HSTS max-age is under 180 days', detail: `Current max-age=${s.hsts.maxAge}s is below the 15552000s (180-day) minimum.` });
  } else {
    f.push({
      tone: 'ok',
      title: 'HSTS enabled',
      detail: `max-age=${s.hsts.maxAge}${s.hsts.includeSubDomains ? '; includeSubDomains' : ''}${s.hsts.preload ? '; preload' : ''}`
    });
  }
  return f;
}

export function computeGrade(scan, opts = {}) {
  const p = scan.primary;
  if (!p || !p.connected) {
    return {
      grade: '?',
      cls: 'grade-na',
      headline: 'Could not complete a TLS handshake',
      detail: (p && p.error) || 'The server did not answer on port 443 through the Wisp proxy.'
    };
  }
  const s = summarizeScan(scan, opts);
  const findings = buildFindings(scan, s, opts);
  const worst = ['F', 'C', 'B', 'A'].find((sev) => findings.some((f) => f.sev === sev));
  const lead = (sev) => findings.find((f) => f.sev === sev);
  if (worst === 'F') return { grade: 'F', cls: 'grade-f', headline: lead('F').title, detail: lead('F').detail };
  if (worst === 'C') return { grade: 'C', cls: 'grade-c', headline: lead('C').title, detail: lead('C').detail };
  if (worst === 'B') return { grade: 'B', cls: 'grade-b', headline: lead('B').title, detail: lead('B').detail };
  const strongLeaf = s.leaf && (s.leaf.key?.tier === 'strong' || s.leaf.key?.tier === 'pq');
  if (worst !== 'A' && s.negotiatedPq && strongLeaf && s.hstsValid) {
    return { grade: 'A+', cls: 'grade-a-plus', headline: 'Clean chain, strong leaf key, live ML-KEM and HSTS', detail: '' };
  }
  return {
    grade: 'A',
    cls: 'grade-a',
    headline: 'No P-256 CA in the chain and live ML-KEM verified',
    detail: worst === 'A' ? lead('A').detail : ''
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
// VM lifecycle (browser only): the VM lives in tools/vm-worker.js; this is its RPC client
// ---------------------------------------------------------------------------
const listeners = new Set();
const state = {
  status: 'idle', // idle | booting | ready | scanning | error
  stage: 'idle',  // idle | engine | assets | boot | scan | ready
  message: '',
  dlLoaded: 0,
  dlTotal: 0,
  dlCached: false,
  bootMs: 0,
  kernel: '',
  openssl: '',
  wisp: '',
  error: ''
};
let worker = null;
let vmReady = false;
let vmWisp = '';
let booting = null;
let queue = Promise.resolve();
let nextId = 1;
const pending = new Map();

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

function failPending(message) {
  for (const { reject } of pending.values()) reject(new Error(message));
  pending.clear();
}

function ensureWorker() {
  if (worker) return worker;
  const w = new Worker(new URL('./vm-worker.js', import.meta.url), { type: 'module' });
  w.onmessage = (e) => {
    const m = e.data || {};
    if (m.type === 'state') {
      if (w === worker) setState(m.patch);
    } else if (m.type === 'result') {
      const p = pending.get(m.id);
      if (!p) return;
      pending.delete(m.id);
      if (m.ok) p.resolve(m.result);
      else p.reject(new Error(m.error || 'VM worker error'));
    }
  };
  const crash = (e) => {
    if (w !== worker) return;
    const msg = `The VM worker crashed${e && e.message ? `: ${e.message}` : ''}`;
    worker = null;
    vmReady = false;
    vmWisp = '';
    failPending(msg);
    setState({ status: 'error', message: '', error: msg });
  };
  w.onerror = crash;
  w.onmessageerror = crash;
  worker = w;
  return w;
}

function rpc(msg) {
  const w = ensureWorker();
  return new Promise((resolve, reject) => {
    const id = nextId++;
    pending.set(id, { resolve, reject });
    w.postMessage({ ...msg, id });
  });
}

export async function stop() {
  const w = worker;
  worker = null;
  vmReady = false;
  vmWisp = '';
  booting = null;
  failPending('The VM was stopped');
  setState({ status: 'idle', message: '', error: '' });
  if (w) {
    try {
      w.postMessage({ type: 'stop', id: 0 });
    } catch {}
    w.terminate();
  }
}

export function boot({ force = false } = {}) {
  const wisp = getWispUrl();
  if (vmReady && !force && vmWisp === wisp) return Promise.resolve(true);
  if (booting) return booting;
  const p = (async () => {
    try {
      if (vmReady || force) await stop();
      setState({ status: 'booting', message: 'Starting the VM worker…', error: '', wisp });
      const localDistro = new URL('./alpine.erofs', import.meta.url).href;
      const localOpenssl = new URL('./openssl-3.5.10-aarch64.gz', import.meta.url).href;
      const useCdn = typeof location !== 'undefined' && location.hostname === 'pqctimeline.com';
      const cdnBase = 'https://cdn.jsdelivr.net/gh/Zeerg/pqctimeline@859281b/tools';
      await rpc({
        type: 'boot',
        wisp,
        distroUrl: useCdn ? `${cdnBase}/alpine.erofs` : localDistro,
        distroFallbackUrl: localDistro,
        opensslUrl: useCdn ? `${cdnBase}/openssl-3.5.10-aarch64.gz` : localOpenssl,
        opensslFallbackUrl: localOpenssl,
        scanSh: SCAN_SH
      });
      vmReady = true;
      vmWisp = wisp;
      return true;
    } catch (err) {
      vmReady = false;
      vmWisp = '';
      setState({ status: 'error', message: '', error: (err && err.message) || String(err) });
      throw err;
    } finally {
      if (booting === p) booting = null;
    }
  })();
  booting = p;
  return p;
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

function settle() {
  setState({ status: vmReady ? 'ready' : state.status === 'error' ? 'error' : 'idle', message: '' });
}

export function scanHost(host, port = 443) {
  const p = validHostPort(host, port);
  return enqueue(async () => {
    await boot();
    setState({ status: 'scanning', stage: 'scan', message: `Probing ${host}:${p} (ML-KEM, TLS 1.3/1.2/1.1/1.0, wire cert chain)…` });
    const t0 = performance.now();
    try {
      const run = async () => {
        const r = await rpc({ type: 'exec', file: '/bin/sh', args: ['/opt/pqc/scan.sh', host, p], opts: { timeout: 180000 } });
        return parseScan(r.stdout || '');
      };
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
      settle();
    }
  });
}

export function runShell(cmd) {
  const command = String(cmd || '').slice(0, 600);
  return enqueue(async () => {
    await boot();
    setState({ status: 'scanning', message: 'Running command in the VM…' });
    try {
      return await rpc({
        type: 'exec',
        file: '/bin/sh',
        args: ['-c', command],
        opts: { timeout: 90000, env: { PATH: '/opt/pqc:/run/kw/bin:/usr/local/bin:/usr/bin:/bin:/usr/sbin:/sbin' } }
      });
    } finally {
      settle();
    }
  });
}
