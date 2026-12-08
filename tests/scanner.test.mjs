import test from 'node:test';
import assert from 'node:assert/strict';
import { parseScan, summarizeScan, buildFindings, computeGrade } from '../tools/microunkernel.js';

const NOW_MS = Date.parse('2026-06-15T00:00:00Z');
const OPTS = { nowMs: NOW_MS, chromeCutoff: '2027-03-15', rolloverCliff: '2026-12-15' };

function makeCert({
  depth = 0,
  cn = 'example.com',
  issuerCn = 'Example P384 CA',
  subject,
  issuer,
  notBefore = 'Jun  1 00:00:00 2026 GMT',
  notAfter = 'Aug 30 00:00:00 2026 GMT',
  sigAlgo = 'ecdsa-with-SHA384',
  pkAlgo = 'id-ecPublicKey',
  bits = 384,
  oid = 'secp384r1',
  curve = 'P-384',
  isCa = depth > 0,
  sha256 = 'aa'.repeat(32).replace(/(..)(?=..)/g, '$1:')
}) {
  const subj = subject || `CN = ${cn}`;
  const iss = issuer || `C = US, O = Example Trust, CN = ${issuerCn}`;
  return [
    `===CERT:${depth}===`,
    `subject=${subj}`,
    `issuer=${iss}`,
    `notBefore=${notBefore}`,
    `notAfter=${notAfter}`,
    `sha256 Fingerprint=${sha256.toUpperCase()}`,
    `    Signature Algorithm: ${sigAlgo}`,
    `    Public Key Algorithm: ${pkAlgo}`,
    `        Public-Key: (${bits} bit)`,
    oid ? `        ASN1 OID: ${oid}` : '',
    curve ? `        NIST CURVE: ${curve}` : '',
    `        X509v3 Basic Constraints: critical`,
    `            CA:${isCa ? 'TRUE' : 'FALSE'}`,
    depth === 0 ? `            DNS:${cn}` : ''
  ]
    .filter(Boolean)
    .join('\n');
}

function makePrimary({
  connected = true,
  protocol = 'TLSv1.3',
  cipher = 'TLS_AES_256_GCM_SHA384',
  group = 'X25519MLKEM768',
  peerSigType = 'ECDSA',
  verify = '0 (ok)',
  hsts = 'max-age=31536000; includeSubDomains',
  errorLine = 'timeout: connection timed out'
} = {}) {
  if (!connected) return errorLine;
  return [
    `CONNECTED(00000003)`,
    `New, ${protocol}, Cipher is ${cipher}`,
    `Peer signature type: ${peerSigType}`,
    group ? `Negotiated TLS1.3 group: ${group}` : '',
    `    Protocol  : ${protocol}`,
    `    Cipher    : ${cipher}`,
    `    Verify return code: ${verify}`,
    `HTTP/1.1 200 OK`,
    hsts ? `Strict-Transport-Security: ${hsts}` : '',
    `Content-Type: text/html`,
    ``
  ]
    .filter((l) => l !== '')
    .join('\n');
}

function makeProbe({ supported = false, protocol = 'TLSv1.3', cipher = 'TLS_AES_256_GCM_SHA384', group = '', note = 'handshake failure' } = {}) {
  if (!supported) return `00000000:error:0A000410:SSL routines::ssl/tls alert ${note}`;
  return [
    `CONNECTION ESTABLISHED`,
    `Protocol version: ${protocol}`,
    `Ciphersuite: ${cipher}`,
    group ? `Negotiated TLS1.3 group: ${group}` : ''
  ]
    .filter(Boolean)
    .join('\n');
}

function makeTranscript({
  primary = makePrimary(),
  primaryClassical = null,
  certs = [makeCert({ depth: 0 }), makeCert({ depth: 1, cn: 'Example P384 CA', subject: 'C = US, O = Example Trust, CN = Example P384 CA', issuer: 'C = US, O = Example Root, CN = Example Root' })],
  x25519mlkem768 = makeProbe({ supported: true, group: 'X25519MLKEM768' }),
  secp384r1mlkem1024 = makeProbe({ supported: false }),
  secp256r1mlkem768 = makeProbe({ supported: false }),
  mlkem1024 = makeProbe({ supported: false }),
  tls13 = makeProbe({ supported: true, group: 'X25519' }),
  tls12 = makeProbe({ supported: true, protocol: 'TLSv1.2', cipher: 'ECDHE-ECDSA-AES256-GCM-SHA384' }),
  tls11 = makeProbe({ supported: false, note: 'tlsv1 alert protocol version' }),
  tls10 = makeProbe({ supported: false, note: 'tlsv1 alert protocol version' })
} = {}) {
  const sections = [`===SECTION:PRIMARY===\n${primary}`];
  if (primaryClassical !== null) sections.push(`===SECTION:PRIMARY_CLASSICAL===\n${primaryClassical}`);
  sections.push(
    `===SECTION:CERTS===\n${certs.join('\n')}`,
    `===SECTION:X25519MLKEM768===\n${x25519mlkem768}`,
    `===SECTION:SECP384R1MLKEM1024===\n${secp384r1mlkem1024}`,
    `===SECTION:SECP256R1MLKEM768===\n${secp256r1mlkem768}`,
    `===SECTION:MLKEM1024===\n${mlkem1024}`,
    `===SECTION:TLS13===\n${tls13}`,
    `===SECTION:TLS12===\n${tls12}`,
    `===SECTION:TLS11===\n${tls11}`,
    `===SECTION:TLS10===\n${tls10}`,
    `===SECTION:END===`
  );
  return sections.join('\n');
}

test('1. Clean A+ server with X25519MLKEM768, P-384 leaf, non-P256 CA, valid HSTS, ECDSA peer sig', () => {
  const scan = parseScan(makeTranscript());
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(scan.primary.peerSigType, 'ECDSA');
  assert.equal(scan.primary.pq, true);
  assert.equal(scan.primary.hybrid, true);
  assert.equal(s.negotiatedPq, true);
  assert.equal(s.hstsValid, true);
  assert.equal(s.verifyOk, true);
  assert.equal(s.hostnameMismatch, false);
  assert.equal(grade.grade, 'A+');
  assert.equal(findings.some((f) => f.sev), false);
});

test('2. Hostname mismatch (Verify return code 62) triggers Grade F', () => {
  const scan = parseScan(makeTranscript({ primary: makePrimary({ verify: '62 (hostname mismatch)' }) }));
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(s.hostnameMismatch, true);
  assert.equal(grade.grade, 'F');
  assert.ok(findings.some((f) => f.sev === 'F' && f.title === 'Certificate hostname mismatch'));
});

test('3. Classical X25519 negotiated on PRIMARY while forced X25519MLKEM768 succeeds -> capped at Grade B', () => {
  const scan = parseScan(
    makeTranscript({
      primary: makePrimary({ group: 'X25519' }),
      x25519mlkem768: makeProbe({ supported: true, group: 'X25519MLKEM768' })
    })
  );
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(s.negotiatedPq, false);
  assert.equal(s.pqForcedOnly, true);
  assert.equal(s.pqSupported, true);
  assert.equal(grade.grade, 'B');
  assert.ok(findings.some((f) => f.sev === 'B' && /prefers classical/i.test(f.title)));
});

test('4. Strict-Transport-Security: max-age=0 is flagged disabled and blocks A+', () => {
  const scan = parseScan(makeTranscript({ primary: makePrimary({ hsts: 'max-age=0' }) }));
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(s.hsts?.maxAge, 0);
  assert.equal(s.hstsValid, false);
  assert.equal(grade.grade, 'A');
  assert.ok(findings.some((f) => f.sev === 'A' && f.title === 'HSTS disabled (max-age=0)'));
  assert.equal(findings.some((f) => f.tone === 'ok' && f.title === 'HSTS enabled'), false);
});

test('5. TLS 1.0 accepted while TLS 1.1 rejected -> Grade F', () => {
  const scan = parseScan(
    makeTranscript({
      tls11: makeProbe({ supported: false, note: 'tlsv1 alert protocol version' }),
      tls10: makeProbe({ supported: true, protocol: 'TLSv1', cipher: 'ECDHE-RSA-AES128-SHA' })
    })
  );
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(s.tls10, true);
  assert.equal(s.tls11, false);
  assert.equal(grade.grade, 'F');
  assert.ok(findings.some((f) => f.sev === 'F' && f.title === 'TLS 1.0 is still accepted'));
});

test('6. Large-ClientHello middlebox intolerance: PRIMARY fails, PRIMARY_CLASSICAL + TLS13 succeed -> Grade C with parsed certs', () => {
  const scan = parseScan(
    makeTranscript({
      primary: makePrimary({ connected: false, errorLine: '00000000:error:0A000126:SSL routines::unexpected eof while reading' }),
      primaryClassical: makePrimary({ group: 'X25519' }),
      x25519mlkem768: makeProbe({ supported: false }),
      tls13: makeProbe({ supported: true, group: 'X25519' })
    })
  );
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(scan.primary.connected, true);
  assert.equal(scan.primary.pqClientHelloFailed, true);
  assert.equal(s.pqClientHelloFailed, true);
  assert.equal(scan.certs.length, 2);
  assert.equal(grade.grade, 'C');
  assert.ok(findings.some((f) => f.sev === 'C' && /middlebox intolerance/i.test(f.title)));
});

test('7. Pure MLKEM1024 probe supported + SHA-1 intermediate signature -> mlkem1024.supported=true and Grade F', () => {
  const scan = parseScan(
    makeTranscript({
      mlkem1024: makeProbe({ supported: true, group: 'MLKEM1024' }),
      certs: [
        makeCert({ depth: 0 }),
        makeCert({
          depth: 1,
          cn: 'Legacy SHA1 Intermediate',
          subject: 'C = US, O = Example Trust, CN = Legacy SHA1 Intermediate',
          issuer: 'C = US, O = Example Trust, CN = Example Root',
          sigAlgo: 'sha1WithRSAEncryption'
        })
      ]
    })
  );
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(scan.probes.mlkem1024.supported, true);
  assert.equal(scan.probes.mlkem1024.pq, true);
  assert.equal(scan.probes.mlkem1024.hybrid, false);
  assert.deepEqual(s.purePqGroups, ['MLKEM1024']);
  assert.equal(s.sha1Certs.length, 1);
  assert.equal(grade.grade, 'F');
  assert.ok(findings.some((f) => f.sev === 'F' && f.title === 'Weak SHA-1 signature in certificate chain'));
});

test('8. CNSA 2.0 hybrid SecP384r1MLKEM1024 negotiated on PRIMARY -> Grade A+ with SecP384r1MLKEM1024', () => {
  const scan = parseScan(
    makeTranscript({
      primary: makePrimary({ group: 'SecP384r1MLKEM1024' }),
      x25519mlkem768: makeProbe({ supported: false }),
      secp384r1mlkem1024: makeProbe({ supported: true, group: 'SecP384r1MLKEM1024' })
    })
  );
  const s = summarizeScan(scan, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(scan.primary.pq, true);
  assert.equal(scan.primary.hybrid, true);
  assert.equal(s.negotiatedPq, true);
  assert.ok(s.hybridGroups.includes('SecP384r1MLKEM1024'));
  assert.equal(grade.grade, 'A+');
});

test('9. Chrome-distrusted P-256 intermediate CA with leaf expiring past cutoff is flagged', () => {
  const scan = parseScan(
    makeTranscript({
      certs: [
        makeCert({ depth: 0, notAfter: 'Jun  1 00:00:00 2027 GMT' }),
        makeCert({
          depth: 1,
          cn: 'Legacy P-256 Intermediate',
          subject: 'C = US, O = Example Trust, CN = Legacy P-256 Intermediate',
          issuer: 'C = US, O = Example Trust, CN = Example Root',
          sigAlgo: 'ecdsa-with-SHA256',
          bits: 256,
          oid: 'prime256v1',
          curve: 'P-256'
        })
      ]
    })
  );
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.equal(s.p256Cas.length, 1);
  assert.equal(s.leafPastCutoff, true);
  assert.equal(grade.grade, 'F');
  assert.ok(findings.some((f) => f.sev === 'F' && /Chrome will distrust/i.test(f.title)));
});

test('10. Expired leaf certificate triggers Grade F finding', () => {
  const scan = parseScan(
    makeTranscript({
      certs: [
        makeCert({ depth: 0, notBefore: 'Jan  1 00:00:00 2026 GMT', notAfter: 'May  1 00:00:00 2026 GMT' }),
        makeCert({
          depth: 1,
          cn: 'Example P384 CA',
          subject: 'C = US, O = Example Trust, CN = Example P384 CA',
          issuer: 'C = US, O = Example Root, CN = Example Root'
        })
      ]
    })
  );
  const s = summarizeScan(scan, OPTS);
  const findings = buildFindings(scan, s, OPTS);
  const grade = computeGrade(scan, OPTS);

  assert.ok(s.leafDaysRemaining < 0);
  assert.equal(grade.grade, 'F');
  assert.ok(findings.some((f) => f.sev === 'F' && /expired/i.test(f.title)));
});
