import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function loadConfig(relPath, id) {
  const arr = JSON.parse(fs.readFileSync(path.join(ROOT, relPath), 'utf8'));
  const found = arr.find((item) => item.id === id);
  assert.ok(found, `missing config ${id} in ${relPath}`);
  return found;
}

test('caddy, traefik, and aws configure P-384 leaf keys, cite primary docs, and warn to check issuing CA', () => {
  const cases = [
    {
      relPath: 'data/configs/web.json',
      id: 'caddy',
      directiveRe: /\bkey_type\s+p384\b/,
      refUrl: 'https://caddyserver.com/docs/caddyfile/options'
    },
    {
      relPath: 'data/configs/web.json',
      id: 'traefik',
      directiveRe: /\bkeyType:\s*EC384\b/,
      refUrl: 'https://doc.traefik.io/traefik/reference/install-configuration/tls/certificate-resolvers/acme/'
    },
    {
      relPath: 'data/configs/cloud.json',
      id: 'aws',
      directiveRe: /\bkey_algorithm\s*=\s*"EC_secp384r1"/,
      refUrl: 'https://docs.aws.amazon.com/acm/latest/userguide/acm-certificate-characteristics.html'
    }
  ];

  for (const c of cases) {
    const cfg = loadConfig(c.relPath, c.id);
    for (const profile of ['hybrid', 'cnsa2']) {
      const tpl = cfg.templates[profile].join('\n');
      assert.match(tpl, c.directiveRe, `${c.id}.${profile} missing P-384 directive`);
    }
    assert.ok(
      cfg.references.some((r) => r.url === c.refUrl),
      `${c.id} missing primary doc URL ${c.refUrl}`
    );
    assert.match(cfg.note, /issuing CA/i, `${c.id}.note must remind users to check issuing CA`);
    assert.match(
      cfg.note,
      /(does not by itself|by itself does not|rather than leaf keys)/i,
      `${c.id}.note must clarify a P-384 leaf key alone does not resolve CA distrust`
    );
  }
});

test('caddy, traefik, aws, and acme-certbot-p384 verify commands inspect the issuing CA (2nd cert) with SNI', () => {
  const targets = [
    { relPath: 'data/configs/web.json', id: 'caddy', profiles: ['hybrid'] },
    { relPath: 'data/configs/web.json', id: 'traefik', profiles: ['hybrid'] },
    { relPath: 'data/configs/cloud.json', id: 'aws', profiles: ['hybrid', 'cnsa2'] },
    { relPath: 'data/configs/pki-disk.json', id: 'acme-certbot-p384', profiles: ['hybrid', 'cnsa2'] }
  ];

  for (const t of targets) {
    const cfg = loadConfig(t.relPath, t.id);
    for (const p of t.profiles) {
      const cmd = cfg.verify[p];
      assert.ok(cmd.includes('-servername {{domain}}'), `${t.id}.verify.${p} missing SNI`);
      assert.ok(cmd.includes('n==2{print}'), `${t.id}.verify.${p} must isolate 2nd cert (issuing CA)`);
      assert.equal(
        cmd.includes('-showcerts </dev/null 2>/dev/null | openssl x509'),
        false,
        `${t.id}.verify.${p} must not pipe -showcerts directly to openssl x509 (reads leaf only)`
      );
    }
  }
});

test('issuing-CA awk/openssl pipeline from acme-certbot-p384 reads 2nd cert (P-256 CA) instead of P-384 leaf', () => {
  const certbotCfg = loadConfig('data/configs/pki-disk.json', 'acme-certbot-p384');
  const pipeline = certbotCfg.verify.hybrid.split(' | ').slice(1).join(' | ');
  // Compare with the published pipeline, but never pass dataset text to a shell.
  const awk = '/BEGIN CERTIFICATE/{n++} n==2{print} /END CERTIFICATE/ && n==2{exit}';
  const fields = 'Subject:|Issuer:|Public Key Algorithm|ASN1 OID|Public-Key:';
  assert.equal(pipeline, `awk '${awk}' | openssl x509 -noout -text | grep -E '${fields}'`);

  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'p384-ca-test-'));
  try {
    const leafKey = path.join(tmpDir, 'leaf.key');
    const leafCert = path.join(tmpDir, 'leaf.pem');
    const caKey = path.join(tmpDir, 'ca.key');
    const caCert = path.join(tmpDir, 'ca.pem');

    execFileSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:secp384r1',
        '-nodes', '-keyout', leafKey, '-out', leafCert, '-days', '1',
        '-subj', '/CN=leaf.example.com'
      ],
      { stdio: 'ignore' }
    );
    execFileSync(
      'openssl',
      [
        'req', '-x509', '-newkey', 'ec', '-pkeyopt', 'ec_paramgen_curve:prime256v1',
        '-nodes', '-keyout', caKey, '-out', caCert, '-days', '1',
        '-subj', '/CN=Test Issuing CA'
      ],
      { stdio: 'ignore' }
    );

    const chain = fs.readFileSync(leafCert, 'utf8') + '\n' + fs.readFileSync(caCert, 'utf8');
    const second = execFileSync('awk', [awk], { input: chain, encoding: 'utf8' });
    assert.equal(second.trim(), fs.readFileSync(caCert, 'utf8').trim());
    const cert = execFileSync('openssl', ['x509', '-noout', '-text'], { input: second });
    const output = execFileSync('grep', ['-E', fields], { input: cert, encoding: 'utf8' });

    assert.match(output, /Subject:\s*CN\s*=\s*Test Issuing CA/);
    // LibreSSL reports the EC key size but omits the explicit curve OID.
    assert.match(output, /Public-Key:\s*\(256 bit\)/);
    if (output.includes('ASN1 OID:')) assert.match(output, /ASN1 OID:\s*prime256v1/);
    assert.doesNotMatch(output, /leaf\.example\.com/);
    assert.doesNotMatch(output, /secp384r1/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
