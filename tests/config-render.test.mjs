import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  cleanDomain,
  renderTemplate,
  renderVerify,
  getCnsa2KemMeta
} = require('../js/config-render.js');

const meta = JSON.parse(fs.readFileSync(new URL('../data/meta.json', import.meta.url), 'utf8'));

test('renderTemplate does not fall back to hybrid when requested profile is missing', () => {
  const cfg = {
    templates: {
      hybrid: ['ssl_ecdh_curve X25519MLKEM768;']
    }
  };
  assert.equal(renderTemplate(cfg, 'cnsa2', { domain: 'api.example.org', hsts: true }), '');
  assert.equal(renderTemplate(cfg, 'compat', { domain: 'api.example.org', hsts: true }), '');
  assert.equal(renderTemplate(cfg, 'hybrid', { domain: 'api.example.org', hsts: true }), 'ssl_ecdh_curve X25519MLKEM768;');
});

test('renderVerify does not fall back to hybrid when verify[profile] is missing', () => {
  const cfg = {
    verify: {
      hybrid: 'openssl s_client -connect {{domain}}:443 -servername {{domain}} -tls1_3 -groups X25519MLKEM768 -brief'
    }
  };
  assert.equal(renderVerify(cfg, 'cnsa2', { domain: 'api.example.org' }), '');
  assert.equal(
    renderVerify(cfg, 'hybrid', { domain: 'api.example.org' }),
    'openssl s_client -connect api.example.org:443 -servername api.example.org -tls1_3 -groups X25519MLKEM768 -brief'
  );
});

test('renderTemplate substitutes {{domain}}, {{domain_slug}}, and {{hsts_line}}', () => {
  const cfg = {
    hstsLine: 'add_header Strict-Transport-Security "max-age=63072000; {{domain}}" always;',
    templates: {
      cnsa2: [
        'server_name {{domain}};',
        '# slug: {{domain_slug}}',
        '  {{hsts_line}}'
      ]
    }
  };

  assert.equal(
    renderTemplate(cfg, 'cnsa2', { domain: 'https://sub.example.net/path', hsts: true }),
    [
      'server_name sub.example.net;',
      '# slug: sub-example-net',
      'add_header Strict-Transport-Security "max-age=63072000; sub.example.net" always;'
    ].join('\n')
  );

  assert.equal(
    renderTemplate(cfg, 'cnsa2', { domain: 'sub.example.net', hsts: false }),
    [
      'server_name sub.example.net;',
      '# slug: sub-example-net'
    ].join('\n')
  );
});

test('renderVerify substitutes {{domain}} and {{domain_slug}}', () => {
  assert.equal(cleanDomain('https://foo_bar.example.com/a/b'), 'foo_bar.example.com'.replace(/[^a-zA-Z0-9.-]/g, ''));
  const cfg = {
    verify: {
      cnsa2: 'openssl s_client -connect {{domain_slug}}.service.test:443 -servername {{domain}} -groups SecP384r1MLKEM1024'
    }
  };
  assert.equal(
    renderVerify(cfg, 'cnsa2', { domain: 'app.prod.example' }),
    'openssl s_client -connect app-prod-example.service.test:443 -servername app.prod.example -groups SecP384r1MLKEM1024'
  );
});

test('getCnsa2KemMeta resolves all four cnsa2Kem labels from meta.json', () => {
  for (const key of ['configured', 'mixed', 'not-explicit', 'not-key-exchange']) {
    const info = getCnsa2KemMeta({ cnsa2Kem: key }, meta);
    assert.ok(info, `missing cnsa2KemLabels entry for ${key}`);
    assert.ok(info.label && info.tone && info.summary);
  }
  assert.equal(getCnsa2KemMeta({ cnsa2Kem: 'unknown' }, meta), null);
});

test('CNSA labels describe the example without promising exclusive negotiation', () => {
  const load = name => JSON.parse(fs.readFileSync(new URL(`../data/configs/${name}.json`, import.meta.url)));
  const go = load('languages').find(cfg => cfg.id === 'go');
  assert.match(renderTemplate(go, 'cnsa2'), /SecP384r1MLKEM1024, tls\.CurveP384/);
  const info = getCnsa2KemMeta(go, meta);
  assert.equal(info.label, 'ML-KEM-1024 included');
  assert.match(info.summary, /Classical alternatives/);
  const gitlab = load('infra').find(cfg => cfg.id === 'gitlab-omnibus');
  assert.equal(getCnsa2KemMeta(gitlab, meta).label, 'ML-KEM-1024 and ML-KEM-768');
});

test('all CNSA templates render with their own verification command or none', () => {
  for (const category of meta.categories) {
    const configs = JSON.parse(fs.readFileSync(new URL('../' + category.file, import.meta.url)));
    for (const cfg of configs) {
      assert.ok(getCnsa2KemMeta(cfg, meta), cfg.id);
      assert.ok(renderTemplate(cfg, 'cnsa2').trim(), cfg.id);
      const command = renderVerify(cfg, 'cnsa2', { domain: 'example.com' });
      assert.equal(command, (cfg.verify?.cnsa2 || '').replaceAll('{{domain}}', 'example.com')
        .replaceAll('{{domain_slug}}', 'example-com'), cfg.id);
      assert.doesNotMatch(command, /ML[-_]?KEM[-_]?768/i, cfg.id);
    }
  }
});
