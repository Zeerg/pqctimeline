import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  VENDOR_TO_CONFIGS,
  STACK_RULES,
  FALLBACK_CONFIG_IDS,
  getRelatedConfigs,
  getRelatedVendors,
  getRelatedVendor,
  isLiveTls443Verify,
  detectStackConfigs
} = require('../js/crosslinks.js');

const meta = JSON.parse(fs.readFileSync(new URL('../data/meta.json', import.meta.url), 'utf8'));
const allConfigs = meta.categories.flatMap((cat) =>
  JSON.parse(fs.readFileSync(new URL(`../${cat.file}`, import.meta.url), 'utf8'))
);
const configIds = new Set(allConfigs.map((c) => c.id));

const vendorIndex = JSON.parse(fs.readFileSync(new URL('../data/vendors/index.json', import.meta.url), 'utf8'));
const allVendors = vendorIndex.files.map((file) =>
  JSON.parse(fs.readFileSync(new URL(`../${file}`, import.meta.url), 'utf8'))
);
const vendorIds = new Set(allVendors.map((v) => v.id));

test('VENDOR_TO_CONFIGS references only real vendor and config IDs without duplicates', () => {
  for (const [vid, cids] of Object.entries(VENDOR_TO_CONFIGS)) {
    assert.ok(vendorIds.has(vid), `Unknown vendor id in VENDOR_TO_CONFIGS: ${vid}`);
    assert.ok(Array.isArray(cids) && cids.length > 0, `Empty config list for vendor ${vid}`);
    const seen = new Set();
    for (const cid of cids) {
      assert.ok(configIds.has(cid), `Unknown config id '${cid}' for vendor '${vid}'`);
      assert.ok(!seen.has(cid), `Duplicate config id '${cid}' for vendor '${vid}'`);
      seen.add(cid);
    }
  }
});

test('STACK_RULES and FALLBACK_CONFIG_IDS reference only real config IDs', () => {
  for (const rule of STACK_RULES) {
    assert.ok(rule.label, 'Stack rule missing label');
    assert.ok(Array.isArray(rule.configIds) && rule.configIds.length > 0, `Empty configIds in ${rule.label}`);
    for (const cid of rule.configIds) {
      assert.ok(configIds.has(cid), `Unknown config id '${cid}' in STACK_RULES (${rule.label})`);
    }
  }
  for (const cid of FALLBACK_CONFIG_IDS) {
    assert.ok(configIds.has(cid), `Unknown fallback config id '${cid}'`);
  }
});

test('getRelatedConfigs resolves mapped vendors, exact-ID fallbacks, and empty cases', () => {
  const byId = new Map(allVendors.map((v) => [v.id, v]));

  const awsConfigs = getRelatedConfigs(byId.get('amazon'), allConfigs).map((c) => c.id);
  assert.deepEqual(awsConfigs, [
    'aws',
    'aws-alb-nlb-pqc',
    'aws-kms-pca-cloudhsm',
    'aws-kms-mldsa',
    'aws-kms-mldsa-pqc',
    'aws-vpn-transfer-audit',
    'eks-aws-lb-controller'
  ]);

  assert.deepEqual(
    getRelatedConfigs(byId.get('paloalto'), allConfigs).map((c) => c.id),
    ['paloalto-panos-pqc']
  );
  assert.deepEqual(
    getRelatedConfigs(byId.get('hashicorp'), allConfigs).map((c) => c.id),
    ['hashicorp-vault']
  );
  assert.deepEqual(
    getRelatedConfigs(byId.get('f5'), allConfigs).map((c) => c.id),
    ['f5-bigip-pqc', 'nginx']
  );

  // Automatic exact-ID match even when not in VENDOR_TO_CONFIGS
  const syntheticConfigs = [{ id: '1password', name: '1Password' }];
  assert.deepEqual(
    getRelatedConfigs(byId.get('1password'), syntheticConfigs).map((c) => c.id),
    ['1password']
  );
  assert.deepEqual(getRelatedConfigs(byId.get('1password'), allConfigs), []);

  // Null / invalid inputs
  assert.deepEqual(getRelatedConfigs(null, allConfigs), []);
  assert.deepEqual(getRelatedConfigs(byId.get('amazon'), null), []);
});

test('getRelatedVendors and getRelatedVendor resolve reverse mappings and ordering', () => {
  const cfgById = new Map(allConfigs.map((c) => [c.id, c]));

  assert.deepEqual(
    getRelatedVendors(cfgById.get('nginx'), allVendors).map((v) => v.id),
    ['f5']
  );
  assert.equal(getRelatedVendor(cfgById.get('nginx'), allVendors).id, 'f5');
  assert.equal(getRelatedVendor(cfgById.get('aws'), allVendors).id, 'amazon');
  assert.deepEqual(
    getRelatedVendors(cfgById.get('ubuntu-debian-openssl35-pqc'), allVendors).map((v) => v.id),
    ['canonical', 'debian']
  );
  assert.deepEqual(
    getRelatedVendors(cfgById.get('eks-aws-lb-controller'), allVendors).map((v) => v.id),
    ['amazon', 'kubernetes']
  );
  assert.deepEqual(
    getRelatedVendors(cfgById.get('grafana-prometheus-tls'), allVendors).map((v) => v.id),
    ['grafana', 'prometheus']
  );
  assert.deepEqual(
    getRelatedVendors(cfgById.get('gnupg-openpgp-pqc'), allVendors).map((v) => v.id),
    ['gnupg-openpgp', 'sequoia']
  );

  assert.deepEqual(getRelatedVendors(cfgById.get('apache'), allVendors), []);
  assert.equal(getRelatedVendor(cfgById.get('apache'), allVendors), null);
  assert.deepEqual(getRelatedVendors(null, allVendors), []);
  assert.equal(getRelatedVendor(cfgById.get('aws'), null), null);
});

test('isLiveTls443Verify permits port 443 openssl s_client commands and rejects others', () => {
  assert.equal(
    isLiveTls443Verify('openssl s_client -connect example.com:443 -servername example.com -tls1_3 -groups X25519MLKEM768 -brief'),
    true
  );
  assert.equal(
    isLiveTls443Verify('openssl s_client -connect api.example.com:8443 -servername api.example.com -tls1_3 -brief'),
    false
  );
  assert.equal(isLiveTls443Verify('openssl s_client -connect example.com:4433 -brief'), false);
  assert.equal(isLiveTls443Verify('openssl s_client -connect ldap.example.com:636 -brief'), false);
  assert.equal(isLiveTls443Verify('openssl s_client -connect db.example.com:5432 -starttls postgres'), false);
  assert.equal(isLiveTls443Verify('openssl s_client -connect broker.example.com:9092 -brief'), false);
  assert.equal(isLiveTls443Verify("aws elbv2 describe-listeners --load-balancer-arn <ALB_ARN> --query 'Listeners[*].SslPolicy'"), false);
  assert.equal(isLiveTls443Verify('certbot certificates'), false);
  assert.equal(isLiveTls443Verify(''), false);
  assert.equal(isLiveTls443Verify(null), false);

  for (const cfg of allConfigs) {
    const hybridVerify = cfg.verify?.hybrid || '';
    if (isLiveTls443Verify(hybridVerify)) {
      assert.match(hybridVerify, /\bopenssl\s+s_client\b/);
      assert.match(hybridVerify, /:443(?:\s|$)/);
      assert.doesNotMatch(hybridVerify, /:8443|:4433|:636|:5432/);
    }
  }
});

test('detectStackConfigs detects CDNs, proxies, servers, case-insensitivity, and fallback', () => {
  const cases = [
    { name: 'Cloudflare via cf-ray', headers: { 'cf-ray': '8abc-IAD', server: 'nginx' }, label: 'Cloudflare', ids: ['cloudflare', 'cloudflare-tunnel-pqc'] },
    { name: 'Cloudflare via Server', headers: { Server: 'cloudflare' }, label: 'Cloudflare', ids: ['cloudflare', 'cloudflare-tunnel-pqc'] },
    { name: 'AWS CloudFront via x-amz-cf-id', headers: { 'x-amz-cf-id': 'abc123==' }, label: 'AWS (CloudFront / ALB)', ids: ['aws', 'aws-alb-nlb-pqc'] },
    { name: 'AWS CloudFront via Via', headers: { via: '1.1 d111.cloudfront.net (CloudFront)' }, label: 'AWS (CloudFront / ALB)', ids: ['aws', 'aws-alb-nlb-pqc'] },
    { name: 'AWS ALB via Server', headers: { server: 'awselb/2.0' }, label: 'AWS (CloudFront / ALB)', ids: ['aws', 'aws-alb-nlb-pqc'] },
    { name: 'Fastly via x-fastly-request-id', headers: { 'x-fastly-request-id': 'req1', via: '1.1 varnish' }, label: 'Fastly', ids: ['fastly-tls-pqc'] },
    { name: 'Fastly via cache- + varnish', headers: { 'x-served-by': 'cache-iad-kiad7000021-IAD', via: '1.1 varnish' }, label: 'Fastly', ids: ['fastly-tls-pqc'] },
    { name: 'Azure Front Door via x-azure-ref', headers: { 'x-azure-ref': '20261214T000000Z-abc' }, label: 'Microsoft Azure Front Door', ids: ['azure', 'azure-front-door-pqc', 'azure-frontdoor-appgw-pqc'] },
    { name: 'GCP LB via Via', headers: { via: '1.1 google' }, label: 'Google Cloud Load Balancing', ids: ['gcp', 'gcp-cloud-lb-pqc'] },
    { name: 'GCP LB via gws', headers: { server: 'gws' }, label: 'Google Cloud Load Balancing', ids: ['gcp', 'gcp-cloud-lb-pqc'] },
    { name: 'NGINX', headers: { server: 'nginx/1.27.4' }, label: 'NGINX', ids: ['nginx'] },
    { name: 'Apache Tomcat', headers: { server: 'Apache-Coyote/1.1' }, label: 'Apache Tomcat', ids: ['apache-tomcat-pqc'] },
    { name: 'Apache HTTP Server', headers: { server: 'Apache/2.4.62 (Ubuntu)' }, label: 'Apache (mod_ssl)', ids: ['apache'] },
    { name: 'Caddy', headers: { server: 'Caddy' }, label: 'Caddy', ids: ['caddy'] },
    { name: 'Envoy', headers: { server: 'envoy' }, label: 'Envoy / Istio', ids: ['envoy', 'k8s-envoy-gateway'] },
    { name: 'HAProxy', headers: { server: 'HAProxy' }, label: 'HAProxy', ids: ['haproxy'] },
    { name: 'Traefik', headers: { server: 'Traefik' }, label: 'Traefik', ids: ['traefik', 'traefik-v35-k8s-pqc'] },
    { name: 'Kong', headers: { server: 'kong/3.10.0' }, label: 'Kong API Gateway', ids: ['kong-gateway', 'nginx'] },
    { name: 'APISIX', headers: { server: 'APISIX/3.11.0' }, label: 'Apache APISIX', ids: ['apisix-tls-pqc', 'nginx'] },
    { name: 'Microsoft IIS', headers: { server: 'Microsoft-IIS/10.0' }, label: 'Microsoft IIS / Kestrel', ids: ['windows-schannel', 'dotnet-yarp-kestrel-pqc'] },
    { name: 'Varnish standalone', headers: { 'x-varnish': '12345 67890', via: '1.1 varnish (Varnish/7.6)' }, label: 'Varnish / Hitch', ids: ['varnish-hitch-pqc'] },
    { name: 'OpenLiteSpeed', headers: { server: 'LiteSpeed' }, label: 'OpenLiteSpeed / LiteSpeed', ids: ['openlitespeed-pqc'] },
    { name: 'Lighttpd', headers: { server: 'lighttpd/1.4.76' }, label: 'Lighttpd', ids: ['lighttpd-tls-pqc'] },
    { name: 'NetScaler', headers: { server: 'NetScaler-ADC' }, label: 'NetScaler ADC', ids: ['netscaler-pqc'] },
    { name: 'F5 BIG-IP', headers: { server: 'BigIP' }, label: 'F5 BIG-IP', ids: ['f5-bigip-pqc'] },
    { name: 'Mixed-case header keys', headers: { 'CF-Ray': '999-LAX', Server: 'cloudflare' }, label: 'Cloudflare', ids: ['cloudflare', 'cloudflare-tunnel-pqc'] }
  ];

  for (const tc of cases) {
    const res = detectStackConfigs(tc.headers, allConfigs);
    assert.equal(res.fallback, false, tc.name);
    assert.equal(res.detectedLabel, tc.label, tc.name);
    assert.deepEqual(res.configs.map((c) => c.id), tc.ids, tc.name);
  }

  for (const emptyHeaders of [{}, { server: 'CustomOrigin/1.0' }, null, undefined]) {
    const res = detectStackConfigs(emptyHeaders, allConfigs);
    assert.equal(res.fallback, true);
    assert.equal(res.detectedLabel, '');
    assert.deepEqual(
      res.configs.map((c) => c.id),
      ['nginx', 'caddy', 'haproxy', 'aws', 'cloudflare']
    );
  }
});
