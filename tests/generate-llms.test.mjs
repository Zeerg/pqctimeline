import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

const __dirname = path.dirname(fileURLToPath(import.meta.url));
const ROOT = path.resolve(__dirname, '..');

function readText(rel) {
  return fs.readFileSync(path.join(ROOT, rel), 'utf8');
}

function readJson(rel) {
  return JSON.parse(readText(rel));
}

test('llms.txt uses exact ## Optional heading and links all core JSON datasets', () => {
  const llms = readText('llms.txt');
  assert.match(llms, /^## Optional$/m);
  assert.doesNotMatch(llms, /^## Optional Full Text Export$/m);

  for (const rel of [
    'https://pqctimeline.com/data/index.json',
    'https://pqctimeline.com/data/ietf-rfc-tracker.json',
    'https://pqctimeline.com/data/p256-cas.json',
    'https://pqctimeline.com/data/timeline.json'
  ]) {
    assert.ok(llms.includes(rel), `llms.txt missing ${rel}`);
  }
});

test('llms-full.txt includes timeline, P-256 CAs, IETF tracker, and Transitional configs without CNSA 2.0 Strict', () => {
  const full = readText('llms-full.txt');
  const meta = readJson('data/meta.json');
  const timeline = readJson('data/timeline.json');
  const p256 = readJson('data/p256-cas.json');
  const ietf = readJson('data/ietf-rfc-tracker.json');

  const totalConfigs = meta.categories.reduce(
    (sum, cat) => sum + readJson(cat.file).length,
    0
  );

  assert.equal(full.includes('**CNSA 2.0 Strict:**'), false);

  const compatMatches = full.match(/\*\*Transitional \(Legacy Fallback\):\*\*/g) || [];
  assert.equal(compatMatches.length, totalConfigs);

  assert.ok(full.includes('2026-12-15'));
  assert.ok(full.includes('2027-03-15'));
  for (const m of timeline.milestones) {
    assert.ok(full.includes(m.title), `llms-full.txt missing milestone ${m.id}`);
  }

  for (const ca of p256.cas) {
    assert.ok(full.includes(ca.hash), `llms-full.txt missing P-256 CA fingerprint ${ca.hash}`);
  }

  for (const draftName of Object.keys(ietf.drafts)) {
    assert.ok(full.includes(draftName), `llms-full.txt missing IETF draft ${draftName}`);
  }
});

test('data/index.json matches live counts, files on disk, URLs, and max updated date', () => {
  const index = readJson('data/index.json');
  const meta = readJson('data/meta.json');
  const timeline = readJson('data/timeline.json');
  const advisories = readJson('data/advisories.json');
  const standards = readJson('data/standards.json');
  const algorithms = readJson('data/algorithms.json');
  const p256 = readJson('data/p256-cas.json');
  const ietf = readJson('data/ietf-rfc-tracker.json');
  const vendorIndex = readJson('data/vendors/index.json');

  const configs = meta.categories.flatMap((cat) => readJson(cat.file));
  const vendors = vendorIndex.files.map((f) => ({ path: f, doc: readJson(f) }));
  const vendorProducts = vendors.reduce((sum, v) => sum + v.doc.products.length, 0);

  assert.deepEqual(index.counts, {
    profiles: meta.profiles.length,
    configCategories: meta.categories.length,
    configs: configs.length,
    vendors: vendors.length,
    vendorProducts,
    advisories: advisories.advisories.length,
    standards: standards.standards.length,
    algorithms: algorithms.length,
    timelineMilestones: timeline.milestones.length,
    p256Cas: p256.cas.length,
    ietfDrafts: Object.keys(ietf.drafts).length
  });

  const isoRe = /^\d{4}-\d{2}-\d{2}$/;
  const allEntries = [
    ...Object.values(index.datasets),
    ...index.configs,
    ...index.vendors
  ];

  for (const entry of allEntries) {
    assert.ok(fs.existsSync(path.join(ROOT, entry.path)), `missing file ${entry.path}`);
    assert.equal(entry.url, `https://pqctimeline.com/${entry.path}`);
    assert.match(entry.updated, isoRe);
  }

  const maxUpdated = allEntries.map((e) => e.updated).sort().at(-1);
  assert.equal(index.site.updated, maxUpdated);
});

test('sitemap.xml includes new datasets and assigns accurate per-file lastmod dates', () => {
  const sitemap = readText('sitemap.xml');
  const timeline = readJson('data/timeline.json');
  const p256 = readJson('data/p256-cas.json');
  const ietf = readJson('data/ietf-rfc-tracker.json');
  const index = readJson('data/index.json');

  const urlBlocks = [...sitemap.matchAll(/<url>\s*<loc>([^<]+)<\/loc>\s*<lastmod>([^<]+)<\/lastmod>/g)];
  const lastmodByLoc = new Map(urlBlocks.map((m) => [m[1], m[2]]));

  assert.equal(lastmodByLoc.get('https://pqctimeline.com/data/index.json'), index.site.updated);
  assert.equal(lastmodByLoc.get('https://pqctimeline.com/data/p256-cas.json'), p256.updated);
  assert.equal(lastmodByLoc.get('https://pqctimeline.com/data/timeline.json'), timeline.updated);
  assert.equal(lastmodByLoc.get('https://pqctimeline.com/data/ietf-rfc-tracker.json'), ietf.updated);

  // Verify vendor entries preserve distinct per-vendor updated dates
  const distinctDates = new Set();
  for (const v of index.vendors) {
    const loc = `https://pqctimeline.com/${v.path}`;
    assert.equal(lastmodByLoc.get(loc), v.updated, `wrong lastmod for ${loc}`);
    distinctDates.add(v.updated);
  }
  assert.ok(distinctDates.size > 1, 'expected distinct vendor updated dates in sitemap.xml');
});
