import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import os from 'node:os';
import path from 'node:path';
import { execFileSync } from 'node:child_process';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const {
  sanitizeBuildId,
  appendAssetVersion,
  isNewerBuild,
  buildRefreshUrl,
  stripRefreshParam
} = require('../js/version-check.js');

const ROOT = path.resolve(new URL('..', import.meta.url).pathname);

test('sanitizeBuildId accepts safe short build hashes and rejects junk', () => {
  assert.equal(sanitizeBuildId('01c9e02f3a'), '01c9e02f3a');
  assert.equal(sanitizeBuildId('  a84f2c1  '), 'a84f2c1');
  assert.equal(sanitizeBuildId(''), '');
  assert.equal(sanitizeBuildId('abc'), '');
  assert.equal(sanitizeBuildId('bad/../../id'), '');
});

test('appendAssetVersion appends ?v= to relative paths only when buildId is present', () => {
  assert.equal(appendAssetVersion('data/timeline.json', '01c9e02f3a'), 'data/timeline.json?v=01c9e02f3a');
  assert.equal(appendAssetVersion('data/timeline.json?foo=1', '01c9e02f3a'), 'data/timeline.json?foo=1&v=01c9e02f3a');
  assert.equal(appendAssetVersion('data/timeline.json', ''), 'data/timeline.json');
  assert.equal(appendAssetVersion('https://example.com/a.json', '01c9e02f3a'), 'https://example.com/a.json');
});

test('isNewerBuild detects differing valid build IDs only', () => {
  assert.equal(isNewerBuild('01c9e02f3a', 'a84f2c1999'), true);
  assert.equal(isNewerBuild('01c9e02f3a', '01c9e02f3a'), false);
  assert.equal(isNewerBuild('', 'a84f2c1999'), false);
  assert.equal(isNewerBuild('01c9e02f3a', ''), false);
});

test('buildRefreshUrl and stripRefreshParam preserve hashes while busting CDN cache', () => {
  const busted = buildRefreshUrl('https://pqctimeline.com/#advisories', 'a84f2c1');
  assert.equal(busted, 'https://pqctimeline.com/?_v=a84f2c1#advisories');
  assert.equal(stripRefreshParam(busted), '/#advisories');
  assert.equal(stripRefreshParam('https://pqctimeline.com/#advisories'), null);
});

test('stage-site.sh stamps data-build, ?v= assets, and version.json cleanly', () => {
  const tmpDir = fs.mkdtempSync(path.join(os.tmpdir(), 'pqctimeline-stage-'));
  try {
    execFileSync('bash', ['scripts/stage-site.sh', tmpDir], {
      cwd: ROOT,
      env: { ...process.env, GITHUB_SHA: 'deadbeef1234567890' }
    });
    const versionDoc = JSON.parse(fs.readFileSync(path.join(tmpDir, 'version.json'), 'utf8'));
    assert.equal(versionDoc.build, 'deadbeef12');

    const html = fs.readFileSync(path.join(tmpDir, 'index.html'), 'utf8');
    assert.match(html, /<html[^>]+data-build="deadbeef12"/);
    assert.match(html, /href="styles\.css\?v=deadbeef12"/);
    assert.match(html, /src="js\/version-check\.js\?v=deadbeef12"/);
    assert.match(html, /src="app\.js\?v=deadbeef12"/);
  } finally {
    fs.rmSync(tmpDir, { recursive: true, force: true });
  }
});
