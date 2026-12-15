import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { renderStandardSpecSection } = require('../js/standards-spec.js');

const readRepoFile = (path) => fs.readFileSync(new URL(`../${path}`, import.meta.url), 'utf8');
const { standards } = JSON.parse(readRepoFile('data/standards.json'));

// Same implementations as app.js, which passes them in at render time.
function escapeHtml(str) {
  return String(str ?? '')
    .replace(/&/g, '&amp;')
    .replace(/</g, '&lt;')
    .replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;')
    .replace(/'/g, '&#39;');
}

function formatInlineCode(str) {
  return escapeHtml(str)
    .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
    .replace(/`([^`]+)`/g, '<code>$1</code>');
}

const render = (standard) => renderStandardSpecSection(standard, { escapeHtml, formatInlineCode });
const SPEC_KEYS = ['spec_ref', 'wire_impact', 'replaces', 'blocker', 'impacted_ecosystem'];

test('every standard renders all five spec rows without undefined or null text', () => {
  assert.ok(standards.length > 0);
  for (const s of standards) {
    const html = render(s);
    for (const key of SPEC_KEYS) {
      assert.ok(html.includes(`<span class="spec-key">${key}</span>`), `${s.id} is missing ${key}`);
    }
    assert.ok(!/>\s*(undefined|null)\s*</.test(html), `${s.id} renders undefined or null`);
    assert.ok(html.includes(`data/standards.json#${s.id}`), `${s.id} label is wrong`);
    assert.ok(html.includes('id="copyStandardJsonBtn"'));
  }
});

test('HTML in a value is escaped', () => {
  const html = render({
    id: 'x"><img>',
    specRef: 'RFC 1',
    blocker: '<script>alert(1)</script>'
  });
  assert.ok(!html.includes('<script>'));
  assert.ok(html.includes('&lt;script&gt;alert(1)&lt;/script&gt;'));
  assert.ok(html.includes('data/standards.json#x&quot;&gt;&lt;img&gt;'));
});

test('empty or whitespace-only fields omit their row', () => {
  const html = render({ id: 'x', specRef: 'RFC 1', wireImpact: '', replaces: '   ', blocker: undefined });
  assert.ok(html.includes('<span class="spec-key">spec_ref</span>'));
  for (const key of ['wire_impact', 'replaces', 'blocker', 'impacted_ecosystem']) {
    assert.ok(!html.includes(`<span class="spec-key">${key}</span>`), `${key} should be omitted`);
  }
});

test('the Wi-Fi standard exposes the P802.11bt spec reference that search matches', () => {
  const wifi = standards.find((s) => s.id === 'wifi-80211-wpa3-pqc');
  assert.ok(wifi, 'wifi-80211-wpa3-pqc exists');
  assert.ok(render(wifi).includes('P802.11bt'));
});

test('app.js uses the module and index.html loads it before app.js', () => {
  assert.ok(readRepoFile('app.js').includes('PqcStandardsSpec.renderStandardSpecSection'));
  const html = readRepoFile('index.html');
  const moduleIdx = html.indexOf('<script src="js/standards-spec.js"></script>');
  const appIdx = html.indexOf('<script src="app.js"></script>');
  assert.ok(moduleIdx !== -1, 'index.html loads js/standards-spec.js');
  assert.ok(appIdx !== -1 && moduleIdx < appIdx, 'js/standards-spec.js loads before app.js');
});
