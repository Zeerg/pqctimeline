import test from 'node:test';
import assert from 'node:assert/strict';
import fs from 'node:fs';
import { createRequire } from 'node:module';

const require = createRequire(import.meta.url);
const { daysUntilLabel, milestoneBadge, resolveRailCards } = require('../js/overview-rail.js');

const timeline = JSON.parse(fs.readFileSync(new URL('../data/timeline.json', import.meta.url), 'utf8'));
const p256 = JSON.parse(fs.readFileSync(new URL('../data/p256-cas.json', import.meta.url), 'utf8'));
const appJs = fs.readFileSync(new URL('../app.js', import.meta.url), 'utf8');

test('daysUntilLabel counts whole calendar days and turns ACTIVE on the day', () => {
  assert.equal(daysUntilLabel('2027-03-15', '2026-12-14'), 'T-91D');
  assert.equal(daysUntilLabel('2027-01-01', '2026-12-31'), 'T-1D');
  assert.equal(daysUntilLabel('2027-01-01', '2027-01-01'), 'ACTIVE');
  assert.equal(daysUntilLabel('2027-01-01', '2027-02-01'), 'ACTIVE');
  assert.equal(daysUntilLabel('2027-01', '2026-12-14'), '');
});

test('milestoneBadge shows a countdown only for countdown milestones', () => {
  assert.equal(milestoneBadge({ date: '2027-01-01', badge: 'CNSA 2.0', countdown: true }, '2026-12-14'), 'T-18D');
  assert.equal(milestoneBadge({ date: '2027-02-01', badge: 'TARGET' }, '2026-12-14'), 'TARGET');
});

test('resolveRailCards takes dates and countdowns from the referenced milestones', () => {
  const fixture = {
    milestones: [
      { id: 'gate', date: '2027-01-01', dateLabel: 'Jan 1, 2027', badge: 'CNSA 2.0', countdown: true },
      { id: 'target', date: '2027-02-01', dateLabel: 'Early Feb 2027', badge: 'TARGET' },
      { id: 'later', date: '2030-01-01', dateLabel: '2030', badge: 'ACCELERATING' }
    ],
    rail: [
      { milestone: 'gate', target: 'algorithms', title: 'Gate', sub: 'a' },
      { milestone: 'target', target: 'standards/x', dateTone: 'accent', title: 'Target', sub: 'b' },
      { milestone: 'later', target: 'standards', dateLabel: '2030 / 2035', dateTone: 'muted', title: 'Later', sub: 'c' }
    ]
  };
  assert.deepEqual(resolveRailCards(fixture, '2026-12-14'), [
    { target: 'algorithms', date: 'JAN 1, 2027', dateTone: '', countdown: 'T-18D', title: 'Gate', sub: 'a' },
    { target: 'standards/x', date: 'EARLY FEB 2027', dateTone: 'accent', countdown: 'TARGET', title: 'Target', sub: 'b' },
    { target: 'standards', date: '2030 / 2035', dateTone: 'muted', countdown: 'ACCELERATING', title: 'Later', sub: 'c' }
  ]);
});

test('every rail card in data/timeline.json resolves to a milestone', () => {
  assert.ok(timeline.rail.length > 0);
  assert.equal(resolveRailCards(timeline, '2026-12-14').length, timeline.rail.length);
});

test('resolveRailCards rejects a card whose milestone does not exist', () => {
  const broken = { milestones: [], rail: [{ milestone: 'missing', target: 'algorithms', title: 't', sub: 's' }] };
  assert.throws(() => resolveRailCards(broken, '2026-12-14'), /unknown milestone 'missing'/);
});

test('the Chrome rail card opens the P-256 CA directory', () => {
  const chrome = timeline.rail.find((c) => c.milestone === 'chrome-p256-distrust-2027');
  assert.equal(chrome.target, 'tools/p256-ca-directory');
});

test('the 90-day rollover milestone is not presented as a deadline countdown', () => {
  const rollover = timeline.milestones.find((m) => m.id === 'p256-90day-rollover-cliff');
  assert.equal(rollover.countdown, undefined);
  assert.equal(rollover.badge, '90-DAY CERTS');
  assert.equal(rollover.tone, 'warn');
});

test('p256-cas.json dates match their timeline milestones', () => {
  const byId = new Map(timeline.milestones.map((m) => [m.id, m]));
  assert.equal(p256.cutoffDate, byId.get('chrome-p256-distrust-2027').date);
  assert.equal(p256.rolloverCliffDate, byId.get('p256-90day-rollover-cliff').date);
});

test('app.js contains no hardcoded ISO dates', () => {
  assert.equal(appJs.match(/\b20\d{2}-\d{2}-\d{2}\b/g), null);
});
