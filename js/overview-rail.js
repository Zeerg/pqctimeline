(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.PqcOverviewRail = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function isoToUtcMs(isoDate) {
    const parts = String(isoDate).split('-').map(Number);
    if (parts.length !== 3 || parts.some((n) => !Number.isInteger(n))) return NaN;
    return Date.UTC(parts[0], parts[1] - 1, parts[2]);
  }

  // Both dates are calendar days (YYYY-MM-DD), so the difference is whole days
  // regardless of the viewer's time zone.
  function daysUntilLabel(isoDate, todayIso) {
    const target = isoToUtcMs(isoDate);
    const today = isoToUtcMs(todayIso);
    if (Number.isNaN(target) || Number.isNaN(today)) return '';
    const diffDays = Math.round((target - today) / 86400000);
    return diffDays <= 0 ? 'ACTIVE' : `T-${diffDays}D`;
  }

  function milestoneBadge(milestone, todayIso) {
    return milestone.countdown ? daysUntilLabel(milestone.date, todayIso) : milestone.badge;
  }

  function resolveRailCards(timeline, todayIso) {
    const byId = new Map((timeline.milestones || []).map((m) => [m.id, m]));
    return (timeline.rail || []).map((card) => {
      const milestone = byId.get(card.milestone);
      if (!milestone) throw new Error(`timeline.rail: unknown milestone '${card.milestone}'`);
      return {
        target: card.target,
        date: String(card.dateLabel || milestone.dateLabel).toUpperCase(),
        dateTone: card.dateTone || '',
        countdown: milestoneBadge(milestone, todayIso),
        title: card.title,
        sub: card.sub
      };
    });
  }

  return {
    daysUntilLabel,
    milestoneBadge,
    resolveRailCards
  };
});
