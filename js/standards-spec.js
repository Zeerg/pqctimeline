(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.PqcStandardsSpec = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const SPEC_ROWS = [
    ['spec_ref', 'specRef'],
    ['wire_impact', 'wireImpact'],
    ['replaces', 'replaces'],
    ['blocker', 'blocker'],
    ['impacted_ecosystem', 'impactedEcosystem']
  ];

  function renderStandardSpecSection(standard, { escapeHtml, formatInlineCode }) {
    const rows = SPEC_ROWS.filter(([, field]) => String(standard[field] ?? '').trim())
      .map(
        ([key, field]) => `
          <div class="spec-row">
            <span class="spec-key">${key}</span>
            <span class="spec-val">${formatInlineCode(standard[field])}</span>
          </div>`
      )
      .join('');
    return `
      <div class="spec-section">
        <div class="spec-section-head">
          <span class="spec-section-label">Specification · data/standards.json#${escapeHtml(standard.id)}</span>
          <button type="button" class="text-link mono" id="copyStandardJsonBtn">Copy JSON</button>
        </div>
        <div class="spec-rows">${rows}
        </div>
      </div>`;
  }

  return { renderStandardSpecSection };
});
