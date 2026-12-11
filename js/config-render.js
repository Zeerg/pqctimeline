(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) module.exports = api;
  if (root) root.PqcConfigRender = api;
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  function cleanDomain(raw) {
    const cleaned = String(raw || '')
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .replace(/[^a-zA-Z0-9.-]/g, '');
    return cleaned || 'example.com';
  }

  function renderTemplate(cfg, profileId, opts) {
    const templates = (cfg && cfg.templates) || {};
    if (!Object.prototype.hasOwnProperty.call(templates, profileId)) return '';
    const raw = templates[profileId];
    if (!raw) return '';
    const lines = Array.isArray(raw) ? raw : String(raw).split('\n');
    const domain = cleanDomain(opts && opts.domain);
    const domainSlug = domain.replace(/\./g, '-');
    const hsts = !!(opts && opts.hsts);

    const out = [];
    for (const line of lines) {
      if (String(line).trim() === '{{hsts_line}}') {
        if (hsts && cfg.hstsLine) {
          out.push(String(cfg.hstsLine).replace(/\{\{domain\}\}/g, domain));
        }
        continue;
      }
      out.push(
        String(line)
          .replace(/\{\{domain\}\}/g, domain)
          .replace(/\{\{domain_slug\}\}/g, domainSlug)
      );
    }
    return out.join('\n');
  }

  function renderVerify(cfg, profileId, opts) {
    const verify = cfg && cfg.verify;
    if (!verify || !Object.prototype.hasOwnProperty.call(verify, profileId)) return '';
    const raw = verify[profileId];
    if (typeof raw !== 'string' || !raw.trim()) return '';
    const domain = cleanDomain(opts && opts.domain);
    const domainSlug = domain.replace(/[^a-z0-9]+/g, '-').replace(/^-|-$/g, '') || 'example-com';
    return raw.replace(/\{\{domain\}\}/g, domain).replace(/\{\{domain_slug\}\}/g, domainSlug);
  }

  function getCnsa2KemMeta(cfg, meta) {
    if (!cfg || !cfg.cnsa2Kem || !meta || !meta.cnsa2KemLabels) return null;
    return meta.cnsa2KemLabels[cfg.cnsa2Kem] || null;
  }

  return {
    cleanDomain,
    renderTemplate,
    renderVerify,
    getCnsa2KemMeta
  };
});
