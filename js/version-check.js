(function (root, factory) {
  const api = factory();
  if (typeof module === 'object' && module.exports) {
    module.exports = api;
  }
  if (root) {
    root.PqcVersionCheck = api;
  }
})(typeof globalThis !== 'undefined' ? globalThis : this, function () {
  'use strict';

  const BUILD_ID_RE = /^[a-zA-Z0-9._-]{4,40}$/;

  function sanitizeBuildId(value) {
    const str = String(value ?? '').trim();
    return BUILD_ID_RE.test(str) ? str : '';
  }

  function appendAssetVersion(path, buildId) {
    const raw = String(path ?? '');
    const ver = sanitizeBuildId(buildId);
    if (!raw || !ver) return raw;
    if (/^(?:[a-z][a-z0-9+.-]*:|\/\/)/i.test(raw)) return raw;
    const hashIdx = raw.indexOf('#');
    const base = hashIdx >= 0 ? raw.slice(0, hashIdx) : raw;
    const hash = hashIdx >= 0 ? raw.slice(hashIdx) : '';
    const sep = base.includes('?') ? '&' : '?';
    return `${base}${sep}v=${encodeURIComponent(ver)}${hash}`;
  }

  function isNewerBuild(currentBuild, remoteBuild) {
    const cur = sanitizeBuildId(currentBuild);
    const rem = sanitizeBuildId(remoteBuild);
    return Boolean(cur && rem && cur !== rem);
  }

  function buildRefreshUrl(href, remoteBuild) {
    const ver = sanitizeBuildId(remoteBuild);
    try {
      const url = new URL(String(href));
      if (ver) {
        url.searchParams.set('_v', ver);
      } else {
        url.searchParams.set('_v', String(Date.now()));
      }
      return url.toString();
    } catch {
      return String(href || '/');
    }
  }

  function stripRefreshParam(href) {
    try {
      const url = new URL(String(href));
      if (!url.searchParams.has('_v')) return null;
      url.searchParams.delete('_v');
      return `${url.pathname}${url.search}${url.hash}`;
    } catch {
      return null;
    }
  }

  return {
    sanitizeBuildId,
    appendAssetVersion,
    isNewerBuild,
    buildRefreshUrl,
    stripRefreshParam
  };
});
