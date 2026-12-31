// pqctimeline.com — Pure JSON-Driven Workbench Controller
(function () {
  'use strict';

  const STORAGE = {
    theme: 'pqclist_theme_v3'
  };

  const data = {
    meta: null,
    timeline: null,
    advisories: null,
    configs: [],
    vendors: { groups: [], items: [] },
    standards: { updated: '', stages: [], standards: [] },
    algorithms: [],
    p256Cas: { cas: [] }
  };

  const state = {
    view: 'overview',
    advisoryCategory: 'all',
    advisorySearch: '',
    activeTargetId: 'nginx',
    activeVendorId: 'amazon',
    activeStandardId: 'wifi-80211-wpa3-pqc',
    activeAlgoSlug: 'ml-kem-1024',
    profile: 'hybrid',
    domain: 'example.com',
    hsts: true,
    targetSearch: '',
    vendorStatus: 'all',
    vendorSearch: '',
    standardFilter: 'all',
    standardSearch: '',
    algoFilter: 'all',
    algoSearch: '',
    activeToolId: 'tls-scanner',
    toolDomain: '',
    scan: null,
    toolShellOpen: false,
    toolProxyOpen: false,
    toolInfoOpen: false,
    shellCmd: '',
    shellHistory: [],
    shellCmdLog: [],
    shellCmdIdx: -1,
    caDirSearch: ''
  };

  const el = {
    loadError: document.getElementById('loadError'),
    tabBtns: document.querySelectorAll('.tab-btn'),
    views: {
      overview: document.getElementById('view-overview'),
      advisories: document.getElementById('view-advisories'),
      configs: document.getElementById('view-configs'),
      vendors: document.getElementById('view-vendors'),
      standards: document.getElementById('view-standards'),
      algorithms: document.getElementById('view-algorithms'),
      tools: document.getElementById('view-tools')
    },
    // Overview (Timeline)
    timelineRail: document.getElementById('timelineRail'),
    timelineStage: document.getElementById('timelineStage'),
    // Advisories
    overviewRail: document.getElementById('overviewRail'),
    overviewSummary: document.getElementById('overviewSummary'),
    overviewSummaryMeta: document.getElementById('overviewSummaryMeta'),
    advisoryCategoryFilter: document.getElementById('advisoryCategoryFilter'),
    advisorySearch: document.getElementById('advisorySearch'),
    mobileAdvisorySearch: document.getElementById('mobileAdvisorySearch'),
    advisoryTableBody: document.getElementById('advisoryTableBody'),
    // Configs workbench
    targetSearch: document.getElementById('targetSearch'),
    railList: document.getElementById('railList'),
    mobileTargetSelect: document.getElementById('mobileTargetSelect'),
    profileSelector: document.getElementById('profileSelector'),
    domainInput: document.getElementById('domainInput'),
    hstsWrap: document.getElementById('hstsWrap'),
    hstsToggle: document.getElementById('hstsToggle'),
    configStage: document.getElementById('configStage'),
    // Vendors workbench
    vendorSearch: document.getElementById('vendorSearch'),
    vendorRailList: document.getElementById('vendorRailList'),
    mobileVendorSelect: document.getElementById('mobileVendorSelect'),
    vendorProductFilter: document.getElementById('vendorProductFilter'),
    vendorSummaryText: document.getElementById('vendorSummaryText'),
    vendorStage: document.getElementById('vendorStage'),
    // Standards workbench
    standardSearch: document.getElementById('standardSearch'),
    standardRailList: document.getElementById('standardRailList'),
    mobileStandardSelect: document.getElementById('mobileStandardSelect'),
    standardFilters: document.getElementById('standardFilters'),
    standardSummaryText: document.getElementById('standardSummaryText'),
    standardStage: document.getElementById('standardStage'),
    // Algorithms workbench
    algoSearch: document.getElementById('algoSearch'),
    algoRailList: document.getElementById('algoRailList'),
    mobileAlgoSelect: document.getElementById('mobileAlgoSelect'),
    algoFilters: document.getElementById('algoFilters'),
    algoSummaryText: document.getElementById('algoSummaryText'),
    algoStage: document.getElementById('algoStage'),
    // Tools workbench
    toolsRailList: document.getElementById('toolsRailList'),
    mobileToolSelect: document.getElementById('mobileToolSelect'),
    toolsStage: document.getElementById('toolsStage'),
    // Header actions, Shell modal & Global search
    shellModal: document.getElementById('shellModal'),
    shellModalDot: document.getElementById('shellModalDot'),
    shellModalStatus: document.getElementById('shellModalStatus'),
    shellModalPresets: document.getElementById('shellModalPresets'),
    shellModalTranscript: document.getElementById('shellModalTranscript'),
    shellModalInput: document.getElementById('shellModalInput'),
    shellModalRun: document.getElementById('shellModalRun'),
    shellModalClear: document.getElementById('shellModalClear'),
    shellModalReboot: document.getElementById('shellModalReboot'),
    globalSearchTrigger: document.getElementById('globalSearchTrigger'),
    globalSearchKbd: document.getElementById('globalSearchKbd'),
    searchModal: document.getElementById('searchModal'),
    globalSearchInput: document.getElementById('globalSearchInput'),
    globalSearchResults: document.getElementById('globalSearchResults'),
    globalSearchMeta: document.getElementById('globalSearchMeta'),
    themeToggle: document.getElementById('themeToggle'),
    themeLabel: document.getElementById('themeLabel'),
    toast: document.getElementById('toast'),
    updatePrompt: document.getElementById('updatePrompt')
  };

  const versionApi = window.PqcVersionCheck || {
    sanitizeBuildId: (v) => String(v || '').trim(),
    appendAssetVersion: (p) => String(p || ''),
    isNewerBuild: () => false,
    buildRefreshUrl: (href) => String(href || '/'),
    stripRefreshParam: () => null
  };
  const BUILD_ID = versionApi.sanitizeBuildId(document.documentElement.dataset.build || '');
  let dismissedBuildId = '';
  let lastVersionCheckMs = 0;
  let versionCheckInFlight = false;

  let toastTimer = null;

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function safeHttpsUrl(url) {
    const raw = String(url ?? '').trim();
    return /^https:\/\/[^\s"'<>()[\]]+$/.test(raw) ? raw : '';
  }

  function formatInlineCode(str) {
    return escapeHtml(str)
      .replace(/\*\*([^*]+)\*\*/g, '<strong>$1</strong>')
      .replace(/`([^`]+)`/g, '<code>$1</code>');
  }

  function toBulletList(details) {
    if (Array.isArray(details)) return details.filter(Boolean);
    return details ? [String(details)] : [];
  }

  function slugify(str) {
    return String(str || '')
      .toLowerCase()
      .replace(/[^a-z0-9]+/g, '-')
      .replace(/^-|-$/g, '');
  }

  function cleanDomain(raw) {
    const cleaned = String(raw || '')
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .replace(/[^a-zA-Z0-9.-]/g, '');
    return cleaned || 'example.com';
  }

  function showToast(msg) {
    el.toast.textContent = msg;
    el.toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove('show'), 1800);
  }

  async function copyText(text, btn, toastMsg = 'Copied to clipboard') {
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(text);
      } else {
        const ta = document.createElement('textarea');
        ta.value = text;
        ta.style.position = 'fixed';
        ta.style.opacity = '0';
        document.body.appendChild(ta);
        ta.select();
        document.execCommand('copy');
        document.body.removeChild(ta);
      }
      if (btn) {
        const prev = btn.textContent;
        btn.classList.add('copied');
        btn.textContent = 'Copied';
        setTimeout(() => {
          btn.classList.remove('copied');
          btn.textContent = prev;
        }, 1400);
      }
      showToast(toastMsg);
    } catch {
      showToast('Copy failed — please copy manually');
    }
  }

  function downloadFile(filename, content, mime = 'text/plain;charset=utf-8') {
    const blob = new Blob([content], { type: mime });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = filename;
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    URL.revokeObjectURL(url);
    showToast(`Downloaded ${filename}`);
  }

  // ---------- Template Renderer (delegated to js/config-render.js; no hybrid fallback) ----------
  function renderTemplate(cfg, profileId) {
    return window.PqcConfigRender.renderTemplate(cfg, profileId, {
      domain: state.domain,
      hsts: state.hsts
    });
  }

  function renderVerify(cfg, profileId) {
    return window.PqcConfigRender.renderVerify(cfg, profileId, {
      domain: state.domain
    });
  }

  // ---------- Syntax Highlighter ----------
  const PQC_TOKEN_RE =
    /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM1024|MLKEM768|ML-KEM-1024|ML-KEM-768|ML-KEM|ML-DSA-87|ML-DSA-65|ML-DSA|SLH-DSA(?:-[A-Z0-9]+)?|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?|ke1_mlkem1024|ke1_mlkem768|ELBSecurityPolicy-[A-Za-z0-9-]+PQ-[0-9-]+|TLSv?1\.3_2025|TLSv1\.3|VersionTLS13|TLSv1_3|TLS_1_3|TLS13|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256|GenerateKey1024|GenerateKey768|ML_KEM_1024|ML_KEM_768|ML_DSA_87|ML_DSA_65|ml-kem-1024|ml-kem-768|ml-dsa-87|ml-dsa-65)\b/g;

  const DIRECTIVE_RE =
    /^(\s*)(server_name|listen|ssl_protocols|ssl_ecdh_curve|ssl_conf_command|ssl_ciphers|ssl_prefer_server_ciphers|ssl_certificate(?:_key)?|ssl_session_[a-z_]+|add_header|proxy_pass|SSLEngine|SSLProtocol|SSLCipherSuite|SSLHonorCipherOrder|SSLOpenSSLConfCmd|SSLCertificate(?:Key)?File|SSLSessionTickets|Header|Protocols|ServerName|ssl-default-(?:bind|server)-[a-z-]+|bind|KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PasswordAuthentication|PermitRootLogin|tls_eecdh_auto_curves|smtpd_tls_[a-z_]+|smtp_tls_[a-z_]+|MinProtocol|Groups|Ciphersuites|resource|ssl_policy|minimum_protocol_version|minVersion|curvePreferences|ecdh_curves|tls_minimum_protocol_version|tls_maximum_protocol_version|protocols|curves|proposals|esp_proposals|fragmentation)\b/;

  function highlightCode(raw) {
    return raw
      .split('\n')
      .map((line) => {
        const trimmed = line.trimStart();
        if (trimmed.startsWith('#') || trimmed.startsWith('//')) {
          return `<span class="syn-comment">${escapeHtml(line)}</span>`;
        }
        let codePart = line;
        let commentPart = '';
        const hIdx = line.search(/\s+#\s/);
        const sIdx = line.search(/\s+\/\/\s/);
        const idx = hIdx >= 0 && sIdx >= 0 ? Math.min(hIdx, sIdx) : Math.max(hIdx, sIdx);
        if (idx > -1) {
          codePart = line.slice(0, idx);
          commentPart = line.slice(idx);
        }
        let html = escapeHtml(codePart);
        html = html.replace(DIRECTIVE_RE, '$1<span class="syn-key">$2</span>');
        html = html.replace(/(&quot;[^&]*?&quot;|&#39;[^&]*?&#39;)/g, '<span class="syn-string">$1</span>');
        html = html.replace(PQC_TOKEN_RE, '<span class="syn-pqc">$1</span>');
        if (commentPart) html += `<span class="syn-comment">${escapeHtml(commentPart)}</span>`;
        return html;
      })
      .join('\n');
  }

  // ---------- Load JSON Files ----------
  async function fetchJson(path) {
    const url = versionApi.appendAssetVersion(path, BUILD_ID);
    const res = await fetch(url, { cache: BUILD_ID ? 'default' : 'no-cache' });
    if (!res.ok) throw new Error(`Failed to load ${path} (${res.status})`);
    return res.json();
  }

  function showUpdatePrompt(remoteBuild) {
    if (!el.updatePrompt || !remoteBuild || remoteBuild === dismissedBuildId) return;
    const curShort = BUILD_ID.slice(0, 7);
    const remShort = remoteBuild.slice(0, 7);
    el.updatePrompt.innerHTML = `
      <div class="update-prompt-head">
        <span class="update-prompt-title-wrap">
          <span class="update-prompt-dot" aria-hidden="true"></span>
          <span class="update-prompt-title">New version available</span>
        </span>
        <span class="update-prompt-ver mono">${escapeHtml(curShort)} → ${escapeHtml(remShort)}</span>
      </div>
      <p class="update-prompt-body">Updated PQC data and site assets were just deployed. Refresh to load the latest version.</p>
      <div class="update-prompt-actions">
        <button type="button" class="btn btn-xs" data-update-action="dismiss">Later</button>
        <button type="button" class="btn btn-primary btn-xs" data-update-action="refresh">Refresh now</button>
      </div>
    `;
    el.updatePrompt.dataset.remoteBuild = remoteBuild;
    el.updatePrompt.hidden = false;
  }

  async function checkForNewVersion(force = false) {
    if (!BUILD_ID || versionCheckInFlight) return;
    const now = Date.now();
    if (!force && now - lastVersionCheckMs < 60000) return;
    lastVersionCheckMs = now;
    versionCheckInFlight = true;
    try {
      const res = await fetch(`version.json?t=${now}`, { cache: 'no-store' });
      if (!res.ok) return;
      const payload = await res.json();
      const remoteBuild = versionApi.sanitizeBuildId(payload && payload.build);
      if (versionApi.isNewerBuild(BUILD_ID, remoteBuild)) {
        showUpdatePrompt(remoteBuild);
      }
    } catch {
      // Ignore transient network errors during background version checks
    } finally {
      versionCheckInFlight = false;
    }
  }

  function initVersionCheck() {
    const cleaned = versionApi.stripRefreshParam(window.location.href);
    if (cleaned) {
      try {
        history.replaceState(null, '', cleaned);
      } catch {
        // Ignore history API restrictions
      }
    }
    if (!BUILD_ID) return;
    if (el.updatePrompt) {
      el.updatePrompt.addEventListener('click', (e) => {
        const btn = e.target.closest('[data-update-action]');
        if (!btn) return;
        const action = btn.dataset.updateAction;
        const remoteBuild = el.updatePrompt.dataset.remoteBuild || '';
        if (action === 'dismiss') {
          dismissedBuildId = remoteBuild;
          el.updatePrompt.hidden = true;
        } else if (action === 'refresh') {
          window.location.replace(versionApi.buildRefreshUrl(window.location.href, remoteBuild));
        }
      });
    }
    window.setTimeout(() => { checkForNewVersion(true); }, 1500);
    document.addEventListener('visibilitychange', () => {
      if (document.visibilityState === 'visible') checkForNewVersion(false);
    });
  }

  async function loadAllData() {
    const [meta, vendorIndex] = await Promise.all([
      fetchJson('data/meta.json'),
      fetchJson('data/vendors/index.json')
    ]);
    const [timeline, advisories, standards, algorithms, p256Cas, configGroups, vendorItems] = await Promise.all([
      fetchJson('data/timeline.json'),
      fetchJson('data/advisories.json'),
      fetchJson('data/standards.json'),
      fetchJson('data/algorithms.json'),
      fetchJson('data/p256-cas.json'),
      Promise.all(meta.categories.map((cat) => fetchJson(cat.file))),
      Promise.all(vendorIndex.files.map((file) => fetchJson(file)))
    ]);

    data.meta = meta;
    data.timeline = timeline;
    data.advisories = advisories;
    data.standards = standards;
    data.vendors = { groups: vendorIndex.groups, items: vendorItems };
    data.algorithms = algorithms.map((a) => ({ ...a, slug: slugify(a.name) }));
    data.configs = configGroups.flat();
    data.p256Cas = p256Cas;
    p256ByHash = new Map((p256Cas.cas || []).map((c) => [String(c.hash).toLowerCase(), c]));
    if (standards.standards && standards.standards.length) {
      state.activeStandardId = standards.standards[0].id;
    }
  }

  function renderStatusBar(segments) {
    const activeSegs = segments.filter((s) => Number(s.count) > 0);
    if (!activeSegs.length) return '';
    return `<div class="status-bar" aria-hidden="true">${activeSegs
      .map((s) => `<span class="status-seg ${escapeHtml(s.tone)}" style="flex:${Number(s.count)}"></span>`)
      .join('')}</div>`;
  }

  function renderReferencesBlock(refs) {
    const valid = (Array.isArray(refs) ? refs : [])
      .map((r) => ({ label: r && r.label, url: safeHttpsUrl(r && r.url) }))
      .filter((r) => r.label && r.url);
    if (!valid.length) return '';
    return `
      <div class="ref-block">
        <span class="ref-block-label">Primary References (${valid.length})</span>
        <div class="ref-chip-list">
          ${valid
            .map(
              (r) =>
                `<a class="ref-chip" href="${escapeHtml(r.url)}" target="_blank" rel="noopener noreferrer">${escapeHtml(
                  r.label
                )} ↗</a>`
            )
            .join('')}
        </div>
      </div>
    `;
  }

  function getProfile(id) {
    return data.meta.profiles.find((p) => p.id === id) || data.meta.profiles[0];
  }

  function getActiveConfig() {
    return data.configs.find((c) => c.id === state.activeTargetId) || data.configs[0];
  }

  // ---------- View Switching (Lazy Render + Scoped Rail Sync) ----------
  const renderedViews = new Set();

  function syncRailActive(railEl, selectEl, attr, activeVal) {
    if (!railEl) return;
    const prev = railEl.querySelector('.rail-item.active');
    if (prev) prev.classList.remove('active');
    const next = railEl.querySelector(`[data-${attr}="${CSS.escape(activeVal)}"]`);
    if (next) next.classList.add('active');
    if (selectEl && selectEl.value !== activeVal) selectEl.value = activeVal;
  }

  function ensureViewRendered(viewName) {
    if (renderedViews.has(viewName)) return;
    renderedViews.add(viewName);
    if (viewName === 'overview') {
      renderTimelineOverview();
    } else if (viewName === 'advisories') {
      renderOverviewStatic();
      renderAdvisoryFilterBar();
      renderAdvisoryTable();
    } else if (viewName === 'configs') {
      renderProfileSelector();
      renderRail();
      renderConfigStage();
    } else if (viewName === 'vendors') {
      renderVendorsWorkbench(true);
    } else if (viewName === 'standards') {
      renderStandardsWorkbench(true);
    } else if (viewName === 'algorithms') {
      renderAlgosWorkbench(true);
    } else if (viewName === 'tools') {
      renderToolsWorkbench(true);
    }
  }

  function setView(viewName, updateHash = true) {
    if (!el.views[viewName]) return;
    state.view = viewName;
    ensureViewRendered(viewName);

    Object.entries(el.views).forEach(([k, node]) => {
      node.hidden = k !== viewName;
      node.classList.toggle('active', k === viewName);
    });

    el.tabBtns.forEach((btn) => {
      const active = btn.dataset.view === viewName;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-selected', String(active));
    });

    if (updateHash) {
      let hash = `#${viewName}`;
      if (viewName === 'configs') hash = `#configs/${state.activeTargetId}`;
      else if (viewName === 'vendors') hash = `#vendors/${state.activeVendorId}`;
      else if (viewName === 'standards') hash = `#standards/${state.activeStandardId}`;
      else if (viewName === 'algorithms') hash = `#algorithms/${state.activeAlgoSlug}`;
      else if (viewName === 'tools') hash = `#tools/${state.activeToolId}`;
      history.replaceState(null, '', hash);
    }
  }

  // =========================================================================
  // VIEW 0: OVERVIEW (NSA Summary + Live Status Strip + Public Advisories Table)
  // =========================================================================
  function advisoryTagClass(status) {
    if (status === 'active') return 'tag-bad';
    if (status === 'standard') return 'tag-ok';
    return 'tag-info';
  }

  function getLocalTodayParts(now = new Date()) {
    const year = now.getFullYear();
    const month = now.getMonth() + 1;
    const day = now.getDate();
    const iso = `${year}-${String(month).padStart(2, '0')}-${String(day).padStart(2, '0')}`;
    const label = now.toLocaleDateString('en-US', { month: 'short', day: 'numeric', year: 'numeric' }).toUpperCase();
    const tz = Intl.DateTimeFormat().resolvedOptions().timeZone || '';
    return { year, month, day, iso, label, tz };
  }

  function handleOverviewJump(target) {
    const [view, id] = String(target || '').split('/');
    if (view === 'standards' && id) {
      state.standardSearch = '';
      el.standardSearch.value = '';
      state.standardFilter = 'all';
      resetSegGroup(el.standardFilters, 'standardFilter', 'all');
      state.activeStandardId = id;
      setView('standards');
      renderStandardsWorkbench(true);
    } else if (view === 'vendors' && id) {
      state.vendorSearch = '';
      el.vendorSearch.value = '';
      state.vendorStatus = 'all';
      resetSegGroup(el.vendorProductFilter, 'vendorStatus', 'all');
      state.activeVendorId = id;
      setView('vendors');
      renderVendorsWorkbench(true);
    } else if (view === 'configs' && id) {
      state.targetSearch = '';
      el.targetSearch.value = '';
      if (data.configs.some((c) => c.id === id)) state.activeTargetId = id;
      setView('configs');
      renderRail();
      renderConfigStage();
    } else if (view === 'tools' && id) {
      state.activeToolId = resolveToolId(id);
      setView('tools');
      renderToolsWorkbench(true);
    } else if (el.views[view]) {
      setView(view);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function renderCutoffButtonsHtml() {
    return window.PqcOverviewRail.resolveRailCards(data.timeline, getLocalTodayParts().iso)
      .map(
        (c) => `
        <button type="button" class="rail-cutoff" data-jump-target="${escapeHtml(c.target)}">
          <span class="rail-cutoff-top">
            <span class="rail-cutoff-date ${escapeHtml(c.dateTone)}">${escapeHtml(c.date)}</span>
            <span class="rail-cutoff-cd">${escapeHtml(c.countdown)}</span>
          </span>
          <span class="rail-cutoff-title">${escapeHtml(c.title)}</span>
          <span class="rail-cutoff-sub">${escapeHtml(c.sub)}</span>
        </button>
      `
      )
      .join('');
  }

  function renderTimelineOverview() {
    const tl = data.timeline || { title: 'Post-Quantum Cryptography Timeline', lead: '', updated: '', milestones: [] };
    const milestones = tl.milestones || [];
    const advCount = ((data.advisories && data.advisories.advisories) || []).length;
    const allProducts = data.vendors.items.flatMap((v) => v.products || []);
    const vReady = allProducts.filter((p) => p.status === 'ready').length;
    const allStandards = data.standards.standards || [];
    const sShipped = allStandards.filter((s) => s.status === 'shipped').length;
    const sPending = allStandards.length - sShipped;

    const today = getLocalTodayParts();
    const nowIso = today.iso;
    const todayLabel = today.label;
    const todayTitle = today.tz ? `Local date (${today.tz})` : 'Local browser date';
    const cutoffButtonsHtml = renderCutoffButtonsHtml();

    el.timelineRail.innerHTML = `
      <div class="rail-group">
        <div class="rail-group-title">Next 100 Days</div>
        ${cutoffButtonsHtml}
      </div>
      <div class="rail-group">
        <div class="rail-group-title">Quick Actions</div>
        <button type="button" class="rail-item" data-jump-target="tools/tls-scanner">
          <span class="rail-item-main"><span class="rail-item-label">Scan a domain</span></span>
          <span class="rail-status">Live</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="configs/acme-certbot-p384">
          <span class="rail-item-main"><span class="rail-item-label">Certbot P-384 config</span></span>
        </button>
        <button type="button" class="rail-item" data-jump-target="advisories">
          <span class="rail-item-main"><span class="rail-item-label">Advisories</span></span>
          <span class="rail-status">${advCount}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="tools/p256-ca-directory">
          <span class="rail-item-main"><span class="rail-item-label">64 distrusted P-256 CAs</span></span>
          <span class="rail-status">64</span>
        </button>
      </div>
      <div class="rail-group">
        <div class="rail-group-title">Dataset Index</div>
        <button type="button" class="rail-item" data-jump-target="vendors">
          <span class="rail-item-main"><span class="rail-item-label">Vendors</span></span>
          <span class="rail-status">${vReady}/${allProducts.length}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="configs">
          <span class="rail-item-main"><span class="rail-item-label">Configs</span></span>
          <span class="rail-status">${data.configs.length}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="standards">
          <span class="rail-item-main"><span class="rail-item-label">Standards</span></span>
          <span class="rail-status">${sPending} pend · ${sShipped} ship</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="algorithms">
          <span class="rail-item-main"><span class="rail-item-label">Algorithms</span></span>
          <span class="rail-status">${data.algorithms.length}</span>
        </button>
      </div>
    `;

    let insertedToday = false;
    const rows = [];
    for (const m of milestones) {
      if (!insertedToday && String(m.date || '') >= nowIso) {
        insertedToday = true;
        rows.push(`
          <div class="timeline-today">
            <span class="timeline-today-pill mono" title="${escapeHtml(todayTitle)}">TODAY · ${escapeHtml(todayLabel)}</span>
            <span class="timeline-today-line" aria-hidden="true"></span>
          </div>
        `);
      }
      const badgeText = window.PqcOverviewRail.milestoneBadge(m, nowIso);
      const tone = ['ok', 'warn', 'bad', 'info', 'purple'].includes(m.tone) ? m.tone : 'info';
      const safeUrl = safeHttpsUrl(m.url);
      rows.push(`
        <article class="timeline-item">
          <span class="timeline-node dot-${escapeHtml(tone)}" aria-hidden="true"></span>
          <div class="timeline-card">
            <div class="timeline-card-top">
              <div class="timeline-card-meta">
                <span class="timeline-date mono">${escapeHtml(m.dateLabel)}</span>
                <span class="tag tag-${escapeHtml(tone)}">${escapeHtml(badgeText)}</span>
                <span class="timeline-track mono">${escapeHtml(m.track)}</span>
              </div>
              <div class="timeline-card-links">
                ${m.actionTarget && m.actionLabel ? `<button type="button" class="text-link mono timeline-action" data-jump-target="${escapeHtml(m.actionTarget)}">${escapeHtml(m.actionLabel)}</button>` : ''}
                ${safeUrl ? `<a class="text-link mono timeline-src" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">Source ↗</a>` : ''}
              </div>
            </div>
            <h2 class="timeline-title">${escapeHtml(m.title)}</h2>
            <p class="timeline-summary">${formatInlineCode(m.summary)}</p>
          </div>
        </article>
      `);
    }

    const alertHtml = tl.alert
      ? (() => {
          const a = tl.alert;
          const itemsHtml = Array.isArray(a.items) && a.items.length
            ? `<ul class="timeline-alert-list">${a.items.map((item) => `<li>${formatInlineCode(item)}</li>`).join('')}</ul>`
            : '';
          const linksHtml = Array.isArray(a.links)
            ? a.links
                .map((link) => {
                  const href = safeHttpsUrl(link && link.url);
                  if (!href || !link.label) return '';
                  return `<a class="text-link mono timeline-src" href="${escapeHtml(href)}" target="_blank" rel="noopener noreferrer">${escapeHtml(link.label)} ↗</a>`;
                })
                .filter(Boolean)
                .join('')
            : '';
          const actionHtml = a.actionTarget && a.actionLabel
            ? `<button type="button" class="text-link mono timeline-action" data-jump-target="${escapeHtml(a.actionTarget)}">${escapeHtml(a.actionLabel)}</button>`
            : '';
          return `
            <aside class="timeline-alert" aria-label="${escapeHtml(a.title || 'Urgent guidance')}">
              <div class="timeline-card-top">
                <div class="timeline-card-meta">
                  <span class="timeline-date mono">${escapeHtml(a.dateLabel || '')}</span>
                  <span class="tag tag-bad">${escapeHtml(a.badge || 'URGENT')}</span>
                  <span class="timeline-track mono">${escapeHtml(a.issuer || '')}</span>
                </div>
                <div class="timeline-card-links">
                  ${actionHtml}
                  ${linksHtml}
                </div>
              </div>
              <h2 class="timeline-alert-title">${escapeHtml(a.title || '')}</h2>
              <p class="timeline-summary">${formatInlineCode(a.summary || '')}</p>
              ${itemsHtml}
            </aside>
          `;
        })()
      : '';

    el.timelineStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(tl.title)}</h1>
          <div class="target-meta-line">Updated ${escapeHtml(tl.updated)} · ${advCount} advisories · ${data.vendors.items.length} vendors · ${data.configs.length} configs · ${allStandards.length} standards</div>
          <p class="target-desc">${formatInlineCode(tl.lead)}</p>
        </div>
      </div>

      ${alertHtml}

      <div class="mobile-cutoffs" aria-label="Upcoming PQC deadlines">
        ${cutoffButtonsHtml}
      </div>

      <div class="timeline-list">
        ${rows.join('')}
      </div>
    `;
  }

  function renderOverviewStatic() {
    const { summary, advisories } = data.advisories;

    const allProducts = data.vendors.items.flatMap((v) => v.products || []);
    const vReady = allProducts.filter((p) => p.status === 'ready').length;

    const allStandards = data.standards.standards || [];
    const sShipped = allStandards.filter((s) => s.status === 'shipped').length;
    const sPending = allStandards.length - sShipped;

    const cutoffButtonsHtml = renderCutoffButtonsHtml();

    el.overviewRail.innerHTML = `
      <div class="rail-group">
        <div class="rail-group-title">Upcoming Cutoffs</div>
        ${cutoffButtonsHtml}
      </div>
      <div class="rail-group">
        <div class="rail-group-title">Dataset Index</div>
        <button type="button" class="rail-item" data-jump-target="standards">
          <span class="rail-item-main"><span class="rail-item-label">Standards</span></span>
          <span class="rail-status">${sPending} pend · ${sShipped} ship</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="vendors">
          <span class="rail-item-main"><span class="rail-item-label">Vendors</span></span>
          <span class="rail-status">${vReady}/${allProducts.length}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="configs">
          <span class="rail-item-main"><span class="rail-item-label">Configs</span></span>
          <span class="rail-status">${data.configs.length}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="algorithms">
          <span class="rail-item-main"><span class="rail-item-label">Algorithms</span></span>
          <span class="rail-status">${data.algorithms.length}</span>
        </button>
      </div>
    `;

    el.overviewSummary.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">Post-Quantum Cryptography Advisories &amp; Mandates</h1>
          <div class="target-meta-line">Updated ${escapeHtml(summary.updated)} · ${advisories.length} verified primary publications</div>
        </div>
      </div>

      <div class="mobile-cutoffs" aria-label="Upcoming PQC deadlines">
        ${cutoffButtonsHtml}
      </div>

      <details class="briefing-disclosure">
        <summary>Executive Briefing, Key Takeaways &amp; Immediate Priorities (${escapeHtml(summary.updated)})</summary>
        <div class="briefing-disclosure-body">
          <p class="briefing-lead">${formatInlineCode(summary.lead)}</p>
          <div class="overview-cols">
            <div>
              <h2 class="overview-col-title">Key Takeaways</h2>
              <ul class="product-bullets">
                ${summary.keyTakeaways.map((t) => `<li>${formatInlineCode(t)}</li>`).join('')}
              </ul>
            </div>
            <div>
              <h2 class="overview-col-title">Immediate Priorities</h2>
              <ul class="product-bullets">
                ${summary.immediateActions.map((a) => `<li>${formatInlineCode(a)}</li>`).join('')}
              </ul>
            </div>
          </div>
        </div>
      </details>
    `;
  }

  function renderAdvisoryFilterBar() {
    const { categories, advisories } = data.advisories;
    el.advisoryCategoryFilter.innerHTML = categories
      .map((cat) => {
        const count =
          cat.id === 'all'
            ? advisories.length
            : advisories.filter((a) => a.category === cat.id).length;
        const active = state.advisoryCategory === cat.id;
        return `<button type="button" class="seg-btn ${active ? 'active' : ''}" data-advisory-cat="${escapeHtml(
          cat.id
        )}" role="radio" aria-checked="${active}">${escapeHtml(cat.label)} (${count})</button>`;
      })
      .join('');
  }

  function renderAdvisoryTable() {
    const { summary, advisories } = data.advisories;
    const q = state.advisorySearch.trim().toLowerCase();
    const filtered = advisories.filter((a) => {
      if (state.advisoryCategory !== 'all' && a.category !== state.advisoryCategory) return false;
      if (!q) return true;
      return [a.date, a.issuer, a.title, a.milestone, a.summary, a.statusLabel]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    if (el.overviewSummaryMeta) {
      el.overviewSummaryMeta.textContent =
        filtered.length === advisories.length
          ? `${advisories.length} advisories · updated ${summary.updated}`
          : `${filtered.length} of ${advisories.length} advisories`;
    }

    el.advisoryTableBody.innerHTML = filtered.length
      ? filtered
          .map((a) => {
            const safeUrl = safeHttpsUrl(a.url);
            const titleHtml = safeUrl
              ? `<a class="ref-title" href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer">${escapeHtml(
                  a.title
                )} ↗</a>`
              : `<span class="ref-title">${escapeHtml(a.title)}</span>`;
            return `
            <tr class="ref-row-clickable" data-advisory-id="${escapeHtml(a.id)}" title="Click row to expand full summary">
              <td class="ref-date">${escapeHtml(a.date)}</td>
              <td class="ref-issuer">${escapeHtml(a.issuer)}</td>
              <td>
                ${titleHtml}
                <p class="ref-summary ref-clamp">${formatInlineCode(a.summary)}</p>
                ${a.milestone ? `<div class="ref-milestone">${escapeHtml(a.milestone)}</div>` : ''}
              </td>
              <td><span class="tag ${advisoryTagClass(a.status)}">${escapeHtml(a.statusLabel)}</span></td>
            </tr>
          `;
          })
          .join('')
      : `<tr><td colspan="4" style="text-align:center;color:var(--text-3);padding:20px;">No advisories match "${escapeHtml(
          state.advisorySearch
        )}"</td></tr>`;
  }

  // =========================================================================
  // VIEW 1: CONFIGS WORKBENCH
  // =========================================================================
  function renderProfileSelector() {
    el.profileSelector.innerHTML = data.meta.profiles
      .map((p) => {
        const active = state.profile === p.id;
        return `<button type="button" class="seg-btn ${active ? 'active' : ''}" data-profile="${escapeHtml(p.id)}" role="radio" aria-checked="${active}">${escapeHtml(
          p.name
        )}</button>`;
      })
      .join('');
  }

  function renderRail() {
    const q = state.targetSearch.trim().toLowerCase();

    const groupsHtml = data.meta.categories
      .map((cat) => {
        const items = data.configs.filter((cfg) => {
          if (cfg.category !== cat.id) return false;
          if (!q) return true;
          const hay = [cfg.name, cfg.summary, cfg.minVersion, ...(cfg.tags || [])]
            .join(' ')
            .toLowerCase();
          return hay.includes(q);
        });
        if (!items.length) return '';

        return `
          <div class="rail-group">
            <div class="rail-group-title">${escapeHtml(cat.label)}</div>
            ${items
              .map((item) => {
                const isActive = item.id === state.activeTargetId;
                return `
                  <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-target-id="${escapeHtml(item.id)}">
                    <span>${escapeHtml(item.name)}</span>
                  </button>
                `;
              })
              .join('')}
          </div>
        `;
      })
      .join('');

    el.railList.innerHTML =
      groupsHtml ||
      `<div style="padding:14px 10px;color:var(--text-3);font-size:12.5px;">No targets match "${escapeHtml(
        state.targetSearch
      )}"</div>`;

    el.mobileTargetSelect.innerHTML = data.meta.categories
      .map((cat) => {
        const items = data.configs.filter((c) => c.category === cat.id);
        return `<optgroup label="${escapeHtml(cat.label)}">${items
          .map(
            (item) =>
              `<option value="${escapeHtml(item.id)}" ${
                item.id === state.activeTargetId ? 'selected' : ''
              }>${escapeHtml(item.name)}</option>`
          )
          .join('')}</optgroup>`;
      })
      .join('');
  }

  function renderConfigStage() {
    const cfg = getActiveConfig();
    if (!cfg) return;

    const prof = getProfile(state.profile);
    const code = renderTemplate(cfg, state.profile);
    const verifyCmd = renderVerify(cfg, state.profile);
    const relatedVendors = window.PqcCrosslinks ? window.PqcCrosslinks.getRelatedVendors(cfg, data.vendors.items) : [];
    const canTestLive = Boolean(verifyCmd && window.PqcCrosslinks && window.PqcCrosslinks.isLiveTls443Verify(verifyCmd));
    const kemMeta = state.profile === 'cnsa2' && window.PqcConfigRender
      ? window.PqcConfigRender.getCnsa2KemMeta(cfg, data.meta)
      : null;
    const profileTag = kemMeta
      ? `${prof.name} · ${kemMeta.label}`
      : `${prof.name} · ${prof.tlsMin}`;
    const cnsaGapHtml = state.profile === 'cnsa2' && kemMeta
      ? `<div class="note-box ${kemMeta.tone === 'bad' ? 'note-box-bad' : ''}"><span class="tag tag-${escapeHtml(kemMeta.tone)}">${escapeHtml(kemMeta.label)}</span> ${escapeHtml(kemMeta.summary)}${cfg.cnsa2Gap ? ` (${formatInlineCode(cfg.cnsa2Gap.reason)} — <a href="${escapeHtml(cfg.cnsa2Gap.url)}" target="_blank" rel="noopener noreferrer">source</a>)` : ''}</div>`
      : '';
    const verifyRowHtml = verifyCmd
      ? `<div class="meta-row">
          <div class="meta-row-left">
            <span class="meta-tag">Verify:</span>
            <code class="meta-cmd">${escapeHtml(verifyCmd)}</code>
          </div>
          <div class="meta-row-actions">
            <button type="button" class="btn btn-xs" id="copyVerifyBtn">Copy</button>
            ${canTestLive ? '<button type="button" class="btn btn-xs" id="testLiveVerifyBtn">Test live →</button>' : ''}
          </div>
        </div>`
      : '';

    el.hstsWrap.style.display = cfg.hstsLine ? 'inline-flex' : 'none';

    el.configStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(cfg.name)}</h1>
          <div class="target-meta-line">${escapeHtml(cfg.minVersion)} · ${escapeHtml(cfg.support)}</div>
          <p class="target-desc">${formatInlineCode(cfg.summary)}</p>
        </div>
        ${
          relatedVendors.length
            ? `<div class="head-actions">${relatedVendors
                .map(
                  (v) =>
                    `<button type="button" class="btn btn-sm" data-jump-vendor="${escapeHtml(v.id)}">${escapeHtml(v.name)} readiness →</button>`
                )
                .join('')}</div>`
            : ''
        }
      </div>

      <div class="code-panel">
        <div class="code-header">
          <div class="code-file">
            <span>${escapeHtml(cfg.filename)}</span>
            <span class="code-profile-tag">${escapeHtml(profileTag)}</span>
          </div>
          <div class="code-actions">
            <button type="button" class="code-btn" id="copyConfigBtn">Copy</button>
            <button type="button" class="code-btn" id="downloadConfigBtn">Download</button>
          </div>
        </div>
        <pre class="code-body"><code>${highlightCode(code)}</code></pre>
      </div>

      <div class="stage-meta">
        ${cnsaGapHtml}
        ${verifyRowHtml}

        <div class="note-box">
          <strong>Note:</strong> ${formatInlineCode(cfg.note)}
        </div>

        ${renderReferencesBlock(cfg.references)}

        <div class="profile-footnote">
          <span><strong>${escapeHtml(prof.name)}:</strong> ${escapeHtml(prof.summary)}</span>
          <button type="button" class="text-link mono" id="copyGroupsBtn" title="Copy OpenSSL TLS Groups string">
            Groups: ${escapeHtml(prof.groups)}
          </button>
        </div>
      </div>
    `;

    document.getElementById('copyConfigBtn').addEventListener('click', (e) => {
      copyText(code, e.currentTarget, `Copied ${cfg.name} (${prof.name})`);
    });
    document.getElementById('downloadConfigBtn').addEventListener('click', () => {
      downloadFile(cfg.filename, code);
    });
    const copyVerifyBtn = document.getElementById('copyVerifyBtn');
    if (copyVerifyBtn) {
      copyVerifyBtn.addEventListener('click', (e) => {
        copyText(verifyCmd, e.currentTarget, 'Copied verify command');
      });
    }
    const testLiveVerifyBtn = document.getElementById('testLiveVerifyBtn');
    if (testLiveVerifyBtn) {
      testLiveVerifyBtn.addEventListener('click', () => {
        const host = normalizeHost(state.domain) || 'example.com';
        state.toolDomain = host;
        state.activeToolId = 'tls-scanner';
        setView('tools');
        renderToolsWorkbench(true);
        const input = document.getElementById('toolDomainInput');
        if (input) {
          input.value = host;
          input.focus();
        }
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    }
    el.configStage.querySelectorAll('[data-jump-vendor]').forEach((btn) => {
      btn.addEventListener('click', () => {
        handleOverviewJump(`vendors/${btn.dataset.jumpVendor}`);
      });
    });
    document.getElementById('copyGroupsBtn').addEventListener('click', () => {
      copyText(prof.groups, null, 'Copied TLS groups string');
    });
  }

  function algoTone(status) {
    if (status === 'cnsa2') return 'purple';
    if (status === 'default' || status === 'recommended') return 'ok';
    if (status === 'ready') return 'info';
    if (status === 'emerging') return 'warn';
    return 'bad';
  }

  function statusTagClass(status) {
    return `tag-${algoTone(status)}`;
  }

  function standardTone(status) {
    if (status === 'shipped') return 'ok';
    if (status === 'spec-final') return 'info';
    if (status === 'in-draft') return 'warn';
    return 'bad';
  }

  function standardTagClass(status) {
    return `tag-${standardTone(status)}`;
  }

  // =========================================================================
  // VIEW 2: VENDORS WORKBENCH (OS, Cloud, Networking & Impacted Products)
  // =========================================================================
  function vendorProductTagClass(status) {
    if (status === 'ready') return 'tag-ok';
    if (status === 'in-progress') return 'tag-warn';
    return 'tag-bad';
  }

  function vendorRailTone(products) {
    const total = products.length;
    if (!total) return 'info';
    const ready = products.filter((p) => p.status === 'ready').length;
    const progress = products.filter((p) => p.status === 'in-progress').length;
    const impacted = products.filter((p) => p.status === 'impacted').length;
    if (impacted === 0 && progress === 0) return 'ok';
    if (ready === 0 && impacted > 0) return 'bad';
    if (impacted > ready) return 'bad';
    return 'warn';
  }

  function getFilteredVendors() {
    const q = state.vendorSearch.trim().toLowerCase();
    return data.vendors.items.filter((v) => {
      if (!q) return true;
      const productHay = (v.products || [])
        .map((p) =>
          [p.name, p.type, p.surface, p.statusLabel, ...toBulletList(p.details)].join(' ')
        )
        .join(' ');
      const hay = [v.name, v.cryptoStack, v.posture, v.summary, productHay].join(' ').toLowerCase();
      return hay.includes(q);
    });
  }

  function renderVendorsWorkbench(rebuildRail = true) {
    const filteredVendors = getFilteredVendors();
    const totalProducts = data.vendors.items.reduce((sum, v) => sum + (v.products || []).length, 0);

    if (filteredVendors.length && !filteredVendors.some((v) => v.id === state.activeVendorId)) {
      state.activeVendorId = filteredVendors[0].id;
    }

    if (rebuildRail) {
      const railHtml = data.vendors.groups
        .map((g) => {
          const items = filteredVendors.filter((v) => v.group === g.id);
          if (!items.length) return '';
          return `
            <div class="rail-group">
              <div class="rail-group-title">${escapeHtml(g.label)}</div>
              ${items
                .map((v) => {
                  const isActive = v.id === state.activeVendorId;
                  const prods = v.products || [];
                  const readyCount = prods.filter((p) => p.status === 'ready').length;
                  const tone = vendorRailTone(prods);
                  return `
                    <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-vendor-id="${escapeHtml(v.id)}">
                      <span class="rail-item-main">
                        <span class="rail-dot ${tone}" aria-hidden="true"></span>
                        <span class="rail-item-label">${escapeHtml(v.name)}</span>
                      </span>
                      <span class="rail-status ${tone}" title="${readyCount} of ${prods.length} products PQ ready">${readyCount}/${prods.length}</span>
                    </button>
                  `;
                })
                .join('')}
            </div>
          `;
        })
        .join('');

      el.vendorRailList.innerHTML =
        railHtml ||
        `<div style="padding:14px 10px;color:var(--text-3);font-size:12.5px;">No vendors or products match "${escapeHtml(
          state.vendorSearch
        )}"</div>`;

      el.mobileVendorSelect.innerHTML = data.vendors.groups
        .map((g) => {
          const items = filteredVendors.filter((v) => v.group === g.id);
          if (!items.length) return '';
          return `<optgroup label="${escapeHtml(g.label)}">${items
            .map(
              (v) =>
                `<option value="${escapeHtml(v.id)}" ${v.id === state.activeVendorId ? 'selected' : ''}>${escapeHtml(
                  v.name
                )}</option>`
            )
            .join('')}</optgroup>`;
        })
        .join('');
    } else {
      syncRailActive(el.vendorRailList, el.mobileVendorSelect, 'vendor-id', state.activeVendorId);
    }

    const active = filteredVendors.find((v) => v.id === state.activeVendorId);
    if (!active) {
      el.vendorSummaryText.textContent = `${data.vendors.items.length} vendors · ${totalProducts} products`;
      el.vendorStage.innerHTML = `<div class="note-box">No vendors match the current filter.</div>`;
      return;
    }

    const allProducts = active.products || [];
    const readyCount = allProducts.filter((p) => p.status === 'ready').length;
    const progressCount = allProducts.filter((p) => p.status === 'in-progress').length;
    const impactedCount = allProducts.filter((p) => p.status === 'impacted').length;
    el.vendorSummaryText.textContent = `${readyCount} ready · ${progressCount} in progress · ${impactedCount} impacted`;

    const vendorFilterLabels = {
      all: `All (${allProducts.length})`,
      ready: `PQ Ready (${readyCount})`,
      'in-progress': `In Progress (${progressCount})`,
      impacted: `Impacted (${impactedCount})`
    };
    el.vendorProductFilter.querySelectorAll('[data-vendor-status]').forEach((b) => {
      const key = b.dataset.vendorStatus;
      if (vendorFilterLabels[key]) b.textContent = vendorFilterLabels[key];
    });

    const q = state.vendorSearch.trim().toLowerCase();
    const visibleProducts = allProducts.filter((p) => {
      if (state.vendorStatus !== 'all' && p.status !== state.vendorStatus) return false;
      if (!q) return true;
      // If search matches the vendor name itself, show all products; otherwise filter to matching products
      if (active.name.toLowerCase().includes(q)) return true;
      return [p.name, p.type, p.surface, p.statusLabel, ...toBulletList(p.details)]
        .join(' ')
        .toLowerCase()
        .includes(q);
    });

    const groupObj = data.vendors.groups.find((g) => g.id === active.group);
    const relatedConfigs = window.PqcCrosslinks ? window.PqcCrosslinks.getRelatedConfigs(active, data.configs) : [];
    const crosslinkHtml = relatedConfigs.length
      ? `<div class="crosslink-banner" id="vendorCrosslinkBanner" aria-label="Related PQC configurations">
          <span class="crosslink-label">Copy-paste PQC configs (${relatedConfigs.length})</span>
          <div class="crosslink-chips">
            ${relatedConfigs
              .map(
                (c) =>
                  `<button type="button" class="btn btn-xs" data-jump-config="${escapeHtml(c.id)}">${escapeHtml(c.name)} →</button>`
              )
              .join('')}
          </div>
        </div>`
      : '';

    el.vendorStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(active.name)}</h1>
          <div class="target-meta-line">${escapeHtml(groupObj ? groupObj.label : active.group)} · ${
            allProducts.length
          } tracked products · updated ${escapeHtml(active.updated)}</div>
          <p class="target-desc">${formatInlineCode(active.summary)}</p>
        </div>
        ${
          safeHttpsUrl(active.roadmapUrl)
            ? `<a href="${escapeHtml(safeHttpsUrl(active.roadmapUrl))}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Vendor PQC Docs ↗</a>`
            : ''
        }
      </div>

      <div class="spec-section">
        <div class="spec-section-head">
          <span class="spec-section-label">Vendor Profile · data/vendors/${escapeHtml(active.id)}.json</span>
          <button type="button" class="text-link mono" id="copyVendorJsonBtn">Copy JSON</button>
        </div>
        <div class="spec-rows">
          <div class="spec-row">
            <span class="spec-key">crypto_stack</span>
            <span class="spec-val">${escapeHtml(active.cryptoStack)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">posture</span>
            <span class="spec-val">${escapeHtml(active.posture)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">product_readiness</span>
            <div class="spec-val status-bar-wrap">
              ${renderStatusBar([
                { tone: 'ok', count: readyCount },
                { tone: 'warn', count: progressCount },
                { tone: 'bad', count: impactedCount }
              ])}
              <div class="status-legend">
                <span class="status-legend-item"><span class="rail-dot ok"></span>${readyCount} PQ Ready</span>
                <span class="status-legend-item"><span class="rail-dot warn"></span>${progressCount} In Progress</span>
                <span class="status-legend-item"><span class="rail-dot bad"></span>${impactedCount} Impacted</span>
              </div>
            </div>
          </div>
        </div>
      </div>

      ${renderReferencesBlock(active.references)}

      ${crosslinkHtml}

      <div class="peer-section">
        <h2 class="peer-title">Tracked &amp; Impacted Products (${visibleProducts.length})</h2>
        ${
          visibleProducts.length
            ? `<div class="ref-table-wrap">
                <div class="ref-table-scroll">
                  <table class="ref-table">
                    <thead>
                      <tr>
                        <th>Product</th>
                        <th>Surface</th>
                        <th>Details</th>
                        <th>Status</th>
                      </tr>
                    </thead>
                    <tbody id="vendorProductsBody">
                      ${[...visibleProducts]
                        .sort((a, b) => {
                          const rank = { impacted: 0, 'in-progress': 1, ready: 2 };
                          return (rank[a.status] ?? 9) - (rank[b.status] ?? 9);
                        })
                        .map((p) => {
                          const detailsText = toBulletList(p.details).join(' · ');
                          return `
                          <tr class="ref-row-clickable" data-product-slug="${escapeHtml(slugify(p.name))}" title="Click row to expand full details">
                            <td class="ref-issuer">${escapeHtml(p.name)}</td>
                            <td class="ref-col-sub">${escapeHtml(p.surface || p.type)}</td>
                            <td>
                              <p class="ref-summary ref-clamp">${formatInlineCode(detailsText)}</p>
                            </td>
                            <td><span class="tag ${vendorProductTagClass(p.status)}">${escapeHtml(p.statusLabel)}</span></td>
                          </tr>
                        `;
                        })
                        .join('')}
                    </tbody>
                  </table>
                </div>
              </div>`
            : `<div class="note-box">No products match the selected status filter for ${escapeHtml(active.name)}.</div>`
        }
      </div>
    `;

    const vpBody = document.getElementById('vendorProductsBody');
    if (vpBody) {
      vpBody.addEventListener('click', (e) => {
        if (e.target.closest('a, button')) return;
        const tr = e.target.closest('tr.ref-row-clickable');
        if (tr) tr.classList.toggle('is-expanded');
      });
    }

    const crosslinkBanner = document.getElementById('vendorCrosslinkBanner');
    if (crosslinkBanner) {
      crosslinkBanner.addEventListener('click', (e) => {
        const btn = e.target.closest('button[data-jump-config]');
        if (!btn) return;
        handleOverviewJump(`configs/${btn.dataset.jumpConfig}`);
      });
    }

    document.getElementById('copyVendorJsonBtn').addEventListener('click', (e) => {
      copyText(JSON.stringify(active, null, 2), e.currentTarget, `Copied ${active.name} JSON`);
    });
  }

  // =========================================================================
  // VIEW 3: STANDARDS PIPELINE WORKBENCH (Blocked -> Draft -> Spec Final -> Shipped)
  // =========================================================================
  function getFilteredStandards() {
    const q = state.standardSearch.trim().toLowerCase();
    return (data.standards.standards || []).filter((s) => {
      if (state.standardFilter === 'needs-ship' && s.status === 'shipped') return false;
      if (
        state.standardFilter !== 'all' &&
        state.standardFilter !== 'needs-ship' &&
        s.status !== state.standardFilter
      ) {
        return false;
      }
      if (!q) return true;
      const hay = [
        s.name,
        s.shortName,
        s.domain,
        s.body,
        s.specRef,
        s.statusLabel,
        s.targetWindow,
        s.blocker,
        s.impactedEcosystem,
        s.mitigationNow,
        s.replaces,
        s.summary
      ]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function renderStandardsWorkbench(rebuildRail = true) {
    const allStandards = data.standards.standards || [];
    const stages = data.standards.stages || [];
    const filtered = getFilteredStandards();

    if (filtered.length && !filtered.some((s) => s.id === state.activeStandardId)) {
      state.activeStandardId = filtered[0].id;
    }

    if (rebuildRail) {
      const blockedCount = allStandards.filter((s) => s.status === 'blocked').length;
      const draftCount = allStandards.filter((s) => s.status === 'in-draft').length;
      const specFinalCount = allStandards.filter((s) => s.status === 'spec-final').length;
      const shippedCount = allStandards.filter((s) => s.status === 'shipped').length;
      const needsShipCount = blockedCount + draftCount + specFinalCount;

      const filterLabels = {
        all: `All (${allStandards.length})`,
        'needs-ship': `Needs to Ship (${needsShipCount})`,
        blocked: `Blocked (${blockedCount})`,
        'in-draft': `In Draft (${draftCount})`,
        'spec-final': `Spec Final (${specFinalCount})`,
        shipped: `Shipped (${shippedCount})`
      };
      el.standardFilters.querySelectorAll('[data-standard-filter]').forEach((b) => {
        const key = b.dataset.standardFilter;
        if (filterLabels[key]) b.textContent = filterLabels[key];
      });

      el.standardSummaryText.textContent = `${needsShipCount} need to ship · ${shippedCount} shipped`;

      const railHtml = stages
        .map((st) => {
          const items = filtered.filter((s) => s.status === st.id);
          if (!items.length) return '';
          const tone = standardTone(st.id);
          return `
            <div class="rail-group">
              <div class="rail-group-title">${escapeHtml(st.label)} (${items.length})</div>
              ${items
                .map((s) => {
                  const isActive = s.id === state.activeStandardId;
                  return `
                    <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-standard-id="${escapeHtml(s.id)}">
                      <span class="rail-item-main">
                        <span class="rail-dot ${tone}" aria-hidden="true"></span>
                        <span class="rail-item-label">${escapeHtml(s.shortName || s.name)}</span>
                      </span>
                      <span class="rail-status ${tone}">${Number(s.stage)}/4</span>
                    </button>
                  `;
                })
                .join('')}
            </div>
          `;
        })
        .join('');

      el.standardRailList.innerHTML =
        railHtml ||
        `<div style="padding:14px 10px;color:var(--text-3);font-size:12.5px;">No standards match "${escapeHtml(
          state.standardSearch
        )}"</div>`;

      el.mobileStandardSelect.innerHTML = stages
        .map((st) => {
          const items = filtered.filter((s) => s.status === st.id);
          if (!items.length) return '';
          return `<optgroup label="${escapeHtml(st.label)}">${items
            .map(
              (s) =>
                `<option value="${escapeHtml(s.id)}" ${s.id === state.activeStandardId ? 'selected' : ''}>${escapeHtml(
                  s.shortName || s.name
                )}</option>`
            )
            .join('')}</optgroup>`;
        })
        .join('');
    } else {
      syncRailActive(el.standardRailList, el.mobileStandardSelect, 'standard-id', state.activeStandardId);
    }

    const active = filtered.find((s) => s.id === state.activeStandardId);
    if (!active) {
      el.standardStage.innerHTML = `<div class="note-box">No standards match the current filter.</div>`;
      return;
    }

    const activeStage = stages.find((st) => st.id === active.status) || stages[0];
    const safeUrl = safeHttpsUrl(active.url);

    el.standardStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(active.name)}</h1>
          <div class="target-meta-line">${escapeHtml(active.body)} · ${escapeHtml(active.domain)} · Target: ${escapeHtml(
            active.targetWindow
          )}</div>
          <p class="target-desc">${formatInlineCode(active.summary)}</p>
        </div>
        <div class="head-actions">
          <span class="tag ${standardTagClass(active.status)}">${escapeHtml(active.statusLabel)}</span>
          ${
            safeUrl
              ? `<a href="${escapeHtml(safeUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Spec / WG ↗</a>`
              : ''
          }
        </div>
      </div>

      <div class="pipeline-card">
        <div class="pipeline-head">
          <span class="pipeline-label">Standardization Pipeline · Stage ${Number(active.stage)} of 4</span>
          <span class="controls-meta mono">${escapeHtml(activeStage ? activeStage.description : '')}</span>
        </div>
        <div class="pipeline-steps">
          ${stages
            .map((st) => {
              const isCurrent = st.id === active.status;
              const isDone = Number(st.step) < Number(active.stage);
              const cls = isCurrent
                ? `current stage-${escapeHtml(st.id)}`
                : isDone
                  ? 'done'
                  : '';
              return `
                <div class="pipeline-step ${cls}">
                  <span class="pipeline-step-num">${isDone ? '✓ ' : ''}Stage ${Number(st.step)}</span>
                  <span class="pipeline-step-name">${escapeHtml(st.shortLabel)}</span>
                </div>
              `;
            })
            .join('')}
        </div>
      </div>

      ${window.PqcStandardsSpec.renderStandardSpecSection(active, { escapeHtml, formatInlineCode })}

      <div class="mitigation-box">
        <strong>Mitigation Today:</strong> ${formatInlineCode(active.mitigationNow)}
      </div>

      ${renderReferencesBlock(active.references)}

      <div class="peer-section">
        <h2 class="peer-title">All Standards (${filtered.length})</h2>
        <div class="ref-table-wrap">
          <div class="ref-table-scroll">
            <table class="ref-table">
              <thead>
                <tr>
                  <th>Standard</th>
                  <th>Window</th>
                  <th>What To Do Now</th>
                  <th>Stage</th>
                </tr>
              </thead>
              <tbody id="standardsAllTableBody">
                ${filtered
                  .map(
                    (s) => `
                    <tr class="ref-row-clickable ${s.id === active.id ? 'ref-row-active' : ''}" data-standard-jump="${escapeHtml(s.id)}">
                      <td class="ref-issuer">${escapeHtml(s.shortName || s.name)}</td>
                      <td class="ref-col-sub">${escapeHtml(s.targetWindow)}</td>
                      <td>
                        <p class="ref-summary ref-clamp">${formatInlineCode(s.mitigationNow || s.summary)}</p>
                      </td>
                      <td><span class="tag ${standardTagClass(s.status)}">${escapeHtml(s.statusLabel)}</span></td>
                    </tr>
                  `
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    const stdAllBody = document.getElementById('standardsAllTableBody');
    if (stdAllBody) {
      stdAllBody.addEventListener('click', (e) => {
        const tr = e.target.closest('tr[data-standard-jump]');
        if (!tr) return;
        state.activeStandardId = tr.dataset.standardJump;
        renderStandardsWorkbench(false);
        history.replaceState(null, '', `#standards/${state.activeStandardId}`);
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    }

    document.getElementById('copyStandardJsonBtn').addEventListener('click', (e) => {
      copyText(JSON.stringify(active, null, 2), e.currentTarget, `Copied ${active.shortName || active.name} JSON`);
    });
  }

  // =========================================================================
  // VIEW 4: ALGORITHMS WORKBENCH (Matches Configs Layout)
  // =========================================================================
  const ALGO_GROUPS = [
    { id: 'cnsa2', label: 'CNSA 2.0 Required', match: (a) => a.status === 'cnsa2' },
    { id: 'recommended', label: 'NIST Standardized', match: (a) => a.status === 'recommended' },
    { id: 'emerging', label: 'Draft FIPS Primitives', match: (a) => a.status === 'emerging' },
    { id: 'deprecated', label: 'Legacy / Quantum-Vulnerable', match: (a) => a.status === 'deprecated' }
  ];

  function getFilteredAlgos() {
    const q = state.algoSearch.trim().toLowerCase();
    return data.algorithms.filter((a) => {
      if (state.algoFilter === 'cnsa2' && a.status !== 'cnsa2') return false;
      if (state.algoFilter === 'recommended' && a.status !== 'recommended') return false;
      if (state.algoFilter === 'emerging' && a.status !== 'emerging') return false;
      if (state.algoFilter === 'deprecated' && a.status !== 'deprecated') return false;
      if (!q) return true;
      const hay = [a.name, a.former, a.standard, a.category, a.family, a.replaces, a.blocked || '', a.notes]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function renderAlgosWorkbench(rebuildRail = true) {
    const filtered = getFilteredAlgos();

    if (filtered.length && !filtered.some((a) => a.slug === state.activeAlgoSlug)) {
      state.activeAlgoSlug = filtered[0].slug;
    }

    if (rebuildRail) {
      const cnsaCount = data.algorithms.filter((a) => a.status === 'cnsa2').length;
      const recCount = data.algorithms.filter((a) => a.status === 'recommended').length;
      const draftCount = data.algorithms.filter((a) => a.status === 'emerging').length;
      const depCount = data.algorithms.filter((a) => a.status === 'deprecated').length;

      const algoFilterLabels = {
        all: `All (${data.algorithms.length})`,
        cnsa2: `CNSA 2.0 (${cnsaCount})`,
        recommended: `Standardized (${recCount})`,
        emerging: `Draft FIPS (${draftCount})`,
        deprecated: `Vulnerable (${depCount})`
      };
      el.algoFilters.querySelectorAll('[data-algo-filter]').forEach((b) => {
        const key = b.dataset.algoFilter;
        if (algoFilterLabels[key]) b.textContent = algoFilterLabels[key];
      });

      el.algoSummaryText.textContent = `${filtered.length} of ${data.algorithms.length} primitives`;

      const railHtml = ALGO_GROUPS.map((g) => {
        const items = filtered.filter(g.match);
        if (!items.length) return '';
        return `
          <div class="rail-group">
            <div class="rail-group-title">${escapeHtml(g.label)}</div>
            ${items
              .map((a) => {
                const isActive = a.slug === state.activeAlgoSlug;
                const tone = algoTone(a.status);
                return `
                  <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-algo-slug="${escapeHtml(a.slug)}">
                    <span class="rail-item-main">
                      <span class="rail-dot ${tone}" aria-hidden="true"></span>
                      <span class="rail-item-label">${escapeHtml(a.name)}</span>
                    </span>
                    <span class="rail-status ${tone}">${escapeHtml(a.standard.replace('NIST ', ''))}</span>
                  </button>
                `;
              })
              .join('')}
          </div>
        `;
      }).join('');

      el.algoRailList.innerHTML =
        railHtml ||
        `<div style="padding:14px 10px;color:var(--text-3);font-size:12.5px;">No algorithms match filter.</div>`;

      el.mobileAlgoSelect.innerHTML = ALGO_GROUPS.map((g) => {
        const items = filtered.filter(g.match);
        if (!items.length) return '';
        return `<optgroup label="${escapeHtml(g.label)}">${items
          .map(
            (a) =>
              `<option value="${escapeHtml(a.slug)}" ${a.slug === state.activeAlgoSlug ? 'selected' : ''}>${escapeHtml(
                a.name
              )}</option>`
          )
          .join('')}</optgroup>`;
      }).join('');
    } else {
      syncRailActive(el.algoRailList, el.mobileAlgoSelect, 'algo-slug', state.activeAlgoSlug);
    }

    const active = filtered.find((a) => a.slug === state.activeAlgoSlug);
    if (!active) {
      el.algoStage.innerHTML = `<div class="note-box">No algorithms match the current filter.</div>`;
      return;
    }

    el.algoStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(active.name)}</h1>
          <div class="target-meta-line">${escapeHtml(active.standard)} · ${escapeHtml(active.category)} · ${escapeHtml(
            active.family
          )}</div>
          <p class="target-desc">${formatInlineCode(active.notes)}</p>
        </div>
        <span class="tag ${statusTagClass(active.status)}">${escapeHtml(active.statusLabel)}</span>
      </div>

      <div class="spec-section">
        <div class="spec-section-head">
          <span class="spec-section-label">Parameters · ${escapeHtml(active.standard)}</span>
          <button type="button" class="text-link mono" id="copyAlgoJsonBtn">Copy JSON</button>
        </div>
        <div class="spec-rows">
          <div class="spec-row">
            <span class="spec-key">algorithm</span>
            <span class="spec-val mono-val">${escapeHtml(active.name)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">former_name</span>
            <span class="spec-val">${escapeHtml(active.former)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">standard</span>
            <span class="spec-val mono-val">${escapeHtml(active.standard)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">math_family</span>
            <span class="spec-val">${escapeHtml(active.family)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">security_level</span>
            <span class="spec-val">${escapeHtml(active.level)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">public_key_size</span>
            <span class="spec-val mono-val">${escapeHtml(active.pubKey)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">wire_size</span>
            <span class="spec-val mono-val">${escapeHtml(active.wire)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">replaces</span>
            <span class="spec-val">${escapeHtml(active.replaces)}</span>
          </div>
          ${
            active.blocked
              ? `<div class="spec-row">
            <span class="spec-key">waiting_on_this</span>
            <span class="spec-val">${escapeHtml(active.blocked)}</span>
          </div>`
              : ''
          }
        </div>
      </div>

      ${renderReferencesBlock(active.references)}

      <div class="peer-section">
        <h2 class="peer-title">All Algorithms (${filtered.length})</h2>
        <div class="ref-table-wrap">
          <div class="ref-table-scroll">
            <table class="ref-table">
              <thead>
                <tr>
                  <th>Algorithm</th>
                  <th>Standard</th>
                  <th>Replaces &amp; Use</th>
                  <th>Status</th>
                </tr>
              </thead>
              <tbody id="algosAllTableBody">
                ${filtered
                  .map(
                    (a) => `
                    <tr class="ref-row-clickable ${a.slug === active.slug ? 'ref-row-active' : ''}" data-algo-jump="${escapeHtml(a.slug)}">
                      <td class="ref-issuer">${escapeHtml(a.name)}</td>
                      <td class="ref-date">${escapeHtml(a.standard.replace('NIST ', ''))}</td>
                      <td>
                        <p class="ref-summary ref-clamp">${formatInlineCode(a.notes)}</p>
                        <div class="ref-milestone">Replaces: ${escapeHtml(a.replaces)} · ${escapeHtml(a.pubKey)} / ${escapeHtml(a.wire)}</div>
                      </td>
                      <td><span class="tag ${statusTagClass(a.status)}">${escapeHtml(a.statusLabel)}</span></td>
                    </tr>
                  `
                  )
                  .join('')}
              </tbody>
            </table>
          </div>
        </div>
      </div>
    `;

    const algAllBody = document.getElementById('algosAllTableBody');
    if (algAllBody) {
      algAllBody.addEventListener('click', (e) => {
        const tr = e.target.closest('tr[data-algo-jump]');
        if (!tr) return;
        state.activeAlgoSlug = tr.dataset.algoJump;
        renderAlgosWorkbench(false);
        history.replaceState(null, '', `#algorithms/${state.activeAlgoSlug}`);
        window.scrollTo({ top: 0, behavior: 'smooth' });
      });
    }

    document.getElementById('copyAlgoJsonBtn').addEventListener('click', (e) => {
      const { slug, ...cleanObj } = active;
      copyText(JSON.stringify(cleanObj, null, 2), e.currentTarget, `Copied ${active.name} JSON`);
    });
  }

  // =========================================================================
  // VIEW 5: TOOLS (unkernel TLS & PQC Scanner · 64 P-256 CAs)
  // Live probes run real OpenSSL 3.5 inside unkernel (Linux compiled to WebAssembly),
  // loaded lazily from tools/microunkernel.js only when the Tools tab is used.
  // =========================================================================
  const DOH_API = 'https://cloudflare-dns.com/dns-query';
  const chromeCutoff = () => data.p256Cas.cutoffDate;
  const rolloverCliff = () => data.p256Cas.rolloverCliffDate;
  const SAMPLE_DOMAINS = ['example.com', 'google.com', 'pqctimeline.com', 'cloudflare.com'];
  const DEFAULT_WISP_LABEL = 'wss://pqctimeline-wisp.fly.dev/';
  const DEFAULT_WISP_HEALTH = 'https://pqctimeline-wisp.fly.dev/health';
  const SCANNER_UA = 'pqctimeline-tls-scanner/1.0 (+https://pqctimeline.com/#tools)';

  const TOOL_LIST = [
    {
      id: 'tls-scanner',
      label: 'TLS & PQC Scanner',
      tone: 'ok',
      tag: 'unkernel',
      keywords: 'scanner scan tls ssl labs ssllabs test p-256 p256 chrome distrust certificate chain grade report unkernel wasm linux shell busybox alpine openssl s_client x25519mlkem768 hybrid ml-kem live handshake wisp'
    },
    {
      id: 'p256-ca-directory',
      label: '64 P-256 CAs',
      tone: 'warn',
      tag: '64',
      keywords: 'p-256 p256 cas directory distrusted chrome march 15 2027 issuing ca google trust services zerossl sectigo amazon'
    }
  ];
  const TOOL_ALIASES = { 'unkernel-probe': 'tls-scanner', 'unkernel-shell': 'tls-scanner' };

  let scanSeq = 0;
  let p256ByHash = new Map();
  let p256ByName = null;
  let muPromise = null;
  let muMod = null;
  let relayInfo = null;
  let relayInfoPromise = null;
  let vmView = { status: 'idle', stage: 'idle', message: '', dlLoaded: 0, dlTotal: 0, dlCached: false, bootMs: 0, kernel: '', openssl: '', wisp: '', error: '' };
  let scanTimerId = null;
  let scanStartedAt = 0;

  function resolveToolId(id) {
    return TOOL_ALIASES[id] || id;
  }

  function getTool(id) {
    const rid = resolveToolId(id);
    return TOOL_LIST.find((t) => t.id === rid) || TOOL_LIST[0];
  }

  function normalizeHost(raw) {
    let h = String(raw || '').trim().toLowerCase();
    h = h
      .replace(/^[a-z][a-z0-9+.-]*:\/\//, '')
      .replace(/^[^@/]*@/, '')
      .replace(/[/?#].*$/, '')
      .replace(/:\d+$/, '')
      .replace(/\.$/, '');
    if (h.startsWith('*.')) h = h.slice(2);
    const ok = /^(?=.{4,253}$)[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?)+$/.test(h);
    const isIp = /^\d{1,3}(?:\.\d{1,3}){3}$/.test(h);
    return ok && !isIp ? h : '';
  }

  function fmtDay(iso) {
    return String(iso || '').slice(0, 10);
  }

  function loadMu() {
    if (!muPromise) {
      muPromise = import('./tools/microunkernel.js')
        .then((mod) => {
          muMod = mod;
          vmView = mod.getState();
          mod.onState((s) => {
            vmView = s;
            updateVmBar();
          });
          updateVmBar();
          return mod;
        })
        .catch((err) => {
          muPromise = null;
          throw err;
        });
    }
    return muPromise;
  }

  const gradeOpts = () => ({ chromeCutoff: chromeCutoff(), rolloverCliff: rolloverCliff() });
  const classifyKey = (algo) => (muMod ? muMod.classifyKey(algo) : { tier: 'unknown', label: String(algo || 'unknown') });

  function keyTierTone(tier) {
    if (tier === 'pq' || tier === 'strong') return 'ok';
    if (tier === 'weak') return 'warn';
    return 'info';
  }

  function agilityLabel(days) {
    if (!days) return { text: 'Unknown', tone: 'info' };
    if (days <= 47) return { text: `${days} days (≤ 47, SC081v3 final)`, tone: 'ok' };
    if (days <= 100) return { text: `${days} days (≤ 100)`, tone: 'ok' };
    if (days <= 200) return { text: `${days} days (≤ 200)`, tone: 'warn' };
    return { text: `${days} days (> 200)`, tone: 'bad' };
  }

  // ---------- DNS over HTTPS (A / AAAA / CAA) ----------
  async function dohAnswers(name, type, code) {
    try {
      const res = await fetch(`${DOH_API}?name=${encodeURIComponent(name)}&type=${type}`, {
        headers: { Accept: 'application/dns-json' }
      });
      if (!res.ok) return { records: [], failed: true };
      const json = await res.json();
      return { records: (json.Answer || []).filter((a) => a.type === code).map((a) => String(a.data)), failed: false };
    } catch {
      return { records: [], failed: true };
    }
  }

  async function lookupCaa(host) {
    const labels = host.split('.');
    for (let i = 0; i < labels.length - 1 && i < 4; i++) {
      const name = labels.slice(i).join('.');
      const r = await dohAnswers(name, 'CAA', 257);
      if (r.failed) return { name: host, records: [], error: 'DNS-over-HTTPS lookup was blocked or failed' };
      if (r.records.length) return { name, records: r.records };
    }
    return { name: host, records: [] };
  }

  async function lookupDns(host) {
    const [a, aaaa, caa] = await Promise.all([dohAnswers(host, 'A', 1), dohAnswers(host, 'AAAA', 28), lookupCaa(host)]);
    return { a: a.records, aaaa: aaaa.records, caa, failed: a.failed && aaaa.failed };
  }

  // ---------- P-256 CA directory matching ----------
  function matchDirectory(cert) {
    if (!p256ByName) {
      p256ByName = new Map();
      for (const ca of (data.p256Cas && data.p256Cas.cas) || []) {
        const k = String(ca.name).toLowerCase();
        if (!p256ByName.has(k)) p256ByName.set(k, []);
        p256ByName.get(k).push(ca);
      }
    }
    const byHash = p256ByHash.get(String(cert.sha256).toLowerCase());
    if (byHash) return { ca: byHash, via: 'fingerprint' };
    const list = p256ByName.get(String(cert.cn).toLowerCase());
    if (!list || !list.length) return null;
    const org = String(cert.org).toLowerCase();
    const best = list.find((c) => org && (String(c.org).toLowerCase().includes(org) || org.includes(String(c.org).toLowerCase()))) || (list.length === 1 ? list[0] : null);
    return best ? { ca: best, via: 'name' } : null;
  }

  function enrichScan(result) {
    const cutoffMs = Date.parse(`${chromeCutoff()}T00:00:00Z`);
    result.certs = result.certs.map((c) => {
      const match = c.depth >= 1 ? matchDirectory(c) : null;
      return { ...c, directory: match, key: classifyKey(c.keyAlgo), pastCutoff: !!c.notAfter && Date.parse(c.notAfter) >= cutoffMs };
    });
    return result;
  }

  // ---------- Grading (delegated to tools/microunkernel.js) ----------
  const summarize = (scan) => muMod.summarizeScan(scan, gradeOpts());
  const buildFindings = (scan, s) => muMod.buildFindings(scan, s, gradeOpts());
  const computeGrade = (scan) => muMod.computeGrade(scan, gradeOpts());

  // ---------- Exports ----------
  function scanToMarkdown(scan, g) {
    const s = summarize(scan);
    const p = scan.primary;
    const lines = [
      `# PQC TLS report: ${scan.host}`,
      '',
      `- Grade: **${g.grade}** — ${g.headline}`,
      `- Scanned: ${scan.scannedAt} by unkernel (${scan.engine.openssl || 'OpenSSL 3.5'} in Linux/WebAssembly) through Wisp ${scan.engine.wisp || ''}`,
      `- Protocol: ${p.protocol || 'n/a'} · cipher ${p.cipher || 'n/a'} · group ${p.group || 'n/a'}${p.peerSigType ? ` · sig ${p.peerSigType}` : ''}`,
      `- PQ key exchange: negotiated=${s.negotiatedPq ? 'yes' : 'no'}${s.pqForcedOnly ? ' (forced-only)' : ''}${s.pqClientHelloFailed ? ' (PQ ClientHello failed)' : ''} · hybrid=[${s.hybridGroups.join(', ') || 'none'}] · pure=[${s.purePqGroups.join(', ') || 'none'}]`,
      `- TLS 1.3 / 1.2 / 1.1 / 1.0: ${s.tls13 ? 'yes' : 'no'} / ${s.tls12 ? 'yes' : 'no'} / ${s.tls11 ? 'yes (deprecated)' : 'no'} / ${s.tls10 ? 'yes (deprecated)' : 'no'}`,
      `- HSTS: ${s.hsts ? `${s.hsts.raw}${s.hstsValid ? '' : ' (invalid/short)'}` : 'not set'}`,
      `- Chrome cutoff: ${chromeCutoff()} (CA keys using ECDSA P-256); 90-day cliff: ${rolloverCliff()}`,
      '',
      '## Certificate chain (as sent by the server)'
    ];
    for (const c of scan.certs) {
      lines.push(
        `- depth ${c.depth}: ${c.cn || c.subject} · ${c.keyAlgo} · ${c.sigAlgo} · valid ${fmtDay(c.notBefore)} to ${fmtDay(c.notAfter)} · sha256 ${c.sha256}${c.isP256Ca ? ' · **P-256 CA**' : ''}`
      );
    }
    lines.push('', 'Source: https://pqctimeline.com/#tools · Data: https://ctlogs.dev/blog/post-quantum-tls-certificates');
    return lines.join('\n');
  }

  function scanToJson(scan, g) {
    const s = summarize(scan);
    const p = scan.primary;
    return JSON.stringify(
      {
        host: scan.host,
        scannedAt: scan.scannedAt,
        grade: g.grade,
        headline: g.headline,
        engine: { unkernel: scan.engine.kernel, openssl: scan.engine.openssl, wisp: scan.engine.wisp },
        chromeCutoff: chromeCutoff(),
        negotiated: { protocol: p.protocol, cipher: p.cipher, group: p.group, peerSigType: p.peerSigType || '', pq: s.negotiatedPq },
        pq: { negotiated: s.negotiatedPq, forcedOnly: s.pqForcedOnly, clientHelloFailed: s.pqClientHelloFailed, hybridGroups: s.hybridGroups, purePqGroups: s.purePqGroups },
        hybridGroups: s.hybridGroups,
        mlkem1024: !!scan.probes.mlkem1024?.supported,
        protocols: { tls13: s.tls13, tls12: s.tls12, tls11: s.tls11, tls10: s.tls10 },
        hsts: s.hsts,
        hstsValid: s.hstsValid,
        dns: scan.dns,
        certificates: scan.certs.map((c) => ({
          depth: c.depth,
          subject: c.subject,
          issuer: c.issuer,
          keyAlgorithm: c.keyAlgo,
          signatureAlgorithm: c.sigAlgo,
          notBefore: c.notBefore,
          notAfter: c.notAfter,
          sha256: c.sha256,
          isCa: c.isCa,
          p256IssuingCa: c.isP256Ca,
          directoryMatch: c.directory ? { name: c.directory.ca.name, via: c.directory.via } : null
        }))
      },
      null,
      2
    );
  }

  // ---------- Compact unkernel strip, drawers & footer note ----------
  function vmStateText(v) {
    const ver = v.openssl ? ` · ${v.openssl.replace(/\s*\(Library:.*$/, '')}` : ' · OpenSSL 3.5';
    if (v.status === 'booting') return `unkernel · ${v.message || 'Booting…'}`;
    if (v.status === 'scanning') return `unkernel · ${v.message || 'Working…'}`;
    if (v.status === 'ready') return `unkernel ready (${(v.bootMs / 1000).toFixed(1)} s)${ver}`;
    if (v.status === 'error') return `unkernel error: ${v.error}`;
    return 'unkernel · OpenSSL 3.5 in WebAssembly · boots on first scan';
  }

  function vmMetaText(v) {
    const parts = [];
    if (v.kernel) parts.push(v.kernel);
    if (v.openssl) parts.push(v.openssl.replace(/\s*\(Library:.*$/, ''));
    return parts.join(' · ');
  }

  function currentWisp() {
    return muMod ? muMod.getWispUrl() : DEFAULT_WISP_LABEL;
  }

  function vmStripHtml() {
    return `
      <div class="vm-strip">
        <div class="vm-strip-main">
          <span id="vmDot" class="vm-dot vm-${escapeHtml(vmView.status)}" aria-hidden="true"></span>
          <span id="vmStateText" class="vm-state mono">${escapeHtml(vmStateText(vmView))}</span>
        </div>
        <div class="vm-strip-actions">
          <button type="button" class="vm-toggle mono" data-tool-action="open-shell">Shell</button>
          <button type="button" class="vm-toggle mono ${state.toolProxyOpen ? 'active' : ''}" data-tool-action="toggle-proxy" aria-expanded="${state.toolProxyOpen}">Proxy</button>
          <button type="button" class="vm-toggle mono ${state.toolInfoOpen ? 'active' : ''}" data-tool-action="toggle-info" aria-expanded="${state.toolInfoOpen}">How it works</button>
        </div>
      </div>
    `;
  }

  function proxyDrawerHtml() {
    if (!state.toolProxyOpen) return '';
    return `
      <div class="vm-drawer">
        <div class="vm-drawer-head">
          <span class="vm-drawer-title mono">Wisp Proxy</span>
          <button type="button" class="btn btn-xs" data-tool-action="toggle-proxy">Close</button>
        </div>
        <label class="field-label" for="wispUrlInput">Wisp endpoint (wss://, or ws://localhost)</label>
        <input id="wispUrlInput" type="text" class="field mono" spellcheck="false" autocomplete="off" value="${escapeHtml(currentWisp())}" />
        <div class="scanner-actions">
          <button type="button" class="btn btn-xs" data-tool-action="wisp-save">Save &amp; reboot</button>
          <button type="button" class="btn btn-xs" data-tool-action="wisp-reset">Reset default</button>
          <button type="button" class="btn btn-xs" data-tool-action="vm-reboot">Reboot VM</button>
        </div>
        <p class="wisp-note">Browsers cannot open raw TCP sockets, so outbound TLS tunnels through this Wisp proxy and the scanned site sees the proxy's IP. Point to <code>ws://localhost</code> to scan from your own network.</p>
      </div>
    `;
  }

  function loadRelayInfo() {
    if (relayInfoPromise) return relayInfoPromise;
    relayInfoPromise = fetch(DEFAULT_WISP_HEALTH, { cache: 'no-store' })
      .then((r) => (r.ok ? r.json() : null))
      .then((j) => {
        if (j && j.ok) {
          relayInfo = j;
          const elIp = document.getElementById('relaySourceIp');
          if (elIp) elIp.textContent = relaySourceLabel();
          const elIp2 = document.getElementById('relaySourceIpInfo');
          if (elIp2) elIp2.textContent = relaySourceLabel();
        }
        return relayInfo;
      })
      .catch(() => null);
    return relayInfoPromise;
  }

  function relaySourceLabel() {
    if (!relayInfo) return 'pqctimeline-wisp.fly.dev';
    const parts = [relayInfo.egressIp, relayInfo.region].filter(Boolean);
    return parts.length ? `pqctimeline-wisp.fly.dev (${parts.join(' · ')})` : 'pqctimeline-wisp.fly.dev';
  }

  function infoDrawerHtml() {
    if (!state.toolInfoOpen) return '';
    return `
      <div class="vm-drawer">
        <div class="vm-drawer-head">
          <span class="vm-drawer-title mono">How it works &amp; authorized use</span>
          <button type="button" class="btn btn-xs" data-tool-action="toggle-info">Close</button>
        </div>
        <p class="wisp-note">
          Boots <a href="https://github.com/pithings/unkernel" target="_blank" rel="noopener noreferrer">unkernel</a>
          (<a href="https://unkernel.dev/" target="_blank" rel="noopener noreferrer">unkernel.dev</a>) — real Linux compiled to WebAssembly running BusyBox on
          <a href="https://alpinelinux.org/" target="_blank" rel="noopener noreferrer">Alpine Linux</a> with
          <a href="https://www.openssl.org/" target="_blank" rel="noopener noreferrer">OpenSSL</a> 3.5 directly in your browser
          (requires WebAssembly JSPI: Chrome or Edge 137+, Firefox 153+, Safari 27+).
          Each scan runs 6 short port-443 TLS handshakes (<code>X25519MLKEM768</code>, <code>SecP384r1MLKEM1024</code>, <code>SecP256r1MLKEM768</code>, TLS 1.3/1.2/1.1) and one <code>HEAD /</code> request with <code>User-Agent: ${escapeHtml(SCANNER_UA)}</code>.
        </p>
        <p class="wisp-note">
          <strong>Source IP &amp; networking:</strong> Browsers cannot open raw TCP sockets, so outbound port-443 TLS probes tunnel through our dedicated
          <a href="https://github.com/MercuryWorkshop/wisp-protocol" target="_blank" rel="noopener noreferrer">Wisp</a> relay on Fly.io
          (<code id="relaySourceIpInfo">${escapeHtml(relaySourceLabel())}</code>, port 443 only, private/internal IPs blocked).
          TLS is end to end between OpenSSL in your browser and the target server; the target sees the relay's IP, not yours. Use <strong>Proxy</strong> with a local Wisp server (<code>ws://localhost</code>) or run <code>npx unkernel</code> to scan from your own IP.
        </p>
        <p class="wisp-note">
          <strong>Authorized testing only:</strong> Only scan domains and hosts you own or are explicitly authorized to test.
          This is an independent, free, post-quantum focused alternative to <a href="https://www.ssllabs.com/ssltest/" target="_blank" rel="noopener noreferrer">SSL Labs</a>; grades are this site's own heuristic.
        </p>
      </div>
    `;
  }

  function renderShellModal() {
    if (!el.shellModal) return;
    if (el.shellModalDot) el.shellModalDot.className = `vm-dot vm-${vmView.status}`;
    if (el.shellModalStatus) el.shellModalStatus.textContent = vmStateText(vmView);
    if (el.shellModalPresets) {
      el.shellModalPresets.innerHTML = shellPresets()
        .map((pr) => `<button type="button" class="sample-chip mono" data-shell-preset="${escapeHtml(pr.cmd)}">${escapeHtml(pr.label)}</button>`)
        .join('');
    }
    if (el.shellModalTranscript) {
      if (!state.shellHistory.length) {
        el.shellModalTranscript.innerHTML = `
          <div class="shell-entry">
            <div class="shell-entry-meta">Welcome to unkernel (Linux in WebAssembly · Alpine 3.24 · BusyBox · OpenSSL 3.5).</div>
            <div class="shell-entry-meta">Click a preset above or run any Linux / openssl command below. Outbound port 443 goes through ${escapeHtml(relaySourceLabel())}.</div>
          </div>`;
      } else {
        el.shellModalTranscript.innerHTML = state.shellHistory
          .map((item) => {
            if (item.status === 'running') {
              return `
                <div class="shell-entry">
                  <div class="shell-entry-cmd">$ ${escapeHtml(item.cmd)}</div>
                  <div class="shell-entry-meta">Running… <span id="shellRunProgress">${escapeHtml(vmView.message || '')}</span></div>
                </div>`;
            }
            return `
              <div class="shell-entry">
                <div class="shell-entry-cmd">$ ${escapeHtml(item.cmd)}</div>
                <div class="shell-entry-out">${escapeHtml(item.text || '(no output)')}</div>
                ${item.code !== null && item.code !== 0 ? `<div class="shell-entry-meta">[exit ${escapeHtml(item.code)}]</div>` : ''}
              </div>`;
          })
          .join('');
      }
      el.shellModalTranscript.scrollTop = el.shellModalTranscript.scrollHeight;
    }
  }

  function openShellModal(prefillCmd = '') {
    if (!el.shellModal) return;
    state.toolShellOpen = true;
    el.shellModal.hidden = false;
    document.body.style.overflow = 'hidden';
    if (prefillCmd && !el.shellModalInput.value.trim()) {
      el.shellModalInput.value = prefillCmd;
      state.shellCmd = prefillCmd;
    }
    loadMu().catch(() => {});
    loadRelayInfo();
    renderShellModal();
    requestAnimationFrame(() => {
      el.shellModalInput.focus();
      el.shellModalInput.setSelectionRange(el.shellModalInput.value.length, el.shellModalInput.value.length);
    });
  }

  function closeShellModal() {
    if (!el.shellModal || el.shellModal.hidden) return;
    state.toolShellOpen = false;
    el.shellModal.hidden = true;
    document.body.style.overflow = '';
  }

  function toolFooterNoteHtml() {
    return `
      <p class="tool-footer-note">
        <strong>Authorized use only:</strong> only scan domains and hosts you own or are explicitly authorized to test.
        Runs real OpenSSL 3.5 inside <a href="https://github.com/pithings/unkernel" target="_blank" rel="noopener noreferrer">unkernel</a> (Linux in WebAssembly) in your browser and sends port-443 TLS handshakes + <code>HEAD /</code> (<code>User-Agent: ${escapeHtml(SCANNER_UA)}</code>) through our Fly.io <a href="https://github.com/MercuryWorkshop/wisp-protocol" target="_blank" rel="noopener noreferrer">Wisp</a> relay (<code id="relaySourceIp">${escapeHtml(relaySourceLabel())}</code>).
        Scanned sites see the relay's IP, not yours — use a local Wisp proxy or <code>npx unkernel</code> to scan from your own IP.
        Independent PQC-focused alternative to <a href="https://www.ssllabs.com/ssltest/" target="_blank" rel="noopener noreferrer">SSL Labs</a>; grades are this site's own heuristic.
      </p>
    `;
  }

  function scanProgressData(v) {
    const order = { idle: 0, engine: 1, assets: 2, boot: 3, scan: 4, ready: 5 };
    const cur = order[v.stage] || (v.status === 'scanning' ? 4 : v.status === 'ready' ? 5 : 1);
    let pct = 12;
    let indeterminate = false;
    if (v.stage === 'engine') pct = 15;
    else if (v.stage === 'assets') {
      const frac = v.dlTotal > 0 ? Math.min(1, v.dlLoaded / v.dlTotal) : 0.25;
      pct = Math.round(18 + frac * 34);
    } else if (v.stage === 'boot') pct = 64;
    else if (v.stage === 'scan' || v.status === 'scanning') {
      pct = 86;
      indeterminate = true;
    } else if (v.status === 'ready') pct = 100;

    const dlSub = v.dlCached
      ? 'Cached'
      : v.dlTotal > 0
        ? `${(v.dlLoaded / 1048576).toFixed(1)} / ${(v.dlTotal / 1048576).toFixed(1)} MB`
        : '4.3 MB';
    const steps = [
      { id: 1, label: 'unkernel engine', sub: cur > 1 ? 'Ready' : 'Loading…' },
      { id: 2, label: 'Alpine & OpenSSL 3.5', sub: cur > 2 ? (v.dlCached ? 'Cached' : '4.3 MB') : cur === 2 ? dlSub : '4.3 MB' },
      { id: 3, label: 'Boot Linux VM', sub: cur > 3 ? (v.bootMs ? `${(v.bootMs / 1000).toFixed(1)} s` : 'Ready') : cur === 3 ? 'Starting…' : 'Pending' },
      { id: 4, label: 'Live TLS probes', sub: cur === 4 ? 'Handshaking…' : cur > 4 ? 'Done' : 'Pending' }
    ].map((st) => ({
      ...st,
      state: cur > st.id ? 'done' : cur === st.id ? 'active' : 'pending'
    }));
    return { pct, indeterminate, steps };
  }

  function scanProgressCardHtml(host) {
    const p = scanProgressData(vmView);
    const elapsed = scanStartedAt ? `${((performance.now() - scanStartedAt) / 1000).toFixed(1)} s` : '0.0 s';
    return `
      <div id="scanProgressCard" class="scan-progress-card">
        <div class="scan-progress-head">
          <div class="scan-progress-title">
            <span class="vm-dot vm-scanning" aria-hidden="true"></span>
            <span>Scanning <strong class="mono">${escapeHtml(host)}</strong></span>
          </div>
          <span id="scanElapsed" class="scan-progress-elapsed mono">${escapeHtml(elapsed)}</span>
        </div>
        <div class="scan-progress-bar" role="progressbar" aria-valuemin="0" aria-valuemax="100" aria-valuenow="${p.pct}">
          <div id="scanProgressFill" class="scan-progress-fill ${p.indeterminate ? 'indeterminate' : ''}" style="width:${p.pct}%"></div>
        </div>
        <div id="scanProgress" class="scan-progress-msg mono">${escapeHtml(vmView.message || 'Starting unkernel…')}</div>
        <div id="scanProgressSteps" class="scan-progress-steps">
          ${p.steps
            .map(
              (st) => `
            <div class="scan-step scan-step-${st.state}">
              <span class="scan-step-icon mono" aria-hidden="true">${st.state === 'done' ? '✓' : st.state === 'active' ? '●' : '○'}</span>
              <span class="scan-step-body">
                <span class="scan-step-label">${escapeHtml(st.label)}</span>
                <span class="scan-step-sub mono">${escapeHtml(st.sub)}</span>
              </span>
            </div>`
            )
            .join('')}
        </div>
      </div>`;
  }

  function startScanTimer() {
    stopScanTimer();
    scanStartedAt = performance.now();
    scanTimerId = setInterval(() => {
      const elElapsed = document.getElementById('scanElapsed');
      if (!elElapsed) {
        stopScanTimer();
        return;
      }
      elElapsed.textContent = `${((performance.now() - scanStartedAt) / 1000).toFixed(1)} s`;
    }, 100);
  }

  function stopScanTimer() {
    if (scanTimerId) {
      clearInterval(scanTimerId);
      scanTimerId = null;
    }
  }

  function updateVmBar() {
    const dot = document.getElementById('vmDot');
    if (dot) dot.className = `vm-dot vm-${vmView.status}`;
    const st = document.getElementById('vmStateText');
    if (st) st.textContent = vmStateText(vmView);
    const prog = document.getElementById('scanProgress');
    if (prog) prog.textContent = vmView.message || 'Working…';
    const fill = document.getElementById('scanProgressFill');
    const stepsEl = document.getElementById('scanProgressSteps');
    if (fill && stepsEl) {
      const p = scanProgressData(vmView);
      fill.style.width = `${p.pct}%`;
      fill.classList.toggle('indeterminate', p.indeterminate);
      if (fill.parentElement) fill.parentElement.setAttribute('aria-valuenow', String(p.pct));
      stepsEl.innerHTML = p.steps
        .map(
          (step) => `
          <div class="scan-step scan-step-${step.state}">
            <span class="scan-step-icon mono" aria-hidden="true">${step.state === 'done' ? '✓' : step.state === 'active' ? '●' : '○'}</span>
            <span class="scan-step-body">
              <span class="scan-step-label">${escapeHtml(step.label)}</span>
              <span class="scan-step-sub mono">${escapeHtml(step.sub)}</span>
            </span>
          </div>`
        )
        .join('');
    }
    const wi = document.getElementById('wispUrlInput');
    if (wi && muMod && document.activeElement !== wi && !wi.dataset.dirty) wi.value = muMod.getWispUrl();
    if (el.shellModalDot) el.shellModalDot.className = `vm-dot vm-${vmView.status}`;
    if (el.shellModalStatus) el.shellModalStatus.textContent = vmStateText(vmView);
    const sp = document.getElementById('shellRunProgress');
    if (sp) sp.textContent = vmView.message || 'Working…';
  }

  // ---------- Scanner report ----------
  function tagForTone(tone) {
    return `tag-${tone === 'ok' ? 'ok' : tone === 'bad' ? 'bad' : tone === 'warn' ? 'warn' : 'info'}`;
  }

  function matrixRow(label, probe, hint, opts = {}) {
    let tone = 'info';
    let text = 'Not supported';
    let detail = probe.note || '';
    if (probe.supported) {
      tone = opts.badWhenSupported ? 'bad' : 'ok';
      text = opts.badWhenSupported ? 'Accepted (deprecated)' : 'Supported';
      detail = [probe.protocol, probe.cipher, probe.group].filter(Boolean).join(' · ');
    } else if (probe.clientCannotTest) {
      text = 'Not testable';
      detail = 'The VM client refused to offer this protocol.';
    } else if (!opts.badWhenSupported && opts.warnWhenMissing) {
      tone = 'warn';
    } else if (opts.badWhenSupported) {
      tone = 'ok';
      text = 'Rejected';
    }
    return `
      <tr>
        <td class="mono">${escapeHtml(label)}</td>
        <td><span class="tag ${tagForTone(tone)}">${escapeHtml(text)}</span></td>
        <td>${escapeHtml(hint)}</td>
        <td class="mono">${escapeHtml(detail)}</td>
      </tr>`;
  }

  function certCardHtml(c) {
    const isLeaf = c.depth === 0;
    const role = isLeaf ? 'Leaf' : c.isCa ? 'CA' : 'Certificate';
    const cls = c.isP256Ca ? 'cert-card-bad' : 'cert-card-ok';
    const dir = c.directory;
    const link = dir ? safeHttpsUrl(dir.ca.ctlogsUrl) : '';
    let verdict = '';
    if (c.isP256Ca) {
      verdict = dir
        ? `This CA key is ECDSA P-256 and is listed as <strong>#${escapeHtml(dir.ca.rank)} ${escapeHtml(dir.ca.name)}</strong> (${escapeHtml(dir.ca.org)}) in the ctlogs.dev list of 64 P-256 CAs (matched by ${dir.via === 'fingerprint' ? 'certificate SHA-256' : 'name'}). Chrome stops trusting it on ${chromeCutoff()}.`
        : `This CA key is ECDSA P-256 (read live from the certificate). It is not in the 64-CA list, but the same Chrome rule applies from ${chromeCutoff()}.`;
    } else if (!isLeaf && c.isCa) {
      verdict = `CA key is ${escapeHtml(c.keyAlgo)}: not affected by the P-256 distrust.`;
    }
    const sans = c.sans.slice(0, 8).join(', ') + (c.sans.length > 8 ? ` (+${c.sans.length - 8} more)` : '');
    return `
      <div class="cert-card ${cls}">
        <div class="cert-card-head">
          <span class="cert-card-title">${escapeHtml(c.cn || c.subject)}</span>
          <span class="tag ${c.isP256Ca ? 'tag-bad' : 'tag-ok'}">${escapeHtml(`Depth ${c.depth} · ${role}${c.isP256Ca ? ' · P-256 CA' : ''}`)}</span>
        </div>
        ${verdict ? `<p class="cert-card-verdict">${verdict}</p>` : ''}
        <div class="spec-rows">
          <div class="spec-row"><span class="spec-key">public key</span><span class="spec-val mono-val">${escapeHtml(c.keyAlgo)}${c.keyBits ? ` (${c.keyBits} bit)` : ''}</span></div>
          <div class="spec-row"><span class="spec-key">signature</span><span class="spec-val mono-val">${escapeHtml(c.sigAlgo)}</span></div>
          <div class="spec-row"><span class="spec-key">subject</span><span class="spec-val mono-val">${escapeHtml(c.subject)}</span></div>
          <div class="spec-row"><span class="spec-key">issuer</span><span class="spec-val mono-val">${escapeHtml(c.issuer)}</span></div>
          <div class="spec-row"><span class="spec-key">validity</span><span class="spec-val mono-val">${escapeHtml(fmtDay(c.notBefore))} to ${escapeHtml(fmtDay(c.notAfter))} (${c.validityDays}d)</span></div>
          <div class="spec-row"><span class="spec-key">sha-256</span><span class="spec-val mono-val">${escapeHtml(c.sha256)}</span></div>
          ${isLeaf && c.sans.length ? `<div class="spec-row"><span class="spec-key">names</span><span class="spec-val mono-val">${escapeHtml(sans)}</span></div>` : ''}
        </div>
        ${link ? `<div class="cert-card-links"><a class="text-link" href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">Issuing CA on ctlogs.dev ↗</a></div>` : ''}
      </div>`;
  }

  function remediationHtml(scan, s) {
    const host = escapeHtml(scan.host);
    const items = [];
    if (s.p256Cas.length) {
      items.push(
        `The issuing CA key is not yours to change. Request certificates from a CA or ACME profile whose chain avoids the <button type="button" class="btn btn-xs" data-tool-action="open-directory">64 P-256 CAs</button>, and re-key the leaf to P-384: <code>certbot renew --cert-name ${host} --key-type ecdsa --elliptic-curve secp384r1 --new-key --force-renewal</code> or <code>acme.sh --issue -d ${host} --keylength ec-384</code>. <button type="button" class="btn btn-xs" data-tool-action="jump-config" data-config-id="acme-certbot-p384">Open Certbot P-384 config</button>`
      );
    }
    if (s.pqClientHelloFailed) items.push('The PQ ClientHello failed while a classical ClientHello succeeded (middlebox intolerance). Update or bypass TLS-inspecting firewalls dropping large TLS 1.3 ClientHellos.');
    if (s.pqForcedOnly) items.push(`Configure server TLS 1.3 group preference so <code>X25519MLKEM768</code> is chosen ahead of classical groups (currently forced-only: <code>${escapeHtml(s.pqGroups.join(', '))}</code>).`);
    else if (!s.pqSupported) items.push('Enable hybrid <code>X25519MLKEM768</code> (and <code>SecP384r1MLKEM1024</code> for CNSA 2.0) on TLS 1.3. OpenSSL 3.5+, BoringSSL, Go 1.24+ and recent NGINX/Caddy builds support it.');
    if (s.tls10 || s.tls11) items.push('Disable TLS 1.0 and 1.1 and set the minimum protocol to TLS 1.2 (TLS 1.3 preferred) at the load balancer, CDN or origin.');
    if (!s.hstsValid) items.push(`Send <code>Strict-Transport-Security: max-age=31536000; includeSubDomains</code> (at least 180 days / 15552000s) from ${host}.`);
    if (!items.length) items.push('Nothing to fix from this scan. Re-scan after certificate renewals and before the Chrome cutoff.');
    const stack = window.PqcCrosslinks ? window.PqcCrosslinks.detectStackConfigs(scan.primary.headers, data.configs) : { detectedLabel: '', fallback: true, configs: [] };
    const needsTlsFix = !s.pqSupported || s.pqForcedOnly || s.pqClientHelloFailed || s.tls10 || s.tls11 || !s.hstsValid;
    let stackHtml = '';
    if (stack.configs.length && (stack.detectedLabel || needsTlsFix)) {
      const label = stack.detectedLabel
        ? `Detected stack (${escapeHtml(stack.detectedLabel)}) — open pre-filled config for <code>${host}</code>:`
        : `Open a pre-filled PQC config for <code>${host}</code>:`;
      const chips = stack.configs
        .map(
          (c) =>
            `<button type="button" class="btn btn-xs" data-tool-action="jump-config" data-config-id="${escapeHtml(c.id)}">${escapeHtml(c.name)} →</button>`
        )
        .join('');
      stackHtml = `<div class="remediation-configs"><span class="remediation-configs-label">${label}</span>${chips}</div>`;
    }
    return `<div class="note-box"><ul class="product-bullets">${items.map((i) => `<li>${i}</li>`).join('')}</ul>${stackHtml}</div>`;
  }

  function renderScanReport(scan) {
    const g = computeGrade(scan);
    const p = scan.primary;
    if (!p.connected) {
      return `
        <div class="scanner-hero">
          <div class="grade-badge ${escapeHtml(g.cls)}" aria-label="No grade">${escapeHtml(g.grade)}</div>
          <div class="scanner-hero-main">
            <h2 class="scanner-host mono">${escapeHtml(scan.host)}</h2>
            <p class="scanner-headline">${escapeHtml(g.headline)}</p>
            <p class="scanner-detail">${escapeHtml(g.detail)}</p>
            <div class="scanner-actions"><button type="button" class="btn btn-sm" data-tool-action="rescan">Retry scan</button></div>
          </div>
        </div>
        <details class="raw-transcript" open><summary>Raw unkernel output</summary><pre class="code-body"><code>${escapeHtml(scan.raw.trim())}</code></pre></details>`;
    }
    const s = summarize(scan);
    const findings = buildFindings(scan, s);
    const leaf = s.leaf;
    const agility = leaf ? agilityLabel(leaf.validityDays) : { text: 'n/a', tone: 'info' };

    const p256Card = s.p256Cas.length
      ? { v: 'FAIL', tone: 'bad', s: `${s.p256Cas.map((c) => c.cn).join(', ')} (ECDSA P-256)` }
      : s.inters.length
        ? { v: 'PASS', tone: 'ok', s: 'No P-256 CA in the sent chain' }
        : { v: 'No CA sent', tone: 'info', s: 'Server sent only the leaf' };
    const kexCard = s.negotiatedPq
      ? { v: p.group, tone: 'ok', s: 'ML-KEM negotiated live' }
      : s.pqForcedOnly
        ? { v: p.group || 'classical', tone: 'warn', s: `Classical default; PQ forced-only (${s.pqGroups[0]})` }
        : { v: p.group || 'classical', tone: 'warn', s: 'No ML-KEM group' };
    const protoCard = {
      v: `${p.protocol || 'n/a'}${s.hstsValid ? ' · HSTS' : ''}`,
      tone: s.tls10 || s.tls11 ? 'bad' : s.tls13 ? 'ok' : 'warn',
      s: p.cipher || ''
    };
    const scoreCard = (title, c) => `
      <div class="score-card tone-${escapeHtml(c.tone)}">
        <span class="score-title">${escapeHtml(title)}</span>
        <span class="score-value mono">${escapeHtml(c.v)}</span>
        <span class="score-sub">${escapeHtml(c.s)}</span>
      </div>`;

    const dns = scan.dns || { a: [], aaaa: [], caa: { records: [] } };
    const caa = dns.caa || { records: [] };
    const hdr = p.headers || {};
    const hdrRows = ['server', 'strict-transport-security', 'alt-svc', 'via', 'content-type']
      .filter((k) => hdr[k])
      .map((k) => `<div class="spec-row"><span class="spec-key">${escapeHtml(k)}</span><span class="spec-val mono-val">${escapeHtml(hdr[k])}</span></div>`)
      .join('');

    return `
      <div class="scanner-hero">
        <div class="grade-badge ${escapeHtml(g.cls)}" aria-label="Grade ${escapeHtml(g.grade)}">${escapeHtml(g.grade)}</div>
        <div class="scanner-hero-main">
          <h2 class="scanner-host mono">${escapeHtml(scan.host)}</h2>
          <p class="scanner-headline">${escapeHtml(g.headline)}</p>
          ${g.detail ? `<p class="scanner-detail">${escapeHtml(g.detail)}</p>` : ''}
          <div class="scanner-actions">
            <button type="button" class="btn btn-sm" data-tool-action="copy-md">Copy Markdown report</button>
            <button type="button" class="btn btn-sm" data-tool-action="download-json">Download JSON</button>
            <button type="button" class="btn btn-sm" data-tool-action="rescan">Re-scan</button>
            <button type="button" class="btn btn-sm" data-tool-action="open-shell">Open in Shell</button>
          </div>
        </div>
      </div>

      <div class="score-grid">
        ${scoreCard('Live PQ key exchange', kexCard)}
        ${scoreCard('Chrome Mar 15, 2027 P-256 CA', p256Card)}
        ${scoreCard('Leaf key & agility', { v: leaf ? `${leaf.keyAlgo} · ${leaf.validityDays}d` : 'n/a', tone: leaf ? keyTierTone(leaf.key.tier) : 'info', s: agility.text })}
        ${scoreCard('Protocol, cipher & HSTS', protoCard)}
      </div>

      <div class="spec-section-label tool-section-label">Findings</div>
      <div class="finding-list">
        ${findings
          .map(
            (f) => `
          <div class="finding finding-${escapeHtml(f.tone)}">
            <span class="tag ${tagForTone(f.tone)}">${f.tone === 'ok' ? 'OK' : f.tone === 'bad' ? 'FAIL' : 'WARN'}</span>
            <div><strong>${escapeHtml(f.title)}</strong><div class="finding-detail">${escapeHtml(f.detail)}</div></div>
          </div>`
          )
          .join('')}
      </div>

      <div class="spec-section-label tool-section-label">Key exchange &amp; protocol matrix (live handshakes)</div>
      <div class="ref-table-wrap">
        <div class="ref-table-scroll">
          <table class="ref-table">
            <thead><tr><th>Probe</th><th>Result</th><th>Meaning</th><th>Negotiated</th></tr></thead>
            <tbody>
              ${matrixRow('X25519MLKEM768', scan.probes.x25519mlkem768, 'IETF hybrid, default in Chrome, Firefox, Safari, Cloudflare', { warnWhenMissing: true })}
              ${matrixRow('SecP384r1MLKEM1024', scan.probes.secp384r1mlkem1024, 'CNSA 2.0 Level 5 hybrid (optional for most sites)')}
              ${matrixRow('SecP256r1MLKEM768', scan.probes.secp256r1mlkem768, 'NIST P-256 hybrid (optional)')}
              ${matrixRow('MLKEM1024', scan.probes.mlkem1024, 'CNSA 2.0 pure ML-KEM (optional)')}
              ${matrixRow('TLS 1.3', scan.probes.tls13, 'Required for any ML-KEM hybrid', { warnWhenMissing: true })}
              ${matrixRow('TLS 1.2', scan.probes.tls12, 'Classical fallback only')}
              ${matrixRow('TLS 1.1', scan.probes.tls11, 'Deprecated, RFC 8996', { badWhenSupported: true })}
              ${matrixRow('TLS 1.0', scan.probes.tls10, 'Deprecated, RFC 8996', { badWhenSupported: true })}
            </tbody>
          </table>
        </div>
      </div>

      <div class="spec-section-label tool-section-label">Certificate chain as sent on the wire (${scan.certs.length})</div>
      <div class="note-box">Parsed live inside the VM with <code>openssl x509</code>. Key type and curve are read from each certificate, then matched against the ctlogs.dev list of 64 P-256 CAs by SHA-256 or name.</div>
      ${scan.certs.map(certCardHtml).join('') || '<div class="note-box">The server sent no certificates.</div>'}

      <div class="spec-section-label tool-section-label">HTTP &amp; DNS</div>
      <div class="spec-rows">
        <div class="spec-row"><span class="spec-key">http status</span><span class="spec-val mono-val">${escapeHtml(p.httpStatus || 'n/a')} (HEAD /)</span></div>
        ${p.peerSigType ? `<div class="spec-row"><span class="spec-key">peer signature</span><span class="spec-val mono-val">${escapeHtml(p.peerSigType)}</span></div>` : ''}
        ${hdrRows}
        <div class="spec-row"><span class="spec-key">A / AAAA</span><span class="spec-val mono-val">${escapeHtml([...dns.a, ...dns.aaaa].slice(0, 8).join(', ') || (dns.failed ? 'lookup failed' : 'none'))}</span></div>
        <div class="spec-row"><span class="spec-key">CAA</span><span class="spec-val mono-val">${escapeHtml(caa.error || (caa.records.length ? `${caa.name}: ${caa.records.join(' ')}` : 'none: any CA may issue'))}</span></div>
      </div>

      <div class="spec-section-label tool-section-label">Fix it</div>
      ${remediationHtml(scan, s)}

      <details class="raw-transcript">
        <summary>Raw unkernel output (${(scan.raw.length / 1024).toFixed(1)} KB)</summary>
        <div class="scanner-actions"><button type="button" class="btn btn-xs" data-tool-action="copy-raw">Copy transcript</button></div>
        <pre class="code-body"><code>${escapeHtml(scan.raw.trim())}</code></pre>
      </details>
      <p class="scan-footnote mono">Scanned ${escapeHtml(scan.scannedAt)} in ${(scan.durationMs / 1000).toFixed(1)} s · ${escapeHtml(vmMetaText(scan.engine))} · Wisp ${escapeHtml(scan.engine.wisp || '')}</p>
    `;
  }

  function renderScannerStage() {
    const scan = state.scan;
    const isScanning = scan && scan.status === 'loading';
    let body = '';
    if (!scan) {
      body = `
        <div class="scan-checks-grid">
          <div class="scan-check-card">
            <div class="scan-check-title">Post-quantum KEX</div>
            <p class="scan-check-desc">Live <code>X25519MLKEM768</code>, <code>SecP384r1MLKEM1024</code> &amp; <code>SecP256r1MLKEM768</code> TLS 1.3 probes.</p>
          </div>
          <div class="scan-check-card">
            <div class="scan-check-title">Chrome P-256 CA cutoff</div>
            <p class="scan-check-desc">Inspects every certificate sent on the wire against all 64 P-256 CAs distrusted <code>${chromeCutoff()}</code>.</p>
          </div>
          <div class="scan-check-card">
            <div class="scan-check-title">Protocols &amp; headers</div>
            <p class="scan-check-desc">TLS 1.3 / 1.2 / 1.1 matrix, leaf key strength, SC081v3 agility, HSTS &amp; DNS CAA records.</p>
          </div>
        </div>`;
    } else if (isScanning) {
      body = scanProgressCardHtml(scan.host);
    } else if (scan.status === 'error') {
      body = `<div class="note-box note-box-bad">${escapeHtml(scan.message)} ${
        scan.host ? '<button type="button" class="btn btn-xs" data-tool-action="rescan-host">Retry</button>' : ''
      }</div>`;
    } else {
      body = renderScanReport(scan);
    }
    return `
      <div class="target-head scan-head">
        <div>
          <h1 class="target-title">TLS &amp; PQC Scanner</h1>
          <p class="target-desc">Check any domain for hybrid post-quantum key exchange (<code>X25519MLKEM768</code>), TLS versions, and Chrome's March 15, 2027 P-256 CA distrust.</p>
        </div>
      </div>
      <div class="scan-hero-form">
        <div class="scan-input-row">
          <input
            id="toolDomainInput"
            type="text"
            class="field mono scan-domain-input"
            placeholder="Enter a domain, e.g. example.com"
            aria-label="Domain to scan"
            spellcheck="false"
            autocomplete="off"
            autocapitalize="off"
            value="${escapeHtml(state.toolDomain)}"
          />
          <button id="toolScanBtn" type="button" class="btn btn-primary" data-tool-action="scan-submit" ${isScanning ? 'disabled' : ''}>${isScanning ? 'Scanning…' : 'Scan domain'}</button>
        </div>
        <div class="scan-samples-row">
          <span class="scan-samples-label">Try:</span>
          ${SAMPLE_DOMAINS.map(
            (d) => `<button type="button" class="sample-chip mono" data-tool-sample="${escapeHtml(d)}">${escapeHtml(d)}</button>`
          ).join('')}
        </div>
      </div>
      ${vmStripHtml()}
      ${proxyDrawerHtml()}
      ${infoDrawerHtml()}
      ${body}
      ${toolFooterNoteHtml()}
    `;
  }

  // ---------- Shell presets ----------
  function shellPresets() {
    const host = normalizeHost(state.toolDomain) || 'example.com';
    return [
      { label: 'uname & Alpine', cmd: 'uname -a; cat /etc/os-release | head -n 3; ls -la /opt/pqc' },
      { label: 'openssl version', cmd: 'openssl version -a' },
      { label: 'ML-KEM algorithms', cmd: 'openssl list -kem-algorithms' },
      { label: 'TLS groups', cmd: 'openssl list -tls-groups 2>/dev/null || openssl ecparam -list_curves | head -n 20' },
      { label: `Handshake ${host}`, cmd: `printf 'Q\\n' | timeout 12 openssl s_client -connect ${host}:443 -servername ${host} -tls1_3 -groups X25519MLKEM768 -brief 2>&1` }
    ];
  }

  // ---------- 64 CA directory ----------
  function caDirectoryRowsHtml() {
    const q = state.caDirSearch.trim().toLowerCase();
    const cas = ((data.p256Cas && data.p256Cas.cas) || []).filter(
      (c) => !q || `${c.name} ${c.org} ${c.hash}`.toLowerCase().includes(q)
    );
    if (!cas.length) return `<tr><td colspan="5">No CAs match.</td></tr>`;
    return cas
      .map((c) => {
        const link = safeHttpsUrl(c.ctlogsUrl);
        return `
          <tr>
            <td class="mono">${c.rank}</td>
            <td>${link ? `<a class="text-link" href="${escapeHtml(link)}" target="_blank" rel="noopener noreferrer">${escapeHtml(c.name)} ↗</a>` : escapeHtml(c.name)}</td>
            <td>${escapeHtml(c.org)}</td>
            <td class="mono">${Number(c.nov2026Certs).toLocaleString('en-US')}</td>
            <td class="mono"><button type="button" class="btn btn-xs" data-tool-action="copy-hash" data-hash="${escapeHtml(c.hash)}">${escapeHtml(c.hash.slice(0, 10))}…</button></td>
          </tr>`;
      })
      .join('');
  }

  function renderCaDirectoryStage() {
    const d = data.p256Cas || { cas: [] };
    return `
      <div class="target-head">
        <div>
          <h1 class="target-title">64 Distrusted P-256 CAs</h1>
          <div class="target-meta-line">Chrome stops trusting CA keys using ECDSA P-256 on ${chromeCutoff()} · source: ctlogs.dev Nov 2026 audit</div>
          <p class="target-desc">These ${d.cas.length} issuing CAs signed ${Number(d.affectedCerts || 0).toLocaleString('en-US')} (${d.affectedSharePct || 0}%) of ${Number(d.totalNov2026Certs || 0).toLocaleString('en-US')} certificates logged in November 2026. A 90-day certificate issued by one of them after ${rolloverCliff()} is still valid on ${chromeCutoff()} and will be distrusted. The SHA-256 is the CA certificate's fingerprint, so the scanner matches it against the chain a server actually sends.</p>
        </div>
      </div>
      <input id="caDirSearchInput" type="search" class="field" placeholder="Filter by CA name, organization, or SHA-256" aria-label="Filter P-256 CAs" value="${escapeHtml(state.caDirSearch)}" />
      <div class="ref-table-wrap">
        <div class="ref-table-scroll">
          <table class="ref-table">
            <thead><tr><th>#</th><th>Issuing CA</th><th>Organization</th><th>Nov 2026 certs</th><th>SHA-256</th></tr></thead>
            <tbody id="caDirBody">${caDirectoryRowsHtml()}</tbody>
          </table>
        </div>
      </div>
      ${renderReferencesBlock([{ label: 'ctlogs.dev: Chrome P-256 CA distrust and the 64 affected CAs', url: d.sourceUrl }])}
    `;
  }

  function renderToolsStage() {
    if (!el.toolsStage) return;
    const id = state.activeToolId;
    el.toolsStage.innerHTML = id === 'p256-ca-directory' ? renderCaDirectoryStage() : renderScannerStage();
    if (id !== 'p256-ca-directory') {
      loadMu().catch(() => {});
      loadRelayInfo();
    }
  }

  function renderToolsWorkbench(rebuildRail = true) {
    if (rebuildRail) {
      el.toolsRailList.innerHTML = `
        <div class="rail-group">
          <div class="rail-group-title">Tools</div>
          ${TOOL_LIST.map(
            (t) => `
            <button type="button" class="rail-item ${t.id === state.activeToolId ? 'active' : ''}" data-tool-id="${escapeHtml(t.id)}">
              <span class="rail-item-main"><span class="rail-dot ${escapeHtml(t.tone)}" aria-hidden="true"></span><span class="rail-item-label">${escapeHtml(t.label)}</span></span>
              <span class="rail-status ${escapeHtml(t.tone)}">${escapeHtml(t.tag)}</span>
            </button>`
          ).join('')}
        </div>`;
      el.mobileToolSelect.innerHTML = TOOL_LIST.map(
        (t) => `<option value="${escapeHtml(t.id)}" ${t.id === state.activeToolId ? 'selected' : ''}>${escapeHtml(t.label)}</option>`
      ).join('');
    } else {
      syncRailActive(el.toolsRailList, el.mobileToolSelect, 'tool-id', state.activeToolId);
    }
    renderToolsStage();
  }

  function setTool(id, updateHash = true) {
    state.activeToolId = getTool(id).id;
    renderToolsWorkbench(false);
    if (updateHash) history.replaceState(null, '', `#tools/${state.activeToolId}`);
  }

  async function runScanFor(raw) {
    const host = normalizeHost(raw);
    if (!host) {
      showToast('Enter a valid hostname, for example example.com');
      state.scan = { status: 'error', host: '', message: 'That does not look like a public hostname. Enter a name like example.com (IP addresses are not supported).' };
      if (state.view !== 'tools') setView('tools');
      setTool('tls-scanner');
      return;
    }
    state.toolDomain = host;
    const seq = ++scanSeq;
    state.scan = { status: 'loading', host };
    startScanTimer();
    if (state.view !== 'tools') setView('tools');
    setTool('tls-scanner');
    try {
      const mod = await loadMu();
      const [result, dns] = await Promise.all([mod.scanHost(host, 443), lookupDns(host)]);
      if (seq !== scanSeq) return;
      stopScanTimer();
      enrichScan(result);
      state.scan = { status: 'done', ...result, dns, scannedAt: new Date().toISOString() };
    } catch (err) {
      if (seq !== scanSeq) return;
      stopScanTimer();
      state.scan = {
        status: 'error',
        host,
        message: `Scan failed: ${(err && err.message) || 'unknown error'}`
      };
    }
    if (state.activeToolId === 'tls-scanner') renderToolsStage();
  }

  async function runShellCommand(cmd) {
    const command = String(cmd || '').trim();
    if (!command) {
      showToast('Enter a command first');
      return;
    }
    if (state.shellCmdLog[state.shellCmdLog.length - 1] !== command) {
      state.shellCmdLog.push(command);
      if (state.shellCmdLog.length > 40) state.shellCmdLog.shift();
    }
    state.shellCmdIdx = -1;
    state.shellCmd = '';
    if (el.shellModalInput) el.shellModalInput.value = '';
    const entry = { status: 'running', cmd: command, text: '', code: null };
    state.shellHistory.push(entry);
    if (state.shellHistory.length > 30) state.shellHistory.shift();
    renderShellModal();
    try {
      const mod = await loadMu();
      const res = await mod.runShell(command);
      entry.text = `${res.stdout}${res.stderr ? (res.stdout && !res.stdout.endsWith('\n') ? '\n' : '') + res.stderr : ''}`.slice(0, 60000);
      entry.code = res.exitCode;
      entry.status = 'done';
    } catch (err) {
      entry.text = `VM error: ${(err && err.message) || err}`;
      entry.code = null;
      entry.status = 'done';
    }
    renderShellModal();
    if (el.shellModalInput && !el.shellModal.hidden) el.shellModalInput.focus();
  }

  function bindTools() {
    el.toolsRailList.addEventListener('click', (e) => {
      const tool = e.target.closest('[data-tool-id]');
      if (tool) setTool(tool.dataset.toolId);
    });

    el.mobileToolSelect.addEventListener('change', (e) => setTool(e.target.value));

    el.toolsStage.addEventListener('input', (e) => {
      if (e.target.id === 'caDirSearchInput') {
        state.caDirSearch = e.target.value;
        const body = document.getElementById('caDirBody');
        if (body) body.innerHTML = caDirectoryRowsHtml();
      } else if (e.target.id === 'toolDomainInput') {
        state.toolDomain = e.target.value;
      } else if (e.target.id === 'shellCmdInput') {
        state.shellCmd = e.target.value;
      } else if (e.target.id === 'wispUrlInput') {
        e.target.dataset.dirty = '1';
      }
    });

    el.toolsStage.addEventListener('keydown', (e) => {
      if (e.target.id === 'toolDomainInput' && e.key === 'Enter') {
        e.preventDefault();
        runScanFor(e.target.value);
      } else if (e.target.id === 'shellCmdInput' && e.key === 'Enter') {
        e.preventDefault();
        runShellCommand(e.target.value);
      }
    });

    el.toolsStage.addEventListener('click', (e) => {
      const sample = e.target.closest('[data-tool-sample]');
      if (sample) {
        runScanFor(sample.dataset.toolSample);
        return;
      }
      const preset = e.target.closest('[data-shell-preset]');
      if (preset) {
        runShellCommand(preset.dataset.shellPreset);
        return;
      }
      const btn = e.target.closest('[data-tool-action]');
      if (!btn) return;
      const action = btn.dataset.toolAction;
      const scan = state.scan && state.scan.status === 'done' ? state.scan : null;
      if (action === 'scan-submit') {
        const input = document.getElementById('toolDomainInput');
        runScanFor(input ? input.value : state.toolDomain);
      } else if (action === 'toggle-shell') {
        state.toolShellOpen = !state.toolShellOpen;
        renderToolsStage();
      } else if (action === 'toggle-proxy') {
        state.toolProxyOpen = !state.toolProxyOpen;
        renderToolsStage();
      } else if (action === 'toggle-info') {
        state.toolInfoOpen = !state.toolInfoOpen;
        renderToolsStage();
      } else if (action === 'copy-md' && scan) {
        copyText(scanToMarkdown(scan, computeGrade(scan)), btn, 'Copied Markdown report');
      } else if (action === 'download-json' && scan) {
        downloadFile(`pqc-tls-${scan.host}.json`, scanToJson(scan, computeGrade(scan)), 'application/json;charset=utf-8');
      } else if (action === 'copy-raw' && scan) {
        copyText(scan.raw, btn, 'Copied transcript');
      } else if (action === 'rescan' && scan) {
        runScanFor(scan.host);
      } else if (action === 'rescan-host' && state.scan && state.scan.host) {
        runScanFor(state.scan.host);
      } else if (action === 'open-shell') {
        const host = scan ? scan.host : normalizeHost(state.toolDomain);
        const prefill = host
          ? `printf 'Q\\n' | timeout 12 openssl s_client -connect ${host}:443 -servername ${host} -tls1_3 -groups X25519MLKEM768 -brief 2>&1`
          : '';
        openShellModal(prefill);
      } else if (action === 'open-directory') {
        setTool('p256-ca-directory');
      } else if (action === 'shell-run') {
        const input = document.getElementById('shellCmdInput');
        runShellCommand(input ? input.value : state.shellCmd);
      } else if (action === 'wisp-save' || action === 'wisp-reset' || action === 'vm-reboot') {
        loadMu()
          .then(async (mod) => {
            if (action === 'wisp-reset') mod.setWispUrl(mod.DEFAULT_WISP);
            if (action === 'wisp-save') {
              const input = document.getElementById('wispUrlInput');
              const saved = mod.setWispUrl(input ? input.value : '');
              if (!saved) {
                showToast('Use a wss:// URL (or ws://localhost)');
                return;
              }
            }
            const input = document.getElementById('wispUrlInput');
            if (input) {
              delete input.dataset.dirty;
              input.value = mod.getWispUrl();
            }
            await mod.stop();
            showToast('VM stopped. It reboots on the next scan or command.');
          })
          .catch(() => showToast('Could not load unkernel'));
      } else if (action === 'copy-hash') {
        copyText(btn.dataset.hash || '', btn, 'Copied CA SHA-256');
      } else if (action === 'jump-config') {
        const id = btn.dataset.configId;
        if (data.configs.some((c) => c.id === id)) {
          const scannedHost = (state.scan && state.scan.host) || normalizeHost(state.toolDomain);
          if (scannedHost) {
            state.domain = scannedHost;
            if (el.domainInput) el.domainInput.value = scannedHost;
          }
          state.targetSearch = '';
          if (el.targetSearch) el.targetSearch.value = '';
          state.activeTargetId = id;
          setView('configs');
          renderRail();
          renderConfigStage();
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }
      }
    });

    if (el.shellModal) {
      el.shellModal.addEventListener('click', (e) => {
        if (e.target.closest('[data-close-shell]')) {
          closeShellModal();
          return;
        }
        const preset = e.target.closest('[data-shell-preset]');
        if (preset) {
          runShellCommand(preset.dataset.shellPreset);
        }
      });
      el.shellModalRun.addEventListener('click', () => runShellCommand(el.shellModalInput.value));
      el.shellModalClear.addEventListener('click', () => {
        state.shellHistory = [];
        renderShellModal();
        el.shellModalInput.focus();
      });
      el.shellModalReboot.addEventListener('click', () => {
        loadMu()
          .then(async (mod) => {
            await mod.stop();
            showToast('VM stopped. It reboots on the next command.');
            renderShellModal();
          })
          .catch(() => showToast('Could not load unkernel'));
      });
      el.shellModalInput.addEventListener('keydown', (e) => {
        if (e.key === 'Enter') {
          e.preventDefault();
          runShellCommand(el.shellModalInput.value);
        } else if (e.key === 'ArrowUp' && state.shellCmdLog.length) {
          e.preventDefault();
          state.shellCmdIdx = state.shellCmdIdx < 0 ? state.shellCmdLog.length - 1 : Math.max(0, state.shellCmdIdx - 1);
          el.shellModalInput.value = state.shellCmdLog[state.shellCmdIdx] || '';
        } else if (e.key === 'ArrowDown' && state.shellCmdLog.length) {
          e.preventDefault();
          if (state.shellCmdIdx < 0) return;
          state.shellCmdIdx++;
          if (state.shellCmdIdx >= state.shellCmdLog.length) {
            state.shellCmdIdx = -1;
            el.shellModalInput.value = '';
          } else {
            el.shellModalInput.value = state.shellCmdLog[state.shellCmdIdx] || '';
          }
        }
      });
    }
  }

  // ---------- Theme & Hash Routing ----------
  function syncThemeLabel(theme) {
    el.themeLabel.textContent = theme === 'dark' ? 'Light' : 'Dark';
    const metaTheme = document.querySelector('meta[name="theme-color"]');
    if (metaTheme) metaTheme.setAttribute('content', theme === 'dark' ? '#0c0c0b' : '#fafafa');
  }

  function initTheme() {
    let saved = null;
    try {
      saved = localStorage.getItem(STORAGE.theme);
    } catch {}
    const theme = saved === 'dark' || saved === 'light' ? saved : 'light';
    document.documentElement.setAttribute('data-theme', theme);
    syncThemeLabel(theme);
  }

  function hydrateFromHash() {
    const hash = window.location.hash.replace(/^#/, '');
    if (!hash) return;
    if (hash.startsWith('configs/')) {
      const id = hash.slice('configs/'.length);
      if (data.configs.some((c) => c.id === id)) state.activeTargetId = id;
      setView('configs', false);
    } else if (hash.startsWith('trackers')) {
      setView('vendors', false);
    } else if (hash.startsWith('vendors/')) {
      const id = hash.slice('vendors/'.length);
      if (data.vendors.items.some((v) => v.id === id)) state.activeVendorId = id;
      setView('vendors', false);
    } else if (hash.startsWith('standards/')) {
      const id = hash.slice('standards/'.length);
      if ((data.standards.standards || []).some((s) => s.id === id)) state.activeStandardId = id;
      setView('standards', false);
    } else if (hash.startsWith('algorithms/')) {
      const slug = hash.slice('algorithms/'.length);
      if (data.algorithms.some((a) => a.slug === slug)) state.activeAlgoSlug = slug;
      setView('algorithms', false);
    } else if (hash.startsWith('tools/')) {
      const id = hash.slice('tools/'.length);
      if (TOOL_LIST.some((t) => t.id === resolveToolId(id))) state.activeToolId = resolveToolId(id);
      setView('tools', false);
      if (id === 'unkernel-shell') openShellModal();
    } else if (el.views[hash]) {
      setView(hash, false);
    }
  }

  // ---------- Events ----------
  function bindEvents() {
    el.tabBtns.forEach((btn) => {
      btn.addEventListener('click', () => setView(btn.dataset.view));
    });

    document.querySelector('[data-view-link="overview"]').addEventListener('click', (e) => {
      e.preventDefault();
      setView('overview');
    });

    // Overview rail & mobile cutoffs delegated jumps + scoped advisory filters
    const onOverviewJump = (e) => {
      const btn = e.target.closest('[data-jump-target]');
      if (btn) handleOverviewJump(btn.dataset.jumpTarget);
    };
    el.timelineRail.addEventListener('click', onOverviewJump);
    el.timelineStage.addEventListener('click', onOverviewJump);
    el.overviewRail.addEventListener('click', onOverviewJump);
    el.overviewSummary.addEventListener('click', onOverviewJump);

    el.advisoryCategoryFilter.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-advisory-cat]');
      if (!btn) return;
      state.advisoryCategory = btn.dataset.advisoryCat;
      renderAdvisoryFilterBar();
      renderAdvisoryTable();
    });

    if (el.advisoryTableBody) {
      el.advisoryTableBody.addEventListener('click', (e) => {
        if (e.target.closest('a, button')) return;
        const tr = e.target.closest('tr.ref-row-clickable');
        if (tr) tr.classList.toggle('is-expanded');
      });
    }

    const debounce = (fn, ms = 85) => {
      let timer;
      return (...args) => {
        clearTimeout(timer);
        timer = setTimeout(() => fn(...args), ms);
      };
    };

    const debouncedAdvisorySearch = debounce((val) => {
      state.advisorySearch = val;
      if (el.advisorySearch.value !== val) el.advisorySearch.value = val;
      if (el.mobileAdvisorySearch && el.mobileAdvisorySearch.value !== val) {
        el.mobileAdvisorySearch.value = val;
      }
      renderAdvisoryTable();
    });
    el.advisorySearch.addEventListener('input', (e) => debouncedAdvisorySearch(e.target.value));
    if (el.mobileAdvisorySearch) {
      el.mobileAdvisorySearch.addEventListener('input', (e) => debouncedAdvisorySearch(e.target.value));
    }

    // Configs rail & controls (scoped updates — no full rail rebuild on selection)
    el.railList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-target-id]');
      if (!btn) return;
      state.activeTargetId = btn.dataset.targetId;
      syncRailActive(el.railList, el.mobileTargetSelect, 'target-id', state.activeTargetId);
      renderConfigStage();
      history.replaceState(null, '', `#configs/${state.activeTargetId}`);
    });

    el.mobileTargetSelect.addEventListener('change', (e) => {
      state.activeTargetId = e.target.value;
      syncRailActive(el.railList, el.mobileTargetSelect, 'target-id', state.activeTargetId);
      renderConfigStage();
    });

    el.targetSearch.addEventListener('input', debounce((e) => {
      state.targetSearch = e.target.value;
      renderRail();
    }));

    el.profileSelector.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-profile]');
      if (!btn) return;
      state.profile = btn.dataset.profile;
      renderProfileSelector();
      renderConfigStage();
      showToast(`Profile: ${getProfile(state.profile).name}`);
    });

    el.domainInput.addEventListener('input', (e) => {
      state.domain = e.target.value;
      renderConfigStage();
    });

    el.hstsToggle.addEventListener('change', (e) => {
      state.hsts = e.target.checked;
      renderConfigStage();
    });

    // Vendors rail & controls (scoped updates)
    el.vendorRailList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-vendor-id]');
      if (!btn) return;
      state.activeVendorId = btn.dataset.vendorId;
      renderVendorsWorkbench(false);
      history.replaceState(null, '', `#vendors/${state.activeVendorId}`);
    });

    el.mobileVendorSelect.addEventListener('change', (e) => {
      state.activeVendorId = e.target.value;
      renderVendorsWorkbench(false);
    });

    el.vendorSearch.addEventListener('input', debounce((e) => {
      state.vendorSearch = e.target.value;
      renderVendorsWorkbench(true);
    }));

    el.vendorProductFilter.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-vendor-status]');
      if (!btn) return;
      state.vendorStatus = btn.dataset.vendorStatus;
      el.vendorProductFilter.querySelectorAll('.seg-btn').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-checked', String(active));
      });
      renderVendorsWorkbench(false);
    });

    // Standards rail & controls (scoped updates)
    el.standardRailList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-standard-id]');
      if (!btn) return;
      state.activeStandardId = btn.dataset.standardId;
      renderStandardsWorkbench(false);
      history.replaceState(null, '', `#standards/${state.activeStandardId}`);
    });

    el.mobileStandardSelect.addEventListener('change', (e) => {
      state.activeStandardId = e.target.value;
      renderStandardsWorkbench(false);
      history.replaceState(null, '', `#standards/${state.activeStandardId}`);
    });

    el.standardSearch.addEventListener('input', debounce((e) => {
      state.standardSearch = e.target.value;
      renderStandardsWorkbench(true);
    }));

    el.standardFilters.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-standard-filter]');
      if (!btn) return;
      state.standardFilter = btn.dataset.standardFilter;
      el.standardFilters.querySelectorAll('.seg-btn').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-checked', String(active));
      });
      renderStandardsWorkbench(true);
    });

    // Algorithms rail & controls (scoped updates)
    el.algoRailList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-algo-slug]');
      if (!btn) return;
      state.activeAlgoSlug = btn.dataset.algoSlug;
      renderAlgosWorkbench(false);
      history.replaceState(null, '', `#algorithms/${state.activeAlgoSlug}`);
    });

    el.mobileAlgoSelect.addEventListener('change', (e) => {
      state.activeAlgoSlug = e.target.value;
      renderAlgosWorkbench(false);
    });

    el.algoSearch.addEventListener('input', debounce((e) => {
      state.algoSearch = e.target.value;
      renderAlgosWorkbench(true);
    }));

    el.algoFilters.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-algo-filter]');
      if (!btn) return;
      state.algoFilter = btn.dataset.algoFilter;
      el.algoFilters.querySelectorAll('.seg-btn').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-checked', String(active));
      });
      renderAlgosWorkbench(true);
    });

    // Theme
    el.themeToggle.addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      syncThemeLabel(next);
      try {
        localStorage.setItem(STORAGE.theme, next);
      } catch {}
    });

    bindTools();

    // Global Site Search (Cmd/Ctrl+K or '/' or topbar trigger)
    bindGlobalSearch();
  }

  // =========================================================================
  // GLOBAL SITE-WIDE SEARCH (Configs, Standards, Vendors/Products, Algos, Advisories)
  // =========================================================================
  const QUICK_SEARCH_TERMS = ['kerberos', 'pkinit', 'wi-fi', 'p-256', 'ml-dsa', 'fido2', 'aws', 'let\'s encrypt', 'scanner'];
  let searchMatches = [];
  let searchSelectedIdx = 0;

  function scoreMatch(query, primary, secondary, body) {
    const p = String(primary || '').toLowerCase();
    const s = String(secondary || '').toLowerCase();
    const b = String(body || '').toLowerCase();
    const tokens = query.split(/\s+/).filter(Boolean);
    if (!tokens.length) return 0;
    const combined = `${p} ${s} ${b}`;
    if (!tokens.every((t) => combined.includes(t))) return 0;
    let score = 10;
    if (p === query) score += 120;
    else if (p.startsWith(query)) score += 75;
    else if (p.includes(query)) score += 50;
    else if (tokens.every((t) => p.includes(t))) score += 40;
    if (s.includes(query)) score += 25;
    return score;
  }

  function runGlobalSearch(rawQuery) {
    const q = String(rawQuery || '').trim().toLowerCase();
    if (!q) return [];

    const groups = [
      { key: 'configs', label: 'Configs', items: [] },
      { key: 'standards', label: 'Standards', items: [] },
      { key: 'vendors', label: 'Vendors & Products', items: [] },
      { key: 'algorithms', label: 'Algorithms', items: [] },
      { key: 'advisories', label: 'Advisories & News', items: [] },
      { key: 'tools', label: 'Tools', items: [] }
    ];

    // 1. Configs
    for (const c of data.configs) {
      const score = scoreMatch(
        q,
        c.name,
        `${c.id} ${c.filename} ${(c.tags || []).join(' ')}`,
        `${c.minVersion} ${c.support} ${c.summary} ${c.note}`
      );
      if (score) {
        const catObj = (data.meta && data.meta.categories || []).find((cat) => cat.id === c.category);
        groups[0].items.push({
          kind: 'config',
          id: c.id,
          title: c.name,
          sub: `${c.filename} · ${c.minVersion}`,
          badge: catObj ? catObj.label : 'Config',
          badgeClass: c.supportTone === 'amber' ? 'tag-warn' : 'tag-ok',
          score
        });
      }
    }

    // 2. Standards
    for (const s of data.standards.standards || []) {
      const score = scoreMatch(
        q,
        s.name,
        `${s.shortName} ${s.specRef} ${s.body} ${s.domain}`,
        `${s.blocker} ${s.impactedEcosystem} ${s.summary} ${s.mitigationNow} ${s.replaces}`
      );
      if (score) {
        groups[1].items.push({
          kind: 'standard',
          id: s.id,
          title: s.name,
          sub: `${s.body} · ${s.targetWindow}`,
          badge: s.statusLabel,
          badgeClass: standardTagClass(s.status),
          score
        });
      }
    }

    // 3. Vendors & Products
    for (const v of data.vendors.items) {
      const vScore = scoreMatch(q, v.name, `${v.id} ${v.cryptoStack}`, `${v.posture} ${v.summary}`);
      if (vScore) {
        const prods = v.products || [];
        const ready = prods.filter((p) => p.status === 'ready').length;
        const tone = vendorRailTone(prods);
        groups[2].items.push({
          kind: 'vendor',
          vendorId: v.id,
          title: v.name,
          sub: `${v.cryptoStack} · ${ready}/${prods.length} PQ ready`,
          badge: `${ready}/${prods.length} Ready`,
          badgeClass: `tag-${tone}`,
          score: vScore + 5
        });
      }
      for (const p of v.products || []) {
        const pScore = scoreMatch(
          q,
          p.name,
          `${v.name} ${p.type} ${p.surface}`,
          `${p.statusLabel} ${toBulletList(p.details).join(' ')}`
        );
        if (pScore) {
          groups[2].items.push({
            kind: 'product',
            vendorId: v.id,
            productSlug: slugify(p.name),
            title: p.name,
            sub: `${v.name} · ${p.type} · ${p.surface}`,
            badge: p.statusLabel,
            badgeClass: vendorProductTagClass(p.status),
            score: pScore
          });
        }
      }
    }

    // 4. Algorithms
    for (const a of data.algorithms) {
      const score = scoreMatch(
        q,
        a.name,
        `${a.former} ${a.standard} ${a.family}`,
        `${a.category} ${a.replaces} ${a.notes}`
      );
      if (score) {
        groups[3].items.push({
          kind: 'algorithm',
          slug: a.slug,
          title: a.name,
          sub: `${a.standard} · ${a.family} · ${a.pubKey}`,
          badge: a.statusLabel,
          badgeClass: statusTagClass(a.status),
          score
        });
      }
    }

    // 5. Advisories
    for (const adv of (data.advisories && data.advisories.advisories) || []) {
      const score = scoreMatch(
        q,
        adv.title,
        `${adv.issuer} ${adv.date} ${adv.milestone}`,
        `${adv.summary} ${adv.statusLabel}`
      );
      if (score) {
        groups[4].items.push({
          kind: 'advisory',
          id: adv.id,
          title: adv.title,
          sub: `${adv.issuer} · ${adv.date} · ${adv.milestone}`,
          badge: adv.statusLabel,
          badgeClass: advisoryTagClass(adv.status),
          score
        });
      }
    }

    // 6. Tools
    for (const t of TOOL_LIST) {
      const score = scoreMatch(q, t.label, t.keywords, '');
      if (score) {
        groups[5].items.push({
          kind: 'tool',
          id: t.id,
          title: t.label,
          sub: 'Tools · scan a website for P-256 CA chains and post-quantum key exchange',
          badge: t.tag,
          badgeClass: `tag-${t.tone}`,
          score
        });
      }
    }

    return groups
      .map((g) => ({
        ...g,
        items: g.items.sort((a, b) => b.score - a.score).slice(0, 6)
      }))
      .filter((g) => g.items.length > 0);
  }

  function flashElement(node) {
    if (!node) return;
    node.scrollIntoView({ behavior: 'smooth', block: 'center' });
    node.classList.remove('jump-highlight');
    void node.offsetWidth;
    node.classList.add('jump-highlight');
  }

  function resetSegGroup(container, attr, val) {
    container.querySelectorAll('.seg-btn').forEach((b) => {
      const active = b.dataset[attr] === val;
      b.classList.toggle('active', active);
      b.setAttribute('aria-checked', String(active));
    });
  }

  function jumpToSearchResult(item) {
    closeGlobalSearch();
    if (!item) return;

    if (item.kind === 'config') {
      state.targetSearch = '';
      el.targetSearch.value = '';
      state.activeTargetId = item.id;
      setView('configs');
      renderRail();
      renderConfigStage();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (item.kind === 'standard') {
      state.standardSearch = '';
      el.standardSearch.value = '';
      state.standardFilter = 'all';
      resetSegGroup(el.standardFilters, 'standardFilter', 'all');
      state.activeStandardId = item.id;
      setView('standards');
      renderStandardsWorkbench();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (item.kind === 'vendor' || item.kind === 'product') {
      state.vendorSearch = '';
      el.vendorSearch.value = '';
      state.vendorStatus = 'all';
      resetSegGroup(el.vendorProductFilter, 'vendorStatus', 'all');
      state.activeVendorId = item.vendorId;
      setView('vendors');
      renderVendorsWorkbench();
      if (item.kind === 'product' && item.productSlug) {
        const card = el.vendorStage.querySelector(`[data-product-slug="${CSS.escape(item.productSlug)}"]`);
        if (card) flashElement(card);
      } else {
        window.scrollTo({ top: 0, behavior: 'smooth' });
      }
    } else if (item.kind === 'algorithm') {
      state.algoSearch = '';
      el.algoSearch.value = '';
      state.algoFilter = 'all';
      resetSegGroup(el.algoFilters, 'algoFilter', 'all');
      state.activeAlgoSlug = item.slug;
      setView('algorithms');
      renderAlgosWorkbench();
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (item.kind === 'tool') {
      state.activeToolId = item.id;
      setView('tools');
      renderToolsWorkbench(true);
      window.scrollTo({ top: 0, behavior: 'smooth' });
    } else if (item.kind === 'advisory') {
      state.advisoryCategory = 'all';
      state.advisorySearch = '';
      el.advisorySearch.value = '';
      if (el.mobileAdvisorySearch) el.mobileAdvisorySearch.value = '';
      setView('advisories');
      renderAdvisoryFilterBar();
      renderAdvisoryTable();
      const row = el.advisoryTableBody.querySelector(`[data-advisory-id="${CSS.escape(item.id)}"]`);
      if (row) flashElement(row);
    }
  }

  function renderGlobalSearchResults() {
    const q = el.globalSearchInput.value.trim();
    if (!q) {
      searchMatches = [];
      searchSelectedIdx = 0;
      const totalProducts = data.vendors.items.reduce((s, v) => s + (v.products || []).length, 0);
      el.globalSearchMeta.textContent = `${data.configs.length} configs · ${data.vendors.items.length} vendors · ${(data.standards.standards || []).length} standards`;
      el.globalSearchResults.innerHTML = `
        <div class="search-empty">
          <div>Search across <strong>${data.configs.length}</strong> configs, <strong>${data.vendors.items.length}</strong> vendors (${totalProducts} products), <strong>${(data.standards.standards || []).length}</strong> standards, <strong>${data.algorithms.length}</strong> algorithms, and <strong>${((data.advisories && data.advisories.advisories) || []).length}</strong> advisories.</div>
          <div class="search-suggestions">
            ${QUICK_SEARCH_TERMS.map(
              (term) => `<button type="button" class="search-suggest-chip" data-suggest="${escapeHtml(term)}">${escapeHtml(term)}</button>`
            ).join('')}
          </div>
        </div>
      `;
      return;
    }

    const groups = runGlobalSearch(q);
    searchMatches = groups.flatMap((g) => g.items);
    if (searchSelectedIdx >= searchMatches.length) searchSelectedIdx = 0;

    if (!searchMatches.length) {
      el.globalSearchMeta.textContent = '0 matches';
      el.globalSearchResults.innerHTML = `<div class="search-empty">No matches for "<strong>${escapeHtml(q)}</strong>". Try a vendor, RFC/FIPS number, protocol (e.g. <code>pkinit</code>, <code>wi-fi</code>, <code>ml-kem</code>), or config name.</div>`;
      return;
    }

    el.globalSearchMeta.textContent = `${searchMatches.length} result${searchMatches.length === 1 ? '' : 's'}`;

    let idxCounter = 0;
    el.globalSearchResults.innerHTML = groups
      .map(
        (g) => `
        <div class="search-group">
          <div class="search-group-title">${escapeHtml(g.label)} (${g.items.length})</div>
          ${g.items
            .map((item) => {
              const idx = idxCounter++;
              const selected = idx === searchSelectedIdx;
              return `
                <button type="button" class="search-item ${selected ? 'selected' : ''}" role="option" aria-selected="${selected}" data-search-idx="${idx}">
                  <span class="search-item-main">
                    <span class="search-item-title">${escapeHtml(item.title)}</span>
                    <span class="search-item-sub">${escapeHtml(item.sub)}</span>
                  </span>
                  <span class="tag ${escapeHtml(item.badgeClass)}">${escapeHtml(item.badge)}</span>
                </button>
              `;
            })
            .join('')}
        </div>
      `
      )
      .join('');
  }

  function openGlobalSearch(prefill = '') {
    el.searchModal.hidden = false;
    document.body.style.overflow = 'hidden';
    if (prefill) el.globalSearchInput.value = prefill;
    searchSelectedIdx = 0;
    renderGlobalSearchResults();
    requestAnimationFrame(() => {
      el.globalSearchInput.focus();
      el.globalSearchInput.select();
    });
  }

  function closeGlobalSearch() {
    if (el.searchModal.hidden) return;
    el.searchModal.hidden = true;
    document.body.style.overflow = '';
  }

  function bindGlobalSearch() {
    const isMac = /Mac|iPhone|iPad|iPod/i.test(navigator.platform || navigator.userAgent || '');
    if (el.globalSearchKbd) el.globalSearchKbd.textContent = isMac ? '⌘K' : 'Ctrl K';

    el.globalSearchTrigger.addEventListener('click', () => openGlobalSearch());

    el.searchModal.addEventListener('click', (e) => {
      if (e.target.closest('[data-close-search]')) {
        closeGlobalSearch();
        return;
      }
      const suggest = e.target.closest('[data-suggest]');
      if (suggest) {
        el.globalSearchInput.value = suggest.dataset.suggest;
        searchSelectedIdx = 0;
        renderGlobalSearchResults();
        el.globalSearchInput.focus();
        return;
      }
      const row = e.target.closest('[data-search-idx]');
      if (row) {
        const idx = Number(row.dataset.searchIdx);
        jumpToSearchResult(searchMatches[idx]);
      }
    });

    let globalSearchTimer;
    el.globalSearchInput.addEventListener('input', () => {
      clearTimeout(globalSearchTimer);
      globalSearchTimer = setTimeout(() => {
        searchSelectedIdx = 0;
        renderGlobalSearchResults();
      }, 75);
    });

    el.globalSearchInput.addEventListener('keydown', (e) => {
      if (!searchMatches.length) return;
      if (e.key === 'ArrowDown') {
        e.preventDefault();
        searchSelectedIdx = (searchSelectedIdx + 1) % searchMatches.length;
        renderGlobalSearchResults();
        const activeRow = el.globalSearchResults.querySelector('.search-item.selected');
        if (activeRow) activeRow.scrollIntoView({ block: 'nearest' });
      } else if (e.key === 'ArrowUp') {
        e.preventDefault();
        searchSelectedIdx = (searchSelectedIdx - 1 + searchMatches.length) % searchMatches.length;
        renderGlobalSearchResults();
        const activeRow = el.globalSearchResults.querySelector('.search-item.selected');
        if (activeRow) activeRow.scrollIntoView({ block: 'nearest' });
      } else if (e.key === 'Enter') {
        e.preventDefault();
        jumpToSearchResult(searchMatches[searchSelectedIdx]);
      }
    });

    document.addEventListener('keydown', (e) => {
      if ((e.metaKey || e.ctrlKey) && e.key.toLowerCase() === 'k') {
        e.preventDefault();
        if (el.searchModal.hidden) openGlobalSearch();
        else closeGlobalSearch();
        return;
      }
      if (e.key === 'Escape' && el.shellModal && !el.shellModal.hidden) {
        e.preventDefault();
        closeShellModal();
        return;
      }
      if (e.key === 'Escape' && !el.searchModal.hidden) {
        e.preventDefault();
        closeGlobalSearch();
        return;
      }
      const tag = document.activeElement && document.activeElement.tagName;
      if (e.key === '/' && tag !== 'INPUT' && tag !== 'TEXTAREA' && tag !== 'SELECT') {
        e.preventDefault();
        openGlobalSearch();
      }
    });
  }

  async function init() {
    initTheme();
    initVersionCheck();
    try {
      await loadAllData();
      hydrateFromHash();
      ensureViewRendered(state.view);
      bindEvents();
    } catch (err) {
      el.loadError.hidden = false;
      el.loadError.textContent = `Could not load JSON data files (${err.message}). Serve this folder over HTTP or GitHub Pages.`;
    }
  }

  init();
})();
