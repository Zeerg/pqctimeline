// pqctimeline.com — Pure JSON-Driven Workbench Controller
(function () {
  'use strict';

  const STORAGE = {
    theme: 'pqclist_theme_v3'
  };

  const data = {
    meta: null,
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
    liveProbe: null,
    probeText: '',
    caDirSearch: ''
  };

  const el = {
    loadError: document.getElementById('loadError'),
    tabBtns: document.querySelectorAll('.tab-btn'),
    views: {
      overview: document.getElementById('view-overview'),
      configs: document.getElementById('view-configs'),
      vendors: document.getElementById('view-vendors'),
      standards: document.getElementById('view-standards'),
      algorithms: document.getElementById('view-algorithms'),
      tools: document.getElementById('view-tools')
    },
    // Overview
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
    toolDomainInput: document.getElementById('toolDomainInput'),
    toolScanBtn: document.getElementById('toolScanBtn'),
    toolSampleChips: document.getElementById('toolSampleChips'),
    toolsStage: document.getElementById('toolsStage'),
    // Header actions & Global search
    globalSearchTrigger: document.getElementById('globalSearchTrigger'),
    globalSearchKbd: document.getElementById('globalSearchKbd'),
    searchModal: document.getElementById('searchModal'),
    globalSearchInput: document.getElementById('globalSearchInput'),
    globalSearchResults: document.getElementById('globalSearchResults'),
    globalSearchMeta: document.getElementById('globalSearchMeta'),
    themeToggle: document.getElementById('themeToggle'),
    themeLabel: document.getElementById('themeLabel'),
    toast: document.getElementById('toast')
  };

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

  // ---------- Template Renderer ----------
  function renderTemplate(cfg, profileId) {
    const raw = cfg.templates[profileId] || cfg.templates.hybrid || [];
    const lines = Array.isArray(raw) ? raw : String(raw).split('\n');
    const domain = cleanDomain(state.domain);
    const domainSlug = domain.replace(/\./g, '-');

    const out = [];
    for (const line of lines) {
      if (line.trim() === '{{hsts_line}}') {
        if (state.hsts && cfg.hstsLine) {
          out.push(cfg.hstsLine.replace(/\{\{domain\}\}/g, domain));
        }
        continue;
      }
      out.push(
        line
          .replace(/\{\{domain\}\}/g, domain)
          .replace(/\{\{domain_slug\}\}/g, domainSlug)
      );
    }
    return out.join('\n');
  }

  function renderVerify(cfg, profileId) {
    const domain = cleanDomain(state.domain);
    const raw = (cfg.verify && (cfg.verify[profileId] || cfg.verify.hybrid)) || '';
    return raw.replace(/\{\{domain\}\}/g, domain);
  }

  // ---------- Syntax Highlighter ----------
  const PQC_TOKEN_RE =
    /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM1024|MLKEM768|ML-KEM-1024|ML-KEM-768|ML-KEM|ML-DSA-87|ML-DSA-65|ML-DSA|SLH-DSA(?:-[A-Z0-9]+)?|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?|ke1_mlkem1024|ke1_mlkem768|ELBSecurityPolicy-[A-Za-z0-9-]+PQ-[0-9-]+|TLS1\.3_2025|TLSv1\.3|VersionTLS13|TLSv1_3|TLS_1_3|TLS13|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256|GenerateKey1024|GenerateKey768|ML_KEM_1024|ML_KEM_768|ML_DSA_87|ML_DSA_65|ml-kem-1024|ml-kem-768|ml-dsa-87|ml-dsa-65)\b/g;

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
    const res = await fetch(path, { cache: 'no-cache' });
    if (!res.ok) throw new Error(`Failed to load ${path} (${res.status})`);
    return res.json();
  }

  async function loadAllData() {
    const [meta, vendorIndex] = await Promise.all([
      fetchJson('data/meta.json'),
      fetchJson('data/vendors/index.json')
    ]);
    const [advisories, standards, algorithms, p256Cas, configGroups, vendorItems] = await Promise.all([
      fetchJson('data/advisories.json'),
      fetchJson('data/standards.json'),
      fetchJson('data/algorithms.json'),
      fetchJson('data/p256-cas.json'),
      Promise.all(meta.categories.map((cat) => fetchJson(cat.file))),
      Promise.all(vendorIndex.files.map((file) => fetchJson(file)))
    ]);

    data.meta = meta;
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

  function daysUntil(isoDate) {
    const now = new Date();
    const todayUtc = Date.UTC(now.getUTCFullYear(), now.getUTCMonth(), now.getUTCDate());
    const parts = String(isoDate).split('-').map(Number);
    if (parts.length !== 3) return '';
    const targetUtc = Date.UTC(parts[0], parts[1] - 1, parts[2]);
    const diffDays = Math.ceil((targetUtc - todayUtc) / 86400000);
    if (diffDays <= 0) return 'ACTIVE';
    return `T-${diffDays}D`;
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
    } else if (el.views[view]) {
      setView(view);
    }
    window.scrollTo({ top: 0, behavior: 'smooth' });
  }

  function renderCutoffButtonsHtml() {
    const cutoffs = [
      {
        target: 'algorithms',
        date: 'JAN 1, 2027',
        dateCls: '',
        cd: daysUntil('2027-01-01'),
        title: 'NSA CNSA 2.0 Gate',
        sub: 'NSS acquisition cutoff · ML-KEM-1024 / ML-DSA-87'
      },
      {
        target: 'standards/webpki-merkle-tree-certs',
        date: 'EARLY FEB 2027',
        dateCls: 'accent',
        cd: 'TARGET',
        title: "Let's Encrypt MTCs",
        sub: 'ML-DSA Merkle Tree Certs GA rollout'
      },
      {
        target: 'vendors/google',
        date: 'MAR 15, 2027',
        dateCls: '',
        cd: daysUntil('2027-03-15'),
        title: 'Chrome P-256 Cutoff',
        sub: 'ECDSA P-256 CA distrust interstitial'
      },
      {
        target: 'standards',
        date: '2030 / 2035',
        dateCls: 'muted',
        cd: 'ACCELERATING',
        title: 'NIST IR 8547 Revision',
        sub: 'More aggressive deprecation incoming'
      }
    ];

    return cutoffs
      .map(
        (c) => `
        <button type="button" class="rail-cutoff" data-jump-target="${escapeHtml(c.target)}">
          <span class="rail-cutoff-top">
            <span class="rail-cutoff-date ${c.dateCls}">${escapeHtml(c.date)}</span>
            <span class="rail-cutoff-cd">${escapeHtml(c.cd)}</span>
          </span>
          <span class="rail-cutoff-title">${escapeHtml(c.title)}</span>
          <span class="rail-cutoff-sub">${escapeHtml(c.sub)}</span>
        </button>
      `
      )
      .join('');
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
          <span class="rail-item-main"><span class="rail-dot warn" aria-hidden="true"></span><span class="rail-item-label">Standards</span></span>
          <span class="rail-status warn">${sPending} pend · ${sShipped} ship</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="vendors">
          <span class="rail-item-main"><span class="rail-dot ok" aria-hidden="true"></span><span class="rail-item-label">Vendors</span></span>
          <span class="rail-status ok">${vReady}/${allProducts.length}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="configs">
          <span class="rail-item-main"><span class="rail-dot info" aria-hidden="true"></span><span class="rail-item-label">Configs</span></span>
          <span class="rail-status info">${data.configs.length}</span>
        </button>
        <button type="button" class="rail-item" data-jump-target="algorithms">
          <span class="rail-item-main"><span class="rail-dot purple" aria-hidden="true"></span><span class="rail-item-label">Algorithms</span></span>
          <span class="rail-status purple">${data.algorithms.length}</span>
        </button>
      </div>
    `;

    el.overviewSummary.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">Post-Quantum Cryptography Transition Reference</h1>
          <div class="target-meta-line">Updated ${escapeHtml(summary.updated)} · ${advisories.length} advisories · ${allStandards.length} standards · ${data.vendors.items.length} vendors · ${data.configs.length} configs</div>
          <p class="target-desc">${formatInlineCode(summary.lead)}</p>
        </div>
      </div>

      <div class="mobile-cutoffs" aria-label="Upcoming PQC deadlines">
        ${cutoffButtonsHtml}
      </div>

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
            <tr data-advisory-id="${escapeHtml(a.id)}">
              <td class="ref-date">${escapeHtml(a.date)}</td>
              <td class="ref-issuer">${escapeHtml(a.issuer)}</td>
              <td>
                ${titleHtml}
                <p class="ref-summary">${formatInlineCode(a.summary)}</p>
              </td>
              <td class="ref-milestone">${escapeHtml(a.milestone)}</td>
              <td><span class="tag ${advisoryTagClass(a.status)}">${escapeHtml(a.statusLabel)}</span></td>
            </tr>
          `;
          })
          .join('')
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-3);padding:20px;">No advisories match "${escapeHtml(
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

    el.hstsWrap.style.display = cfg.hstsLine ? 'inline-flex' : 'none';

    el.configStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(cfg.name)}</h1>
          <div class="target-meta-line">${escapeHtml(cfg.minVersion)} · ${escapeHtml(cfg.support)}</div>
          <p class="target-desc">${formatInlineCode(cfg.summary)}</p>
        </div>
      </div>

      <div class="code-panel">
        <div class="code-header">
          <div class="code-file">
            <span>${escapeHtml(cfg.filename)}</span>
            <span class="code-profile-tag">${escapeHtml(prof.name)} · ${escapeHtml(prof.tlsMin)}</span>
          </div>
          <div class="code-actions">
            <button type="button" class="code-btn" id="copyConfigBtn">Copy</button>
            <button type="button" class="code-btn" id="downloadConfigBtn">Download</button>
          </div>
        </div>
        <pre class="code-body"><code>${highlightCode(code)}</code></pre>
      </div>

      <div class="stage-meta">
        <div class="meta-row">
          <div class="meta-row-left">
            <span class="meta-tag">Verify:</span>
            <code class="meta-cmd">${escapeHtml(verifyCmd)}</code>
          </div>
          <button type="button" class="btn btn-xs" id="copyVerifyBtn">Copy</button>
        </div>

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
    document.getElementById('copyVerifyBtn').addEventListener('click', (e) => {
      copyText(verifyCmd, e.currentTarget, 'Copied verify command');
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

      <div class="peer-section">
        <h2 class="peer-title">Tracked &amp; Impacted Products (${visibleProducts.length})</h2>
        ${
          visibleProducts.length
            ? `<div class="product-list">
                ${visibleProducts
                  .map(
                    (p) => `
                    <div class="product-item" data-product-slug="${escapeHtml(slugify(p.name))}">
                      <div class="product-top">
                        <span class="product-name">${escapeHtml(p.name)}</span>
                        <span class="tag ${vendorProductTagClass(p.status)}">${escapeHtml(p.statusLabel)}</span>
                      </div>
                      <div class="product-meta">${escapeHtml(p.type)} · ${escapeHtml(p.surface)}</div>
                      <ul class="product-bullets">
                        ${toBulletList(p.details)
                          .map((line) => `<li>${formatInlineCode(line)}</li>`)
                          .join('')}
                      </ul>
                    </div>
                  `
                  )
                  .join('')}
              </div>`
            : `<div class="note-box">No products match the selected status filter for ${escapeHtml(active.name)}.</div>`
        }
      </div>
    `;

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

      <div class="mitigation-box">
        <strong>Mitigation Today:</strong> ${formatInlineCode(active.mitigationNow)}
      </div>

      <div class="spec-section">
        <div class="spec-section-head">
          <span class="spec-section-label">Specification · ${escapeHtml(active.specRef)}</span>
          <button type="button" class="text-link mono" id="copyStandardJsonBtn">Copy JSON</button>
        </div>
        <div class="spec-rows">
          <div class="spec-row">
            <span class="spec-key">spec_reference</span>
            <span class="spec-val mono-val">${escapeHtml(active.specRef)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">governing_body</span>
            <span class="spec-val">${escapeHtml(active.body)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">target_window</span>
            <span class="spec-val mono-val">${escapeHtml(active.targetWindow)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">wire_constraint</span>
            <span class="spec-val">${escapeHtml(active.wireImpact)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">primary_blocker</span>
            <span class="spec-val">${formatInlineCode(active.blocker)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">waiting_on_this</span>
            <span class="spec-val">${escapeHtml(active.impactedEcosystem)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">replaces</span>
            <span class="spec-val">${escapeHtml(active.replaces)}</span>
          </div>
        </div>
      </div>

      ${renderReferencesBlock(active.references)}
    `;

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

    const groupObj = ALGO_GROUPS.find((g) => g.match(active));
    const peers = groupObj ? filtered.filter(groupObj.match) : filtered;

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
        <h2 class="peer-title">${escapeHtml(groupObj ? groupObj.label : 'Algorithms')} (${peers.length})</h2>
        <div class="peer-list">
          ${peers
            .map(
              (a) => `
              <button type="button" class="peer-row ${a.slug === active.slug ? 'active' : ''}" data-peer-algo="${escapeHtml(a.slug)}">
                <span class="peer-left">
                  <span class="mono">${escapeHtml(a.name)}</span>
                  <span class="peer-sub">${escapeHtml(a.standard)} · ${escapeHtml(a.pubKey)} / ${escapeHtml(a.wire)}</span>
                </span>
                <span class="tag ${statusTagClass(a.status)}">${escapeHtml(a.statusLabel)}</span>
              </button>
            `
            )
            .join('')}
        </div>
      </div>

      <div class="crosslink-banner">
        <span>Tracking protocol &amp; hardware standards that need to ship (FIDO2/WebAuthn, Wi-Fi WPA3, WebPKI MTC, DNSSEC, TPM 2.0, UEFI)?</span>
        <button type="button" class="btn btn-sm" id="jumpToStandardsBtn">Open Standards Tab →</button>
      </div>
    `;

    document.getElementById('copyAlgoJsonBtn').addEventListener('click', (e) => {
      const { slug, ...cleanObj } = active;
      copyText(JSON.stringify(cleanObj, null, 2), e.currentTarget, `Copied ${active.name} JSON`);
    });

    document.getElementById('jumpToStandardsBtn').addEventListener('click', () => {
      setView('standards');
    });

    el.algoStage.querySelectorAll('[data-peer-algo]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeAlgoSlug = btn.dataset.peerAlgo;
        renderAlgosWorkbench(false);
        history.replaceState(null, '', `#algorithms/${state.activeAlgoSlug}`);
      });
    });
  }

  // =========================================================================
  // VIEW 5: TOOLS (TLS & P-256 CA Scanner · unkernel Live KEX Probe · 64 CA Directory)
  // =========================================================================
  const CT_API = 'https://api.ctlogs.dev/v1';
  const DOH_API = 'https://cloudflare-dns.com/dns-query';
  const CHROME_CUTOFF = '2027-03-15';
  const ROLLOVER_CLIFF = '2026-12-15';
  const SAMPLE_DOMAINS = ['example.com', 'google.com', 'pqctimeline.com', 'cloudflare.com', 'sectigo.com'];

  const TOOL_LIST = [
    {
      id: 'tls-scanner',
      label: 'TLS & P-256 CA Scanner',
      tone: 'bad',
      tag: 'Scan',
      keywords: 'scanner scan tls ssl labs ssllabs test p-256 p256 chrome distrust certificate chain ct logs grade report'
    },
    {
      id: 'unkernel-probe',
      label: 'unkernel Live KEX Probe',
      tone: 'purple',
      tag: 'Live',
      keywords: 'unkernel microunkernel wasm linux probe openssl s_client x25519mlkem768 hybrid kex live handshake wisp'
    },
    {
      id: 'p256-ca-directory',
      label: '64 Distrusted P-256 CAs',
      tone: 'warn',
      tag: '64',
      keywords: 'p-256 p256 cas directory distrusted chrome march 15 2027 issuing ca google trust services zerossl sectigo amazon'
    }
  ];

  let scanSeq = 0;
  let p256ByHash = new Map();

  function getTool(id) {
    return TOOL_LIST.find((t) => t.id === id) || TOOL_LIST[0];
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

  function classifyKey(algo) {
    const a = String(algo || '');
    if (/ML-DSA|SLH-DSA|FN-DSA|Dilithium/i.test(a)) return { tier: 'pq', label: a };
    const rsa = a.match(/RSA\s*(\d+)/i);
    if (rsa) return { tier: Number(rsa[1]) >= 3072 ? 'strong' : 'weak', label: a };
    const ec = a.match(/P-?(\d{3})/i);
    if (ec) return { tier: Number(ec[1]) >= 384 ? 'strong' : 'weak', label: a };
    if (/25519/i.test(a)) return { tier: 'weak', label: a };
    return { tier: 'unknown', label: a || 'unknown' };
  }

  function keyTierTone(tier) {
    if (tier === 'pq' || tier === 'strong') return 'ok';
    if (tier === 'weak') return 'warn';
    return 'info';
  }

  function validityDays(cert) {
    const ms = Date.parse(cert.not_after) - Date.parse(cert.not_before);
    return Number.isFinite(ms) ? Math.round(ms / 86400000) : 0;
  }

  function agilityLabel(days) {
    if (!days) return { text: 'Unknown', tone: 'info' };
    if (days <= 47) return { text: `${days} days (≤ 47, SC081v3 final)`, tone: 'ok' };
    if (days <= 100) return { text: `${days} days (≤ 100)`, tone: 'ok' };
    if (days <= 200) return { text: `${days} days (≤ 200)`, tone: 'warn' };
    return { text: `${days} days (> 200)`, tone: 'bad' };
  }

  async function ctJson(path) {
    const res = await fetch(`${CT_API}${path}`, { headers: { Accept: 'application/json' } });
    if (res.status === 429) {
      const err = new Error('The ctlogs.dev anonymous rate limit was reached (200 requests/day per IP).');
      err.rateLimited = true;
      throw err;
    }
    if (!res.ok) throw new Error(`api.ctlogs.dev returned HTTP ${res.status}`);
    return res.json();
  }

  const certDetailCache = new Map();
  const sleep = (ms) => new Promise((resolve) => setTimeout(resolve, ms));

  async function fetchCertDetail(id) {
    const key = String(id);
    if (!/^[a-f0-9]+$/i.test(key)) throw new Error('bad certificate id');
    if (certDetailCache.has(key)) return certDetailCache.get(key);
    let lastErr = null;
    for (let attempt = 0; attempt < 3; attempt++) {
      try {
        const detail = await ctJson(`/cert/${key}`);
        certDetailCache.set(key, detail);
        return detail;
      } catch (err) {
        lastErr = err;
        if (!err.rateLimited) break;
        await sleep(1200 * (attempt + 1));
      }
    }
    throw lastErr || new Error('lookup failed');
  }

  async function lookupCaa(host) {
    const labels = host.split('.');
    for (let i = 0; i < labels.length - 1 && i < 4; i++) {
      const name = labels.slice(i).join('.');
      try {
        const res = await fetch(`${DOH_API}?name=${encodeURIComponent(name)}&type=CAA`, {
          headers: { Accept: 'application/dns-json' }
        });
        if (!res.ok) continue;
        const json = await res.json();
        const answers = (json.Answer || []).filter((a) => a.type === 257);
        if (answers.length) return { name, records: answers.map((a) => String(a.data)) };
      } catch {
        return { name: host, records: [], error: 'DNS-over-HTTPS lookup was blocked or failed' };
      }
    }
    return { name: host, records: [] };
  }

  async function scanHost(host) {
    const [list, caa] = await Promise.all([ctJson(`/domain/${encodeURIComponent(host)}`), lookupCaa(host)]);
    const rows = (list.rows || []).slice().sort((a, b) => Date.parse(b.not_before) - Date.parse(a.not_before));
    const now = Date.now();
    const activeRows = rows.filter((r) => Date.parse(r.not_after) > now);

    const seen = new Set();
    const picked = [];
    for (const r of activeRows) {
      const k = `${r.issuer}|${r.key_algo}`;
      if (seen.has(k)) continue;
      seen.add(k);
      picked.push(r);
      if (picked.length >= 4) break;
    }

    // Sequential (and cached) to stay under the anonymous api.ctlogs.dev rate limit.
    const details = [];
    let rateLimited = false;
    for (const r of picked) {
      try {
        details.push({ status: 'fulfilled', value: await fetchCertDetail(r.id) });
      } catch (err) {
        if (err && err.rateLimited) rateLimited = true;
        details.push({ status: 'rejected', reason: err });
      }
    }
    const cutoffMs = Date.parse(`${CHROME_CUTOFF}T00:00:00Z`);
    const certs = picked.map((row, i) => {
      const detail = details[i].status === 'fulfilled' ? details[i].value : null;
      const ca = detail && detail.issuer_ca ? p256ByHash.get(String(detail.issuer_ca).toLowerCase()) || null : null;
      return {
        id: row.id,
        row,
        detail,
        ca,
        key: classifyKey(row.key_algo),
        days: validityDays(row),
        distrusted: !!ca,
        pastCutoff: !!ca && Date.parse(row.not_after) >= cutoffMs,
        chainUnverified: !detail
      };
    });

    return {
      host,
      scannedAt: new Date().toISOString(),
      certs,
      activeCount: activeRows.length,
      history: rows.slice(0, 15),
      caa,
      rateLimited
    };
  }

  function computeGrade(scan, probe) {
    const certs = scan.certs;
    if (!certs.length) {
      return {
        grade: '?',
        cls: 'grade-na',
        headline: 'No active certificate found in Certificate Transparency for this exact name',
        detail: 'Try the parent domain, or confirm the site uses a publicly trusted certificate.'
      };
    }
    const distrusted = certs.filter((c) => c.distrusted);
    if (distrusted.some((c) => c.pastCutoff)) {
      return {
        grade: 'F',
        cls: 'grade-f',
        headline: `Chrome will distrust this chain on ${CHROME_CUTOFF}`,
        detail: 'An active certificate chains to an issuing CA with a P-256 key and is valid past the cutoff.'
      };
    }
    if (distrusted.length) {
      return {
        grade: 'C',
        cls: 'grade-c',
        headline: `Chains to a P-256 CA: renewals after ${ROLLOVER_CLIFF} will break in Chrome`,
        detail: `The current certificate expires before ${CHROME_CUTOFF}, but a 90-day renewal from the same CA would not survive the cutoff.`
      };
    }
    const unverifiedCount = certs.filter((c) => c.chainUnverified).length;
    if (unverifiedCount) {
      return {
        grade: '?',
        cls: 'grade-na',
        headline: `Could not verify ${unverifiedCount} of ${certs.length} certificate chains`,
        detail: scan.rateLimited
          ? 'api.ctlogs.dev rate-limited the issuer lookups (anonymous limit). No P-256 CA was found among the verified chains; retry in a minute for a full grade.'
          : 'Issuer details could not be fetched, so the P-256 CA check is incomplete. Retry for a full grade.'
      };
    }
    const tier = certs[0].key.tier;
    const pq = !!(probe && probe.hybrid);
    if (tier === 'pq' || tier === 'strong') {
      return pq
        ? { grade: 'A+', cls: 'grade-a-plus', headline: 'Non-P-256 chain, strong key, and live hybrid post-quantum key exchange verified', detail: '' }
        : { grade: 'A', cls: 'grade-a', headline: 'No P-256 CA in the issuing chain and a strong leaf key', detail: 'Run the live KEX probe to verify hybrid ML-KEM key exchange for an A+.' };
    }
    return pq
      ? { grade: 'A', cls: 'grade-a', headline: 'Non-P-256 chain with verified hybrid post-quantum key exchange', detail: 'The leaf key is still P-256 or RSA-2048 (Mozilla calls these weaker): move to P-384 or RSA-3072.' }
      : { grade: 'B', cls: 'grade-b', headline: 'No P-256 CA in the issuing chain, but the leaf key is weaker', detail: 'Re-key to ECDSA P-384 or RSA-3072 and verify hybrid key exchange.' };
  }

  function activeProbeFor(scan) {
    return state.liveProbe && scan && state.liveProbe.host === scan.host ? state.liveProbe : null;
  }

  function parseProbeOutput(text) {
    const raw = String(text || '');
    const group = (raw.match(/(?:Negotiated TLS1\.3 group|Server Temp Key|Peer Temp Key)\s*:\s*([A-Za-z0-9_-]+)/i) || [])[1] || '';
    const protocol = (raw.match(/Protocol(?:\s+version)?\s*:\s*(TLSv[\d.]+)/i) || [])[1] || '';
    const cipher = (raw.match(/(?:Ciphersuite|Cipher)\s*:\s*([A-Za-z0-9_-]+)/i) || [])[1] || '';
    return { group, protocol, cipher, hybrid: /MLKEM|ML-KEM/i.test(group), found: !!(group || protocol) };
  }

  function scanToMarkdown(scan, g) {
    const probe = activeProbeFor(scan);
    const lines = [
      `# PQC TLS report: ${scan.host}`,
      '',
      `- Grade: **${g.grade}** — ${g.headline}`,
      `- Scanned: ${scan.scannedAt} via api.ctlogs.dev (Certificate Transparency)`,
      `- Chrome cutoff: ${CHROME_CUTOFF} (CA keys using ECDSA P-256); 90-day cliff: ${ROLLOVER_CLIFF}`,
      probe ? `- Live KEX: ${probe.group || 'n/a'} (${probe.protocol || 'n/a'})` : '- Live KEX: not probed',
      '',
      '## Active certificates'
    ];
    for (const c of scan.certs) {
      lines.push(
        `- ${c.row.issuer} · ${c.row.key_algo} · valid ${fmtDay(c.row.not_before)} to ${fmtDay(c.row.not_after)}${
          c.distrusted ? ` · P-256 CA: ${c.ca.name} (${c.ca.org})` : ''
        }`
      );
    }
    lines.push('', 'Source: https://pqctimeline.com/#tools · Data: https://ctlogs.dev/blog/post-quantum-tls-certificates');
    return lines.join('\n');
  }

  function scanToJson(scan, g) {
    const probe = activeProbeFor(scan);
    return JSON.stringify(
      {
        host: scan.host,
        scannedAt: scan.scannedAt,
        grade: g.grade,
        headline: g.headline,
        chromeCutoff: CHROME_CUTOFF,
        liveProbe: probe ? { group: probe.group, protocol: probe.protocol, cipher: probe.cipher, hybrid: probe.hybrid } : null,
        caa: scan.caa,
        certificates: scan.certs.map((c) => ({
          id: c.id,
          issuer: c.row.issuer,
          issuerDn: c.detail ? c.detail.issuer_dn : null,
          issuerCaSha256: c.detail ? c.detail.issuer_ca : null,
          keyAlgorithm: c.row.key_algo,
          notBefore: c.row.not_before,
          notAfter: c.row.not_after,
          chainsToP256Ca: c.distrusted,
          p256Ca: c.ca ? { name: c.ca.name, org: c.ca.org } : null
        }))
      },
      null,
      2
    );
  }

  function toolDisclaimerHtml() {
    return `
      <div class="tool-disclaimer">
        <strong>How this works.</strong>
        The certificate check runs in your browser against the public Certificate Transparency index at
        <a href="https://api.ctlogs.dev/" target="_blank" rel="noopener noreferrer">api.ctlogs.dev</a> and a DNS-over-HTTPS CAA lookup;
        the site you scan is <em>not</em> contacted. A live TLS 1.3 handshake probe uses real OpenSSL inside
        <a href="https://github.com/pithings/unkernel" target="_blank" rel="noopener noreferrer">unkernel</a>
        (Linux compiled to WebAssembly, <a href="https://unkernel.dev/" target="_blank" rel="noopener noreferrer">unkernel.dev</a>).
        In the browser, unkernel reaches the internet through a
        <a href="https://github.com/MercuryWorkshop/wisp-protocol" target="_blank" rel="noopener noreferrer">Wisp</a> proxy, so the
        target sees the proxy's IP, not yours; <code>npx unkernel</code> or a local <code>openssl s_client</code> connects from your own IP.
        An independent, free alternative to full scanners like
        <a href="https://www.ssllabs.com/ssltest/" target="_blank" rel="noopener noreferrer">SSL Labs</a>, focused on post-quantum readiness. Grades here are this site's own heuristic, not SSL Labs grades.
      </div>
    `;
  }

  function renderScanReport(scan) {
    const g = computeGrade(scan, activeProbeFor(scan));
    const probe = activeProbeFor(scan);
    const primary = scan.certs[0];
    const anyDistrusted = scan.certs.some((c) => c.distrusted);
    const unverified = scan.certs.some((c) => c.chainUnverified);

    const p256Card = !scan.certs.length
      ? { v: 'No data', tone: 'info', s: 'No active certificate in CT' }
      : anyDistrusted
        ? { v: 'FAIL', tone: 'bad', s: 'Chains to a P-256 CA' }
        : unverified
          ? { v: 'UNVERIFIED', tone: 'warn', s: 'Issuer details unavailable' }
          : { v: 'PASS', tone: 'ok', s: 'No P-256 CA in issuing chain' };
    const keyCard = primary
      ? { v: primary.key.label, tone: keyTierTone(primary.key.tier), s: primary.key.tier === 'weak' ? 'Mozilla: weaker key' : 'Newest active certificate' }
      : { v: 'n/a', tone: 'info', s: '' };
    const agility = primary ? agilityLabel(primary.days) : { text: 'n/a', tone: 'info' };
    const kexCard = probe
      ? { v: probe.group || 'unknown', tone: probe.hybrid ? 'ok' : 'warn', s: probe.hybrid ? 'Hybrid ML-KEM negotiated' : 'Classical key exchange' }
      : { v: 'Not probed', tone: 'info', s: 'Use the unkernel probe' };

    const scoreCard = (title, c) => `
      <div class="score-card tone-${escapeHtml(c.tone)}">
        <span class="score-title">${escapeHtml(title)}</span>
        <span class="score-value mono">${escapeHtml(c.v)}</span>
        <span class="score-sub">${escapeHtml(c.s)}</span>
      </div>`;

    const certCards = scan.certs
      .map((c) => {
        const cls = c.distrusted ? 'cert-card-bad' : c.chainUnverified ? 'cert-card-warn' : 'cert-card-ok';
        const dn = c.detail ? c.detail.issuer_dn : c.row.issuer;
        const san = c.detail && Array.isArray(c.detail.san_dns) ? c.detail.san_dns.slice(0, 6).join(', ') : `${c.row.san_count} names`;
        const sanMore = c.detail && Array.isArray(c.detail.san_dns) && c.detail.san_dns.length > 6 ? ` (+${c.detail.san_dns.length - 6} more)` : '';
        const ops = c.detail && Array.isArray(c.detail.sightings) ? [...new Set(c.detail.sightings.map((s) => s.operator))].join(', ') : '';
        const verdict = c.distrusted
          ? c.pastCutoff
            ? `Issuing CA <strong>${escapeHtml(c.ca.name)}</strong> (${escapeHtml(c.ca.org)}) has a P-256 key. This certificate is valid until ${escapeHtml(fmtDay(c.row.not_after))}, past the ${CHROME_CUTOFF} cutoff, so Chrome will show a full-page interstitial.`
            : `Issuing CA <strong>${escapeHtml(c.ca.name)}</strong> (${escapeHtml(c.ca.org)}) has a P-256 key. This certificate expires ${escapeHtml(fmtDay(c.row.not_after))}, before the cutoff, but any 90-day renewal from this CA after ${ROLLOVER_CLIFF} will still be valid on ${CHROME_CUTOFF} and will be distrusted.`
          : c.chainUnverified
            ? 'Issuing CA details could not be fetched, so the chain could not be matched against the P-256 CA list.'
            : 'Issuing CA is not in the list of 64 P-256 CAs.';
        const caLink = c.ca ? safeHttpsUrl(c.ca.ctlogsUrl) : '';
        return `
          <div class="cert-card ${cls}">
            <div class="cert-card-head">
              <span class="cert-card-title">${escapeHtml(c.row.issuer)}</span>
              <span class="tag ${c.distrusted ? 'tag-bad' : c.chainUnverified ? 'tag-warn' : 'tag-ok'}">${c.distrusted ? 'P-256 CA' : c.chainUnverified ? 'Unverified' : 'OK'}</span>
            </div>
            <p class="cert-card-verdict">${verdict}</p>
            <div class="spec-rows">
              <div class="spec-row"><span class="spec-key">issuer dn</span><span class="spec-val mono-val">${escapeHtml(dn)}</span></div>
              <div class="spec-row"><span class="spec-key">leaf key</span><span class="spec-val mono-val">${escapeHtml(c.row.key_algo)}${c.detail ? ` · ${escapeHtml(c.detail.sig_algo || '')}` : ''}</span></div>
              <div class="spec-row"><span class="spec-key">validity</span><span class="spec-val mono-val">${escapeHtml(fmtDay(c.row.not_before))} to ${escapeHtml(fmtDay(c.row.not_after))} (${c.days}d)</span></div>
              <div class="spec-row"><span class="spec-key">names</span><span class="spec-val mono-val">${escapeHtml(san)}${escapeHtml(sanMore)}</span></div>
              ${ops ? `<div class="spec-row"><span class="spec-key">ct logs</span><span class="spec-val mono-val">${escapeHtml(ops)}</span></div>` : ''}
            </div>
            <div class="cert-card-links">
              <a class="text-link" href="https://ctlogs.dev/cert/${escapeHtml(String(c.id))}" target="_blank" rel="noopener noreferrer">Certificate on ctlogs.dev ↗</a>
              ${caLink ? `<a class="text-link" href="${escapeHtml(caLink)}" target="_blank" rel="noopener noreferrer">Issuing CA on ctlogs.dev ↗</a>` : ''}
            </div>
          </div>`;
      })
      .join('');

    const caaHtml = scan.caa.error
      ? `<div class="note-box">${escapeHtml(scan.caa.error)}.</div>`
      : scan.caa.records.length
        ? `<div class="note-box"><strong>CAA</strong> (${escapeHtml(scan.caa.name)}): ${scan.caa.records
            .map((r) => `<code>${escapeHtml(r)}</code>`)
            .join(' ')}</div>`
        : `<div class="note-box"><strong>CAA:</strong> no CAA records found, so any CA may issue for this name.</div>`;

    const historyRows = scan.history
      .map(
        (r) => `
        <tr>
          <td class="mono">${escapeHtml(fmtDay(r.not_before))}</td>
          <td>${escapeHtml(r.issuer)}</td>
          <td class="mono">${escapeHtml(r.key_algo)}</td>
          <td class="mono">${escapeHtml(fmtDay(r.not_after))}</td>
        </tr>`
      )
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
            <button type="button" class="btn btn-sm" data-tool-action="open-probe">Probe live KEX</button>
          </div>
        </div>
      </div>

      <div class="score-grid">
        ${scoreCard('Chrome Mar 15, 2027 P-256 CA', p256Card)}
        ${scoreCard('Leaf key strength', keyCard)}
        ${scoreCard('Cert agility (SC081v3)', { v: agility.text, tone: agility.tone, s: 'Newest active certificate' })}
        ${scoreCard('Live PQ key exchange', kexCard)}
      </div>

      ${
        unverified
          ? `<div class="note-box note-box-bad">${
              scan.rateLimited ? 'api.ctlogs.dev rate-limited some issuer lookups. ' : 'Some issuer lookups failed. '
            }Unverified chains are not graded as safe. <button type="button" class="btn btn-xs" data-tool-action="rescan">Retry scan</button></div>`
          : ''
      }
      <div class="spec-section-label tool-section-label">Active certificates in CT (${scan.activeCount})</div>
      <div class="note-box">CT lists every active certificate for this name. Servers with both ECDSA and RSA certificates serve one depending on the client, so the grade is deliberately conservative and judges the worst chain.</div>
      ${certCards || '<div class="note-box">No active certificates.</div>'}

      ${caaHtml}

      <div class="spec-section-label tool-section-label">Fix it</div>
      <div class="note-box">
        Re-key to <code>ECDSA P-384</code> or <code>RSA-3072</code> from a CA without a P-256 key:
        <code>certbot renew --cert-name ${escapeHtml(scan.host)} --key-type ecdsa --elliptic-curve secp384r1 --new-key --force-renewal</code>,
        <code>acme.sh --issue -d ${escapeHtml(scan.host)} --keylength ec-384</code>, or Caddy <code>key_type p384</code>.
        Then enable hybrid <code>X25519MLKEM768</code> on the server.
        <button type="button" class="btn btn-xs" data-tool-action="jump-config" data-config-id="acme-certbot-p384">Open Certbot P-384 config</button>
      </div>

      <div class="spec-section-label tool-section-label">Recent certificates (${scan.history.length})</div>
      <div class="ref-table-wrap">
        <div class="ref-table-scroll">
          <table class="ref-table">
            <thead><tr><th>Issued</th><th>Issuer</th><th>Key</th><th>Expires</th></tr></thead>
            <tbody>${historyRows}</tbody>
          </table>
        </div>
      </div>
    `;
  }

  function renderScannerStage() {
    const scan = state.scan;
    let body = '';
    if (!scan) {
      body = `
        <div class="note-box">Enter a hostname above (or pick a sample) and press <strong>Scan TLS</strong>. You get a post-quantum readiness report: does the certificate chain include one of the 64 issuing CAs with a P-256 key that Chrome stops trusting on ${CHROME_CUTOFF}?</div>`;
    } else if (scan.status === 'loading') {
      body = `<div class="note-box">Scanning <strong class="mono">${escapeHtml(scan.host)}</strong> via Certificate Transparency…</div>`;
    } else if (scan.status === 'error') {
      body = `<div class="note-box note-box-bad">${escapeHtml(scan.message)} ${
        scan.host ? `<a class="text-link" href="https://ctlogs.dev/search?q=${encodeURIComponent(scan.host)}" target="_blank" rel="noopener noreferrer">Search ${escapeHtml(scan.host)} on ctlogs.dev ↗</a>` : ''
      }</div>`;
    } else {
      body = renderScanReport(scan);
    }
    return `
      <div class="target-head">
        <div>
          <h1 class="target-title">TLS &amp; P-256 CA Scanner</h1>
          <div class="target-meta-line">Certificate Transparency · Chrome ${CHROME_CUTOFF} P-256 CA distrust · post-quantum readiness</div>
          <p class="target-desc">A free, in-browser alternative to SSL Labs for the checks that matter in 2027: P-256 CA chain, leaf key strength, certificate agility, and live hybrid ML-KEM key exchange.</p>
        </div>
      </div>
      ${toolDisclaimerHtml()}
      ${body}
    `;
  }

  function probeCommands(host) {
    return [
      '# 1. Native OpenSSL 3.5+ (connects from YOUR IP)',
      `openssl s_client -connect ${host}:443 -servername ${host} -tls1_3 -groups X25519MLKEM768 -brief </dev/null`,
      '',
      '# 2. CNSA 2.0 Level 5 group',
      `openssl s_client -connect ${host}:443 -servername ${host} -tls1_3 -groups SecP384r1MLKEM1024 -brief </dev/null`,
      '',
      '# 3. Embedded Linux in WebAssembly (unkernel). From a terminal this connects from YOUR IP:',
      '#    npx unkernel',
      `#    then inside Alpine:  apk add openssl && openssl s_client -connect ${host}:443 -servername ${host} -tls1_3 -groups X25519MLKEM768 -brief </dev/null`
    ].join('\n');
  }

  function renderProbeStage() {
    const host = normalizeHost(state.toolDomain) || 'example.com';
    const res = state.liveProbe;
    const resHtml = res
      ? `<div class="note-box ${res.hybrid ? '' : 'note-box-bad'}"><strong>${escapeHtml(res.host)}</strong>: group <code>${escapeHtml(res.group || 'n/a')}</code>, protocol <code>${escapeHtml(res.protocol || 'n/a')}</code>${
          res.cipher ? `, cipher <code>${escapeHtml(res.cipher)}</code>` : ''
        }. ${res.hybrid ? 'Hybrid post-quantum key exchange verified.' : 'No hybrid ML-KEM group negotiated.'}
          <button type="button" class="btn btn-xs" data-tool-action="open-scanner">View merged report</button></div>`
      : '';
    return `
      <div class="target-head">
        <div>
          <h1 class="target-title">unkernel Live KEX Probe</h1>
          <div class="target-meta-line">Real OpenSSL in WebAssembly Linux · hybrid X25519MLKEM768 / SecP384r1MLKEM1024</div>
          <p class="target-desc">Certificate Transparency can't tell you what a server negotiates. Run a real TLS 1.3 handshake, paste the output, and it merges into the scanner grade.</p>
        </div>
      </div>
      ${toolDisclaimerHtml()}
      <div class="code-panel">
        <div class="code-header">
          <div class="code-file"><span>probe.sh</span><span class="code-profile-tag">${escapeHtml(host)}</span></div>
          <div class="code-actions">
            <button type="button" class="code-btn" data-tool-action="copy-probe">Copy</button>
          </div>
        </div>
        <pre class="code-body"><code>${highlightCode(probeCommands(host))}</code></pre>
      </div>
      <div class="stage-meta">
        <div class="note-box">
          <strong>Run it in the browser:</strong>
          <a class="text-link" href="https://unkernel.dev/" target="_blank" rel="noopener noreferrer">open unkernel.dev ↗</a>
          (about 10 MB, boots Alpine in under a second; installing <code>openssl</code> happens on first use). In the browser the connection leaves through a Wisp proxy, so the target sees the proxy's IP.
          Run <code>npx unkernel</code> locally, or plain <code>openssl</code>, to probe from your own network. Source:
          <a class="text-link" href="https://github.com/pithings/unkernel" target="_blank" rel="noopener noreferrer">github.com/pithings/unkernel ↗</a>
        </div>
        <label class="field-label" for="probeOutputInput">Paste the openssl s_client output</label>
        <textarea id="probeOutputInput" class="field probe-textarea mono" rows="7" spellcheck="false" placeholder="Connecting to ...&#10;Protocol version: TLSv1.3&#10;Ciphersuite: TLS_AES_256_GCM_SHA384&#10;Negotiated TLS1.3 group: X25519MLKEM768">${escapeHtml(state.probeText)}</textarea>
        <div><button type="button" class="btn btn-sm" data-tool-action="parse-probe">Parse &amp; merge into report</button></div>
        ${resHtml}
      </div>
    `;
  }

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
          <div class="target-meta-line">Chrome stops trusting CA keys using ECDSA P-256 on ${CHROME_CUTOFF} · source: ctlogs.dev Nov 2026 audit</div>
          <p class="target-desc">These ${d.cas.length} issuing CAs signed ${Number(d.affectedCerts || 0).toLocaleString('en-US')} (${d.affectedSharePct || 0}%) of ${Number(d.totalNov2026Certs || 0).toLocaleString('en-US')} certificates logged in November 2026. A 90-day certificate issued by one of them after ${ROLLOVER_CLIFF} is still valid on ${CHROME_CUTOFF} and will be distrusted.</p>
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
    el.toolsStage.innerHTML =
      id === 'unkernel-probe' ? renderProbeStage() : id === 'p256-ca-directory' ? renderCaDirectoryStage() : renderScannerStage();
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
        </div>
        <div class="rail-group">
          <div class="rail-group-title">Scan a sample</div>
          ${SAMPLE_DOMAINS.map(
            (d) => `
            <button type="button" class="rail-item" data-tool-sample="${escapeHtml(d)}">
              <span class="rail-item-main"><span class="rail-dot info" aria-hidden="true"></span><span class="rail-item-label mono">${escapeHtml(d)}</span></span>
            </button>`
          ).join('')}
        </div>`;
      el.mobileToolSelect.innerHTML = TOOL_LIST.map(
        (t) => `<option value="${escapeHtml(t.id)}" ${t.id === state.activeToolId ? 'selected' : ''}>${escapeHtml(t.label)}</option>`
      ).join('');
    } else {
      syncRailActive(el.toolsRailList, el.mobileToolSelect, 'tool-id', state.activeToolId);
    }
    if (el.toolDomainInput.value !== state.toolDomain) el.toolDomainInput.value = state.toolDomain;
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
    if (state.view !== 'tools') setView('tools');
    setTool('tls-scanner');
    try {
      const result = await scanHost(host);
      if (seq !== scanSeq) return;
      state.scan = { status: 'done', ...result };
    } catch (err) {
      if (seq !== scanSeq) return;
      state.scan = {
        status: 'error',
        host,
        message: err && err.rateLimited ? err.message : `Could not fetch Certificate Transparency data (${(err && err.message) || 'network error'}).`
      };
    }
    renderToolsWorkbench(false);
  }

  function bindTools() {
    el.toolsRailList.addEventListener('click', (e) => {
      const tool = e.target.closest('[data-tool-id]');
      if (tool) {
        setTool(tool.dataset.toolId);
        return;
      }
      const sample = e.target.closest('[data-tool-sample]');
      if (sample) runScanFor(sample.dataset.toolSample);
    });

    el.mobileToolSelect.addEventListener('change', (e) => setTool(e.target.value));
    el.toolScanBtn.addEventListener('click', () => runScanFor(el.toolDomainInput.value));
    el.toolDomainInput.addEventListener('keydown', (e) => {
      if (e.key === 'Enter') {
        e.preventDefault();
        runScanFor(el.toolDomainInput.value);
      }
    });
    el.toolDomainInput.addEventListener('input', (e) => {
      const host = normalizeHost(e.target.value);
      if (host) state.toolDomain = host;
    });
    el.toolSampleChips.addEventListener('click', (e) => {
      const chip = e.target.closest('[data-tool-sample]');
      if (chip) runScanFor(chip.dataset.toolSample);
    });

    el.toolsStage.addEventListener('input', (e) => {
      if (e.target.id === 'caDirSearchInput') {
        state.caDirSearch = e.target.value;
        const body = document.getElementById('caDirBody');
        if (body) body.innerHTML = caDirectoryRowsHtml();
      } else if (e.target.id === 'probeOutputInput') {
        state.probeText = e.target.value;
      }
    });

    el.toolsStage.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tool-action]');
      if (!btn) return;
      const action = btn.dataset.toolAction;
      const scan = state.scan && state.scan.status === 'done' ? state.scan : null;
      if (action === 'copy-md' && scan) {
        copyText(scanToMarkdown(scan, computeGrade(scan, activeProbeFor(scan))), btn, 'Copied Markdown report');
      } else if (action === 'download-json' && scan) {
        downloadFile(`pqc-tls-${scan.host}.json`, scanToJson(scan, computeGrade(scan, activeProbeFor(scan))), 'application/json;charset=utf-8');
      } else if (action === 'rescan' && scan) {
        runScanFor(scan.host);
      } else if (action === 'open-probe') {
        setTool('unkernel-probe');
      } else if (action === 'open-scanner') {
        if (state.liveProbe && (!state.scan || state.scan.host !== state.liveProbe.host)) runScanFor(state.liveProbe.host);
        else setTool('tls-scanner');
      } else if (action === 'copy-probe') {
        copyText(probeCommands(normalizeHost(state.toolDomain) || 'example.com'), btn, 'Copied probe commands');
      } else if (action === 'parse-probe') {
        const parsed = parseProbeOutput(state.probeText);
        if (!parsed.found) {
          showToast('No TLS group or protocol found in that output');
          return;
        }
        state.liveProbe = { host: normalizeHost(state.toolDomain) || 'example.com', ...parsed };
        showToast(parsed.hybrid ? 'Hybrid ML-KEM verified' : 'Classical key exchange recorded');
        renderToolsStage();
      } else if (action === 'copy-hash') {
        copyText(btn.dataset.hash || '', btn, 'Copied CA SHA-256');
      } else if (action === 'jump-config') {
        const id = btn.dataset.configId;
        if (data.configs.some((c) => c.id === id)) {
          state.activeTargetId = id;
          setView('configs');
          renderRail();
          renderConfigStage();
          window.scrollTo({ top: 0, behavior: 'smooth' });
        }
      }
    });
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
      if (TOOL_LIST.some((t) => t.id === id)) state.activeToolId = id;
      setView('tools', false);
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
    el.overviewRail.addEventListener('click', onOverviewJump);
    el.overviewSummary.addEventListener('click', onOverviewJump);

    el.advisoryCategoryFilter.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-advisory-cat]');
      if (!btn) return;
      state.advisoryCategory = btn.dataset.advisoryCat;
      renderAdvisoryFilterBar();
      renderAdvisoryTable();
    });

    const onAdvisorySearch = (val) => {
      state.advisorySearch = val;
      if (el.advisorySearch.value !== val) el.advisorySearch.value = val;
      if (el.mobileAdvisorySearch && el.mobileAdvisorySearch.value !== val) {
        el.mobileAdvisorySearch.value = val;
      }
      renderAdvisoryTable();
    };
    el.advisorySearch.addEventListener('input', (e) => onAdvisorySearch(e.target.value));
    if (el.mobileAdvisorySearch) {
      el.mobileAdvisorySearch.addEventListener('input', (e) => onAdvisorySearch(e.target.value));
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

    el.targetSearch.addEventListener('input', (e) => {
      state.targetSearch = e.target.value;
      renderRail();
    });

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

    el.vendorSearch.addEventListener('input', (e) => {
      state.vendorSearch = e.target.value;
      renderVendorsWorkbench(true);
    });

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

    el.standardSearch.addEventListener('input', (e) => {
      state.standardSearch = e.target.value;
      renderStandardsWorkbench(true);
    });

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

    el.algoSearch.addEventListener('input', (e) => {
      state.algoSearch = e.target.value;
      renderAlgosWorkbench(true);
    });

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
      setView('overview');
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

    el.globalSearchInput.addEventListener('input', () => {
      searchSelectedIdx = 0;
      renderGlobalSearchResults();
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
