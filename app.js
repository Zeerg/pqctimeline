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
    algorithms: []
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
    algoSearch: ''
  };

  const el = {
    loadError: document.getElementById('loadError'),
    tabBtns: document.querySelectorAll('.tab-btn'),
    views: {
      overview: document.getElementById('view-overview'),
      configs: document.getElementById('view-configs'),
      vendors: document.getElementById('view-vendors'),
      standards: document.getElementById('view-standards'),
      algorithms: document.getElementById('view-algorithms')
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
    const [advisories, standards, algorithms, configGroups, vendorItems] = await Promise.all([
      fetchJson('data/advisories.json'),
      fetchJson('data/standards.json'),
      fetchJson('data/algorithms.json'),
      Promise.all(meta.categories.map((cat) => fetchJson(cat.file))),
      Promise.all(vendorIndex.files.map((file) => fetchJson(file)))
    ]);

    data.meta = meta;
    data.advisories = advisories;
    data.standards = standards;
    data.vendors = { groups: vendorIndex.groups, items: vendorItems };
    data.algorithms = algorithms.map((a) => ({ ...a, slug: slugify(a.name) }));
    data.configs = configGroups.flat();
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

    // Global Site Search (Cmd/Ctrl+K or '/' or topbar trigger)
    bindGlobalSearch();
  }

  // =========================================================================
  // GLOBAL SITE-WIDE SEARCH (Configs, Standards, Vendors/Products, Algos, Advisories)
  // =========================================================================
  const QUICK_SEARCH_TERMS = ['kerberos', 'pkinit', 'wi-fi', 'p-256', 'ml-dsa', 'fido2', 'aws', 'let\'s encrypt'];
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
      { key: 'advisories', label: 'Advisories & News', items: [] }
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
