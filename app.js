// pqctimeline.com — Pure JSON-Driven Workbench Controller
(function () {
  'use strict';

  const STORAGE = {
    theme: 'pqclist_theme_v2',
    playbook: 'pqclist_playbook_v2'
  };

  const data = {
    meta: null,
    configs: [],
    trackers: null,
    vendors: { groups: [], items: [] },
    algorithms: []
  };

  const state = {
    view: 'configs',
    activeTargetId: 'nginx',
    activeTrackerId: 'windows-11',
    activeVendorId: 'amazon',
    activeAlgoSlug: 'ml-kem-1024',
    profile: 'hybrid',
    domain: 'example.com',
    hsts: true,
    targetSearch: '',
    trackerStatus: 'all',
    trackerSearch: '',
    vendorStatus: 'all',
    vendorSearch: '',
    algoFilter: 'all',
    algoSearch: '',
    playbook: new Set(loadJson(STORAGE.playbook, []))
  };

  const el = {
    loadError: document.getElementById('loadError'),
    advisoryLink: document.getElementById('advisoryLink'),
    tabBtns: document.querySelectorAll('.tab-btn'),
    views: {
      configs: document.getElementById('view-configs'),
      trackers: document.getElementById('view-trackers'),
      vendors: document.getElementById('view-vendors'),
      algorithms: document.getElementById('view-algorithms')
    },
    // Configs workbench
    targetSearch: document.getElementById('targetSearch'),
    railList: document.getElementById('railList'),
    clearPlaybookBtn: document.getElementById('clearPlaybookBtn'),
    mobileTargetSelect: document.getElementById('mobileTargetSelect'),
    profileSelector: document.getElementById('profileSelector'),
    domainInput: document.getElementById('domainInput'),
    hstsWrap: document.getElementById('hstsWrap'),
    hstsToggle: document.getElementById('hstsToggle'),
    configStage: document.getElementById('configStage'),
    // Trackers workbench
    trackerSearch: document.getElementById('trackerSearch'),
    trackerRailList: document.getElementById('trackerRailList'),
    mobileTrackerSelect: document.getElementById('mobileTrackerSelect'),
    trackerStatusFilter: document.getElementById('trackerStatusFilter'),
    trackerSummaryText: document.getElementById('trackerSummaryText'),
    trackerStage: document.getElementById('trackerStage'),
    // Vendors workbench
    vendorSearch: document.getElementById('vendorSearch'),
    vendorRailList: document.getElementById('vendorRailList'),
    mobileVendorSelect: document.getElementById('mobileVendorSelect'),
    vendorProductFilter: document.getElementById('vendorProductFilter'),
    vendorSummaryText: document.getElementById('vendorSummaryText'),
    vendorStage: document.getElementById('vendorStage'),
    // Algorithms workbench
    algoSearch: document.getElementById('algoSearch'),
    algoRailList: document.getElementById('algoRailList'),
    mobileAlgoSelect: document.getElementById('mobileAlgoSelect'),
    algoFilters: document.getElementById('algoFilters'),
    algoSummaryText: document.getElementById('algoSummaryText'),
    algoStage: document.getElementById('algoStage'),
    // Header actions
    exportBundleBtn: document.getElementById('exportBundleBtn'),
    bundleCount: document.getElementById('bundleCount'),
    themeToggle: document.getElementById('themeToggle'),
    themeLabel: document.getElementById('themeLabel'),
    toast: document.getElementById('toast')
  };

  let toastTimer = null;

  function loadJson(key, fallback) {
    try {
      const raw = localStorage.getItem(key);
      return raw ? JSON.parse(raw) : fallback;
    } catch {
      return fallback;
    }
  }

  function saveJson(key, value) {
    try {
      localStorage.setItem(key, JSON.stringify(value));
    } catch {}
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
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
    const res = await fetch(path);
    if (!res.ok) throw new Error(`Failed to load ${path} (${res.status})`);
    return res.json();
  }

  async function loadAllData() {
    const [meta, vendorIndex] = await Promise.all([
      fetchJson('data/meta.json'),
      fetchJson('data/vendors/index.json')
    ]);
    const [trackers, algorithms, configGroups, vendorItems] = await Promise.all([
      fetchJson('data/trackers.json'),
      fetchJson('data/algorithms.json'),
      Promise.all(meta.categories.map((cat) => fetchJson(cat.file))),
      Promise.all(vendorIndex.files.map((file) => fetchJson(file)))
    ]);

    data.meta = meta;
    data.trackers = trackers;
    data.vendors = { groups: vendorIndex.groups, items: vendorItems };
    data.algorithms = algorithms.map((a) => ({ ...a, slug: slugify(a.name) }));
    data.configs = configGroups.flat();
  }

  function getProfile(id) {
    return data.meta.profiles.find((p) => p.id === id) || data.meta.profiles[0];
  }

  function getActiveConfig() {
    return data.configs.find((c) => c.id === state.activeTargetId) || data.configs[0];
  }

  // ---------- View Switching ----------
  function setView(viewName, updateHash = true) {
    if (!el.views[viewName]) return;
    state.view = viewName;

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
      else if (viewName === 'trackers') hash = `#trackers/${state.activeTrackerId}`;
      else if (viewName === 'vendors') hash = `#vendors/${state.activeVendorId}`;
      else if (viewName === 'algorithms') hash = `#algorithms/${state.activeAlgoSlug}`;
      history.replaceState(null, '', hash);
    }
  }

  function renderTopMeta() {
    const adv = data.meta.advisory;
    el.advisoryLink.href = adv.url;
    el.advisoryLink.textContent = `${adv.label} ↗`;

    el.bundleCount.textContent = `(${state.playbook.size})`;
    el.clearPlaybookBtn.hidden = state.playbook.size === 0;
  }

  // =========================================================================
  // VIEW 1: CONFIGS WORKBENCH
  // =========================================================================
  function renderProfileSelector() {
    el.profileSelector.innerHTML = data.meta.profiles
      .map((p) => {
        const active = state.profile === p.id;
        return `<button type="button" class="seg-btn ${active ? 'active' : ''}" data-profile="${p.id}" role="radio" aria-checked="${active}">${escapeHtml(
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
                const inBundle = state.playbook.has(item.id);
                return `
                  <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-target-id="${item.id}">
                    <span>${escapeHtml(item.name)}</span>
                    ${inBundle ? '<span class="rail-check" title="In Playbook">✓</span>' : ''}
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
              `<option value="${item.id}" ${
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
    const inBundle = state.playbook.has(cfg.id);

    el.hstsWrap.style.display = cfg.hstsLine ? 'inline-flex' : 'none';

    el.configStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(cfg.name)}</h1>
          <div class="target-meta-line">${escapeHtml(cfg.minVersion)} · ${escapeHtml(cfg.support)}</div>
          <p class="target-desc">${escapeHtml(cfg.summary)}</p>
        </div>
        <button type="button" class="btn btn-sm ${inBundle ? 'btn-active' : ''}" id="togglePlaybookBtn">
          ${inBundle ? '✓ In Playbook' : '+ Add to Playbook'}
        </button>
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
          <strong>Note:</strong> ${escapeHtml(cfg.note)}
        </div>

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
    document.getElementById('togglePlaybookBtn').addEventListener('click', () => {
      if (state.playbook.has(cfg.id)) state.playbook.delete(cfg.id);
      else state.playbook.add(cfg.id);
      saveJson(STORAGE.playbook, Array.from(state.playbook));
      renderTopMeta();
      renderRail();
      renderConfigStage();
    });
  }

  // =========================================================================
  // VIEW 2: OS & TRACKERS WORKBENCH (Matches Configs Layout)
  // =========================================================================
  function getFilteredTrackers() {
    const q = state.trackerSearch.trim().toLowerCase();
    return data.trackers.items.filter((i) => {
      if (state.trackerStatus !== 'all' && i.status !== state.trackerStatus) return false;
      if (!q) return true;
      const hay = [i.name, i.stack, i.tlsKexLabel, i.signaturesLabel, i.action, i.notes]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function statusTagClass(status) {
    if (status === 'default' || status === 'recommended') return 'tag-ok';
    if (status === 'ready' || status === 'emerging') return 'tag-info';
    if (status === 'cnsa2') return 'tag-warn';
    return 'tag-bad';
  }

  function statusShortCode(status) {
    if (status === 'default') return { text: 'default', cls: 'ok' };
    if (status === 'ready') return { text: 'opt-in', cls: 'info' };
    return { text: 'upgrade', cls: 'bad' };
  }

  function renderTrackersWorkbench() {
    const { groups, items } = data.trackers;
    const filtered = getFilteredTrackers();

    const defaultOn = items.filter((i) => i.status === 'default').length;
    const optIn = items.filter((i) => i.status === 'ready').length;
    const legacy = items.filter((i) => i.status === 'legacy').length;
    el.trackerSummaryText.textContent = `${defaultOn} default · ${optIn} opt-in · ${legacy} upgrade`;

    // Ensure active tracker is within filtered set when filtering
    if (filtered.length && !filtered.some((i) => i.id === state.activeTrackerId)) {
      state.activeTrackerId = filtered[0].id;
    }

    const realGroups = groups.filter((g) => g.id !== 'all');
    const railHtml = realGroups
      .map((g) => {
        const groupItems = filtered.filter((i) => i.group === g.id);
        if (!groupItems.length) return '';
        return `
          <div class="rail-group">
            <div class="rail-group-title">${escapeHtml(g.label)}</div>
            ${groupItems
              .map((item) => {
                const isActive = item.id === state.activeTrackerId;
                const sc = statusShortCode(item.status);
                return `
                  <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-tracker-id="${item.id}">
                    <span>${escapeHtml(item.name)}</span>
                    <span class="rail-status ${sc.cls}">${sc.text}</span>
                  </button>
                `;
              })
              .join('')}
          </div>
        `;
      })
      .join('');

    el.trackerRailList.innerHTML =
      railHtml ||
      `<div style="padding:14px 10px;color:var(--text-3);font-size:12.5px;">No platforms match filter.</div>`;

    el.mobileTrackerSelect.innerHTML = realGroups
      .map((g) => {
        const groupItems = filtered.filter((i) => i.group === g.id);
        if (!groupItems.length) return '';
        return `<optgroup label="${escapeHtml(g.label)}">${groupItems
          .map(
            (i) =>
              `<option value="${i.id}" ${i.id === state.activeTrackerId ? 'selected' : ''}>${escapeHtml(
                i.name
              )}</option>`
          )
          .join('')}</optgroup>`;
      })
      .join('');

    const active = filtered.find((i) => i.id === state.activeTrackerId);
    if (!active) {
      el.trackerStage.innerHTML = `<div class="note-box">No platforms match the current filter.</div>`;
      return;
    }

    const groupObj = realGroups.find((g) => g.id === active.group);
    const peers = filtered.filter((i) => i.group === active.group);

    el.trackerStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(active.name)}</h1>
          <div class="target-meta-line">${escapeHtml(active.stack)} · ${escapeHtml(
            groupObj ? groupObj.label : active.group
          )}</div>
          <p class="target-desc">${escapeHtml(active.notes)}</p>
        </div>
        <span class="tag ${statusTagClass(active.status)}">${escapeHtml(active.statusLabel)}</span>
      </div>

      <div class="code-panel">
        <div class="code-header">
          <div class="code-file">
            <span>data/trackers.json</span>
            <span class="code-profile-tag">${escapeHtml(active.id)}</span>
          </div>
          <div class="code-actions">
            <button type="button" class="code-btn" id="copyTrackerJsonBtn">Copy JSON</button>
          </div>
        </div>
        <div class="spec-rows">
          <div class="spec-row">
            <span class="spec-key">readiness</span>
            <span class="spec-val">${escapeHtml(active.statusLabel)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">crypto_stack</span>
            <span class="spec-val">${escapeHtml(active.stack)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">tls_key_exchange</span>
            <span class="spec-val">${escapeHtml(active.tlsKexLabel)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">signatures_pki</span>
            <span class="spec-val">${escapeHtml(active.signaturesLabel)}</span>
          </div>
        </div>
      </div>

      <div class="stage-meta">
        <div class="note-box">
          <strong>Operator Action:</strong> ${escapeHtml(active.action)}
        </div>
      </div>

      <div class="peer-section">
        <h2 class="peer-title">${escapeHtml(groupObj ? groupObj.label : 'Platforms')} (${peers.length})</h2>
        <div class="peer-list">
          ${peers
            .map(
              (p) => `
              <button type="button" class="peer-row ${p.id === active.id ? 'active' : ''}" data-peer-tracker="${p.id}">
                <span class="peer-left">
                  <span>${escapeHtml(p.name)}</span>
                  <span class="peer-sub">${escapeHtml(p.tlsKexLabel)}</span>
                </span>
                <span class="tag ${statusTagClass(p.status)}">${escapeHtml(p.statusLabel)}</span>
              </button>
            `
            )
            .join('')}
        </div>
      </div>
    `;

    document.getElementById('copyTrackerJsonBtn').addEventListener('click', (e) => {
      copyText(JSON.stringify(active, null, 2), e.currentTarget, `Copied ${active.name} JSON`);
    });

    el.trackerStage.querySelectorAll('[data-peer-tracker]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeTrackerId = btn.dataset.peerTracker;
        renderTrackersWorkbench();
        history.replaceState(null, '', `#trackers/${state.activeTrackerId}`);
      });
    });
  }

  // =========================================================================
  // VIEW 3: VENDORS WORKBENCH (Matches Configs Layout)
  // =========================================================================
  function vendorProductTagClass(status) {
    if (status === 'ready') return 'tag-ok';
    if (status === 'in-progress') return 'tag-warn';
    return 'tag-bad';
  }

  function getFilteredVendors() {
    const q = state.vendorSearch.trim().toLowerCase();
    return data.vendors.items.filter((v) => {
      if (!q) return true;
      const productHay = (v.products || [])
        .map((p) => [p.name, p.type, p.surface, p.statusLabel, p.details].join(' '))
        .join(' ');
      const hay = [v.name, v.cryptoStack, v.posture, v.summary, productHay].join(' ').toLowerCase();
      return hay.includes(q);
    });
  }

  function renderVendorsWorkbench() {
    const filteredVendors = getFilteredVendors();
    const totalProducts = data.vendors.items.reduce((sum, v) => sum + (v.products || []).length, 0);

    if (filteredVendors.length && !filteredVendors.some((v) => v.id === state.activeVendorId)) {
      state.activeVendorId = filteredVendors[0].id;
    }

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
                const impactedCount = (v.products || []).filter((p) => p.status === 'impacted').length;
                return `
                  <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-vendor-id="${v.id}">
                    <span>${escapeHtml(v.name)}</span>
                    <span class="rail-status ${impactedCount ? 'bad' : 'ok'}">${(v.products || []).length}</span>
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
              `<option value="${v.id}" ${v.id === state.activeVendorId ? 'selected' : ''}>${escapeHtml(
                v.name
              )}</option>`
          )
          .join('')}</optgroup>`;
      })
      .join('');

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

    const q = state.vendorSearch.trim().toLowerCase();
    const visibleProducts = allProducts.filter((p) => {
      if (state.vendorStatus !== 'all' && p.status !== state.vendorStatus) return false;
      if (!q) return true;
      // If search matches the vendor name itself, show all products; otherwise filter to matching products
      if (active.name.toLowerCase().includes(q)) return true;
      return [p.name, p.type, p.surface, p.statusLabel, p.details].join(' ').toLowerCase().includes(q);
    });

    const groupObj = data.vendors.groups.find((g) => g.id === active.group);

    el.vendorStage.innerHTML = `
      <div class="target-head">
        <div>
          <h1 class="target-title">${escapeHtml(active.name)}</h1>
          <div class="target-meta-line">${escapeHtml(groupObj ? groupObj.label : active.group)} · ${
            allProducts.length
          } tracked products · updated ${escapeHtml(active.updated)}</div>
          <p class="target-desc">${escapeHtml(active.summary)}</p>
        </div>
        ${
          active.roadmapUrl
            ? `<a href="${escapeHtml(active.roadmapUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-sm">Vendor PQC Docs ↗</a>`
            : ''
        }
      </div>

      <div class="code-panel">
        <div class="code-header">
          <div class="code-file">
            <span>data/vendors/${escapeHtml(active.id)}.json</span>
            <span class="code-profile-tag">${escapeHtml(active.cryptoStack)}</span>
          </div>
          <div class="code-actions">
            <button type="button" class="code-btn" id="copyVendorJsonBtn">Copy JSON</button>
          </div>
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
            <span class="spec-key">product_breakdown</span>
            <span class="spec-val">${readyCount} ready / ${progressCount} in progress / ${impactedCount} impacted</span>
          </div>
        </div>
      </div>

      <div class="peer-section" style="margin-top:16px;padding-top:14px;">
        <h2 class="peer-title">Tracked &amp; Impacted Products (${visibleProducts.length})</h2>
        ${
          visibleProducts.length
            ? `<div class="product-list">
                ${visibleProducts
                  .map(
                    (p) => `
                    <div class="product-item">
                      <div class="product-top">
                        <span class="product-name">${escapeHtml(p.name)}</span>
                        <span class="tag ${vendorProductTagClass(p.status)}">${escapeHtml(p.statusLabel)}</span>
                      </div>
                      <div class="product-meta">${escapeHtml(p.type)} · ${escapeHtml(p.surface)}</div>
                      <p class="product-details">${escapeHtml(p.details)}</p>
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
  // VIEW 4: ALGORITHMS WORKBENCH (Matches Configs Layout)
  // =========================================================================
  const ALGO_GROUPS = [
    { id: 'cnsa2', label: 'CNSA 2.0 Required', match: (a) => a.status === 'cnsa2' },
    {
      id: 'recommended',
      label: 'NIST Recommended & Backup',
      match: (a) => a.status === 'recommended' || a.status === 'emerging'
    },
    { id: 'deprecated', label: 'Legacy / Quantum-Vulnerable', match: (a) => a.status === 'deprecated' }
  ];

  function getFilteredAlgos() {
    const q = state.algoSearch.trim().toLowerCase();
    return data.algorithms.filter((a) => {
      if (state.algoFilter === 'cnsa2' && a.status !== 'cnsa2') return false;
      if (
        state.algoFilter === 'recommended' &&
        a.status !== 'recommended' &&
        a.status !== 'cnsa2' &&
        a.status !== 'emerging'
      )
        return false;
      if (state.algoFilter === 'deprecated' && a.status !== 'deprecated') return false;
      if (!q) return true;
      const hay = [a.name, a.former, a.standard, a.category, a.family, a.replaces, a.notes]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function renderAlgosWorkbench() {
    const filtered = getFilteredAlgos();
    el.algoSummaryText.textContent = `${filtered.length} of ${data.algorithms.length} primitives`;

    if (filtered.length && !filtered.some((a) => a.slug === state.activeAlgoSlug)) {
      state.activeAlgoSlug = filtered[0].slug;
    }

    const railHtml = ALGO_GROUPS.map((g) => {
      const items = filtered.filter(g.match);
      if (!items.length) return '';
      return `
        <div class="rail-group">
          <div class="rail-group-title">${escapeHtml(g.label)}</div>
          ${items
            .map((a) => {
              const isActive = a.slug === state.activeAlgoSlug;
              return `
                <button type="button" class="rail-item ${isActive ? 'active' : ''}" data-algo-slug="${a.slug}">
                  <span>${escapeHtml(a.name)}</span>
                  <span class="rail-status">${escapeHtml(a.standard.replace('NIST ', ''))}</span>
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
            `<option value="${a.slug}" ${a.slug === state.activeAlgoSlug ? 'selected' : ''}>${escapeHtml(
              a.name
            )}</option>`
        )
        .join('')}</optgroup>`;
    }).join('');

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
          <p class="target-desc">${escapeHtml(active.notes)}</p>
        </div>
        <span class="tag ${statusTagClass(active.status)}">${escapeHtml(active.statusLabel)}</span>
      </div>

      <div class="code-panel">
        <div class="code-header">
          <div class="code-file">
            <span>data/algorithms.json</span>
            <span class="code-profile-tag">${escapeHtml(active.standard)}</span>
          </div>
          <div class="code-actions">
            <button type="button" class="code-btn" id="copyAlgoJsonBtn">Copy JSON</button>
          </div>
        </div>
        <div class="spec-rows">
          <div class="spec-row">
            <span class="spec-key">algorithm</span>
            <span class="spec-val">${escapeHtml(active.name)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">former_name</span>
            <span class="spec-val">${escapeHtml(active.former)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">standard</span>
            <span class="spec-val">${escapeHtml(active.standard)}</span>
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
            <span class="spec-val">${escapeHtml(active.pubKey)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">wire_size</span>
            <span class="spec-val">${escapeHtml(active.wire)}</span>
          </div>
          <div class="spec-row">
            <span class="spec-key">replaces</span>
            <span class="spec-val">${escapeHtml(active.replaces)}</span>
          </div>
        </div>
      </div>

      <div class="peer-section">
        <h2 class="peer-title">${escapeHtml(groupObj ? groupObj.label : 'Algorithms')} (${peers.length})</h2>
        <div class="peer-list">
          ${peers
            .map(
              (a) => `
              <button type="button" class="peer-row ${a.slug === active.slug ? 'active' : ''}" data-peer-algo="${a.slug}">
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
    `;

    document.getElementById('copyAlgoJsonBtn').addEventListener('click', (e) => {
      const { slug, ...cleanObj } = active;
      copyText(JSON.stringify(cleanObj, null, 2), e.currentTarget, `Copied ${active.name} JSON`);
    });

    el.algoStage.querySelectorAll('[data-peer-algo]').forEach((btn) => {
      btn.addEventListener('click', () => {
        state.activeAlgoSlug = btn.dataset.peerAlgo;
        renderAlgosWorkbench();
        history.replaceState(null, '', `#algorithms/${state.activeAlgoSlug}`);
      });
    });
  }

  // ---------- Playbook Exporter ----------
  function exportPlaybook() {
    const ids = state.playbook.size > 0 ? Array.from(state.playbook) : [state.activeTargetId];
    const items = data.configs.filter((c) => ids.includes(c.id));
    const prof = getProfile(state.profile);
    const domain = cleanDomain(state.domain);

    const md = [
      `# Post-Quantum Migration Playbook — ${domain}`,
      ``,
      `- **Generated:** ${new Date().toISOString().slice(0, 10)} via pqctimeline.com`,
      `- **Profile:** ${prof.name} (${prof.tag})`,
      `- **Minimum TLS:** ${prof.tlsMin}`,
      `- **OpenSSL Groups:** \`${prof.groups}\``,
      ``,
      `---`,
      ``
    ];

    items.forEach((cfg) => {
      md.push(`## ${cfg.name}`);
      md.push(`- **Version:** ${cfg.minVersion}`);
      md.push(`- **Support:** ${cfg.support}`);
      md.push(`- **Note:** ${cfg.note}`);
      md.push('');
      md.push('```' + cfg.lang);
      md.push(renderTemplate(cfg, state.profile));
      md.push('```');
      md.push('');
      md.push('**Verify:**');
      md.push('```bash');
      md.push(renderVerify(cfg, state.profile));
      md.push('```');
      md.push('');
    });

    downloadFile(`pqc-playbook-${domain}.md`, md.join('\n'), 'text/markdown;charset=utf-8');
  }

  // ---------- Theme & Hash Routing ----------
  function syncThemeLabel(theme) {
    el.themeLabel.textContent = theme === 'dark' ? 'Light' : 'Dark';
  }

  function initTheme() {
    const saved = localStorage.getItem(STORAGE.theme);
    const theme = saved || 'dark';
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
    } else if (hash.startsWith('trackers/')) {
      const id = hash.slice('trackers/'.length);
      if (data.trackers.items.some((t) => t.id === id)) state.activeTrackerId = id;
      setView('trackers', false);
    } else if (hash.startsWith('vendors/')) {
      const id = hash.slice('vendors/'.length);
      if (data.vendors.items.some((v) => v.id === id)) state.activeVendorId = id;
      setView('vendors', false);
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

    document.querySelector('[data-view-link="configs"]').addEventListener('click', (e) => {
      e.preventDefault();
      setView('configs');
    });

    // Configs rail & controls
    el.railList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-target-id]');
      if (!btn) return;
      state.activeTargetId = btn.dataset.targetId;
      renderRail();
      renderConfigStage();
      history.replaceState(null, '', `#configs/${state.activeTargetId}`);
    });

    el.mobileTargetSelect.addEventListener('change', (e) => {
      state.activeTargetId = e.target.value;
      renderRail();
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

    // Trackers rail & controls
    el.trackerRailList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tracker-id]');
      if (!btn) return;
      state.activeTrackerId = btn.dataset.trackerId;
      renderTrackersWorkbench();
      history.replaceState(null, '', `#trackers/${state.activeTrackerId}`);
    });

    el.mobileTrackerSelect.addEventListener('change', (e) => {
      state.activeTrackerId = e.target.value;
      renderTrackersWorkbench();
    });

    el.trackerSearch.addEventListener('input', (e) => {
      state.trackerSearch = e.target.value;
      renderTrackersWorkbench();
    });

    el.trackerStatusFilter.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tracker-status]');
      if (!btn) return;
      state.trackerStatus = btn.dataset.trackerStatus;
      el.trackerStatusFilter.querySelectorAll('.seg-btn').forEach((b) => {
        const active = b === btn;
        b.classList.toggle('active', active);
        b.setAttribute('aria-checked', String(active));
      });
      renderTrackersWorkbench();
    });

    // Vendors rail & controls
    el.vendorRailList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-vendor-id]');
      if (!btn) return;
      state.activeVendorId = btn.dataset.vendorId;
      renderVendorsWorkbench();
      history.replaceState(null, '', `#vendors/${state.activeVendorId}`);
    });

    el.mobileVendorSelect.addEventListener('change', (e) => {
      state.activeVendorId = e.target.value;
      renderVendorsWorkbench();
    });

    el.vendorSearch.addEventListener('input', (e) => {
      state.vendorSearch = e.target.value;
      renderVendorsWorkbench();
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
      renderVendorsWorkbench();
    });

    // Algorithms rail & controls
    el.algoRailList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-algo-slug]');
      if (!btn) return;
      state.activeAlgoSlug = btn.dataset.algoSlug;
      renderAlgosWorkbench();
      history.replaceState(null, '', `#algorithms/${state.activeAlgoSlug}`);
    });

    el.mobileAlgoSelect.addEventListener('change', (e) => {
      state.activeAlgoSlug = e.target.value;
      renderAlgosWorkbench();
    });

    el.algoSearch.addEventListener('input', (e) => {
      state.algoSearch = e.target.value;
      renderAlgosWorkbench();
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
      renderAlgosWorkbench();
    });

    // Playbook & Theme
    el.exportBundleBtn.addEventListener('click', exportPlaybook);
    el.clearPlaybookBtn.addEventListener('click', () => {
      state.playbook.clear();
      saveJson(STORAGE.playbook, []);
      renderTopMeta();
      renderRail();
      renderConfigStage();
      showToast('Cleared playbook selection');
    });

    el.themeToggle.addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      syncThemeLabel(next);
      try {
        localStorage.setItem(STORAGE.theme, next);
      } catch {}
    });

    // '/' focuses active tab search box
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && document.activeElement.tagName !== 'INPUT') {
        e.preventDefault();
        if (state.view === 'configs') el.targetSearch.focus();
        else if (state.view === 'trackers') el.trackerSearch.focus();
        else if (state.view === 'vendors') el.vendorSearch.focus();
        else if (state.view === 'algorithms') el.algoSearch.focus();
      }
    });
  }

  async function init() {
    initTheme();
    try {
      await loadAllData();
      hydrateFromHash();
      renderTopMeta();
      renderProfileSelector();
      renderRail();
      renderConfigStage();
      renderTrackersWorkbench();
      renderVendorsWorkbench();
      renderAlgosWorkbench();
      bindEvents();
    } catch (err) {
      el.loadError.hidden = false;
      el.loadError.textContent = `Could not load JSON data files (${err.message}). Serve this folder over HTTP or GitHub Pages.`;
    }
  }

  init();
})();
