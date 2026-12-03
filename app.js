// pqc.list — Pure JSON-Driven App Controller
(function () {
  'use strict';

  const STORAGE = {
    theme: 'pqclist_theme_v2',
    playbook: 'pqclist_playbook_v2',
    checklist: 'pqclist_checklist_v2'
  };

  const data = {
    meta: null,
    configs: [],
    trackers: null,
    algorithms: [],
    roadmap: null,
    diagnostics: []
  };

  const state = {
    view: 'configs',
    activeTargetId: 'nginx',
    profile: 'hybrid',
    domain: 'example.com',
    hsts: true,
    targetSearch: '',
    trackerGroup: 'all',
    trackerSearch: '',
    algoFilter: 'all',
    playbook: new Set(loadJson(STORAGE.playbook, [])),
    checked: new Set(loadJson(STORAGE.checklist, []))
  };

  const el = {
    loadError: document.getElementById('loadError'),
    advisoryPill: document.getElementById('advisoryPill'),
    advisoryPillText: document.getElementById('advisoryPillText'),
    tabBtns: document.querySelectorAll('.tab-btn'),
    views: {
      configs: document.getElementById('view-configs'),
      trackers: document.getElementById('view-trackers'),
      algorithms: document.getElementById('view-algorithms'),
      roadmap: document.getElementById('view-roadmap')
    },
    targetSearch: document.getElementById('targetSearch'),
    railList: document.getElementById('railList'),
    clearPlaybookBtn: document.getElementById('clearPlaybookBtn'),
    mobileTargetSelect: document.getElementById('mobileTargetSelect'),
    profileSelector: document.getElementById('profileSelector'),
    domainInput: document.getElementById('domainInput'),
    hstsWrap: document.getElementById('hstsWrap'),
    hstsToggle: document.getElementById('hstsToggle'),
    configStage: document.getElementById('configStage'),
    trackerSummary: document.getElementById('trackerSummary'),
    trackerGroupTabs: document.getElementById('trackerGroupTabs'),
    trackerSearch: document.getElementById('trackerSearch'),
    trackerTableBody: document.getElementById('trackerTableBody'),
    algoFilters: document.getElementById('algoFilters'),
    algoTableBody: document.getElementById('algoTableBody'),
    advisoryHero: document.getElementById('advisoryHero'),
    verifyDomainChip: document.getElementById('verifyDomainChip'),
    diagnosticsGrid: document.getElementById('diagnosticsGrid'),
    timelineList: document.getElementById('timelineList'),
    checklistProgress: document.getElementById('checklistProgress'),
    checklistBar: document.getElementById('checklistBar'),
    checklistItems: document.getElementById('checklistItems'),
    resetChecklistBtn: document.getElementById('resetChecklistBtn'),
    exportBundleBtn: document.getElementById('exportBundleBtn'),
    bundleCount: document.getElementById('bundleCount'),
    themeToggle: document.getElementById('themeToggle'),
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
    } catch {
      // ignore storage errors
    }
  }

  function escapeHtml(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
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
    toastTimer = setTimeout(() => el.toast.classList.remove('show'), 2000);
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

  // ---------- Template Renderer (for pure JSON config arrays) ----------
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

  // ---------- Zero-Dependency Syntax Highlighter ----------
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

  // ---------- Load All JSON Files ----------
  async function fetchJson(path) {
    const res = await fetch(path);
    if (!res.ok) throw new Error(`Failed to load ${path} (${res.status})`);
    return res.json();
  }

  async function loadAllData() {
    const meta = await fetchJson('data/meta.json');
    const [trackers, algorithms, roadmap, diagnostics, ...configGroups] = await Promise.all([
      fetchJson('data/trackers.json'),
      fetchJson('data/algorithms.json'),
      fetchJson('data/roadmap.json'),
      fetchJson('data/diagnostics.json'),
      ...meta.categories.map((cat) => fetchJson(cat.file))
    ]);

    data.meta = meta;
    data.trackers = trackers;
    data.algorithms = algorithms;
    data.roadmap = roadmap;
    data.diagnostics = diagnostics;
    data.configs = configGroups.flat();
  }

  // ---------- Helpers ----------
  function getProfile(id) {
    return data.meta.profiles.find((p) => p.id === id) || data.meta.profiles[0];
  }

  function getActiveConfig() {
    return data.configs.find((c) => c.id === state.activeTargetId) || data.configs[0];
  }

  function daysUntilDeadline() {
    const target = new Date(data.meta.advisory.deadlineIso);
    return Math.ceil((target - new Date()) / (1000 * 60 * 60 * 24));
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
      const hash = viewName === 'configs' ? `#configs/${state.activeTargetId}` : `#${viewName}`;
      history.replaceState(null, '', hash);
    }
  }

  // ---------- Render: Header / Playbook Count ----------
  function renderTopMeta() {
    const adv = data.meta.advisory;
    const days = daysUntilDeadline();
    el.advisoryPill.href = adv.url;
    el.advisoryPillText.textContent =
      days > 0 ? `${adv.label} · ${days}d to NSS gate ↗` : `${adv.label} ↗`;

    el.bundleCount.textContent = String(state.playbook.size);
    el.bundleCount.classList.toggle('active', state.playbook.size > 0);
    el.clearPlaybookBtn.hidden = state.playbook.size === 0;
  }

  // ---------- Render: Profile Selector ----------
  function renderProfileSelector() {
    el.profileSelector.innerHTML = data.meta.profiles
      .map((p) => {
        const active = state.profile === p.id;
        return `
          <button type="button" class="seg-btn ${active ? 'active' : ''}" data-profile="${p.id}" role="radio" aria-checked="${active}">
            <span class="dot dot-${p.tone}"></span>
            <span>${escapeHtml(p.name)}</span>
          </button>
        `;
      })
      .join('');
  }

  // ---------- Render: Left Target Rail & Mobile Select ----------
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
                    ${inBundle ? '<span class="rail-dot" title="In Playbook"></span>' : ''}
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
      `<div style="padding:18px 10px;color:var(--text-3);font-size:12.5px;">No targets match "${escapeHtml(
        state.targetSearch
      )}"</div>`;

    // Sync mobile dropdown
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

  // ---------- Render: Focused Config Stage ----------
  function renderConfigStage() {
    const cfg = getActiveConfig();
    if (!cfg) return;

    const prof = getProfile(state.profile);
    const code = renderTemplate(cfg, state.profile);
    const verifyCmd = renderVerify(cfg, state.profile);
    const inBundle = state.playbook.has(cfg.id);

    // Show HSTS toggle only for targets that support hstsLine
    el.hstsWrap.style.display = cfg.hstsLine ? 'inline-flex' : 'none';

    const tone = cfg.supportTone === 'amber' ? 'tone-amber' : 'tone-emerald';

    el.configStage.innerHTML = `
      <div class="target-head">
        <div>
          <div class="target-title-row">
            <h1 class="target-title">${escapeHtml(cfg.name)}</h1>
            <span class="status-pill ${tone}">${escapeHtml(cfg.support)}</span>
            <span class="status-pill">${escapeHtml(cfg.minVersion)}</span>
          </div>
          <p class="target-desc">${escapeHtml(cfg.summary)}</p>
        </div>
        <button type="button" class="btn btn-sm ${
          inBundle ? 'btn-primary-soft' : ''
        }" id="togglePlaybookBtn">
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
            <span class="meta-tag">Verify</span>
            <code class="meta-cmd">${escapeHtml(verifyCmd)}</code>
          </div>
          <button type="button" class="btn btn-xs" id="copyVerifyBtn">Copy</button>
        </div>

        <div class="note-box">
          <span class="status-pill tone-amber">Note</span>
          <span>${escapeHtml(cfg.note)}</span>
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

  // ---------- Render: OS & Platform Tracker ----------
  function renderTrackers() {
    const { groups, items } = data.trackers;

    // Summary counts
    const defaultOn = items.filter((i) => i.status === 'default').length;
    const readyOptIn = items.filter((i) => i.status === 'ready').length;
    const legacyCount = items.filter((i) => i.status === 'legacy').length;
    el.trackerSummary.innerHTML = `
      <span class="status-pill tone-emerald"><span class="dot dot-emerald"></span>${defaultOn} Default On</span>
      <span class="status-pill tone-blue">${readyOptIn} GA / Opt-In</span>
      <span class="status-pill tone-rose">${legacyCount} Upgrade Needed</span>
    `;

    // Filter tabs
    el.trackerGroupTabs.innerHTML = groups
      .map((g) => {
        const count = g.id === 'all' ? items.length : items.filter((i) => i.group === g.id).length;
        const active = state.trackerGroup === g.id;
        return `<button type="button" class="pill ${active ? 'active' : ''}" data-tracker-group="${g.id}">${escapeHtml(
          g.label
        )} (${count})</button>`;
      })
      .join('');

    const q = state.trackerSearch.trim().toLowerCase();
    const filtered = items.filter((i) => {
      if (state.trackerGroup !== 'all' && i.group !== state.trackerGroup) return false;
      if (!q) return true;
      const hay = [i.name, i.stack, i.tlsKexLabel, i.signaturesLabel, i.action, i.notes]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });

    el.trackerTableBody.innerHTML = filtered.length
      ? filtered
          .map((item) => {
            const statusTone =
              item.status === 'default'
                ? 'tone-emerald'
                : item.status === 'ready'
                ? 'tone-blue'
                : 'tone-rose';

            const kexTone =
              item.tlsKex === 'default'
                ? 'tone-emerald'
                : item.tlsKex === 'opt-in'
                ? 'tone-blue'
                : item.tlsKex === 'partial'
                ? 'tone-amber'
                : 'tone-rose';

            return `
              <tr>
                <td>
                  <span class="cell-title">${escapeHtml(item.name)}</span>
                  <span class="cell-sub mono">${escapeHtml(item.stack)}</span>
                </td>
                <td><span class="status-pill ${statusTone}">${escapeHtml(item.statusLabel)}</span></td>
                <td>
                  <span class="status-pill ${kexTone}">${escapeHtml(item.tlsKexLabel)}</span>
                </td>
                <td>
                  <span class="cell-note">${escapeHtml(item.signaturesLabel)}</span>
                </td>
                <td>
                  <span class="cell-title" style="font-size:12.5px;">${escapeHtml(item.action)}</span>
                  <span class="cell-sub">${escapeHtml(item.notes)}</span>
                </td>
              </tr>
            `;
          })
          .join('')
      : `<tr><td colspan="5" style="text-align:center;color:var(--text-3);padding:28px;">No platforms match "${escapeHtml(
          state.trackerSearch
        )}"</td></tr>`;
  }

  // ---------- Render: Algorithms Matrix ----------
  function renderAlgorithms() {
    const filtered = data.algorithms.filter((a) => {
      if (state.algoFilter === 'all') return true;
      if (state.algoFilter === 'cnsa2') return a.status === 'cnsa2';
      if (state.algoFilter === 'recommended')
        return a.status === 'recommended' || a.status === 'cnsa2' || a.status === 'emerging';
      if (state.algoFilter === 'deprecated') return a.status === 'deprecated';
      return true;
    });

    el.algoTableBody.innerHTML = filtered
      .map((a) => {
        const tone =
          a.status === 'cnsa2'
            ? 'tone-amber'
            : a.status === 'recommended'
            ? 'tone-emerald'
            : a.status === 'deprecated'
            ? 'tone-rose'
            : 'tone-blue';

        return `
          <tr>
            <td>
              <span class="cell-mono">${escapeHtml(a.name)}</span>
              <span class="cell-sub">${escapeHtml(a.former)}</span>
            </td>
            <td><code class="code-chip">${escapeHtml(a.standard)}</code></td>
            <td>
              <span>${escapeHtml(a.category)}</span>
              <span class="cell-sub">${escapeHtml(a.family)} · ${escapeHtml(a.level)}</span>
            </td>
            <td class="mono" style="font-size:12px;white-space:nowrap;">
              <div>PK: ${escapeHtml(a.pubKey)}</div>
              <div class="cell-sub">Wire: ${escapeHtml(a.wire)}</div>
            </td>
            <td><span class="status-pill ${tone}">${escapeHtml(a.statusLabel)}</span></td>
            <td>
              <span class="cell-title" style="font-size:12.5px;">${escapeHtml(a.replaces)}</span>
              <span class="cell-note">${escapeHtml(a.notes)}</span>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  // ---------- Render: Roadmap, Diagnostics & Checklist ----------
  function renderRoadmapView() {
    const adv = data.meta.advisory;
    const days = daysUntilDeadline();
    el.advisoryHero.innerHTML = `
      <div>
        <h2>${escapeHtml(adv.label)} — ${
          days > 0 ? `${days} days until ${escapeHtml(adv.deadlineLabel)}` : escapeHtml(adv.deadlineLabel)
        }</h2>
        <p>${escapeHtml(adv.shortText)}</p>
      </div>
      <a class="btn btn-sm" href="${escapeHtml(adv.url)}" target="_blank" rel="noopener noreferrer">
        Read Press Release 4662430 ↗
      </a>
    `;

    // Diagnostics
    const domain = cleanDomain(state.domain);
    const group = state.profile === 'cnsa2' ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768';
    el.verifyDomainChip.textContent = domain;

    el.diagnosticsGrid.innerHTML = data.diagnostics
      .map((d) => {
        const desc = d.desc.replace(/\{\{group\}\}/g, group).replace(/\{\{domain\}\}/g, domain);
        const cmd = d.cmd.replace(/\{\{group\}\}/g, group).replace(/\{\{domain\}\}/g, domain);
        return `
          <div class="diag-card">
            <div class="diag-head">
              <h3>${escapeHtml(d.title)}</h3>
              <button type="button" class="btn btn-xs" data-copy-diag="${d.id}">Copy</button>
            </div>
            <p>${escapeHtml(desc)}</p>
            <div class="diag-cmd">${escapeHtml(cmd)}</div>
          </div>
        `;
      })
      .join('');

    el.diagnosticsGrid.querySelectorAll('[data-copy-diag]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const d = data.diagnostics.find((x) => x.id === btn.dataset.copyDiag);
        if (!d) return;
        const cmd = d.cmd.replace(/\{\{group\}\}/g, group).replace(/\{\{domain\}\}/g, domain);
        copyText(cmd, btn, 'Copied diagnostic command');
      });
    });

    // Timeline
    el.timelineList.innerHTML = data.roadmap.timeline
      .map((t) => {
        const badgeTone = t.state === 'current' ? 'tone-amber' : 'tone-rose';
        return `
          <div class="tl-item state-${t.state}">
            <span class="tl-dot" aria-hidden="true"></span>
            <div class="tl-head">
              <span class="tl-year">${escapeHtml(t.year)}</span>
              <span class="tl-phase">${escapeHtml(t.phase)}</span>
              ${t.badge ? `<span class="status-pill ${badgeTone}">${escapeHtml(t.badge)}</span>` : ''}
            </div>
            <ul class="tl-list">
              ${t.items.map((x) => `<li>${escapeHtml(x)}</li>`).join('')}
            </ul>
          </div>
        `;
      })
      .join('');

    // Checklist
    renderChecklist();
  }

  function renderChecklist() {
    const list = data.roadmap.checklist;
    const done = state.checked.size;
    const pct = Math.round((done / list.length) * 100);
    el.checklistProgress.textContent = `${done} / ${list.length}`;
    el.checklistBar.style.width = `${pct}%`;

    el.checklistItems.innerHTML = list
      .map((item) => {
        const isDone = state.checked.has(item.id);
        return `
          <label class="check-item ${isDone ? 'done' : ''}">
            <input type="checkbox" data-check-id="${item.id}" ${isDone ? 'checked' : ''} />
            <div>
              <span class="check-prio">${escapeHtml(item.priority)}</span>
              <span class="check-title">${escapeHtml(item.title)}</span>
              <span class="check-detail">${escapeHtml(item.detail)}</span>
            </div>
          </label>
        `;
      })
      .join('');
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
      `- **Generated:** ${new Date().toISOString().slice(0, 10)} via pqc.list`,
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
  function initTheme() {
    const saved = localStorage.getItem(STORAGE.theme);
    const theme = saved || 'dark';
    document.documentElement.setAttribute('data-theme', theme);
  }

  function hydrateFromHash() {
    const hash = window.location.hash.replace(/^#/, '');
    if (!hash) return;
    if (hash.startsWith('configs/')) {
      const target = hash.slice('configs/'.length);
      if (data.configs.some((c) => c.id === target)) state.activeTargetId = target;
      setView('configs', false);
    } else if (el.views[hash]) {
      setView(hash, false);
    }
  }

  // ---------- Events ----------
  function bindEvents() {
    // Top view tabs
    el.tabBtns.forEach((btn) => {
      btn.addEventListener('click', () => setView(btn.dataset.view));
    });

    document.querySelector('[data-view-link="configs"]').addEventListener('click', (e) => {
      e.preventDefault();
      setView('configs');
    });

    // Rail target selection
    el.railList.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-target-id]');
      if (!btn) return;
      state.activeTargetId = btn.dataset.targetId;
      renderRail();
      renderConfigStage();
      history.replaceState(null, '', `#configs/${state.activeTargetId}`);
    });

    // Mobile target select
    el.mobileTargetSelect.addEventListener('change', (e) => {
      state.activeTargetId = e.target.value;
      renderRail();
      renderConfigStage();
    });

    // Target search
    el.targetSearch.addEventListener('input', (e) => {
      state.targetSearch = e.target.value;
      renderRail();
    });

    // Profile switch
    el.profileSelector.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-profile]');
      if (!btn) return;
      state.profile = btn.dataset.profile;
      renderProfileSelector();
      renderConfigStage();
      renderRoadmapView();
      showToast(`Profile: ${getProfile(state.profile).name}`);
    });

    // Domain & HSTS
    el.domainInput.addEventListener('input', (e) => {
      state.domain = e.target.value;
      renderConfigStage();
      renderRoadmapView();
    });

    el.hstsToggle.addEventListener('change', (e) => {
      state.hsts = e.target.checked;
      renderConfigStage();
    });

    // Tracker filters
    el.trackerGroupTabs.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-tracker-group]');
      if (!btn) return;
      state.trackerGroup = btn.dataset.trackerGroup;
      renderTrackers();
    });

    el.trackerSearch.addEventListener('input', (e) => {
      state.trackerSearch = e.target.value;
      renderTrackers();
    });

    // Algorithm filters
    el.algoFilters.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-algo-filter]');
      if (!btn) return;
      state.algoFilter = btn.dataset.algoFilter;
      el.algoFilters.querySelectorAll('.pill').forEach((p) => p.classList.toggle('active', p === btn));
      renderAlgorithms();
    });

    // Checklist
    el.checklistItems.addEventListener('change', (e) => {
      const cb = e.target.closest('[data-check-id]');
      if (!cb) return;
      if (cb.checked) state.checked.add(cb.dataset.checkId);
      else state.checked.delete(cb.dataset.checkId);
      saveJson(STORAGE.checklist, Array.from(state.checked));
      renderChecklist();
    });

    el.resetChecklistBtn.addEventListener('click', () => {
      state.checked.clear();
      saveJson(STORAGE.checklist, []);
      renderChecklist();
      showToast('Checklist reset');
    });

    // Playbook export & clear
    el.exportBundleBtn.addEventListener('click', exportPlaybook);
    el.clearPlaybookBtn.addEventListener('click', () => {
      state.playbook.clear();
      saveJson(STORAGE.playbook, []);
      renderTopMeta();
      renderRail();
      renderConfigStage();
      showToast('Cleared playbook selection');
    });

    // Theme toggle
    el.themeToggle.addEventListener('click', () => {
      const next = document.documentElement.getAttribute('data-theme') === 'dark' ? 'light' : 'dark';
      document.documentElement.setAttribute('data-theme', next);
      try {
        localStorage.setItem(STORAGE.theme, next);
      } catch {}
    });

    // '/' keyboard shortcut focuses active search box
    document.addEventListener('keydown', (e) => {
      if (e.key === '/' && document.activeElement.tagName !== 'INPUT') {
        e.preventDefault();
        if (state.view === 'configs') el.targetSearch.focus();
        else if (state.view === 'trackers') el.trackerSearch.focus();
      }
    });
  }

  // ---------- Bootstrap ----------
  async function init() {
    initTheme();
    try {
      await loadAllData();
      hydrateFromHash();
      renderTopMeta();
      renderProfileSelector();
      renderRail();
      renderConfigStage();
      renderTrackers();
      renderAlgorithms();
      renderRoadmapView();
      bindEvents();
    } catch (err) {
      el.loadError.hidden = false;
      el.loadError.textContent = `Could not load JSON data files (${err.message}). Serve this folder over HTTP (e.g. python3 -m http.server) or GitHub Pages.`;
    }
  }

  init();
})();
