// PQC.LIST — Interactive Controller, Syntax Highlighter & Playbook Exporter
(function () {
  'use strict';

  const { PROFILES, ALGORITHMS, TIMELINE, CHECKLIST, CATEGORIES, CONFIGS } = window.PQC_DATA;

  const STORAGE_KEYS = {
    theme: 'pqclist_theme',
    checklist: 'pqclist_checklist_v1',
    playbook: 'pqclist_playbook_v1'
  };

  const state = {
    profile: 'hybrid',
    domain: 'example.com',
    hsts: true,
    category: 'all',
    search: '',
    algoFilter: 'all',
    playbook: new Set(loadJson(STORAGE_KEYS.playbook, [])),
    checked: new Set(loadJson(STORAGE_KEYS.checklist, []))
  };

  // DOM References
  const el = {
    countdown: document.getElementById('cnsaCountdown'),
    statTargets: document.getElementById('statTargets'),
    profileSelector: document.getElementById('profileSelector'),
    domainInput: document.getElementById('domainInput'),
    hstsToggle: document.getElementById('hstsToggle'),
    searchInput: document.getElementById('searchInput'),
    sidebarNav: document.getElementById('sidebarNav'),
    clearSelectionBtn: document.getElementById('clearSelectionBtn'),
    profileBanner: document.getElementById('profileBanner'),
    categoryTabs: document.getElementById('categoryTabs'),
    configsGrid: document.getElementById('configsGrid'),
    emptyState: document.getElementById('emptyState'),
    emptyQuery: document.getElementById('emptyQuery'),
    resetFiltersBtn: document.getElementById('resetFiltersBtn'),
    algoFilters: document.getElementById('algoFilters'),
    algoTableBody: document.getElementById('algoTableBody'),
    verifyDomainLabel: document.getElementById('verifyDomainLabel'),
    verifyGrid: document.getElementById('verifyGrid'),
    timelineList: document.getElementById('timelineList'),
    checklistItems: document.getElementById('checklistItems'),
    checklistProgress: document.getElementById('checklistProgress'),
    checklistBar: document.getElementById('checklistBar'),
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
      // Ignore storage quota / privacy mode errors
    }
  }

  function escapeHtml(str) {
    return String(str)
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  function sanitizeDomain(raw) {
    const cleaned = String(raw || '')
      .trim()
      .replace(/^https?:\/\//i, '')
      .replace(/\/.*$/, '')
      .replace(/[^a-zA-Z0-9.-]/g, '');
    return cleaned || 'example.com';
  }

  function showToast(message) {
    el.toast.textContent = message;
    el.toast.classList.add('show');
    clearTimeout(toastTimer);
    toastTimer = setTimeout(() => el.toast.classList.remove('show'), 2200);
  }

  async function copyText(text, triggerBtn, label = 'Copied to clipboard') {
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
      if (triggerBtn) {
        const orig = triggerBtn.innerHTML;
        triggerBtn.classList.add('copied');
        triggerBtn.textContent = 'Copied!';
        setTimeout(() => {
          triggerBtn.classList.remove('copied');
          triggerBtn.innerHTML = orig;
        }, 1500);
      }
      showToast(label);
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

  // Zero-dependency line-by-line syntax highlighter with PQC primitive emphasis
  const PQC_TOKEN_RE =
    /\b(X25519MLKEM768|SecP256r1MLKEM768|SecP384r1MLKEM1024|MLKEM1024|MLKEM768|ML-KEM-1024|ML-KEM-768|ML-KEM|ML-DSA-87|ML-DSA-65|ML-DSA|SLH-DSA(?:-[A-Z0-9]+)?|mlkem768x25519-sha256|sntrup761x25519-sha512(?:@openssh\.com)?|ke1_mlkem1024|ke1_mlkem768|ELBSecurityPolicy-[A-Za-z0-9-]+PQ-[0-9-]+|TLS1\.3_2025|TLSv1\.3|VersionTLS13|TLSv1_3|TLS_1_3|TLS13|TLS_AES_256_GCM_SHA384|TLS_CHACHA20_POLY1305_SHA256|GenerateKey1024|GenerateKey768|ML_KEM_1024|ML_KEM_768|ML_DSA_87|ML_DSA_65|ml-kem-1024|ml-kem-768|ml-dsa-87|ml-dsa-65)\b/g;

  const DIRECTIVE_RE =
    /^(\s*)(server_name|listen|ssl_protocols|ssl_ecdh_curve|ssl_conf_command|ssl_ciphers|ssl_prefer_server_ciphers|ssl_certificate(?:_key)?|ssl_session_[a-z_]+|add_header|proxy_pass|SSLEngine|SSLProtocol|SSLCipherSuite|SSLHonorCipherOrder|SSLOpenSSLConfCmd|SSLCertificate(?:Key)?File|SSLSessionTickets|Header|Protocols|ServerName|ssl-default-(?:bind|server)-[a-z-]+|bind|KexAlgorithms|Ciphers|MACs|HostKeyAlgorithms|PasswordAuthentication|PermitRootLogin|tls_eecdh_auto_curves|smtpd_tls_[a-z_]+|smtp_tls_[a-z_]+|MinProtocol|Groups|Ciphersuites|resource|ssl_policy|minimum_protocol_version|minVersion|curvePreferences|ecdh_curves|tls_minimum_protocol_version|tls_maximum_protocol_version|protocols|curves|proposals|esp_proposals|fragmentation)\b/;

  function highlightCode(raw) {
    return raw
      .split('\n')
      .map((line) => {
        const trimmed = line.trimStart();
        // Full-line comments (# or //)
        if (trimmed.startsWith('#') || trimmed.startsWith('//')) {
          return `<span class="syn-comment">${escapeHtml(line)}</span>`;
        }

        // Split inline comment (# ...) if not inside quotes
        let codePart = line;
        let commentPart = '';
        const hashIdx = line.search(/\s+#\s/);
        const slashIdx = line.search(/\s+\/\/\s/);
        const splitIdx =
          hashIdx >= 0 && slashIdx >= 0
            ? Math.min(hashIdx, slashIdx)
            : Math.max(hashIdx, slashIdx);

        if (splitIdx > -1) {
          codePart = line.slice(0, splitIdx);
          commentPart = line.slice(splitIdx);
        }

        let html = escapeHtml(codePart);

        // Highlight directive keys at start of line
        html = html.replace(DIRECTIVE_RE, '$1<span class="syn-key">$2</span>');

        // Highlight quoted strings
        html = html.replace(/(&quot;[^&]*?&quot;|&#39;[^&]*?&#39;)/g, '<span class="syn-string">$1</span>');

        // Highlight PQC algorithms & TLS 1.3 identifiers cleanly (even inside strings)
        html = html.replace(PQC_TOKEN_RE, '<span class="syn-pqc">$1</span>');

        if (commentPart) {
          html += `<span class="syn-comment">${escapeHtml(commentPart)}</span>`;
        }
        return html;
      })
      .join('\n');
  }

  // ---------- Countdown to Jan 1, 2027 CNSA 2.0 NSS Gate ----------
  function renderCountdown() {
    const target = new Date('2027-01-01T00:00:00Z');
    const now = new Date();
    const diffDays = Math.ceil((target - now) / (1000 * 60 * 60 * 24));
    if (diffDays > 0) {
      el.countdown.textContent = `${diffDays} days until Jan 1, 2027 CNSA 2.0 NSS acquisition mandate.`;
    } else {
      el.countdown.textContent = `Jan 1, 2027 CNSA 2.0 NSS new-acquisition mandate is now in effect.`;
    }
  }

  // ---------- Profile Banner ----------
  function renderProfileBanner() {
    const p = PROFILES[state.profile];
    const toneClass =
      p.badgeTone === 'amber' ? 'tone-amber' : p.badgeTone === 'slate' ? 'tone-slate' : '';
    const badgeClass = `badge-${p.badgeTone}`;

    el.profileBanner.className = `profile-banner ${toneClass}`;
    el.profileBanner.innerHTML = `
      <div class="profile-banner-top">
        <div class="profile-title-row">
          <h3>Active Profile: ${escapeHtml(p.name)}</h3>
          <span class="badge ${badgeClass}">${escapeHtml(p.badge)}</span>
        </div>
        <button type="button" class="btn btn-outline btn-xs" id="copyGroupsBtn">
          Copy TLS Groups String
        </button>
      </div>
      <p>${escapeHtml(p.summary)}</p>
      <div class="profile-specs">
        <span class="spec-chip"><strong>Min TLS</strong> <code>${escapeHtml(p.tlsMin)}</code></span>
        <span class="spec-chip"><strong>Primary KEX</strong> <code>${escapeHtml(p.kexPrimary)}</code></span>
        <span class="spec-chip"><strong>OpenSSL Groups</strong> <code>${escapeHtml(p.tlsGroups)}</code></span>
      </div>
    `;

    document.getElementById('copyGroupsBtn').addEventListener('click', (e) => {
      copyText(p.tlsGroups, e.currentTarget, 'Copied OpenSSL TLS groups string');
    });
  }

  // ---------- Category Filter Tabs ----------
  function renderCategoryTabs() {
    el.categoryTabs.innerHTML = CATEGORIES.map((cat) => {
      const count =
        cat.id === 'all'
          ? CONFIGS.length
          : CONFIGS.filter((c) => c.category === cat.id).length;
      const active = state.category === cat.id ? 'active' : '';
      return `<button type="button" class="pill-btn ${active}" role="tab" aria-selected="${
        state.category === cat.id
      }" data-category="${cat.id}">${escapeHtml(cat.short)} (${count})</button>`;
    }).join('');
  }

  // ---------- Sidebar Index ----------
  function renderSidebar() {
    const grouped = CATEGORIES.filter((c) => c.id !== 'all');
    el.sidebarNav.innerHTML =
      grouped
        .map((cat) => {
          const items = CONFIGS.filter((cfg) => cfg.category === cat.id);
          return `
            <div class="sidebar-group">
              <div class="sidebar-group-title">${escapeHtml(cat.label)}</div>
              ${items
                .map((item) => {
                  const inBundle = state.playbook.has(item.id);
                  return `<a href="#cfg-${item.id}" class="sidebar-link ${
                    inBundle ? 'selected' : ''
                  }" data-jump="${item.id}">
                    <span>${escapeHtml(item.name)}</span>
                    ${inBundle ? '<span class="sidebar-check">✓</span>' : ''}
                  </a>`;
                })
                .join('')}
            </div>
          `;
        })
        .join('') +
      `<div class="sidebar-group">
        <div class="sidebar-group-title">Reference</div>
        <a href="#algorithms" class="sidebar-link">Algorithm Matrix</a>
        <a href="#verify" class="sidebar-link">Verification Toolkit</a>
        <a href="#roadmap" class="sidebar-link">CNSA 2.0 Roadmap</a>
      </div>`;

    el.clearSelectionBtn.hidden = state.playbook.size === 0;
    el.bundleCount.textContent = String(state.playbook.size);
    el.bundleCount.classList.toggle('has-items', state.playbook.size > 0);
  }

  // ---------- Config Cards ----------
  function getFilteredConfigs() {
    const q = state.search.trim().toLowerCase();
    return CONFIGS.filter((cfg) => {
      if (state.category !== 'all' && cfg.category !== state.category) return false;
      if (!q) return true;
      const hay = [cfg.name, cfg.summary, cfg.minVersion, cfg.supportLabel, ...cfg.tags]
        .join(' ')
        .toLowerCase();
      return hay.includes(q);
    });
  }

  function supportBadgeTone(level) {
    if (level === 'default') return 'badge-emerald';
    if (level === 'native') return 'badge-emerald';
    if (level === 'hybrid') return 'badge-amber';
    return 'badge-slate';
  }

  function renderConfigs() {
    const ctx = {
      profile: state.profile,
      domain: sanitizeDomain(state.domain),
      hsts: state.hsts
    };

    const list = getFilteredConfigs();
    el.emptyState.hidden = list.length > 0;
    el.emptyQuery.textContent = state.search || state.category;

    el.configsGrid.innerHTML = list
      .map((cfg) => {
        const code = cfg.render(ctx);
        const verifyCmd = cfg.verify(ctx);
        const inBundle = state.playbook.has(cfg.id);

        return `
          <article class="config-card ${inBundle ? 'in-playbook' : ''}" id="cfg-${cfg.id}">
            <div class="card-head">
              <div class="card-title-block">
                <div class="card-title-row">
                  <h3 class="card-title">${escapeHtml(cfg.name)}</h3>
                  <a href="#cfg-${cfg.id}" class="card-anchor" aria-label="Permalink to ${escapeHtml(cfg.name)}">#</a>
                  <span class="badge ${supportBadgeTone(cfg.supportLevel)}">${escapeHtml(cfg.supportLabel)}</span>
                  <span class="badge badge-slate">${escapeHtml(cfg.minVersion)}</span>
                </div>
                <p class="card-summary">${escapeHtml(cfg.summary)}</p>
              </div>
              <div class="card-meta-actions">
                <button
                  type="button"
                  class="btn btn-outline playbook-toggle ${inBundle ? 'active' : ''}"
                  data-playbook="${cfg.id}"
                  aria-pressed="${inBundle}"
                >
                  ${inBundle ? '✓ In Playbook' : '+ Playbook'}
                </button>
              </div>
            </div>

            <div class="code-window">
              <div class="code-bar">
                <div class="code-meta">
                  <span class="code-filename">${escapeHtml(cfg.filename)}</span>
                  <span class="code-req">${escapeHtml(PROFILES[state.profile].name)}</span>
                </div>
                <div class="code-actions">
                  <button type="button" class="code-btn" data-copy-config="${cfg.id}">Copy</button>
                  <button type="button" class="code-btn" data-download-config="${cfg.id}">Download</button>
                </div>
              </div>
              <pre class="code-pre"><code>${highlightCode(code)}</code></pre>
            </div>

            <div class="card-foot">
              <div class="verify-strip">
                <div class="verify-left">
                  <span class="verify-label">Verify</span>
                  <code class="verify-cmd">${escapeHtml(verifyCmd)}</code>
                </div>
                <button type="button" class="btn btn-outline btn-xs" data-copy-verify="${cfg.id}">Copy</button>
              </div>
              <div class="gotcha-note">
                <span class="gotcha-tag">NOTE</span>
                <span>${escapeHtml(cfg.gotcha)}</span>
              </div>
            </div>
          </article>
        `;
      })
      .join('');
  }

  // ---------- Algorithm Matrix ----------
  function renderAlgorithms() {
    const filtered = ALGORITHMS.filter((a) => {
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
            ? 'badge-amber'
            : a.status === 'recommended'
            ? 'badge-emerald'
            : a.status === 'deprecated'
            ? 'badge-crimson'
            : 'badge-slate';
        return `
          <tr>
            <td>
              <span class="algo-name">${escapeHtml(a.name)}</span>
              <span class="algo-former">${escapeHtml(a.former)}</span>
            </td>
            <td><code class="inline-code">${escapeHtml(a.standard)}</code></td>
            <td>
              <div>${escapeHtml(a.category)}</div>
              <span class="algo-former">${escapeHtml(a.family)} · ${escapeHtml(a.nistLevel)}</span>
            </td>
            <td class="algo-size">
              <div>PK: ${escapeHtml(a.pubKeyBytes)}</div>
              <div class="algo-former">Wire: ${escapeHtml(a.sigOrCtBytes)}</div>
            </td>
            <td><span class="badge ${tone}">${escapeHtml(a.statusLabel)}</span></td>
            <td>
              <span class="algo-replaces">${escapeHtml(a.replaces)}</span>
              <span class="algo-notes">${escapeHtml(a.notes)}</span>
            </td>
          </tr>
        `;
      })
      .join('');
  }

  // ---------- Verification Toolkit ----------
  function renderVerifyToolkit() {
    const domain = sanitizeDomain(state.domain);
    const group = state.profile === 'cnsa2' ? 'SecP384r1MLKEM1024' : 'X25519MLKEM768';
    el.verifyDomainLabel.textContent = domain;

    const checks = [
      {
        title: '1. Probe Negotiated TLS 1.3 ML-KEM Group',
        desc: 'Verifies live hybrid post-quantum key exchange using OpenSSL 3.5+. Look for "Negotiated TLS1.3 group: ' + group + '".',
        cmd: `openssl s_client -connect ${domain}:443 -servername ${domain} -tls1_3 -groups ${group} -brief`
      },
      {
        title: '2. Middlebox & 1.4 KB ClientHello Fragmentation Test',
        desc: 'Hybrid ML-KEM ClientHello packets span ~1,400 bytes (2 TCP segments). Compare response time vs classical X25519 to detect silent firewall drops.',
        cmd: `time openssl s_client -connect ${domain}:443 -servername ${domain} -tls1_3 -groups X25519MLKEM768 </dev/null 2>&1 | grep -E "Negotiated|Protocol|Cipher"`
      },
      {
        title: '3. Audit OpenSSH Post-Quantum KEX',
        desc: 'Checks whether your bastion or SSH server negotiates FIPS 203 mlkem768x25519-sha256 without falling back to classical curve25519.',
        cmd: `ssh -o BatchMode=yes -o ConnectTimeout=5 -vv ${domain} 2>&1 | grep -E "kex: algorithm:|WARNING: connection is not"`
      },
      {
        title: '4. Quick CBOM Inventory (Local Certs & Key Types)',
        desc: 'Scans /etc/ssl or a target directory for quantum-vulnerable RSA/ECDSA keys and prints certificate algorithms & expiration dates.',
        cmd: `find /etc/ssl/certs -maxdepth 2 -name "*.pem" -o -name "*.crt" 2>/dev/null | xargs -I{} sh -c 'echo "=== {} ==="; openssl x509 -in "{}" -noout -subject -text 2>/dev/null | grep -E "Public Key Algorithm|Signature Algorithm|Not After" | head -n 3'`
      }
    ];

    el.verifyGrid.innerHTML = checks
      .map(
        (chk, i) => `
        <div class="verify-card">
          <div class="verify-card-head">
            <h3>${escapeHtml(chk.title)}</h3>
            <button type="button" class="btn btn-outline btn-xs" data-copy-toolkit="${i}">Copy</button>
          </div>
          <p>${escapeHtml(chk.desc)}</p>
          <div class="verify-code-box">${escapeHtml(chk.cmd)}</div>
        </div>
      `
      )
      .join('');

    el.verifyGrid.querySelectorAll('[data-copy-toolkit]').forEach((btn) => {
      btn.addEventListener('click', () => {
        const idx = Number(btn.getAttribute('data-copy-toolkit'));
        copyText(checks[idx].cmd, btn, 'Copied verification command');
      });
    });
  }

  // ---------- CNSA 2.0 Timeline & Interactive Checklist ----------
  function renderTimeline() {
    el.timelineList.innerHTML = TIMELINE.map((t) => {
      const badge =
        t.state === 'current'
          ? '<span class="badge badge-amber">NOW</span>'
          : t.state === 'upcoming'
          ? '<span class="badge badge-crimson">NEXT GATE</span>'
          : '';
      return `
        <div class="timeline-item state-${t.state}">
          <span class="timeline-dot" aria-hidden="true"></span>
          <div class="timeline-head">
            <span class="timeline-year">${escapeHtml(t.year)}</span>
            <span class="timeline-phase">${escapeHtml(t.phase)}</span>
            ${badge}
          </div>
          <ul class="timeline-ul">
            ${t.items.map((item) => `<li>${escapeHtml(item)}</li>`).join('')}
          </ul>
        </div>
      `;
    }).join('');
  }

  function renderChecklist() {
    const doneCount = state.checked.size;
    const total = CHECKLIST.length;
    const pct = Math.round((doneCount / total) * 100);

    el.checklistProgress.textContent = `${doneCount} / ${total} Complete`;
    el.checklistBar.style.width = `${pct}%`;

    el.checklistItems.innerHTML = CHECKLIST.map((item) => {
      const isDone = state.checked.has(item.id);
      return `
        <label class="check-row ${isDone ? 'done' : ''}">
          <input type="checkbox" data-check-id="${item.id}" ${isDone ? 'checked' : ''} />
          <div>
            <span class="check-priority">${escapeHtml(item.priority)}</span>
            <span class="check-title">${escapeHtml(item.title)}</span>
            <span class="check-detail">${escapeHtml(item.detail)}</span>
          </div>
        </label>
      `;
    }).join('');
  }

  // ---------- Export Multi-Service Markdown Playbook ----------
  function exportPlaybook() {
    const selectedIds =
      state.playbook.size > 0
        ? Array.from(state.playbook)
        : getFilteredConfigs()
            .slice(0, 5)
            .map((c) => c.id);

    const ctx = {
      profile: state.profile,
      domain: sanitizeDomain(state.domain),
      hsts: state.hsts
    };
    const p = PROFILES[state.profile];
    const items = CONFIGS.filter((c) => selectedIds.includes(c.id));

    const lines = [
      `# Post-Quantum Migration Playbook — ${ctx.domain}`,
      ``,
      `- **Generated by:** PQC.LIST (${new Date().toISOString().slice(0, 10)})`,
      `- **Security Profile:** ${p.name} (${p.badge})`,
      `- **Minimum TLS:** ${p.tlsMin}`,
      `- **Primary KEX:** ${p.kexPrimary}`,
      `- **OpenSSL Groups:** \`${p.tlsGroups}\``,
      `- **Reference:** NSA Press Release 4662430 (Dec 2, 2026) — CNSA 2.0 Immediate Transition`,
      ``,
      `> ${state.playbook.size === 0 ? 'Tip: Select specific stack targets with "+ Playbook" to customize this bundle. Defaulting to top visible targets.' : `Custom stack bundle containing ${items.length} selected target(s).`}`,
      ``,
      `---`,
      ``
    ];

    items.forEach((cfg) => {
      lines.push(`## ${cfg.name}`);
      lines.push(`- **Minimum Version:** ${cfg.minVersion}`);
      lines.push(`- **Support Status:** ${cfg.supportLabel}`);
      lines.push(`- **Filename:** \`${cfg.filename}\``);
      lines.push(`- **Important Note:** ${cfg.gotcha}`);
      lines.push(``);
      lines.push('```' + cfg.lang);
      lines.push(cfg.render(ctx));
      lines.push('```');
      lines.push(``);
      lines.push(`**Verify:**`);
      lines.push('```bash');
      lines.push(cfg.verify(ctx));
      lines.push('```');
      lines.push(``);
      lines.push(`---`);
      lines.push(``);
    });

    downloadFile(
      `pqc-migration-playbook-${ctx.domain}.md`,
      lines.join('\n'),
      'text/markdown;charset=utf-8'
    );
  }

  // ---------- Theme Handling ----------
  function initTheme() {
    const saved = localStorage.getItem(STORAGE_KEYS.theme);
    const prefersDark =
      window.matchMedia && window.matchMedia('(prefers-color-scheme: dark)').matches;
    const theme = saved || (prefersDark ? 'dark' : 'light');
    document.documentElement.setAttribute('data-theme', theme);
  }

  function toggleTheme() {
    const current = document.documentElement.getAttribute('data-theme');
    const next = current === 'dark' ? 'light' : 'dark';
    document.documentElement.setAttribute('data-theme', next);
    try {
      localStorage.setItem(STORAGE_KEYS.theme, next);
    } catch {
      // ignore
    }
  }

  // ---------- URL Query Sync ----------
  function hydrateFromUrl() {
    const params = new URLSearchParams(window.location.search);
    const prof = params.get('profile');
    if (prof && PROFILES[prof]) state.profile = prof;
    const dom = params.get('domain');
    if (dom) {
      state.domain = sanitizeDomain(dom);
      el.domainInput.value = state.domain;
    }
    syncProfileButtons();
  }

  function syncProfileButtons() {
    el.profileSelector.querySelectorAll('.seg-btn').forEach((btn) => {
      const active = btn.dataset.profile === state.profile;
      btn.classList.toggle('active', active);
      btn.setAttribute('aria-checked', String(active));
    });
  }

  // ---------- Event Bindings ----------
  function bindEvents() {
    // Profile switcher
    el.profileSelector.addEventListener('click', (e) => {
      const btn = e.target.closest('.seg-btn');
      if (!btn) return;
      state.profile = btn.dataset.profile;
      syncProfileButtons();
      renderProfileBanner();
      renderConfigs();
      renderVerifyToolkit();
      showToast(`Switched to ${PROFILES[state.profile].name}`);
    });

    // Domain input
    el.domainInput.addEventListener('input', (e) => {
      state.domain = e.target.value;
      renderConfigs();
      renderVerifyToolkit();
    });

    // HSTS toggle
    el.hstsToggle.addEventListener('change', (e) => {
      state.hsts = e.target.checked;
      renderConfigs();
    });

    // Search input
    el.searchInput.addEventListener('input', (e) => {
      state.search = e.target.value;
      renderConfigs();
    });

    // Keyboard shortcuts: '/' focuses search, Escape clears
    document.addEventListener('keydown', (e) => {
      if (
        e.key === '/' &&
        document.activeElement.tagName !== 'INPUT' &&
        document.activeElement.tagName !== 'TEXTAREA'
      ) {
        e.preventDefault();
        el.searchInput.focus();
      } else if (e.key === 'Escape' && document.activeElement === el.searchInput) {
        state.search = '';
        el.searchInput.value = '';
        el.searchInput.blur();
        renderConfigs();
      }
    });

    // Category tabs
    el.categoryTabs.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-category]');
      if (!btn) return;
      state.category = btn.dataset.category;
      renderCategoryTabs();
      renderConfigs();
    });

    // Reset filters
    el.resetFiltersBtn.addEventListener('click', () => {
      state.category = 'all';
      state.search = '';
      el.searchInput.value = '';
      renderCategoryTabs();
      renderConfigs();
    });

    // Config card actions (Copy, Download, Verify Copy, Playbook Toggle)
    el.configsGrid.addEventListener('click', (e) => {
      const ctx = {
        profile: state.profile,
        domain: sanitizeDomain(state.domain),
        hsts: state.hsts
      };

      const copyBtn = e.target.closest('[data-copy-config]');
      if (copyBtn) {
        const cfg = CONFIGS.find((c) => c.id === copyBtn.dataset.copyConfig);
        if (cfg) copyText(cfg.render(ctx), copyBtn, `Copied ${cfg.name} config`);
        return;
      }

      const dlBtn = e.target.closest('[data-download-config]');
      if (dlBtn) {
        const cfg = CONFIGS.find((c) => c.id === dlBtn.dataset.downloadConfig);
        if (cfg) downloadFile(cfg.filename, cfg.render(ctx));
        return;
      }

      const verifyBtn = e.target.closest('[data-copy-verify]');
      if (verifyBtn) {
        const cfg = CONFIGS.find((c) => c.id === verifyBtn.dataset.copyVerify);
        if (cfg) copyText(cfg.verify(ctx), verifyBtn, `Copied ${cfg.name} verify command`);
        return;
      }

      const pbBtn = e.target.closest('[data-playbook]');
      if (pbBtn) {
        const id = pbBtn.dataset.playbook;
        if (state.playbook.has(id)) {
          state.playbook.delete(id);
        } else {
          state.playbook.add(id);
        }
        saveJson(STORAGE_KEYS.playbook, Array.from(state.playbook));
        renderSidebar();
        renderConfigs();
      }
    });

    // Sidebar jump resets category filter if target is hidden
    el.sidebarNav.addEventListener('click', (e) => {
      const link = e.target.closest('[data-jump]');
      if (!link) return;
      if (state.category !== 'all' || state.search) {
        state.category = 'all';
        state.search = '';
        el.searchInput.value = '';
        renderCategoryTabs();
        renderConfigs();
      }
    });

    // Clear playbook selection
    el.clearSelectionBtn.addEventListener('click', () => {
      state.playbook.clear();
      saveJson(STORAGE_KEYS.playbook, []);
      renderSidebar();
      renderConfigs();
      showToast('Cleared playbook selection');
    });

    // Export playbook
    el.exportBundleBtn.addEventListener('click', exportPlaybook);

    // Algorithm filters
    el.algoFilters.addEventListener('click', (e) => {
      const btn = e.target.closest('[data-algo-filter]');
      if (!btn) return;
      state.algoFilter = btn.dataset.algoFilter;
      el.algoFilters.querySelectorAll('.pill-btn').forEach((b) => {
        b.classList.toggle('active', b === btn);
      });
      renderAlgorithms();
    });

    // Checklist checkboxes
    el.checklistItems.addEventListener('change', (e) => {
      const cb = e.target.closest('[data-check-id]');
      if (!cb) return;
      const id = cb.dataset.checkId;
      if (cb.checked) state.checked.add(id);
      else state.checked.delete(id);
      saveJson(STORAGE_KEYS.checklist, Array.from(state.checked));
      renderChecklist();
    });

    // Reset checklist
    el.resetChecklistBtn.addEventListener('click', () => {
      state.checked.clear();
      saveJson(STORAGE_KEYS.checklist, []);
      renderChecklist();
      showToast('Checklist reset');
    });

    // Theme toggle
    el.themeToggle.addEventListener('click', toggleTheme);
  }

  // ---------- Bootstrap ----------
  function init() {
    initTheme();
    hydrateFromUrl();
    el.statTargets.textContent = String(CONFIGS.length);
    renderCountdown();
    renderProfileBanner();
    renderCategoryTabs();
    renderSidebar();
    renderConfigs();
    renderAlgorithms();
    renderVerifyToolkit();
    renderTimeline();
    renderChecklist();
    bindEvents();
  }

  init();
})();
