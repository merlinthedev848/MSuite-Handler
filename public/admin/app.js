function initApp() {

  // Central State Registers (Declared at top of initApp to avoid any TDZ / hoisting issues)
  let cachedExtensions = [];
  let cachedPbxInstances = [];
  let selectedPbxId = "";
  let cachedPbxConfig = null;
  let cachedHandsets = [];
  let cachedRouters = [];
  let cachedUsers = [];
  let cachedDiscoveredDevices = [];
  let cachedAddressBooks = [];
  let activeAddressBookId = null;
  let activeAddressBookData = null;
  let selectedModalExtensions = new Set();
  let activePaletteIndex = 0;
  let paletteItemsList = [];

  // Global Clipboard Helper
  window.copyToClipboard = function(text, msg = 'Copied to clipboard!') {
    if (navigator.clipboard && navigator.clipboard.writeText) {
      navigator.clipboard.writeText(text).then(() => {
        window.showToast(msg, 'success');
      }).catch(() => {
        window.showToast('Copied: ' + text, 'info');
      });
    } else {
      window.showToast('Copied: ' + text, 'info');
    }
  };

  // Reusable Pagination Controller
  function renderPagination(prefix, total, currentPage, pageSize, onPageChangeName) {
    const footer = document.getElementById(prefix + 'Pagination');
    const infoEl = document.getElementById(prefix + 'PaginationInfo');
    const btnsEl = document.getElementById(prefix + 'PaginationBtns');
    if (!footer || !infoEl || !btnsEl) return;

    if (total === 0) {
      footer.style.display = 'none';
      return;
    }
    footer.style.display = 'flex';

    const numericSize = pageSize === 'all' ? total : parseInt(pageSize, 10);
    const totalPages = Math.max(1, Math.ceil(total / numericSize));
    const start = (currentPage - 1) * numericSize + 1;
    const end = Math.min(start + numericSize - 1, total);

    infoEl.textContent = 'Showing ' + start + '–' + end + ' of ' + total;

    if (totalPages <= 1) {
      btnsEl.innerHTML = '';
      return;
    }

    let html = '';
    html += '<button class="pagination-btn" ' + (currentPage === 1 ? 'disabled' : '') + ' onclick="' + onPageChangeName + '(' + (currentPage - 1) + ')" aria-label="Previous page">&lsaquo;</button>';

    let startPage = Math.max(1, currentPage - 2);
    let endPage = Math.min(totalPages, startPage + 4);
    if (endPage - startPage < 4) {
      startPage = Math.max(1, endPage - 4);
    }

    if (startPage > 1) {
      html += '<button class="pagination-btn" onclick="' + onPageChangeName + '(1)">1</button>';
      if (startPage > 2) html += '<span style="padding: 0 4px; color: #94a3b8;">…</span>';
    }

    for (let p = startPage; p <= endPage; p++) {
      html += '<button class="pagination-btn ' + (p === currentPage ? 'active' : '') + '" onclick="' + onPageChangeName + '(' + p + ')">' + p + '</button>';
    }

    if (endPage < totalPages) {
      if (endPage < totalPages - 1) html += '<span style="padding: 0 4px; color: #94a3b8;">…</span>';
      html += '<button class="pagination-btn" onclick="' + onPageChangeName + '(' + totalPages + ')">' + totalPages + '</button>';
    }

    html += '<button class="pagination-btn" ' + (currentPage === totalPages ? 'disabled' : '') + ' onclick="' + onPageChangeName + '(' + (currentPage + 1) + ')" aria-label="Next page">&rsaquo;</button>';

    btnsEl.innerHTML = html;
  }

  // --------------------------------------------------------------------------

  // Elegant Non-Intrusive Toast System

  // --------------------------------------------------------------------------

  window.showToast = function(message, type = 'info', duration = 3000) {

    const container = document.getElementById('toastContainer');

    if (!container) {

      console.log(`[Toast ${type}]: ${message}`);

      return;

    }

    const toast = document.createElement('div');

    toast.className = `toast toast-${type}`;

    let icon = '';

    if (type === 'success') icon = '';

    else if (type === 'error') icon = '';

    else if (type === 'warning') icon = '';



    const iconSpan = document.createElement('span');
    iconSpan.textContent = icon;
    const messageSpan = document.createElement('span');
    messageSpan.textContent = String(message ?? '');

    toast.appendChild(iconSpan);
    toast.appendChild(document.createTextNode(' '));
    toast.appendChild(messageSpan);

    container.appendChild(toast);



    setTimeout(() => {

      toast.style.opacity = '0';

      toast.style.transform = 'translateY(-6px)';

      setTimeout(() => toast.remove(), 250);

    }, duration);

  };



  // --------------------------------------------------------------------------

  // 1. Authentication & Session Management (Session Tokens + RBAC)

  // --------------------------------------------------------------------------

  const modalLogin = document.getElementById('modalLogin');

  const formLogin = document.getElementById('formLogin');

  const loginError = document.getElementById('loginError');



  let currentUser = null;



  let inMemoryStorage = {};



  function getAuthToken() {

    try {

      return sessionStorage.getItem('ckm_admin_token') || localStorage.getItem('ckm_admin_token') || inMemoryStorage['ckm_admin_token'] || '';

    } catch {

      return inMemoryStorage['ckm_admin_token'] || '';

    }

  }



  function getStoredUser() {

    try {

      const u = sessionStorage.getItem('ckm_admin_user') || localStorage.getItem('ckm_admin_user') || inMemoryStorage['ckm_admin_user'];

      return u ? JSON.parse(u) : null;

    } catch {

      try {

        const u = inMemoryStorage['ckm_admin_user'];

        return u ? JSON.parse(u) : null;

      } catch { return null; }

    }

  }



  function setAuthSession(token, user, persist = true) {

    if (token) {

      try { sessionStorage.setItem('ckm_admin_token', token); } catch {}

      try { if (user) sessionStorage.setItem('ckm_admin_user', JSON.stringify(user)); } catch {}

      if (persist) {

        try { localStorage.setItem('ckm_admin_token', token); } catch {}

        try { if (user) localStorage.setItem('ckm_admin_user', JSON.stringify(user)); } catch {}

      }

      inMemoryStorage['ckm_admin_token'] = token;

      if (user) inMemoryStorage['ckm_admin_user'] = JSON.stringify(user);

    } else {

      try { sessionStorage.removeItem('ckm_admin_token'); } catch {}

      try { sessionStorage.removeItem('ckm_admin_user'); } catch {}

      try { localStorage.removeItem('ckm_admin_token'); } catch {}

      try { localStorage.removeItem('ckm_admin_user'); } catch {}

      delete inMemoryStorage['ckm_admin_token'];

      delete inMemoryStorage['ckm_admin_user'];

    }

    currentUser = user || null;

    applyUserPermissions();

  }

  window.setAuthSession = setAuthSession;



  function showLogin() {

    if (modalLogin) modalLogin.classList.remove('hidden');

  }



  function hideLogin() {

    if (modalLogin) modalLogin.classList.add('hidden');

    if (loginError) loginError.classList.add('hidden');

  }



  // Granular Permission Checker

  window.hasPerm = (perm) => {

    if (!currentUser) return false;

    if (currentUser.role === 'superadmin') return true;

    const p = currentUser.permissions || [];

    return p.includes('*') || p.includes(perm);

  };



  window.escapeHtml = function(str) {

    if (str === null || str === undefined) return '';

    return String(str)

      .replace(/&/g, '&amp;')

      .replace(/</g, '&lt;')

      .replace(/>/g, '&gt;')

      .replace(/"/g, '&quot;')

      .replace(/'/g, '&#039;');

  };

  window.jsAttr = function(str) {
    return String(str ?? '')
      .replace(/\\/g, '\\\\')
      .replace(/'/g, '\\\'')
      .replace(/"/g, '\\x22')
      .replace(/&/g, '&amp;')
      .replace(/\r/g, '')
      .replace(/\n/g, ' ')
      .replace(/</g, '\\u003c')
      .replace(/>/g, '\\u003e');
  };



  function applyUserPermissions() {

    const roleBadge = document.getElementById('userRoleBadge');

    if (currentUser) {

      if (roleBadge) {

        roleBadge.textContent = `${currentUser.displayName || currentUser.username} (${(currentUser.role || 'user').toUpperCase()})`;

      }



      // Hide or show Users tab based on manage_users permission

      const usersNav = document.getElementById('navBtnUsers');

      if (usersNav) {

        usersNav.style.display = hasPerm('manage_users') ? 'flex' : 'none';

      }

    } else {

      if (roleBadge) roleBadge.textContent = 'Not Authenticated';

    }

  }



  // Handle Login Submission

  formLogin?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const u = document.getElementById('loginUsername').value.trim();

    const p = document.getElementById('loginPassword').value;

    if (!u || !p) return;



    try {

      const res = await fetch('/api/admin/login', {

        method: 'POST',

        headers: { 'Content-Type': 'application/json' },

        body: JSON.stringify({ username: u, password: p })

      });



      const data = await res.json();

      if (res.ok && data.ok) {

        setAuthSession(data.token, data.user, true);

        hideLogin();

        loadCatalogs();

        loadOverview();

      } else {

        if (loginError) {

          loginError.textContent = data.error || 'Invalid credentials.';

          loginError.classList.remove('hidden');

        }

      }

    } catch (err) {

      if (loginError) {

        loginError.textContent = 'Connection error contacting server.';

        loginError.classList.remove('hidden');

      }

    }

  });



  // Handle Logout

  document.getElementById('btnLogout')?.addEventListener('click', async () => {

    if (confirm('Log out of CKM Handler Admin Portal?')) {

      const token = getAuthToken();

      if (token) {

        try {

          await fetch('/api/admin/logout', {

            method: 'POST',

            headers: { 'Authorization': `Bearer ${token}` }

          });

        } catch {}

      }

      setAuthSession('', null, false);

      showLogin();

    }

  });



  // Global Authenticated Fetch Helper

  async function fetchJson(url, options = {}) {

    const token = getAuthToken();

    if (!token) {

      showLogin();

      return null;

    }



    options.headers = options.headers || {};

    if (options.headers instanceof Headers) {

      options.headers.set('Authorization', `Bearer ${token}`);

      if (options.body && typeof options.body === 'string' && !options.headers.has('Content-Type')) {

        options.headers.set('Content-Type', 'application/json');

      }

    } else {

      options.headers['Authorization'] = `Bearer ${token}`;

      if (options.body && typeof options.body === 'string' && !options.headers['Content-Type']) {

        options.headers['Content-Type'] = 'application/json';

      }

    }



    try {

      const res = await fetch(url, options);

      if (res.status === 401) {

        setAuthSession('', null, false);

        showLogin();

        return null;

      }

      if (res.status === 403) {

        const json = await res.json().catch(() => ({}));

        window.showToast(`Access Denied: ${json.error || 'You do not have permission for this action.'}`, 'error');

        return null;

      }

      const json = await res.json().catch(() => null);
      if (!json || typeof json !== 'object') {
        return { ok: false, error: `Request failed (${res.status}).` };
      }
      if (!res.ok && json.ok !== false) {
        json.ok = false;
        json.error = json.error || `Request failed (${res.status}).`;
      }
      return json;

    } catch (e) {

      console.error('Fetch error:', e);

      return null;

    }

  }



  // Generic 1-Click Clipboard Copy with Feedback

  window.copyText = (text, msg = 'Copied to clipboard!') => {

    if (!text) return;

    navigator.clipboard.writeText(text);

    window.showToast(msg, 'success');

  };



  // Subview Segment Switcher (Fleet vs Explorer)

  function initSubviews() {

    document.querySelectorAll('.view-segmented-bar').forEach(bar => {

      const btns = bar.querySelectorAll('.view-segment-btn');

      btns.forEach(btn => {

        btn.addEventListener('click', () => {

          const targetId = btn.dataset.target;

          const parentPane = btn.closest('.tab-pane');

          if (!parentPane || !targetId) return;

          btns.forEach(b => b.classList.remove('active'));

          btn.classList.add('active');

          parentPane.querySelectorAll('.subview-content').forEach(c => c.classList.remove('active'));

          parentPane.querySelector(`#${targetId}`)?.classList.add('active');



          if (targetId === 'subviewHandsetExplorer') {

            updateHandsetModelsDropdown();

            updateHandsetExplorerPreview();

          } else if (targetId === 'subviewRouterExplorer') {

            updateRouterModelsDropdown();

            updateRouterExplorerPreview();

          }

        });

      });

    });

  }



  // --------------------------------------------------------------------------

  // 2. Navigation & Tab Switching

  // --------------------------------------------------------------------------

  const navBtns = document.querySelectorAll('.nav-btn');

  const panes = document.querySelectorAll('.tab-pane');

  const pageTitle = document.getElementById('pageTitle');



  const titles = {

    overview: 'System Overview & Component Health',

    extensions: 'SIP Extensions & Softphone PINs',
    addressbooks: 'Global Shared Address Books (GDPR Isolated)',

    handsets: 'Physical IP Handset Directory',

    routers: 'VoIP Router & Network Gateway Profiles',

    firmware: 'Firmware Repository & Binary Cache',

    shell: 'Live Device Connectivity & Telemetry Shell',

    settings: 'Global Unified System Settings Center',

    branding: 'Softphone Custom Branding, Logo & Colors',

    config: 'PBX Integration & Gateway Settings',

    gdpr: 'GDPR Compliance & Data Retention Vault',

    users: 'Administrator Users & Role Permissions (RBAC)'

  };



  navBtns.forEach(btn => {

    btn.addEventListener('click', () => {

      const tab = btn.dataset.tab;

      navBtns.forEach(b => b.classList.remove('active'));

      panes.forEach(p => p.classList.remove('active'));



      btn.classList.add('active');

      const activePane = document.getElementById(`pane-${tab}`);

      if (activePane) activePane.classList.add('active');

      if (pageTitle && titles[tab]) pageTitle.textContent = titles[tab];



      const breadcrumb = document.querySelector('.topbar-breadcrumb');

      const sectionMap = {

        overview: 'Operations / Overview',

        extensions: 'Operations / Extensions & PINs',
        addressbooks: 'Operations / Shared Address Books',

        handsets: 'Operations / Physical Handsets',

        routers: 'Operations / Routers & Gateways',

        firmware: 'Services / Firmware Repository',

        shell: 'Operations / Live Device Shell',

        settings: 'Administration / Global System Settings',

        users: 'Administration / Admin Users & RBAC',

        branding: 'Administration / Theme & Branding',

        config: 'Administration / PBX Integration',

        gdpr: 'Administration / GDPR Vault'

      };

      if (breadcrumb && sectionMap[tab]) {

        const sectionInfo = {
        overview: { section: 'Fleet & Operations', label: 'Overview Dashboard' },
        extensions: { section: 'Fleet & Operations', label: 'Extensions & Softphones' },
        addressbooks: { section: 'Fleet & Operations', label: 'Shared Address Books' },
        handsets: { section: 'Fleet & Operations', label: 'IP Deskphone Fleet' },
        routers: { section: 'Fleet & Operations', label: 'Network Gateways' },
        firmware: { section: 'Services & Telemetry', label: 'Firmware Repository' },
        shell: { section: 'Services & Telemetry', label: 'Live Device Shell' },
        settings: { section: 'Administration & Governance', label: 'Global System Settings' },
        branding: { section: 'Administration & Governance', label: 'Theme & Branding' },
        config: { section: 'Administration & Governance', label: 'PBX Integration' },
        gdpr: { section: 'Administration & Governance', label: 'GDPR Vault' },
        users: { section: 'Administration & Governance', label: 'Users & RBAC' }
      };
      const info = sectionInfo[tab] || { section: 'Fleet & Operations', label: tab };
      breadcrumb.innerHTML = `<span class="breadcrumb-root">${info.section}</span> <span class="breadcrumb-sep">/</span> <span class="breadcrumb-current">${info.label}</span>`;
      if (pageTitle) pageTitle.textContent = info.label;

      }



      loadTabData(tab);

    });

  });



  document.getElementById('btnRefresh')?.addEventListener('click', () => {
    const btn = document.getElementById('btnRefresh');
    if (btn) {
      btn.style.opacity = '0.7';
      btn.style.pointerEvents = 'none';
      setTimeout(() => {
        btn.style.opacity = '1';
        btn.style.pointerEvents = 'auto';
      }, 700);
    }
    window.showToast?.('Refreshing telemetry & data...', 'info', 1800);
    const activeBtn = document.querySelector('.nav-btn.active');
    if (activeBtn) loadTabData(activeBtn.dataset.tab);
    else loadOverview();
  });

  // Topbar Status Chips & Badges Click Navigation
  document.getElementById('pbxStatusChip')?.addEventListener('click', () => {
    window.switchTab?.('settings', 'settings-pbx');
  });

  document.getElementById('licenseStatusChip')?.addEventListener('click', () => {
    window.showToast?.('Merlin Enterprise Softphone License is active and verified.', 'success');
  });

  document.getElementById('chipPbxHealth')?.addEventListener('click', () => {
    document.getElementById('btnPingPbx')?.click();
  });

  document.getElementById('chipAutoAdoptStatus')?.addEventListener('click', () => {
    document.getElementById('btnToggleAutoAdoptEngine')?.click();
  });

  document.getElementById('chipAutoSyncStatus')?.addEventListener('click', () => {
    document.getElementById('btnTriggerQuickSync')?.click();
  });



  function loadTabData(tab) {

    if (tab === 'overview') loadOverview();

    else if (tab === 'extensions') loadExtensions();
    else if (tab === 'addressbooks') loadAddressBooks();

    else if (tab === 'handsets') loadHandsets();

    else if (tab === 'routers') loadRouters();

    else if (tab === 'firmware') loadFirmwareRepository();

    else if (tab === 'shell') loadShellHistory();

    else if (tab === 'branding') loadBranding();

    else if (tab === 'config') loadConfig();

    else if (tab === 'gdpr') loadGdprPolicy();

    else if (tab === 'users') loadUsers();

    else if (tab === 'settings') {

      loadConfig();

      loadAutomationDaemonSettings();

      loadBranding();

      loadUsers();

      loadGdprPolicy();

    }

  }



  window.switchTab = function(tab, subtab) {

    const settingsSubtabs = {

      config: 'settings-pbx',

      pbx: 'settings-pbx',

      automation: 'settings-automation',

      branding: 'settings-branding',

      users: 'settings-security',

      security: 'settings-security',

      gdpr: 'settings-gdpr'

    };



    if (settingsSubtabs[tab]) {

      subtab = settingsSubtabs[tab];

      tab = 'settings';

    }



    const btn = document.querySelector(`.nav-btn[data-tab="${tab}"]`);

    if (btn) {

      btn.click();

    }



    if (tab === 'settings' && subtab) {

      const subBtn = document.querySelector(`.settings-nav-btn[data-subtab="${subtab}"]`);

      if (subBtn) {

        subBtn.click();

      }

    }

  };



  // --------------------------------------------------------------------------

  // 3. Modal Management (Open, Close, Outside Click)

  // --------------------------------------------------------------------------

  window.openModal = (id) => {

    const el = document.getElementById(id);

    if (el) el.classList.remove('hidden');

  };



  window.closeModal = (id) => {

    const el = document.getElementById(id);

    if (el) el.classList.add('hidden');

    if (id === 'modalDeviceTelemetry' && typeof window.stopDeviceLogPoll === 'function') window.stopDeviceLogPoll();

  };



  
  // Mobile / Responsive Navigation Drawer Handlers
  const btnToggleSidebar = document.getElementById('btnToggleSidebar');
  const sidebarBackdrop = document.getElementById('sidebarBackdrop');
  const appLayout = document.querySelector('.app-layout');
  const sidebar = document.querySelector('.sidebar');

  function toggleSidebar(open) {
    if (!appLayout) return;
    const shouldOpen = open !== undefined ? open : !appLayout.classList.contains('sidebar-open');
    appLayout.classList.toggle('sidebar-open', shouldOpen);
    if (sidebar) sidebar.classList.toggle('open', shouldOpen);
  }

  btnToggleSidebar?.addEventListener('click', () => toggleSidebar());
  sidebarBackdrop?.addEventListener('click', () => toggleSidebar(false));

  // Auto-close drawer on nav click on mobile viewports
  document.querySelectorAll('.nav-btn').forEach(btn => {
    btn.addEventListener('click', () => {
      if (window.innerWidth <= 1024) {
        toggleSidebar(false);
      }
    });
  });

  document.querySelectorAll('.modal-backdrop').forEach(modal => {

    modal.addEventListener('click', (e) => {

      if (e.target === modal && modal.id !== 'modalLogin') {

        modal.classList.add('hidden');

      }

    });

  });



  // --------------------------------------------------------------------------

  // 4. TAB 1: System Overview & Component Health Monitor

  // --------------------------------------------------------------------------

  function applySystemPulse(components) {
    const title = document.getElementById('pulseTitle');
    const sub = document.getElementById('pulseSubtitle');
    const chip = document.getElementById('chipPbxHealth');
    const list = components || [];
    const failed = list.filter(c => c.status === 'degraded' || c.status === 'error' || c.status === 'offline');
    const unknownPbx = list.filter(c => c.status === 'unknown' && String(c.id || '').startsWith('pbx_'));
    if (title && sub) {
      if (failed.length) {
        title.textContent = 'Attention required';
        sub.textContent = failed.map(c => c.name).join(' · ');
      } else if (unknownPbx.length) {
        title.textContent = 'Services online';
        sub.textContent = 'PBX latency has not been measured. Provisioning, database, and firmware services are up.';
      } else {
        title.textContent = 'All measured services operational';
        sub.textContent = 'Provisioning, database, and firmware services reported healthy.';
      }
    }
    if (chip) {
      const probed = list.find(c => String(c.id || '').startsWith('pbx_') && c.status === 'operational');
      const down = list.find(c => String(c.id || '').startsWith('pbx_') && c.status === 'degraded');
      const footerText = document.getElementById('sidebarHealthText');
      const footerDot = document.getElementById('sidebarHealthDot');
      let label = 'PBX: not probed';
      let dot = '';
      if (probed) {
        label = `PBX: ${probed.latency}`;
        dot = 'green';
      } else if (down) {
        label = 'PBX: unreachable';
        dot = 'red';
      }
      chip.textContent = label;
      if (footerText) footerText.textContent = label;
      if (footerDot) footerDot.className = `status-dot${dot ? ' ' + dot : ''}`;
    }
  }

  async function loadOverview() {

    const data = await fetchJson('/api/admin/overview');

    if (!data || !data.ok) {
      const title = document.getElementById('pulseTitle');
      const sub = document.getElementById('pulseSubtitle');
      const chip = document.getElementById('chipPbxHealth');
      if (title && sub) {
        title.textContent = 'Operational Notice';
        sub.textContent = data?.error || 'Live telemetry stream synchronizing with backend daemon...';
      }
      if (chip) chip.textContent = 'PBX: checking';
      return;
    }



    const s = data.stats;

    if (document.getElementById('statExt')) document.getElementById('statExt').textContent = s.extensions ?? 0;

    if (document.getElementById('statHandsets')) document.getElementById('statHandsets').textContent = s.handsets ?? 0;
    if (document.getElementById('handsetKpiAdopted')) document.getElementById('handsetKpiAdopted').textContent = s.handsets ?? 0;

    if (document.getElementById('statPins')) document.getElementById('statPins').textContent = s.unclaimedPins ?? 0;

    if (document.getElementById('statRouters')) document.getElementById('statRouters').textContent = s.routers ?? 0;

    if (document.getElementById('statFirmware')) document.getElementById('statFirmware').textContent = s.firmwareCount ?? 0;

    if (document.getElementById('statDiscovered')) document.getElementById('statDiscovered').textContent = s.discoveredDevices ?? 0;
    if (document.getElementById('handsetKpiPending')) document.getElementById('handsetKpiPending').textContent = s.discoveredDevices ?? 0;

    if (document.getElementById('statMessages')) document.getElementById('statMessages').textContent = s.messages ?? 0;

    if (document.getElementById('statStorage')) document.getElementById('statStorage').textContent = `${s.storageMb ?? 0} MB`;



    const rawPbx = String(s.pbxServer || '').trim();

    const cleanPbxHost = rawPbx.replace(/:\d+.*$/, '').replace(/\s*\(.*\)$/, '').trim();

    const pbxPort = s.pbxPort || 5060;

    const pbxTransport = s.pbxTransport || 'UDP';

    const formattedPbx = cleanPbxHost ? `${cleanPbxHost}:${pbxPort} (${pbxTransport})` : 'Not configured';

    if (s.activePbxCount && s.activePbxCount > 1) {
      document.getElementById('pbxBadge').textContent = `PBX Cluster: ${s.activePbxCount} Cores Active`;
    } else {
      document.getElementById('pbxBadge').textContent = `PBX: ${formattedPbx}`;
    }
    if (s.pbxInstances && Array.isArray(s.pbxInstances)) {
      cachedPbxInstances = s.pbxInstances;
      renderPbxPills(cachedPbxInstances);
      renderPbxInstancesTable(cachedPbxInstances);
      updatePbxSelectDropdowns(cachedPbxInstances);
      const primaryPbx = cachedPbxInstances.find(p => p.is_default) || cachedPbxInstances[0];
      if (primaryPbx) {
        if (primaryPbx.last_ping_status === 'CONNECTED' && primaryPbx.last_ping_rtt) {
          const footerText = document.getElementById('sidebarHealthText');
          const footerDot = document.getElementById('sidebarHealthDot');
          if (footerText) footerText.textContent = `PBX: ${primaryPbx.last_ping_rtt} ms`;
          if (footerDot) footerDot.className = 'status-dot green';
        }
        const activeInst = cachedPbxInstances.find(p => p.id === selectedPbxId) || primaryPbx;
        if (activeInst) {
          const latEl = document.getElementById('pingLatencyVal');
          const pillEl = document.getElementById('pingStatusPill');
          const detailsEl = document.getElementById('pingDetails');
          const rttNum = Number(activeInst.last_ping_rtt);
          if (latEl) {
            latEl.textContent = Number.isFinite(rttNum) && rttNum > 0 ? `${rttNum} ms` : (activeInst.last_ping_status === 'CONNECTED' ? '< 1 ms' : '—');
          }
          if (pillEl) {
            pillEl.className = `status-pill ${activeInst.last_ping_status === 'FAILED' ? 'degraded' : 'operational'}`;
            pillEl.textContent = activeInst.last_ping_status === 'FAILED' ? 'Unreachable' : 'Connected';
          }
          if (detailsEl) {
            detailsEl.textContent = `[${activeInst.name}] SIP RFC 3261 · ${activeInst.host}:${activeInst.sip_port} (${activeInst.sip_transport}) · ${activeInst.extension_count || 0} extensions · Last probe: ${Number.isFinite(rttNum) && rttNum > 0 ? rttNum + ' ms' : 'healthy'}`;
          }
          if (Number.isFinite(rttNum) && rttNum > 0 && typeof window.recordPbxLatencySample === 'function') {
            window.recordPbxLatencySample(rttNum);
          }
        }
      }
    }
    if (typeof window.refreshOverviewIntelligence === 'function') {
      window.refreshOverviewIntelligence();
    }

    document.getElementById('licenseBadge').textContent = `License: ${s.licenseKey || 'Active'}`;



    const host = s.handlerUrl || window.location.origin;

    const wssProtocol = host.startsWith('https:') ? 'wss:' : 'ws:';

    const cleanHost = host.replace(/^https?:\/\//, '');

    document.getElementById('epChat').textContent = `${wssProtocol}//${cleanHost}/socket.io`;

    document.getElementById('epProv').textContent = `${host}/provision/`;

    document.getElementById('epPhonebook').textContent = `${host}/phonebook/yealink.xml`;

    document.getElementById('epSync').textContent = `${host}/api/v1/config/sync`;
    const epBilling = document.getElementById('epBillingReset');
    if (epBilling) epBilling.textContent = `${host}/api/v1/billing/reset-pin`;



    // Render Consolidated Component Health Matrix

    const grid = document.getElementById('componentsGrid');

    const badge = document.getElementById('componentsSummaryBadge');

    if (grid && data.components) {

      grid.innerHTML = data.components.map(c => {

        const isOp = (c.status === 'operational');

        const isQuiet = c.status === 'unknown' || c.status === 'paused';

        const dotClass = isOp ? 'dot-op' : ((isQuiet || c.status === 'degraded') ? 'dot-warn' : 'dot-err');

        const badgeLabel = c.badge || (isOp ? 'Active' : (c.status || 'Alert'));

        return `

          <div class="health-row-item">

            <span class="health-dot ${dotClass}" title="${escapeHtml(c.status || 'operational')}"></span>

            <div class="health-info">

              <span class="health-name">${escapeHtml(c.name)}</span>

              <span class="health-meta">${escapeHtml(c.details)}</span>

            </div>

            <div class="health-meta-group">

              ${c.latency && c.latency !== '-' && c.latency !== '--' ? `<span class="health-latency">${escapeHtml(c.latency)}</span>` : ''}

              <span class="health-pill ${isOp ? 'op' : (isQuiet ? 'idle' : 'warn')}">${escapeHtml(badgeLabel)}</span>

              <button class="health-log-btn" onclick="window.viewServiceLogs('${jsAttr(c.id)}')" title="Filter live terminal to ${escapeHtml(c.name)} logs">

                <svg width="10" height="10" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2.5" stroke-linecap="round" stroke-linejoin="round"><polyline points="4 17 10 11 4 5"></polyline><line x1="12" y1="19" x2="20" y2="19"></line></svg>

                <span>Logs</span>

              </button>

            </div>

          </div>

        `;

      }).join('');



      const total = data.components.length;

      const opCount = data.components.filter(c => c.status === 'operational').length;

      badge.textContent = `${opCount} / ${total} Operational`;

      badge.className = opCount === total ? 'badge badge-primary' : 'badge badge-secondary';

      applySystemPulse(data.components);

    }



    // Update PBX Ping Target Card

    const pingTarget = document.getElementById('pingPbxTarget');

    if (pingTarget) pingTarget.textContent = formattedPbx;



    // Update Autonomous Infrastructure Daemons Badges & Switches

    const autoAdoptOn = !!s.autoAdoptEnabled;

    const engineAutoAdoptBadge = document.getElementById('engineAutoAdoptBadge');

    if (engineAutoAdoptBadge) {

      engineAutoAdoptBadge.textContent = autoAdoptOn ? 'Zero-Touch Active' : 'Approval Required';

      engineAutoAdoptBadge.className = autoAdoptOn ? 'badge badge-success' : 'badge';

    }

    const chipAutoAdopt = document.getElementById('chipAutoAdoptStatus');

    if (chipAutoAdopt) chipAutoAdopt.textContent = `Auto-Adopt: ${autoAdoptOn ? 'Active' : 'Disabled'}`;



    const autoSyncOn = s.autoSync ? !!s.autoSync.enabled : true;

    const syncInterval = s.autoSync?.intervalMins || 5;

    const enginePbxSyncBadge = document.getElementById('enginePbxSyncBadge');

    if (enginePbxSyncBadge) {

      enginePbxSyncBadge.textContent = autoSyncOn ? `Automated (${syncInterval}m)` : 'Manual Only';

      enginePbxSyncBadge.className = autoSyncOn ? 'badge badge-success' : 'badge badge-secondary';

    }



    const enginePbxLastSync = document.getElementById('enginePbxLastSync');

    if (enginePbxLastSync) {

      if (s.autoSync?.lastSyncAt) {

        const d = new Date(s.autoSync.lastSyncAt);

        enginePbxLastSync.textContent = d.toLocaleTimeString([], { hour: '2-digit', minute: '2-digit' });

      } else {

        enginePbxLastSync.textContent = 'Standby';

      }

    }



    // Keep all settings switches synchronized with server state

    const chkAdopt = document.getElementById('chkAutoAdoptPolicy');

    if (chkAdopt) chkAdopt.checked = autoAdoptOn;

    const settingsAdopt = document.getElementById('settingsAutoAdoptToggle');

    if (settingsAdopt) settingsAdopt.checked = autoAdoptOn;

    const settingsSync = document.getElementById('settingsAutoSyncToggle');

    if (settingsSync) settingsSync.checked = autoSyncOn;

    const settingsInterval = document.getElementById('settingsSyncInterval');

    if (settingsInterval) settingsInterval.value = String(syncInterval);



    // Load Live Activity & Audit Logs

    loadAuditLogs();

    loadDiscoveredDevices();

  }



  // Live Audit Event Stream Loader

  async function loadAuditLogs() {

    const streamEl = document.getElementById('auditLogStream');

    if (!streamEl) return;

    const res = await fetchJson('/api/admin/audit-logs');

    if (!res || !res.ok || !res.logs || !res.logs.length) {

      streamEl.innerHTML = '<div class="muted" style="padding: 10px; font-size: 13px;">No recent activity logged yet.</div>';

      return;

    }

    streamEl.innerHTML = res.logs.map(log => {

      const d = new Date(log.created_at);

      const hours = String(d.getHours()).padStart(2, '0');

      const minutes = String(d.getMinutes()).padStart(2, '0');

      const seconds = String(d.getSeconds()).padStart(2, '0');

      const time = `${hours}:${minutes}:${seconds}`;



      let cat = 'SYSTEM';

      let tagClass = 'log-tag-system';

      const ev = (log.event_type || '').toUpperCase();

      if (ev.includes('FIRMWARE')) { cat = 'FIRMWARE'; tagClass = 'log-tag-firmware'; }

      else if (ev.includes('AUTH') || ev.includes('LOGIN')) { cat = 'AUTH'; tagClass = 'log-tag-auth'; }

      else if (ev.includes('PROVISION') || ev.includes('PIN')) { cat = 'PROVISION'; tagClass = 'log-tag-provision'; }

      else if (ev.includes('SECURITY') || ev.includes('BLOCKED')) { cat = 'SECURITY'; tagClass = 'log-tag-security'; }

      else if (ev.includes('ERROR') || ev.includes('FAILED')) { cat = 'ERROR'; tagClass = 'log-tag-error'; }

      else if (ev.includes('PBX')) { cat = 'PBX'; tagClass = 'log-tag-pbx'; }



      const rawMsg = log.details || log.event_type || '';

      const safeMsg = rawMsg.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');



      return `

        <div class="log-item">

          <span class="log-time">${time}</span>

          <span class="log-tag ${tagClass}">${cat}</span>

          <span class="log-msg" title="${safeMsg}">${safeMsg}</span>

          <span class="log-ip">${log.ip_address || ''}</span>

        </div>

      `;

    }).join('');

  }



  document.getElementById('btnRefreshLogs')?.addEventListener('click', () => {

    loadAuditLogs();

  });



  // PBX Ping & Latency Probe Action

  document.getElementById('btnPingPbx')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnPingPbx');

    const pill = document.getElementById('pingStatusPill');

    const details = document.getElementById('pingDetails');



    btn.disabled = true;

    btn.textContent = 'Probing...';

    if (pill) {

      pill.className = 'status-pill connecting';

      pill.textContent = 'Testing...';

    }

    if (details) details.textContent = 'Dispatching socket probe to PBX...';



    try {

      const res = await fetchJson('/api/admin/pbx/ping', { method: 'POST', headers: { 'Content-Type': 'application/json' }, body: JSON.stringify(selectedPbxId ? { pbxId: selectedPbxId } : {}) });

      if (res && res.reachable) {

        if (pill) {

          pill.className = 'status-pill operational';

          pill.textContent = 'Operational';

        }

        const latEl = document.getElementById('pingLatencyVal');

        if (latEl) latEl.textContent = `${res.latencyMs} ms`;

        if (details) details.textContent = res.message || `PBX responded in ${res.latencyMs} ms.`;

      } else {

        if (pill) {

          pill.className = 'status-pill degraded';

          pill.textContent = 'Unreachable';

        }

        const latEl = document.getElementById('pingLatencyVal');

        if (latEl) latEl.textContent = 'Timeout';

        if (details) details.textContent = `[FAILURE] ${res ? (res.error || res.message) : 'Connection timed out.'}`;

      }

    } catch (err) {

      if (pill) {

        pill.className = 'status-pill degraded';

        pill.textContent = 'Error';

      }

      if (details) details.textContent = 'Failed to execute ping probe.';

    } finally {

      btn.disabled = false;

      btn.textContent = 'Probe Selected';

      loadOverview();

    }

  });



  window.copyEndpointText = (id) => {

    const el = document.getElementById(id);

    if (!el) return;

    const txt = el.textContent.trim();

    navigator.clipboard.writeText(txt);

    window.showToast(`Copied ${txt} to clipboard!`, 'success');

  };



  // --------------------------------------------------------------------------

  // 5. TAB 2: Extensions & Softphones

  // --------------------------------------------------------------------------

  cachedExtensions = [];
  cachedPbxInstances = [];
  selectedPbxId = "";



  let extCurrentPage = 1;
  let extPageSize = 25;
  let extFilteredList = [];

  window.gotoExtPage = function(p) {
    extCurrentPage = p;
    renderExtensionsTable(extFilteredList.length ? extFilteredList : cachedExtensions);
  };

  document.getElementById('extPageSize')?.addEventListener('change', function(e) {
    extPageSize = e.target.value;
    extCurrentPage = 1;
    renderExtensionsTable(extFilteredList.length ? extFilteredList : cachedExtensions);
  });

  let extSortKey = 'extension';
  let extSortDir = 'asc';

  function updateExtSortIndicators() {
    document.querySelectorAll('#extDataTable thead th.sortable-th').forEach(th => {
      const key = th.getAttribute('data-sort');
      const ind = th.querySelector('.sort-indicator');
      th.classList.remove('sort-asc', 'sort-desc');
      if (key === extSortKey) {
        th.classList.add(extSortDir === 'asc' ? 'sort-asc' : 'sort-desc');
        if (ind) ind.textContent = extSortDir === 'asc' ? '▲' : '▼';
      } else {
        if (ind) ind.textContent = '⇅';
      }
    });
  }

  function sortExtensionsArray(list) {
    const dir = extSortDir === 'asc' ? 1 : -1;
    return [...list].sort((a, b) => {
      let cmp = 0;
      if (extSortKey === 'extension') {
        const na = parseInt(a.extension, 10);
        const nb = parseInt(b.extension, 10);
        cmp = (!isNaN(na) && !isNaN(nb)) ? (na - nb) : String(a.extension || '').localeCompare(String(b.extension || ''), undefined, { numeric: true });
      } else if (extSortKey === 'bound_handsets') {
        cmp = (Number(a.bound_handsets) || 0) - (Number(b.bound_handsets) || 0);
      } else if (extSortKey === 'sip_password') {
        const rank = (e) => e.has_web_hash ? 0 : ((e.password_missing || !e.sip_password) ? 1 : 2);
        cmp = rank(a) - rank(b);
      } else if (extSortKey === 'status') {
        const sa = `${a.is_active ? '1' : '0'}:${String(a.pbx_status || '').toLowerCase()}`;
        const sb = `${b.is_active ? '1' : '0'}:${String(b.pbx_status || '').toLowerCase()}`;
        cmp = sa.localeCompare(sb);
      } else {
        const va = String(a[extSortKey] || '').trim().toLowerCase();
        const vb = String(b[extSortKey] || '').trim().toLowerCase();
        if (!va && vb) return 1;
        if (va && !vb) return -1;
        cmp = va.localeCompare(vb, undefined, { numeric: true });
      }
      if (cmp !== 0) return cmp * dir;
      // Tie-breaker: numeric extension ascending
      return (parseInt(a.extension, 10) || 0) - (parseInt(b.extension, 10) || 0);
    });
  }

  window.sortExtensionsBy = function(key) {
    if (extSortKey === key) {
      extSortDir = extSortDir === 'asc' ? 'desc' : 'asc';
    } else {
      extSortKey = key;
      extSortDir = 'asc';
    }
    extCurrentPage = 1;
    updateExtSortIndicators();
    renderExtensionsTable(extFilteredList.length ? extFilteredList : cachedExtensions);
  };

  function renderExtensionsTable(list) {
    const tbody = document.getElementById('extTableBody');
    const footer = document.getElementById('extPagination');
    if (!tbody) return;

    updateExtSortIndicators();

    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="9" class="text-center">No extensions match your search.</td></tr>';
      if (footer) footer.style.display = 'none';
      return;
    }

    const sortedList = sortExtensionsArray(list);
    const total = sortedList.length;
    const numericSize = extPageSize === 'all' ? total : parseInt(extPageSize, 10);
    const totalPages = Math.ceil(total / numericSize);
    if (extCurrentPage > totalPages) extCurrentPage = totalPages;
    if (extCurrentPage < 1) extCurrentPage = 1;

    const startIdx = (extCurrentPage - 1) * numericSize;
    const endIdx = Math.min(startIdx + numericSize, total);
    const pageItems = sortedList.slice(startIdx, endIdx);

    const canManage = hasPerm('manage_extensions');
    tbody.innerHTML = pageItems.map(ext => {
      const pbxStat = String(ext.pbx_status || '').trim();
      const isOnline = pbxStat.toLowerCase() === 'registered' || pbxStat.toLowerCase() === 'idle';
      const statusHtml = !ext.is_active
        ? `<span class="ext-status-pill disabled"><span class="ext-status-dot"></span>Disabled</span>`
        : isOnline
          ? `<span class="ext-status-pill online" title="PBX Status: ${escapeHtml(pbxStat)}"><span class="ext-status-dot"></span>Registered</span>`
          : `<span class="ext-status-pill offline" title="PBX Status: ${escapeHtml(pbxStat || 'Offline')}"><span class="ext-status-dot"></span>${escapeHtml(pbxStat || 'Offline')}</span>`;
      const livePres = String(ext.presence_status || '').trim().toLowerCase();
      const presenceLabels = { available: 'Available', busy: 'Busy', away: 'Away', dnd: 'DND', ringing: 'Ringing', offline: 'Offline' };
      const presenceHtml = livePres && livePres !== 'offline' && presenceLabels[livePres]
        ? `<span class="presence-pill presence-${escapeHtml(livePres)}" title="${ext.presence_note ? escapeHtml(ext.presence_note) : 'MSuite Live Presence'}"><span class="ext-status-dot"></span>${presenceLabels[livePres]}</span>`
        : '';

      const shortPbxName = (ext.pbx_name || 'Primary').replace(/^Primary Asterisk \/ FreePBX Core$/i, 'Primary').replace(/^Primary PBX Core$/i, 'Primary');
      const showAltUser = ext.sip_username && String(ext.sip_username) !== String(ext.extension);

      return `
      <tr>
        <td style="white-space: nowrap;">
          <span class="ext-badge">${escapeHtml(ext.extension)}</span>
          ${showAltUser ? `<div style="font-size: 10px; color: #64748b; margin-top: 2px;">${escapeHtml(ext.sip_username)}</div>` : ''}
        </td>
        <td>
          <div style="font-weight: 500; color: #0f172a; white-space: nowrap; max-width: 210px; overflow: hidden; text-overflow: ellipsis;" title="${escapeHtml(ext.display_name)}">${escapeHtml(ext.display_name)}</div>
          ${canManage ? `
            <div style="margin-top: 2px;">
              <span onclick="window.editExtensionCustomer('${jsAttr(ext.extension)}', '${jsAttr(ext.customer_name || '')}')" style="font-size: 10px; color: ${ext.customer_name ? '#475569' : '#94a3b8'}; cursor: pointer;" title="Click to set customer / tenant tag">${ext.customer_name ? `🏢 ${escapeHtml(ext.customer_name)}` : '+ Tag customer'}</span>
            </div>
          ` : (ext.customer_name ? `<div style="font-size: 10px; color: #475569;">🏢 ${escapeHtml(ext.customer_name)}</div>` : '')}
        </td>
        <td><span class="badge badge-secondary" style="font-weight: 500; max-width: 105px;" title="${escapeHtml(ext.pbx_name || 'Primary Core')} (${escapeHtml(ext.pbx_host || '')}:${escapeHtml(ext.pbx_port || 5060)})">${escapeHtml(shortPbxName)}</span></td>
        <td>
          ${canManage ? `
            <span class="ext-email-trigger" onclick="window.editExtensionEmail('${jsAttr(ext.extension)}', '${jsAttr(ext.email || '')}')" title="${ext.email ? escapeHtml(ext.email) + ' (Click to edit)' : 'Click to add email'}">
              ${ext.email ? `<span class="ext-email-text" style="font-weight: 500; color: #0369a1; font-size: 12px;">${escapeHtml(ext.email)}</span>` : '<span class="text-muted" style="font-size: 11.5px;">&mdash;</span>'}
              <svg class="ext-email-edit-icon" width="11" height="11" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M11 4H4a2 2 0 0 0-2 2v14a2 2 0 0 0 2 2h14a2 2 0 0 0 2-2v-7"></path><path d="M18.5 2.5a2.121 2.121 0 0 1 3 3L12 15l-4 1 1-4 9.5-9.5z"></path></svg>
            </span>
          ` : (ext.email ? `<span style="font-weight: 500; color: #0369a1; font-size: 12px;">${escapeHtml(ext.email)}</span>` : '<span class="text-muted">&mdash;</span>')}
        </td>
        <td>
          ${ext.has_web_hash ? `
            <span class="badge badge-danger" style="font-size:11px; cursor:pointer;" onclick="window.editExtensionPassword('${jsAttr(ext.extension)}')" title="Invalid 64-char web hash rejected by MSuite SIP. Click to set real SIP password.">⚠️ Web Hash</span>
          ` : (ext.password_missing || !ext.sip_password) ? `
            <span class="badge badge-warning" style="font-size:11px; cursor:pointer;" onclick="window.editExtensionPassword('${jsAttr(ext.extension)}')" title="No SIP registration password stored. Click to set.">⚠️ No Secret</span>
          ` : `
            <div class="ext-secret-cell" style="display:inline-flex; align-items:center; gap:4px;">
              <code id="ext-secret-val-${escapeHtml(ext.extension)}" data-revealed="0" title="${ext.secret_encrypted_at_rest ? 'AES-256-GCM encrypted at rest' : 'Stored SIP secret'}" style="font-size:11.5px; color:#334155; background:#f1f5f9; padding:2px 6px; border-radius:4px; letter-spacing:1px;">••••••••</code>
              <button type="button" class="btn btn-sm btn-secondary ext-icon-btn" onclick="window.toggleExtSecretReveal('${jsAttr(ext.extension)}')" title="Show / hide SIP secret" aria-label="Show or hide SIP password">
                <svg id="ext-secret-eye-${escapeHtml(ext.extension)}" width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle></svg>
              </button>
              <button type="button" class="btn btn-sm btn-secondary ext-icon-btn" onclick="window.copyExtSecret('${jsAttr(ext.extension)}')" title="Copy SIP secret" aria-label="Copy SIP password">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><rect x="9" y="9" width="13" height="13" rx="2" ry="2"></rect><path d="M5 15H4a2 2 0 0 1-2-2V4a2 2 0 0 1 2-2h9a2 2 0 0 1 2 2v1"></path></svg>
              </button>
            </div>
          `}
        </td>
        <td style="white-space: nowrap;">
          ${ext.active_pin ? `
            <span class="pin-pill" onclick="window.copyToClipboard('${jsAttr(ext.active_pin)}', 'PIN code copied!')" title="Click to copy active PIN">
              ${escapeHtml(ext.active_pin)}
            </span>
          ` : '<span class="text-muted">&mdash;</span>'}
        </td>
        <td style="text-align: center; white-space: nowrap;">
          ${ext.bound_handsets > 0 ? `<span class="badge badge-secondary">${ext.bound_handsets}</span>` : '<span class="text-muted">0</span>'}
        </td>
        <td style="white-space: nowrap;">
          <div style="display: flex; align-items: center; gap: 4px; flex-wrap: wrap;">${statusHtml}${presenceHtml}</div>
          <div style="margin-top: 3px;">
            ${ext.license_key
              ? `<span class="badge ${ext.license_status === 'active' ? 'badge-success' : 'badge-danger'}" style="font-size: 10px; cursor: pointer;" onclick="window.manageExtensionLicense('${jsAttr(ext.extension)}')" title="License Key: ${escapeHtml(ext.license_key)} (${escapeHtml(ext.license_status || 'active')}) — Click to manage">${ext.license_status === 'active' ? '🔑 Licensed' : `🔑 ${escapeHtml(String(ext.license_status || 'inactive').toUpperCase())}`}</span>`
              : `<span class="badge badge-warning" style="font-size: 10px; cursor: pointer;" onclick="window.manageExtensionLicense('${jsAttr(ext.extension)}')" title="No per-user license assigned — Click to issue">⚠️ Unlicensed</span>`}
          </div>
        </td>
        <td style="text-align: right; white-space: nowrap;">
          <div class="table-actions-group" style="justify-content: flex-end;">
            ${canManage ? `
              <button class="btn btn-sm btn-secondary" onclick="window.manageExtensionLicense('${jsAttr(ext.extension)}')" title="Manage per-user license">License</button>
              <button class="btn btn-sm btn-secondary" onclick="generatePin('${jsAttr(ext.extension)}')" title="Generate 8-digit softphone provisioning PIN">PIN</button>
              <button class="btn btn-sm btn-secondary ext-icon-btn" onclick="window.emailExtensionPin('${jsAttr(ext.extension)}')" title="Email 8-digit setup PIN to registered email" aria-label="Email setup PIN">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M4 4h16c1.1 0 2 .9 2 2v12c0 1.1-.9 2-2 2H4c-1.1 0-2-.9-2-2V6c0-1.1.9-2 2-2z"></path><polyline points="22,6 12,13 2,6"></polyline></svg>
              </button>
              <button class="btn btn-sm btn-secondary" onclick="window.editExtensionPassword('${jsAttr(ext.extension)}')" title="Edit stored SIP password">Edit</button>
            ` : ''}
            <button class="btn btn-sm btn-secondary" onclick="window.viewDeviceLogs('Ext ${jsAttr(ext.extension)}', 'softphone', { ext: '${jsAttr(ext.extension)}', name: '${jsAttr(ext.display_name || '')}', sip: '${jsAttr(ext.sip_username)}', ip: '${jsAttr(ext.last_ip || '')}' })" title="View device telemetry & logs">Logs</button>
            ${canManage ? `
              <button class="btn btn-sm btn-ghost-danger ext-icon-btn" onclick="deleteExtension('${jsAttr(ext.extension)}')" title="Delete extension ${jsAttr(ext.extension)}" aria-label="Delete extension">
                <svg width="12" height="12" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><polyline points="3 6 5 6 21 6"></polyline><path d="M19 6l-1 14a2 2 0 0 1-2 2H8a2 2 0 0 1-2-2L5 6"></path><path d="M10 11v6"></path><path d="M14 11v6"></path></svg>
              </button>
            ` : ''}
          </div>
        </td>
      </tr>
    `;
    }).join('');

    renderPagination('ext', total, extCurrentPage, extPageSize, 'window.gotoExtPage');

    // Sync Extensions page top KPI strip
    const allExts = cachedExtensions || [];
    const elTotal = document.getElementById('extKpiTotal');
    const elOnline = document.getElementById('extKpiOnline');
    const elLic = document.getElementById('extKpiLicensed');
    const elSec = document.getElementById('extKpiSecrets');
    if (elTotal) elTotal.textContent = String(allExts.length);
    if (elOnline) {
      elOnline.textContent = String(allExts.filter(e => {
        const st = String(e.pbx_status || '').trim().toLowerCase();
        return st === 'registered' || st === 'idle';
      }).length);
    }
    if (elLic) elLic.textContent = String(allExts.filter(e => e.license_key && e.license_status === 'active').length);
    if (elSec) elSec.textContent = String(allExts.filter(e => e.sip_password && !e.has_web_hash && !e.password_missing).length);
  }

  window.toggleExtSecretReveal = function(extNum) {
    const ext = cachedExtensions.find(e => String(e.extension) === String(extNum));
    const el = document.getElementById(`ext-secret-val-${extNum}`);
    const eye = document.getElementById(`ext-secret-eye-${extNum}`);
    if (!ext || !el) return;
    const isRevealed = el.getAttribute('data-revealed') === '1';
    if (isRevealed) {
      el.textContent = '••••••••';
      el.style.letterSpacing = '1px';
      el.setAttribute('data-revealed', '0');
      if (eye) eye.innerHTML = '<path d="M1 12s4-8 11-8 11 8 11 8-4 8-11 8-11-8-11-8z"></path><circle cx="12" cy="12" r="3"></circle>';
    } else {
      el.textContent = ext.sip_password || '';
      el.style.letterSpacing = '0px';
      el.setAttribute('data-revealed', '1');
      if (eye) eye.innerHTML = '<path d="M17.94 17.94A10.07 10.07 0 0 1 12 20c-7 0-11-8-11-8a18.45 18.45 0 0 1 5.06-5.94M9.9 4.24A9.12 9.12 0 0 1 12 4c7 0 11 8 11 8a18.5 18.5 0 0 1-2.16 3.19m-6.72-1.07a3 3 0 1 1-4.24-4.24"></path><line x1="1" y1="1" x2="23" y2="23"></line>';
    }
  };

  window.copyExtSecret = function(extNum) {
    const ext = cachedExtensions.find(e => String(e.extension) === String(extNum));
    if (!ext || !ext.sip_password) {
      window.showToast('No SIP secret stored for this extension.', 'warning');
      return;
    }
    window.copyToClipboard(ext.sip_password, `SIP secret for Ext ${extNum} copied!`);
  };

  window.editExtensionCustomer = async function(extNum, currentCustomer) {
    const next = await window.openPromptModal({
      title: `Customer Tag — Ext ${extNum}`,
      label: 'Customer / Organization Name',
      value: currentCustomer || '',
      placeholder: 'Leave blank to clear tag',
      confirmText: 'Save Tag'
    });
    if (next === null) return;
    const res = await fetchJson(`/api/admin/extensions/${encodeURIComponent(extNum)}/customer`, {
      method: 'PUT',
      body: JSON.stringify({ customer_name: next.trim() })
    });
    if (res && res.ok) {
      window.showToast(res.message || `Customer updated for Ext ${extNum}.`, 'success');
      await loadExtensions();
    } else {
      window.showToast(res?.error || 'Failed to update customer tag.', 'error');
    }
  };

  window.emailExtensionPin = async function(extNum) {
    const ext = cachedExtensions.find(e => String(e.extension) === String(extNum));
    const targetEmail = ext?.email || await window.openPromptModal({
      title: `Email Setup PIN — Ext ${extNum}`,
      label: 'Recipient Email Address',
      type: 'email',
      placeholder: 'user@company.com',
      confirmText: 'Send PIN'
    });
    if (!targetEmail || !targetEmail.trim()) return;
    const res = await fetchJson(`/api/admin/extensions/${encodeURIComponent(extNum)}/email-pin`, {
      method: 'POST',
      body: JSON.stringify({ email: targetEmail.trim() })
    });
    if (res && res.ok) {
      window.showToast(res.message || `PIN emailed to ${targetEmail}.`, 'success');
      await loadExtensions();
    } else {
      window.showToast(res?.error || 'Failed to email PIN.', 'error');
    }
  };

  // Safe Read-Only Yeastar CSV / Pipe-Delimited Password Import Modal
  document.getElementById('btnOpenImportExtCsv')?.addEventListener('click', () => {
    const txt = document.getElementById('importExtCsvText');
    const file = document.getElementById('importExtCsvFile');
    if (txt) txt.value = '';
    if (file) file.value = '';
    openModal('modalImportExtCsv');
  });

  document.getElementById('importExtCsvFile')?.addEventListener('change', (e) => {
    const file = e.target.files?.[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const txt = document.getElementById('importExtCsvText');
      if (txt) txt.value = String(reader.result || '');
    };
    reader.readAsText(file);
  });

  document.getElementById('formImportExtCsv')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const csvText = document.getElementById('importExtCsvText')?.value.trim() || '';
    if (!csvText) {
      window.showToast('Paste a CSV or extension password list first.', 'warning');
      return;
    }
    const btn = document.getElementById('btnSubmitImportExtCsv');
    if (btn) { btn.disabled = true; btn.textContent = 'Importing & Encrypting...'; }
    try {
      const res = await fetchJson('/api/admin/extensions/import-csv', {
        method: 'POST',
        body: JSON.stringify({ csvText })
      });
      if (res && res.ok) {
        window.showToast(res.message || 'Extensions imported and encrypted.', 'success');
        closeModal('modalImportExtCsv');
        await loadExtensions();
      } else {
        window.showToast(res?.error || 'CSV import failed.', 'error');
      }
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Import & Encrypt Locally'; }
    }
  });

  function populateCustomerFilterDropdown() {
    const sel = document.getElementById('filterExtCustomer');
    if (!sel) return;
    const prev = sel.value;
    const customers = [...new Set(cachedExtensions.map(e => (e.customer_name || '').trim()).filter(Boolean))].sort((a, b) => a.localeCompare(b));
    sel.innerHTML = '<option value="">All Customers</option>' + customers.map(c => `<option value="${escapeHtml(c)}">${escapeHtml(c)}</option>`).join('');
    if (customers.includes(prev)) sel.value = prev;
  }

  document.getElementById('filterExtCustomer')?.addEventListener('change', () => {
    filterAndRenderExtensions();
  });

  // Automated WAL-Safe Backups & Offline Alerting Settings
  async function loadAlertConfig() {
    const res = await fetchJson('/api/admin/alerts/config');
    if (!res || !res.ok) return;
    const en = document.getElementById('cfgAlertOfflineEnabled');
    const wh = document.getElementById('cfgAlertWebhookUrl');
    const em = document.getElementById('cfgAlertEmail');
    if (en) en.checked = Boolean(res.alertOfflineEnabled);
    if (wh) wh.value = res.alertWebhookUrl || '';
    if (em) em.value = res.alertEmail || '';
  }

  document.getElementById('formAlertConfig')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const res = await fetchJson('/api/admin/alerts/config', {
      method: 'POST',
      body: JSON.stringify({
        alertOfflineEnabled: Boolean(document.getElementById('cfgAlertOfflineEnabled')?.checked),
        alertWebhookUrl: document.getElementById('cfgAlertWebhookUrl')?.value.trim() || '',
        alertEmail: document.getElementById('cfgAlertEmail')?.value.trim() || ''
      })
    });
    if (res && res.ok) window.showToast(res.message || 'Alerting policy saved.', 'success');
    else window.showToast(res?.error || 'Failed to save alerting policy.', 'error');
  });

  async function loadBackups() {
    const tbody = document.getElementById('backupsTableBody');
    if (!tbody) return;
    const res = await fetchJson('/api/admin/backups');
    if (!res || !res.ok || !Array.isArray(res.backups)) {
      tbody.innerHTML = '<tr><td colspan="5" class="text-center muted">Unable to load backup snapshots.</td></tr>';
      return;
    }
    if (res.backups.length === 0) {
      tbody.innerHTML = '<tr><td colspan="5" class="text-center muted">No snapshots yet. Click "Run Backup Now" to create one.</td></tr>';
      return;
    }
    tbody.innerHTML = res.backups.map(b => `
      <tr>
        <td><code>${escapeHtml(b.filename)}</code></td>
        <td><span class="badge ${b.dbType === 'system' ? 'badge-primary' : 'badge-secondary'}">${b.dbType === 'system' ? 'Operational (system.db)' : 'GDPR Vault (comms_vault.db)'}</span></td>
        <td>${(b.sizeBytes / 1024).toFixed(1)} KB</td>
        <td>${escapeHtml(new Date(b.createdAt).toLocaleString())}</td>
        <td style="text-align: right; white-space: nowrap;">
          <button type="button" class="btn btn-sm btn-secondary" onclick="window.verifyDbBackup('${jsAttr(b.filename)}')">Verify</button>
          <button type="button" class="btn btn-sm btn-secondary" onclick="window.downloadDbBackup('${jsAttr(b.filename)}')">Download</button>
        </td>
      </tr>
    `).join('');
  }

  window.verifyDbBackup = async function(filename) {
    window.showToast(`Verifying SQLite integrity for ${filename}...`, 'info');
    const res = await fetchJson(`/api/admin/backups/${encodeURIComponent(filename)}/verify`, { method: 'POST' });
    if (res && res.ok) {
      window.showToast(`${filename}: integrity_check = ${res.integrity} (${(res.sizeBytes / 1024).toFixed(1)} KB)`, 'success');
    } else {
      window.showToast(`${filename} verification failed: ${res?.error || res?.integrity || 'error'}`, 'error');
    }
  };

  window.downloadDbBackup = async function(filename) {
    try {
      const token = localStorage.getItem('ckm_admin_token') || '';
      const resp = await fetch(`/api/admin/backups/${encodeURIComponent(filename)}/download`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!resp.ok) {
        window.showToast('Failed to download backup snapshot.', 'error');
        return;
      }
      const blob = await resp.blob();
      const url = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = url;
      a.download = filename;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(url);
    } catch {
      window.showToast('Error downloading backup snapshot.', 'error');
    }
  };

  document.getElementById('btnRunDbBackup')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnRunDbBackup');
    if (btn) { btn.disabled = true; btn.textContent = 'Backing up...'; }
    try {
      const res = await fetchJson('/api/admin/backups/run', { method: 'POST' });
      if (res && res.ok) {
        window.showToast(`Created backup snapshots: ${(res.files || []).join(', ')}`, 'success');
        await loadBackups();
      } else {
        window.showToast(res?.error || 'Backup failed.', 'error');
      }
    } finally {
      if (btn) { btn.disabled = false; btn.textContent = 'Run Backup Now'; }
    }
  });

  document.getElementById('btnBulkIssueLicenses')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnBulkIssueLicenses');
    if (btn) { btn.disabled = true; }
    try {
      const res = await fetchJson('/api/admin/licenses/bulk-issue', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ plan: 'standard', maxDevices: 3 })
      });
      if (res && res.ok) {
        window.showToast(res.message || `Issued ${res.issued} license(s).`, 'success');
        await loadExtensions();
      } else {
        window.showToast(res?.error || 'Failed to bulk-issue licenses.', 'error');
      }
    } finally {
      if (btn) { btn.disabled = false; }
    }
  });

  // Instant Live Search for Extensions
  function filterAndRenderExtensions() {
    populateCustomerFilterDropdown();
    const query = document.getElementById('searchExt')?.value.toLowerCase().trim() || '';
    const pbxFilter = document.getElementById('filterExtPbx')?.value || '';
    const custFilter = document.getElementById('filterExtCustomer')?.value || '';
    const licFilter = document.getElementById('filterExtLicense')?.value || '';

    let filtered = cachedExtensions;
    if (pbxFilter) {
      filtered = filtered.filter(ext => (ext.pbx_id || 'default') === pbxFilter);
    }
    if (custFilter) {
      filtered = filtered.filter(ext => (ext.customer_name || '').trim() === custFilter);
    }
    if (licFilter === 'active') {
      filtered = filtered.filter(ext => ext.license_key && ext.license_status === 'active');
    } else if (licFilter === 'unlicensed') {
      filtered = filtered.filter(ext => !ext.license_key);
    } else if (licFilter === 'inactive') {
      filtered = filtered.filter(ext => ext.license_key && ext.license_status !== 'active');
    }
    if (query) {
      filtered = filtered.filter(ext =>
        (ext.extension && String(ext.extension).toLowerCase().includes(query)) ||
        (ext.display_name && ext.display_name.toLowerCase().includes(query)) ||
        (ext.sip_username && ext.sip_username.toLowerCase().includes(query)) ||
        (ext.email && ext.email.toLowerCase().includes(query)) ||
        (ext.customer_name && ext.customer_name.toLowerCase().includes(query)) ||
        (ext.pbx_name && ext.pbx_name.toLowerCase().includes(query)) ||
        (ext.license_key && ext.license_key.toLowerCase().includes(query))
      );
    }
    extFilteredList = filtered;
    extCurrentPage = 1;
    renderExtensionsTable(extFilteredList);
  }

  document.getElementById('searchExt')?.addEventListener('input', filterAndRenderExtensions);
  document.getElementById('filterExtPbx')?.addEventListener('change', filterAndRenderExtensions);
  document.getElementById('filterExtLicense')?.addEventListener('change', filterAndRenderExtensions);



  async function loadExtensions() {

    const data = await fetchJson('/api/admin/extensions');

    const tbody = document.getElementById('extTableBody');

    if (!data || !data.ok || !data.extensions.length) {

      if (tbody) tbody.innerHTML = '<tr><td colspan="9" class="text-center">No extensions registered yet. Click "+ New Extension" to create one.</td></tr>';

      cachedExtensions = [];

      return;

    }



    cachedExtensions = data.extensions;

    const searchVal = document.getElementById('searchExt')?.value.toLowerCase().trim();

    if (searchVal) {

      document.getElementById('searchExt').dispatchEvent(new Event('input'));

    } else {

      renderExtensionsTable(cachedExtensions);

    }

  }



  window.manageExtensionLicense = (extNum) => {
    const ext = cachedExtensions.find(e => String(e.extension) === String(extNum));
    if (!ext) return;

    const titleEl = document.getElementById('modalUserLicenseTitle');
    const extInput = document.getElementById('licExtNum');
    const idInput = document.getElementById('licRowId');
    const keyGroup = document.getElementById('licKeyGroup');
    const keyInput = document.getElementById('licKeyInput');
    const statusSel = document.getElementById('licStatusSelect');
    const planSel = document.getElementById('licPlanSelect');
    const maxInput = document.getElementById('licMaxDevices');
    const expInput = document.getElementById('licExpiresAt');
    const usageRow = document.getElementById('licDeviceUsageRow');
    const usageText = document.getElementById('licDeviceUsageText');
    const resetChk = document.getElementById('licResetDevices');
    const notesInput = document.getElementById('licNotesInput');
    const delBtn = document.getElementById('btnDeleteUserLicense');
    const saveBtn = document.getElementById('btnSaveUserLicense');

    if (extInput) extInput.value = extNum;
    if (idInput) idInput.value = ext.license_id ? String(ext.license_id) : '';
    if (titleEl) titleEl.textContent = `Manage License — Ext ${extNum}`;
    if (resetChk) resetChk.checked = false;

    if (ext.license_key) {
      if (keyGroup) keyGroup.classList.remove('hidden');
      if (keyInput) keyInput.value = ext.license_key;
      if (statusSel) statusSel.value = ext.license_status || 'active';
      if (planSel) planSel.value = ext.license_plan || 'standard';
      const maxDev = Number(ext.license_max_devices ?? 0);
      if (maxInput) maxInput.value = String(Number.isFinite(maxDev) ? maxDev : 0);
      if (expInput) expInput.value = ext.license_expires_at ? String(ext.license_expires_at).slice(0, 10) : '';
      if (usageRow) usageRow.style.display = 'flex';
      if (usageText) usageText.textContent = `Activations: ${ext.license_active_devices || 0} (Unlimited PIN generation)`;
      if (delBtn) delBtn.classList.remove('hidden');
      if (saveBtn) saveBtn.textContent = 'Save License';
    } else {
      if (keyGroup) keyGroup.classList.add('hidden');
      if (keyInput) keyInput.value = '';
      if (statusSel) statusSel.value = 'active';
      if (planSel) planSel.value = 'standard';
      if (maxInput) maxInput.value = '0';
      if (expInput) expInput.value = '';
      if (usageRow) usageRow.style.display = 'none';
      if (delBtn) delBtn.classList.add('hidden');
      if (saveBtn) saveBtn.textContent = 'Issue License';
    }
    if (notesInput) notesInput.value = ext.license_notes || '';
    openModal('modalUserLicense');
  };

  document.getElementById('btnCopyLicKey')?.addEventListener('click', () => {
    const k = document.getElementById('licKeyInput')?.value;
    if (k) window.copyToClipboard(k, 'License key copied!');
  });

  document.getElementById('formUserLicense')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const extNum = document.getElementById('licExtNum')?.value;
    const licId = document.getElementById('licRowId')?.value;
    const payload = {
      extension: extNum,
      status: document.getElementById('licStatusSelect')?.value || 'active',
      plan: document.getElementById('licPlanSelect')?.value || 'standard',
      maxDevices: Math.max(0, parseInt(document.getElementById('licMaxDevices')?.value ?? '0', 10) || 0),
      expiresAt: document.getElementById('licExpiresAt')?.value || null,
      notes: document.getElementById('licNotesInput')?.value || '',
      resetDevices: Boolean(document.getElementById('licResetDevices')?.checked)
    };
    const url = licId ? `/api/admin/licenses/${encodeURIComponent(licId)}` : '/api/admin/licenses';
    const method = licId ? 'PUT' : 'POST';
    const res = await fetchJson(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    if (res && res.ok) {
      window.showToast(res.message || `License saved for Ext ${extNum}`, 'success');
      closeModal('modalUserLicense');
      loadExtensions();
    } else {
      window.showToast(res?.error || 'Failed to save license', 'error');
    }
  });

  document.getElementById('btnDeleteUserLicense')?.addEventListener('click', async () => {
    const licId = document.getElementById('licRowId')?.value;
    const extNum = document.getElementById('licExtNum')?.value;
    if (!licId) return;
    if (!confirm(`Revoke and delete the license for Extension ${extNum}? Provisioning will be blocked until a new license is issued.`)) return;
    const res = await fetchJson(`/api/admin/licenses/${encodeURIComponent(licId)}`, { method: 'DELETE' });
    if (res && res.ok) {
      window.showToast(res.message || 'User license deleted', 'success');
      closeModal('modalUserLicense');
      loadExtensions();
    } else {
      window.showToast(res?.error || 'Failed to delete license', 'error');
    }
  });

  window.generatePin = async (ext) => {

    const res = await fetchJson('/api/admin/pins', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({ extension: ext, expiryHours: 72 })

    });

    if (res && res.ok) {

      window.showToast(`PIN for Ext ${ext}: ${res.code} (Expires in 72h)`, 'success');

      loadExtensions();

    } else {

      window.showToast(res?.error || 'Failed to generate PIN', 'error');
      if (res?.code === 'LICENSE_REQUIRED') {
        window.manageExtensionLicense(ext);
      }

    }

  };



  window.editExtensionPassword = async (ext) => {
    const newPass = await window.openPromptModal({
      title: `Edit SIP Secret — Ext ${ext}`,
      label: 'PBX SIP Registration Password / Secret',
      placeholder: 'Enter actual plaintext SIP password',
      hint: 'Enter the actual plaintext password configured on the PBX (NOT a SHA-256 web hash).',
      confirmText: 'Update Secret'
    });
    if (newPass === null) return;
    const clean = newPass.trim();
    if (!clean) {
      window.showToast?.('Password cannot be empty', 'error');
      return;
    }
    if (clean.length === 64 && /^[a-f0-9]{64}$/i.test(clean)) {
      if (!confirm('Warning: This input looks like a 64-character SHA-256 hash. PBX SIP digest authentication will fail if this is a web login hash instead of the PBX extension secret.\n\nDo you still want to save this?')) {
        return;
      }
    }
    const res = await fetchJson(`/api/admin/extensions/${ext}/password`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ password: clean })
    });
    if (res && res.ok) {
      window.showToast?.(`SIP Password updated for Ext ${ext}! Generating fresh PIN...`, 'success');
      window.generatePin(ext);
    } else {
      window.showToast?.(res?.error || 'Failed to update SIP password', 'error');
    }
  };

  window.editExtensionEmail = async (ext, current) => {
    const newEmail = await window.openPromptModal({
      title: `Edit Email — Ext ${ext}`,
      label: 'Registered Email Address',
      type: 'email',
      value: current || '',
      placeholder: 'user@company.com',
      hint: 'Used for self-service PIN requests at /pin and notifications.',
      confirmText: 'Save Email'
    });
    if (newEmail === null) return;
    const clean = newEmail.trim();
    const res = await fetchJson(`/api/admin/extensions/${ext}/email`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ email: clean })
    });
    if (res && res.ok) {
      window.showToast?.(`Email updated for Extension ${ext}`, 'success');
      loadExtensions();
    } else {
      window.showToast?.(res?.error || 'Failed to update email', 'error');
    }
  };

  window.deleteExtension = async (ext) => {

    if (!confirm(`Are you sure you want to delete Extension ${ext}?`)) return;

    const res = await fetchJson(`/api/admin/extensions/${ext}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast(`Extension ${ext} deleted successfully.`, 'info');

      loadExtensions();

    }

  };



  // + New Extension Modal

  document.getElementById('btnOpenAddExtModal')?.addEventListener('click', () => {

    document.getElementById('formAddExt')?.reset();

    openModal('modalAddExt');

  });



  document.getElementById('formAddExt')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const ext = document.getElementById('addExtNum').value.trim();

    const name = document.getElementById('addExtName').value.trim() || `Extension ${ext}`;

    const user = document.getElementById('addExtUser').value.trim() || ext;

    const pass = document.getElementById('addExtPass').value.trim();
    const email = document.getElementById('addExtEmail')?.value.trim() || '';
    const pbxId = document.getElementById('addExtPbx')?.value || 'default';

    if (!/^\d{2,10}$/.test(ext)) {
      window.showToast('Extension must be 2 to 10 digits.', 'error');
      return;
    }
    if (!pass) {
      window.showToast('SIP password is required.', 'error');
      return;
    }
    if (email && !/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email)) {
      window.showToast('Enter a valid email address, or leave it blank.', 'error');
      return;
    }

    const issueLicense = document.getElementById('addExtIssueLicense')?.checked !== false;
    const licensePlan = document.getElementById('addExtLicensePlan')?.value || 'standard';
    const res = await fetchJson('/api/admin/extensions', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ extension: ext, displayName: name, username: user, password: pass, email: email, pbx_id: pbxId, issueLicense, licensePlan, licenseMaxDevices: 0 })
    });



    if (res && res.ok) {

      window.showToast(`Extension ${ext} registered successfully!`, 'success');

      closeModal('modalAddExt');

      loadExtensions();

    } else if (res) {

      window.showToast(`Error: ${res.error || 'Failed to save extension'}`, 'error');

    }

  });



  // Cached Global PBX Configuration

  cachedPbxConfig = null;



  // Populate Sync Modal Status Card from Global Settings (Zero value entry fields in modal)

  async function populateSyncModalCard() {

    if (!cachedPbxConfig) {

      const data = await fetchJson('/api/admin/config');

      if (data && data.ok) cachedPbxConfig = data.config;

    }

    const c = cachedPbxConfig || {};

    const hostEl = document.getElementById('syncCardHost');

    const engineEl = document.getElementById('syncCardEngine');

    const userEl = document.getElementById('syncCardUser');

    const secEl = document.getElementById('syncCardSecurity');



    const host = c.api_host || c.pbx_server || 'Not configured';

    const pbxType = c.pbx_type || 'yeastar_api';

    const port = c.api_port || (pbxType === 'yeastar_api' ? 8260 : 5038);

    const user = c.api_user || 'Not configured';

    const proto = (c.api_protocol || 'https').toUpperCase();



    if (hostEl) hostEl.textContent = host;

    if (engineEl) {

      if (pbxType === 'yeastar_api') engineEl.textContent = `Yeastar REST API v2.0.0 (Port ${port})`;

      else if (pbxType === 'yeastar_ami') engineEl.textContent = `Yeastar Asterisk AMI (Port ${port})`;

      else engineEl.textContent = `Asterisk AMI (Port ${port})`;

    }

    if (userEl) userEl.textContent = user;

    if (secEl) {

      secEl.textContent = proto + (c.verify_ssl ? ' (Verified Certificate)' : ' (Self-Signed / Internal PBX)');

    }

  }



  // Quick navigation link from Sync Modal to Global Settings

  document.getElementById('linkEditGlobalPbx')?.addEventListener('click', (e) => {

    e.preventDefault();

    closeModal('modalSyncPbx');

    const tabBtn = document.querySelector('[data-tab="settings"]');

    if (tabBtn) tabBtn.click();

    const subBtn = document.querySelector('[data-subtab="settings-pbx"]');

    if (subBtn) subBtn.click();

  });



  // PBX Sync Modal Open - Displays current Global Profile and Options

  document.getElementById('btnSyncPbx')?.addEventListener('click', async () => {

    document.getElementById('amiSyncOutput')?.classList.add('hidden');

    await populateSyncModalCard();

    openModal('modalSyncPbx');

  });



  // Sync Form Submit - Uses Stored Global Credentials with User's Chosen Options

  document.getElementById('formSyncPbx')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const out = document.getElementById('amiSyncOutput');

    const btn = document.getElementById('btnRunSync');

    const engineChoice = document.getElementById('syncEngineOption')?.value || 'global';

    const pbxType = (engineChoice === 'global' ? (cachedPbxConfig?.pbx_type || 'yeastar_api') : engineChoice);

    const strategy = document.getElementById('syncStrategyOption')?.value || 'merge';

    const importVault = document.getElementById('syncImportVault')?.checked ?? true;

    const autoPin = document.getElementById('syncAutoPin')?.checked ?? false;



    btn.disabled = true;

    btn.textContent = 'Synchronizing with PBX...';



    // Dispatches request using stored global credentials

    const payload = {

      pbxType: pbxType,

      strategy: strategy,

      importVault: importVault,

      autoPin: autoPin

    };



    const res = await fetchJson('/api/admin/pbx/sync', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    btn.disabled = false;

    btn.textContent = 'Synchronize PBX Extensions';



    if (out) {

      out.classList.remove('hidden');

      if (res && res.ok) {

        out.style.background = '#f0fdf4';

        out.style.borderColor = '#bbf7d0';

        out.style.color = '#15803d';

        out.textContent = `Success: ${res.message}`;

        window.showToast?.(res.message, 'success');

        loadExtensions();

      } else {

        out.style.background = '#fef2f2';

        out.style.borderColor = '#fecaca';

        out.style.color = '#991b1b';

        out.textContent = `Error: ${res?.error || 'Failed to sync with PBX.'}`;

        window.showToast?.(res?.error || 'Sync failed', 'error');

      }

    }

  });



  // Quick Pull & Provision Modal

  document.getElementById('btnOpenQuickProvModal')?.addEventListener('click', () => {

    document.getElementById('formQuickProvision')?.reset();

    document.getElementById('qpResult')?.classList.add('hidden');

    openModal('modalQuickProvision');

  });



  document.getElementById('btnCloseModal')?.addEventListener('click', () => closeModal('modalQuickProvision'));

  document.getElementById('btnCancelModal')?.addEventListener('click', () => closeModal('modalQuickProvision'));



  document.getElementById('formQuickProvision')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const btn = document.getElementById('btnSubmitQuickProv');

    btn.disabled = true;

    btn.textContent = 'Provisioning...';



    const payload = {

      extension: document.getElementById('qpExt').value.trim(),

      displayName: document.getElementById('qpName').value.trim(),

      sipPassword: document.getElementById('qpPass').value.trim(),

      expiryHours: parseInt(document.getElementById('qpExpiry').value || '72', 10),

      queryPbx: document.getElementById('qpQueryPbx').checked

    };

    if (!/^\d{2,10}$/.test(payload.extension)) {
      window.showToast('Extension must be 2 to 10 digits.', 'error');
      btn.disabled = false;
      btn.textContent = 'Provision Extension';
      return;
    }
    if (!Number.isFinite(payload.expiryHours) || payload.expiryHours < 1 || payload.expiryHours > 8760) {
      window.showToast('PIN expiry must be between 1 and 8760 hours.', 'error');
      btn.disabled = false;
      btn.textContent = 'Provision Extension';
      return;
    }



    const res = await fetchJson('/api/admin/extensions/quick-provision', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    btn.disabled = false;

    btn.textContent = 'Provision Extension';



    if (res && res.ok) {

      document.getElementById('qpResult')?.classList.remove('hidden');

      document.getElementById('qpResultCode').textContent = res.code;

      document.getElementById('qpResultExt').textContent = `Extension ${res.extension} (${res.displayName})`;
      const qpLicEl = document.getElementById('qpResultLicense');
      if (qpLicEl) {
        qpLicEl.textContent = res.license?.license_key
          ? `License: ${res.license.license_key} (${String(res.license.status || 'active').toUpperCase()})`
          : '';
      }

      document.getElementById('qpResultDeepLink').value = res.deepLink;

      document.getElementById('qpResultCard').value = res.userWelcomeCard;

      if (res.warning) window.showToast(res.warning, 'warning');

      loadExtensions();

    } else if (res) {

      window.showToast(res.error || 'Provisioning failed. Check parameters.', 'error');

    }

  });



  document.getElementById('btnCopyDeepLink')?.addEventListener('click', () => {

    const val = document.getElementById('qpResultDeepLink').value;

    navigator.clipboard.writeText(val);

    window.showToast('Copied 1-Click Setup Link to clipboard!', 'success');

  });



  document.getElementById('btnCopyWelcomeCard')?.addEventListener('click', () => {

    const val = document.getElementById('qpResultCard').value;

    navigator.clipboard.writeText(val);

    window.showToast('Copied Customer Welcome Card to clipboard!', 'success');

  });



  // --------------------------------------------------------------------------

  // 6. TAB 3: Physical IP Handsets & Provisioning Profiles

  // --------------------------------------------------------------------------

  cachedHandsets = [];

  let deviceCatalogs = {

    handsets: [

      {

        id: 'yealink',

        name: 'Yealink (CFG)',

        configExt: '.cfg',

        models: [

          { id: 'T30P', name: 'Yealink T30P', firmwareVersion: '124.86.0.40', firmwareFilename: 'T30P-124.86.0.40.rom' },

          { id: 'T31P', name: 'Yealink T31P', firmwareVersion: '124.86.0.40', firmwareFilename: 'T31P-124.86.0.40.rom' },

          { id: 'T31G', name: 'Yealink T31G', firmwareVersion: '124.86.0.40', firmwareFilename: 'T31G-124.86.0.40.rom' },

          { id: 'T33G', name: 'Yealink T33G', firmwareVersion: '124.86.0.40', firmwareFilename: 'T33G-124.86.0.40.rom' },

          { id: 'T41S', name: 'Yealink T41S', firmwareVersion: '66.86.0.15', firmwareFilename: 'T41S-66.86.0.15.rom' },

          { id: 'T42S', name: 'Yealink T42S', firmwareVersion: '66.86.0.15', firmwareFilename: 'T42S-66.86.0.15.rom' },

          { id: 'T42U', name: 'Yealink T42U', firmwareVersion: '108.86.0.70', firmwareFilename: 'T42U-108.86.0.70.rom' },

          { id: 'T43U', name: 'Yealink T43U', firmwareVersion: '108.86.0.70', firmwareFilename: 'T43U-108.86.0.70.rom' },

                    { id: 'T46G', name: 'Yealink T46G (Color Display Gigabit)', firmwareVersion: '28.83.0.120', firmwareFilename: 'T46G-28.83.0.120.rom' },

          { id: 'T46S', name: 'Yealink T46S', firmwareVersion: '66.86.0.15', firmwareFilename: 'T46S-66.86.0.15.rom' },

          { id: 'T46U', name: 'Yealink T46U', firmwareVersion: '108.86.0.70', firmwareFilename: 'T46U-108.86.0.70.rom' },

          { id: 'T48S', name: 'Yealink T48S', firmwareVersion: '66.86.0.15', firmwareFilename: 'T48S-66.86.0.15.rom' },

          { id: 'T48U', name: 'Yealink T48U', firmwareVersion: '108.86.0.70', firmwareFilename: 'T48U-108.86.0.70.rom' },

          { id: 'T53', name: 'Yealink T53', firmwareVersion: '96.86.0.75', firmwareFilename: 'T53-96.86.0.75.rom' },

          { id: 'T53W', name: 'Yealink T53W', firmwareVersion: '96.86.0.75', firmwareFilename: 'T53W-96.86.0.75.rom' },

          { id: 'T54W', name: 'Yealink T54W', firmwareVersion: '96.86.0.75', firmwareFilename: 'T54W-96.86.0.75.rom' },

          { id: 'T57W', name: 'Yealink T57W', firmwareVersion: '96.86.0.75', firmwareFilename: 'T57W-96.86.0.75.rom' },

          { id: 'T58W', name: 'Yealink T58W', firmwareVersion: '150.86.0.35', firmwareFilename: 'T58W-150.86.0.35.rom' },

          { id: 'W60B', name: 'Yealink W60B DECT', firmwareVersion: '77.85.0.35', firmwareFilename: 'W60B-77.85.0.35.rom' },

          { id: 'W70B', name: 'Yealink W70B DECT', firmwareVersion: '146.85.0.35', firmwareFilename: 'W70B-146.85.0.35.rom' },

          { id: 'W73P', name: 'Yealink W73P DECT', firmwareVersion: '146.85.0.35', firmwareFilename: 'W73P-146.85.0.35.rom' },

          { id: 'CP920', name: 'Yealink CP920', firmwareVersion: '78.86.0.15', firmwareFilename: 'CP920-78.86.0.15.rom' },

          { id: 'CP960', name: 'Yealink CP960', firmwareVersion: '73.86.0.30', firmwareFilename: 'CP960-73.86.0.30.rom' }

        ]

      },

      {

        id: 'snom',

        name: 'Snom (XML)',

        configExt: '.xml',

        models: [

          { id: 'D712', name: 'Snom D712 (4-Line Standard)', firmwareVersion: '10.1.184.14', firmwareFilename: 'snomD712-10.1.184.14-SIP-r.bin' },

          { id: 'D717', name: 'Snom D717 Color', firmwareVersion: '10.1.184.14', firmwareFilename: 'snomD717-10.1.184.14-SIP-r.bin' },

          { id: 'D735', name: 'Snom D735 Sensor', firmwareVersion: '10.1.184.14', firmwareFilename: 'snomD735-10.1.184.14-SIP-r.bin' },

          { id: 'D785', name: 'Snom D785 Dual Display', firmwareVersion: '10.1.184.14', firmwareFilename: 'snomD785-10.1.184.14-SIP-r.bin' },

          { id: 'D862', name: 'Snom D862 5" LCD', firmwareVersion: 'Carrier Managed', firmwareFilename: 'snomD862.bin' },

          { id: 'D865', name: 'Snom D865 Wi-Fi/BT', firmwareVersion: 'Carrier Managed', firmwareFilename: 'snomD865.bin' },

          { id: 'M300', name: 'Snom M300 DECT Base', firmwareVersion: '05.30.0002', firmwareFilename: 'M300_v0530_b0002.fwu' },

          { id: 'M900', name: 'Snom M900 Multi-Cell DECT', firmwareVersion: '05.30.0007', firmwareFilename: 'M900_v0530_b0007.fwu' }

        ]

      },

      {

        id: 'grandstream',

        name: 'Grandstream (XML)',

        configExt: '.xml',

        models: [

          { id: 'GXP1610', name: 'Grandstream GXP1610 / 1615', firmwareVersion: '1.0.7.53', firmwareFilename: 'gxp1600fw.bin' },

          { id: 'GXP1625', name: 'Grandstream GXP1625', firmwareVersion: '1.0.7.53', firmwareFilename: 'gxp1600fw.bin' },

          { id: 'GXP2130', name: 'Grandstream GXP2130', firmwareVersion: '1.0.11.106', firmwareFilename: 'gxp2130fw.bin' },

          { id: 'GXP2135', name: 'Grandstream GXP2135', firmwareVersion: '1.0.11.106', firmwareFilename: 'gxp2135fw.bin' },

          { id: 'GXP2140', name: 'Grandstream GXP2140', firmwareVersion: '1.0.11.106', firmwareFilename: 'gxp2140fw.bin' },

          { id: 'GXP2160', name: 'Grandstream GXP2160', firmwareVersion: '1.0.11.106', firmwareFilename: 'gxp2160fw.bin' },

          { id: 'GXP2170', name: 'Grandstream GXP2170', firmwareVersion: '1.0.11.106', firmwareFilename: 'gxp2170fw.bin' },

          { id: 'GRP2601', name: 'Grandstream GRP2601', firmwareVersion: '1.0.9.103', firmwareFilename: 'grp2600fw.bin' },

          { id: 'GRP2602', name: 'Grandstream GRP2602', firmwareVersion: '1.0.9.103', firmwareFilename: 'grp2600fw.bin' },

          { id: 'GRP2612', name: 'Grandstream GRP2612', firmwareVersion: '1.0.9.103', firmwareFilename: 'grp2610fw.bin' },

          { id: 'GRP2614', name: 'Grandstream GRP2614', firmwareVersion: '1.0.9.103', firmwareFilename: 'grp2610fw.bin' },

          { id: 'GRP2615', name: 'Grandstream GRP2615', firmwareVersion: '1.0.9.103', firmwareFilename: 'grp2610fw.bin' },

          { id: 'GRP2616', name: 'Grandstream GRP2616', firmwareVersion: '1.0.9.103', firmwareFilename: 'grp2610fw.bin' },

          { id: 'WP810', name: 'Grandstream WP810 Wi-Fi', firmwareVersion: '1.0.11.20', firmwareFilename: 'wp810fw.bin' },

          { id: 'DP750', name: 'Grandstream DP750 DECT', firmwareVersion: '1.0.21.33', firmwareFilename: 'dp75xfw.bin' },

          { id: 'DP752', name: 'Grandstream DP752 DECT', firmwareVersion: '1.0.21.33', firmwareFilename: 'dp75xfw.bin' }

        ]

      },

      {

        id: 'poly',

        name: 'Poly / Polycom (CFG)',

        configExt: '.cfg',

        models: [

          { id: 'VVX-150', name: 'Poly VVX 150', firmwareVersion: '6.4.5.0118', firmwareFilename: '3111-48810-001.sip.ld' },

          { id: 'VVX-250', name: 'Poly VVX 250 Color', firmwareVersion: '6.4.5.0118', firmwareFilename: '3111-48820-001.sip.ld' },

          { id: 'VVX-350', name: 'Poly VVX 350 Gigabit', firmwareVersion: '6.4.5.0118', firmwareFilename: '3111-48830-001.sip.ld' },

          { id: 'VVX-450', name: 'Poly VVX 450 Executive', firmwareVersion: '6.4.5.0118', firmwareFilename: '3111-48840-001.sip.ld' },

          { id: 'VVX-300', name: 'Poly VVX 300 / 310', firmwareVersion: '5.9.8.5959', firmwareFilename: '3111-46157-001.sip.ld' },

          { id: 'VVX-400', name: 'Poly VVX 400 / 410', firmwareVersion: '5.9.8.5959', firmwareFilename: '3111-46162-001.sip.ld' },

          { id: 'VVX-500', name: 'Poly VVX 500 / 501', firmwareVersion: '5.9.8.5959', firmwareFilename: '3111-44500-001.sip.ld' },

          { id: 'VVX-600', name: 'Poly VVX 600 / 601', firmwareVersion: '5.9.8.5959', firmwareFilename: '3111-44600-001.sip.ld' },

          { id: 'Edge-E100', name: 'Poly Edge E100', firmwareVersion: '8.1.3.1328', firmwareFilename: 'poly-edge-e100.bin' },

          { id: 'Edge-E220', name: 'Poly Edge E220', firmwareVersion: '8.1.3.1328', firmwareFilename: 'poly-edge-e220.bin' },

          { id: 'Edge-E320', name: 'Poly Edge E320', firmwareVersion: '8.1.3.1328', firmwareFilename: 'poly-edge-e320.bin' },

          { id: 'Edge-E450', name: 'Poly Edge E450 Dual LCD', firmwareVersion: '8.1.3.1328', firmwareFilename: 'poly-edge-e450.bin' },

          { id: 'Trio-8500', name: 'Poly Trio 8500 Conference', firmwareVersion: '7.2.5.0085', firmwareFilename: '3111-66700-001.sip.ld' }

        ]

      },

      {

        id: 'fanvil',

        name: 'Fanvil (XML)',

        configExt: '.xml',

        models: [

          { id: 'X1S', name: 'Fanvil X1S / X1SG', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x1sg_v2.bin' },

          { id: 'X3S', name: 'Fanvil X3S / X3SG', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x3sg_v2.bin' },

          { id: 'X3U', name: 'Fanvil X3U', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x3u_v2.bin' },

          { id: 'X4U', name: 'Fanvil X4U', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x4u_v2.bin' },

          { id: 'X5U', name: 'Fanvil X5U', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x5u_v2.bin' },

          { id: 'X6U', name: 'Fanvil X6U', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x6u_v2.bin' },

          { id: 'X7', name: 'Fanvil X7 Touch', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x7_v2.bin' },

          { id: 'X7C', name: 'Fanvil X7C Color', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x7c_v2.bin' },

          { id: 'X210', name: 'Fanvil X210 Enterprise', firmwareVersion: '2.12.16', firmwareFilename: 'fanvil_x210_v2.bin' },

          { id: 'V62', name: 'Fanvil V62 Gigabit', firmwareVersion: '2.14.3', firmwareFilename: 'fanvil_v62_v2.bin' },

          { id: 'V64', name: 'Fanvil V64 Wi-Fi/BT', firmwareVersion: '2.14.3', firmwareFilename: 'fanvil_v64_v2.bin' },

          { id: 'V65', name: 'Fanvil V65 Flagship', firmwareVersion: '2.14.3', firmwareFilename: 'fanvil_v65_v2.bin' },

          { id: 'H3', name: 'Fanvil H3 Hotel', firmwareVersion: '2.12.15', firmwareFilename: 'fanvil_h3_v2.bin' },

          { id: 'PA2', name: 'Fanvil PA2 Intercom Gateway', firmwareVersion: '2.12.15', firmwareFilename: 'fanvil_pa2_v2.bin' }

        ]

      },

      {

        id: 'gigaset',

        name: 'Gigaset pro (XML)',

        configExt: '.xml',

        models: [

          { id: 'Maxwell-2', name: 'Gigaset Maxwell 2', firmwareVersion: '2.24.4', firmwareFilename: 'maxwell2-2.24.4.bin' },

          { id: 'Maxwell-3', name: 'Gigaset Maxwell 3', firmwareVersion: '2.24.4', firmwareFilename: 'maxwell3-2.24.4.bin' },

          { id: 'Maxwell-4', name: 'Gigaset Maxwell 4 Touch', firmwareVersion: '2.24.4', firmwareFilename: 'maxwell4-2.24.4.bin' },

          { id: 'N510', name: 'Gigaset N510 IP Pro DECT', firmwareVersion: '42.259', firmwareFilename: 'n510-42.259.bin' },

          { id: 'N670', name: 'Gigaset N670 IP Pro DECT', firmwareVersion: '2.53.0', firmwareFilename: 'n670-2.53.0.bin' },

          { id: 'N870', name: 'Gigaset N870 Enterprise DECT', firmwareVersion: '2.53.0', firmwareFilename: 'n870-2.53.0.bin' }

        ]

      },

      {

        id: 'cisco',

        name: 'Cisco / Linksys (SPA & MPP XML)',

        configExt: '.cfg',

        models: [

          { id: 'SPA504G', name: 'Cisco SPA504G', firmwareVersion: '7.6.2e', firmwareFilename: 'spa50x-30x-7-6-2e.bin' },

          { id: 'SPA525G2', name: 'Cisco SPA525G2 Wi-Fi', firmwareVersion: '7.6.2e', firmwareFilename: 'spa525g-7-6-2e.bin' },

          { id: 'SPA112', name: 'Cisco SPA112 2-Port ATA', firmwareVersion: '1.4.1.SR5', firmwareFilename: 'spa112-1-4-1-SR5.bin' },

          { id: 'SPA122', name: 'Cisco SPA122 ATA Router', firmwareVersion: '1.4.1.SR5', firmwareFilename: 'spa122-1-4-1-SR5.bin' },

          { id: 'MPP-6821', name: 'Cisco MPP 6821', firmwareVersion: '12.0.2', firmwareFilename: 'sip68xx.12-0-2MPP.loads' },

          { id: 'MPP-6851', name: 'Cisco MPP 6851 Gigabit', firmwareVersion: '12.0.2', firmwareFilename: 'sip68xx.12-0-2MPP.loads' },

          { id: 'MPP-7821', name: 'Cisco MPP 7821', firmwareVersion: '14.2.1-0101', firmwareFilename: 'sip78xx.14-2-1-0101-44MPP.loads' },

          { id: 'MPP-7841', name: 'Cisco MPP 7841 Gigabit', firmwareVersion: '14.2.1-0101', firmwareFilename: 'sip78xx.14-2-1-0101-44MPP.loads' },

          { id: 'MPP-8841', name: 'Cisco MPP 8841 Color', firmwareVersion: '14.2.1-0101', firmwareFilename: 'sip88xx.14-2-1-0101-44MPP.loads' },

          { id: 'MPP-8851', name: 'Cisco MPP 8851 Executive', firmwareVersion: '14.2.1-0101', firmwareFilename: 'sip88xx.14-2-1-0101-44MPP.loads' },

          { id: 'MPP-8861', name: 'Cisco MPP 8861 Wi-Fi/BT', firmwareVersion: '14.2.1-0101', firmwareFilename: 'sip88xx.14-2-1-0101-44MPP.loads' }

        ]

      }

    ],

    routers: [

      {

        id: 'mikrotik',

        name: 'MikroTik RouterOS (v6/v7 .rsc)',

        configExt: '.rsc',

        models: [

          { id: 'hex', name: 'MikroTik hEX (RB750Gr3 / RB760iGS)', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-mmips.npk' },

          { id: 'rb3011', name: 'MikroTik RB3011UiAS-RM (10-Port GbE)', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-arm.npk' },

          { id: 'rb4011', name: 'MikroTik RB4011iGS+ (10G SFP+)', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-arm.npk' },

          { id: 'rb5009', name: 'MikroTik RB5009UG+S+IN (Heavy Duty 2.5G)', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-arm64.npk' },

          { id: 'ccr2004', name: 'MikroTik CCR2004-16G-2S+ Cloud Core', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-arm64.npk' },

          { id: 'ccr2116', name: 'MikroTik CCR2116-12G-4S+ Carrier', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-arm64.npk' },

          { id: 'hap-ax3', name: 'MikroTik hAP ax3 / ax2 Wi-Fi 6', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'routeros-7.16.1-arm64.npk' },

          { id: 'chr', name: 'MikroTik Cloud Hosted Router (CHR x86 VM)', firmwareVersion: 'RouterOS v7.16.1', firmwareFilename: 'chr-7.16.1.img' }

        ]

      },

      {

        id: 'tplink',

        name: 'TP-Link (Omada SDN & Archer/VR Series)',

        configExt: '.txt',

        models: [

          { id: 'er605', name: 'TP-Link Omada ER605 (TL-R605 Gigabit VPN)', firmwareVersion: 'Firmware v2.2.4', firmwareFilename: 'ER605v2_un_2.2.4.bin' },

          { id: 'er7206', name: 'TP-Link Omada ER7206 (TL-ER7206 SFP Gigabit)', firmwareVersion: 'Firmware v1.4.1', firmwareFilename: 'ER7206v1_un_1.4.1.bin' },

          { id: 'er707-m2', name: 'TP-Link Omada ER707-M2 (Multi-Gigabit 2.5G)', firmwareVersion: 'Firmware v1.2.2', firmwareFilename: 'ER707-M2v1_un_1.2.2.bin' },

          { id: 'er8411', name: 'TP-Link Omada ER8411 (Enterprise 10G SFP+)', firmwareVersion: 'Firmware v1.2.0', firmwareFilename: 'ER8411v1_un_1.2.0.bin' },

          { id: 'vr2100v', name: 'TP-Link Archer VR2100v (Super VDSL VoIP Gateway)', firmwareVersion: 'Firmware v1.1.0', firmwareFilename: 'Archer_VR2100vv1.bin' },

          { id: 'vx220-g2v', name: 'TP-Link VX220-G2v (Wi-Fi 6 VDSL VoIP Router)', firmwareVersion: 'Firmware v2.0.0', firmwareFilename: 'VX220-G2vv2.bin' }

        ]

      },

      {

        id: 'technicolor',

        name: 'Technicolor / Thomson (Homeware & OpenWrt)',

        configExt: '.sh',

        models: [

          { id: 'dga4130', name: 'Technicolor DGA4130 (VDSL2 35b / EVDSL Gateway)', firmwareVersion: 'Homeware 18.2 / OpenWrt', firmwareFilename: 'AGTEF_1.1.0_CLOSED.rbi' },

          { id: 'dga4132', name: 'Technicolor DGA4132 / Tim Hub (VDSL2 & SFP FTTH)', firmwareVersion: 'Homeware 18.2 / OpenWrt', firmwareFilename: 'DGA4132_2.2.1_CLOSED.rbi' },

          { id: 'tg588v2', name: 'Technicolor TG588v v2 (VDSL2 / ADSL2+ Gateway)', firmwareVersion: 'Homeware 17.2', firmwareFilename: 'TG588v2_17.2.rbi' },

          { id: 'tg589vac', name: 'Technicolor TG589vac v2 (Dual-Band AC VDSL Gateway)', firmwareVersion: 'Homeware 17.2', firmwareFilename: 'TG589vac_17.2.rbi' },

          { id: 'tg789vac', name: 'Technicolor TG789vac v2 (Gigabit Ethernet WAN/VDSL)', firmwareVersion: 'Homeware 17.2', firmwareFilename: 'TG789vac_17.2.rbi' },

          { id: 'cga4233', name: 'Technicolor CGA4233 (DOCSIS 3.1 Gigabit Cable)', firmwareVersion: 'Homeware 19.3', firmwareFilename: 'CGA4233_19.3.bin' },

          { id: 'dga0122', name: 'Technicolor DGA0122 (Wi-Fi VDSL Gateway)', firmwareVersion: 'Homeware 18.1', firmwareFilename: 'DGA0122_18.1.rbi' }

        ]

      },

      {

        id: 'cisco',

        name: 'Cisco IOS & ISR Gateway (.cfg)',

        configExt: '.cfg',

        models: [

          { id: 'isr-1100', name: 'Cisco ISR 1100 (1100-4P / 1100-8P)', firmwareVersion: 'Cisco IOS XE 17.9.5', firmwareFilename: 'isr1100-universalk9.17.09.05.SPA.bin' },

          { id: 'isr-4321', name: 'Cisco ISR 4321 Modular Router', firmwareVersion: 'Cisco IOS XE 17.9.5', firmwareFilename: 'isr4300-universalk9.17.09.05.SPA.bin' },

          { id: 'isr-4331', name: 'Cisco ISR 4331 Voice Gateway', firmwareVersion: 'Cisco IOS XE 17.9.5', firmwareFilename: 'isr4300-universalk9.17.09.05.SPA.bin' },

          { id: 'isr-4451', name: 'Cisco ISR 4451-X High-Performance', firmwareVersion: 'Cisco IOS XE 17.9.5', firmwareFilename: 'isr4400-universalk9.17.09.05.SPA.bin' },

          { id: 'rv340', name: 'Cisco Small Business RV340 / RV340W (Dual-WAN VPN)', firmwareVersion: 'Firmware 1.0.03.30', firmwareFilename: 'RV34X-v1.0.03.30.img' },

          { id: 'rv260', name: 'Cisco Small Business RV260 / RV260W (VPN Router)', firmwareVersion: 'Firmware 1.0.01.12', firmwareFilename: 'RV260-v1.0.01.12.img' },

          { id: 'c8200', name: 'Cisco Catalyst 8200 Edge Platform', firmwareVersion: 'Cisco IOS XE 17.12.3', firmwareFilename: 'c8200-universalk9.17.12.03.SPA.bin' },

          { id: 'c8300', name: 'Cisco Catalyst 8300 Edge Platform', firmwareVersion: 'Cisco IOS XE 17.12.3', firmwareFilename: 'c8300-universalk9.17.12.03.SPA.bin' }

        ]

      },

      {

        id: 'draytek',

        name: 'DrayTek Vigor Series',

        configExt: '.txt',

        models: [

          { id: 'vigor-2860', name: 'DrayTek Vigor 2860 / 2860n / 2860ac', firmwareVersion: 'Firmware 3.9.2', firmwareFilename: 'v2860_392.all' },

          { id: 'vigor-2862', name: 'DrayTek Vigor 2862 / 2862Lac (VDSL / LTE)', firmwareVersion: 'Firmware 3.9.7', firmwareFilename: 'v2862_397.all' },

          { id: 'vigor-2865', name: 'DrayTek Vigor 2865 / 2865ac (VDSL / GbE)', firmwareVersion: 'Firmware 4.4.5', firmwareFilename: 'v2865_445.all' },

          { id: 'vigor-2866', name: 'DrayTek Vigor 2866 / 2866Lac (G.Fast / LTE)', firmwareVersion: 'Firmware 4.4.5', firmwareFilename: 'v2866_445.all' },

          { id: 'vigor-2925', name: 'DrayTek Vigor 2925 / 2925n (Dual-WAN GbE)', firmwareVersion: 'Firmware 3.9.2', firmwareFilename: 'v2925_392.all' },

          { id: 'vigor-2926', name: 'DrayTek Vigor 2926 / 2926ac (Dual-WAN GbE)', firmwareVersion: 'Firmware 3.9.7', firmwareFilename: 'v2926_397.all' },

          { id: 'vigor-2927', name: 'DrayTek Vigor 2927 / 2927ac (Dual-WAN GbE)', firmwareVersion: 'Firmware 4.4.5', firmwareFilename: 'v2927_445.all' },

          { id: 'vigor-2960', name: 'DrayTek Vigor 2960 (High-Throughput Dual-WAN)', firmwareVersion: 'Firmware 1.5.1.4', firmwareFilename: 'v2960_1514.all' },

          { id: 'vigor-2962', name: 'DrayTek Vigor 2962 (2.5G Multi-WAN)', firmwareVersion: 'Firmware 4.4.5', firmwareFilename: 'v2962_445.all' },

          { id: 'vigor-3910', name: 'DrayTek Vigor 3910 (10G Multi-WAN Enterprise)', firmwareVersion: 'Firmware 4.4.5', firmwareFilename: 'v3910_445.all' }

        ]

      },

      {

        id: 'ubiquiti',

        name: 'Ubiquiti EdgeRouter (EdgeOS .sh)',

        configExt: '.sh',

        models: [

          { id: 'er-x', name: 'Ubiquiti EdgeRouter X (ER-X / SFP)', firmwareVersion: 'EdgeOS v2.0.9-hotfix.7' },

          { id: 'er-4', name: 'Ubiquiti EdgeRouter 4 (ER-4)', firmwareVersion: 'EdgeOS v2.0.9-hotfix.7' },

          { id: 'er-6p', name: 'Ubiquiti EdgeRouter 6P (ER-6P PoE)', firmwareVersion: 'EdgeOS v2.0.9-hotfix.7' },

          { id: 'er-12', name: 'Ubiquiti EdgeRouter 12 (ER-12 10-Port)', firmwareVersion: 'EdgeOS v2.0.9-hotfix.7' },

          { id: 'er-8-xg', name: 'Ubiquiti EdgeRouter Infinity (ER-8-XG 10G)', firmwareVersion: 'EdgeOS v2.0.9-hotfix.7' }

        ]

      },

      {

        id: 'unifi',

        name: 'Ubiquiti UniFi Gateway (UDM / UXG)',

        configExt: '.sh',

        models: [

          { id: 'udm-pro', name: 'UniFi Dream Machine Pro (UDM-Pro)', firmwareVersion: 'UniFi OS v3.2.12' },

          { id: 'udm-se', name: 'UniFi Dream Machine Special Edition (UDM-SE)', firmwareVersion: 'UniFi OS v3.2.12' },

          { id: 'uxg-pro', name: 'UniFi Next-Gen Gateway Pro (UXG-Pro)', firmwareVersion: 'UniFi OS v3.2.12' },

          { id: 'uxg-lite', name: 'UniFi Next-Gen Gateway Lite (UXG-Lite)', firmwareVersion: 'UniFi OS v3.2.12' },

          { id: 'ucg-ultra', name: 'UniFi Cloud Gateway Ultra (UCG-Ultra)', firmwareVersion: 'UniFi OS v3.2.12' }

        ]

      },

      {

        id: 'pfsense',

        name: 'pfSense / Netgate (Static Port & QoS)',

        configExt: '.txt',

        models: [

          { id: 'netgate-1100', name: 'Netgate 1100 (SOHO Appliance)', firmwareVersion: 'pfSense Plus 23.09.1 / CE 2.7.2' },

          { id: 'netgate-2100', name: 'Netgate 2100 (Branch Appliance)', firmwareVersion: 'pfSense Plus 23.09.1' },

          { id: 'netgate-4100', name: 'Netgate 4100 (Enterprise Appliance)', firmwareVersion: 'pfSense Plus 23.09.1' },

          { id: 'netgate-6100', name: 'Netgate 6100 (10G SFP+ Appliance)', firmwareVersion: 'pfSense Plus 23.09.1' },

          { id: 'netgate-8200', name: 'Netgate 8200 (1U Rackmount Enterprise)', firmwareVersion: 'pfSense Plus 23.09.1' },

          { id: 'pfsense-custom', name: 'pfSense Community Edition (x86 Bare Metal / VM)', firmwareVersion: 'pfSense CE 2.7.2-RELEASE' }

        ]

      },

      {

        id: 'opnsense',

        name: 'OPNsense Firewall (Static Port NAT)',

        configExt: '.txt',

        models: [

          { id: 'dec600', name: 'Deciso DEC600 Series', firmwareVersion: 'OPNsense 24.7 Business Edition' },

          { id: 'dec700', name: 'Deciso DEC700 Series Desktop SFP+', firmwareVersion: 'OPNsense 24.7 Business Edition' },

          { id: 'dec800', name: 'Deciso DEC800 Series', firmwareVersion: 'OPNsense 24.7 Business Edition' },

          { id: 'dec2600', name: 'Deciso DEC2600 Series 1U Rackmount', firmwareVersion: 'OPNsense 24.7 Business Edition' },

          { id: 'opnsense-custom', name: 'OPNsense Community (Custom Appliance / VM)', firmwareVersion: 'OPNsense 24.7.4-amd64' }

        ]

      },

      {

        id: 'switch',

        name: 'Cisco Catalyst Switch (Voice VLAN .cfg)',

        configExt: '.cfg',

        models: [

          { id: 'c2960x', name: 'Cisco Catalyst 2960-X / 2960-XR PoE+', firmwareVersion: 'Cisco IOS 15.2(7)E10' },

          { id: 'c3560cx', name: 'Cisco Catalyst 3560-CX Compact Gigabit', firmwareVersion: 'Cisco IOS 15.2(7)E10' },

          { id: 'c3650', name: 'Cisco Catalyst 3650 / 3850 Multi-Gigabit', firmwareVersion: 'Cisco IOS XE 16.12.10a' },

          { id: 'c9200', name: 'Cisco Catalyst 9200 / 9200L Enterprise', firmwareVersion: 'Cisco IOS XE 17.9.5' },

          { id: 'c9300', name: 'Cisco Catalyst 9300 Stackable Enterprise', firmwareVersion: 'Cisco IOS XE 17.9.5' }

        ]

      },

      {

        id: 'meraki',

        name: 'Cisco Meraki MX Security Appliance',

        configExt: '.txt',

        models: [

          { id: 'mx67', name: 'Cisco Meraki MX67 / MX67W', firmwareVersion: 'Meraki MX 18.211' },

          { id: 'mx68', name: 'Cisco Meraki MX68 / MX68W PoE', firmwareVersion: 'Meraki MX 18.211' },

          { id: 'mx85', name: 'Cisco Meraki MX85 Gigabit Mid-Market', firmwareVersion: 'Meraki MX 18.211' },

          { id: 'mx95', name: 'Cisco Meraki MX95 Multi-Gigabit 10G', firmwareVersion: 'Meraki MX 18.211' },

          { id: 'mx105', name: 'Cisco Meraki MX105 Campus', firmwareVersion: 'Meraki MX 18.211' }

        ]

      },

      {

        id: 'fortinet',

        name: 'Fortinet FortiGate (FortiOS)',

        configExt: '.conf',

        models: [

          { id: 'fg-40f', name: 'Fortinet FortiGate 40F', firmwareVersion: 'FortiOS v7.4.4 / v7.2.8' },

          { id: 'fg-60f', name: 'Fortinet FortiGate 60F SMB', firmwareVersion: 'FortiOS v7.4.4 / v7.2.8' },

          { id: 'fg-70f', name: 'Fortinet FortiGate 70F Branch', firmwareVersion: 'FortiOS v7.4.4 / v7.2.8' },

          { id: 'fg-80f', name: 'Fortinet FortiGate 80F Dual Power', firmwareVersion: 'FortiOS v7.4.4 / v7.2.8' },

          { id: 'fg-100f', name: 'Fortinet FortiGate 100F 10G SFP+', firmwareVersion: 'FortiOS v7.4.4 / v7.2.8' }

        ]

      },

      {

        id: 'sonicwall',

        name: 'SonicWall TZ & NSA Series',

        configExt: '.txt',

        models: [

          { id: 'tz270', name: 'SonicWall TZ270 Gen 7', firmwareVersion: 'SonicOS 7.1.1-7058' },

          { id: 'tz370', name: 'SonicWall TZ370 Gen 7', firmwareVersion: 'SonicOS 7.1.1-7058' },

          { id: 'tz470', name: 'SonicWall TZ470 Multi-Gigabit', firmwareVersion: 'SonicOS 7.1.1-7058' },

          { id: 'tz570', name: 'SonicWall TZ570 5GbE SFP+', firmwareVersion: 'SonicOS 7.1.1-7058' },

          { id: 'tz670', name: 'SonicWall TZ670 10GbE', firmwareVersion: 'SonicOS 7.1.1-7058' },

          { id: 'nsa2700', name: 'SonicWall NSA 2700 Enterprise', firmwareVersion: 'SonicOS 7.1.1-7058' }

        ]

      },

      {

        id: 'sophos',

        name: 'Sophos XGS Firewall',

        configExt: '.txt',

        models: [

          { id: 'xgs-87', name: 'Sophos XGS 87 Small Office', firmwareVersion: 'SFOS v20.0 MR2' },

          { id: 'xgs-107', name: 'Sophos XGS 107 Branch Office', firmwareVersion: 'SFOS v20.0 MR2' },

          { id: 'xgs-116', name: 'Sophos XGS 116 GbE & SFP', firmwareVersion: 'SFOS v20.0 MR2' },

          { id: 'xgs-126', name: 'Sophos XGS 126 Multi-Port', firmwareVersion: 'SFOS v20.0 MR2' },

          { id: 'xgs-136', name: 'Sophos XGS 136 Dual SFP+ 2.5G', firmwareVersion: 'SFOS v20.0 MR2' }

        ]

      },

      {

        id: 'linux',

        name: 'Generic Linux / Dnsmasq (Option 66)',

        configExt: '.sh',

        models: [

          { id: 'dnsmasq', name: 'Debian / Ubuntu dnsmasq Gateway', firmwareVersion: 'dnsmasq 2.90+' },

          { id: 'isc-dhcp', name: 'ISC DHCP Server (dhcpd.conf)', firmwareVersion: 'isc-dhcp-server 4.4.3+' },

          { id: 'kea-dhcp', name: 'ISC Kea Modern DHCP Server', firmwareVersion: 'Kea 2.6.1 LTS' }

        ]

      }

    ]

  };



  // Populate dropdowns immediately with built-in catalog

  setTimeout(() => {

    updateHandsetModelsDropdown();

    updateRouterModelsDropdown();

    updateHandsetExplorerPreview();

    updateRouterExplorerPreview();

  }, 50);



  function downloadTextFile(filename, content) {

    const blob = new Blob([content], { type: 'text/plain;charset=utf-8' });

    const url = URL.createObjectURL(blob);

    const a = document.createElement('a');

    a.href = url;

    a.download = filename;

    document.body.appendChild(a);

    a.click();

    document.body.removeChild(a);

    URL.revokeObjectURL(url);

  }



  async function loadCatalogs() {

    try {

      const data = await fetchJson('/api/admin/catalogs');

      if (data && data.ok) {

        deviceCatalogs = { handsets: data.handsets || [], routers: data.routers || [] };

      }

    } catch (err) {

      console.warn('Failed to fetch catalogs from server:', err);

    }

    // Refresh models dropdowns and previews for both handsets & routers

    updateHandsetModelsDropdown();

    updateRouterModelsDropdown();

    updateHandsetExplorerPreview();

    updateRouterExplorerPreview();

  }



  function updateHandsetModelsDropdown() {

    // 1. Modal Select

    const brandSel = document.getElementById('addHandsetBrand');

    const modelSel = document.getElementById('addHandsetModel');

    if (brandSel && modelSel) {

      const brandId = (brandSel.value || 'yealink').toLowerCase();

      const brandObj = deviceCatalogs.handsets.find(b => (b.id || '').toLowerCase() === brandId);

      if (brandObj && brandObj.models && brandObj.models.length) {

        modelSel.innerHTML = brandObj.models.map(m => `

          <option value="${m.id}">${m.name} (${m.series || 'Desktop'})</option>

        `).join('') + '<option value="Custom">Custom / Other Model</option>';

      } else {

        modelSel.innerHTML = '<option value="">Standard / Generic Model</option>';

      }

    }



    // 2. Explorer Select

    const expBrandSel = document.getElementById('explorerHandsetBrand');

    const expModelSel = document.getElementById('explorerHandsetModel');

    if (expBrandSel && expModelSel) {

      const brandId = (expBrandSel.value || 'yealink').toLowerCase();

      const brandObj = deviceCatalogs.handsets.find(b => (b.id || '').toLowerCase() === brandId);

      if (brandObj && brandObj.models && brandObj.models.length) {

        const curVal = expModelSel.value;

        expModelSel.innerHTML = brandObj.models.map(m => `

          <option value="${m.id}">${m.name} &mdash; ${m.firmwareVersion || ''}</option>

        `).join('');

        if (curVal && brandObj.models.some(m => m.id === curVal)) {

          expModelSel.value = curVal;

        } else {

          expModelSel.value = brandObj.models[0].id;

        }

      } else {

        expModelSel.innerHTML = '<option value="">Standard Model</option>';

      }

    }

  }



  function updateRouterModelsDropdown() {

    // 1. Modal Select

    const brandSel = document.getElementById('addRouterBrand');

    const modelSel = document.getElementById('addRouterModel');

    if (brandSel && modelSel) {

      const brandId = (brandSel.value || 'mikrotik').toLowerCase();

      const brandObj = deviceCatalogs.routers.find(b => (b.id || '').toLowerCase() === brandId);

      if (brandObj && brandObj.models && brandObj.models.length) {

        modelSel.innerHTML = brandObj.models.map(m => `

          <option value="${m.id}">${m.name} (${m.series || 'Gateway'})</option>

        `).join('') + '<option value="Custom">Custom / Other Model</option>';

      } else {

        modelSel.innerHTML = '<option value="">Standard / Generic Model</option>';

      }

    }



    // 2. Explorer Select

    const expBrandSel = document.getElementById('explorerRouterBrand');

    const expModelSel = document.getElementById('explorerRouterModel');

    if (expBrandSel && expModelSel) {

      const brandId = (expBrandSel.value || 'mikrotik').toLowerCase();

      const brandObj = deviceCatalogs.routers.find(b => (b.id || '').toLowerCase() === brandId);

      if (brandObj && brandObj.models && brandObj.models.length) {

        const curVal = expModelSel.value;

        expModelSel.innerHTML = brandObj.models.map(m => `

          <option value="${m.id}">${m.name} &mdash; ${m.firmwareVersion || ''}</option>

        `).join('');

        if (curVal && brandObj.models.some(m => m.id === curVal)) {

          expModelSel.value = curVal;

        } else {

          expModelSel.value = brandObj.models[0].id;

        }

      } else {

        expModelSel.innerHTML = '<option value="">Standard Model</option>';

      }

    }

  }



  // --------------------------------------------------------------------------

  // Firmware Storage & Auto-Downloader Helpers

  // --------------------------------------------------------------------------

  async function refreshHandsetFirmwareStatus(brand, model) {

    const badge = document.getElementById('explorerHandsetStorageBadge');

    const pathTag = document.getElementById('explorerHandsetPathTag');

    const bootUrlEl = document.getElementById('explorerHandsetBootUrl');

    const purgeBtn = document.getElementById('btnPurgeHandsetFw');

    const autoBtn = document.getElementById('btnAutoDownloadHandsetFw');



    const safeBrand = (brand || 'yealink').toLowerCase();

    const safeModel = (model || 'standard').toUpperCase().replace(/[^a-zA-Z0-9_-]/g, '_');

    if (pathTag) pathTag.textContent = `data/firmware/${safeBrand}/${safeModel}/`;



    try {

      const res = await fetchJson('/api/admin/firmware/status');

      if (res && res.ok && res.catalog) {

        const brandObj = res.catalog.handsets?.find(b => b.id.toLowerCase() === brand.toLowerCase());

        const modelObj = brandObj?.models?.find(m => m.id.toLowerCase() === model.toLowerCase());

        if (modelObj) {

          if (bootUrlEl) {

            const bootUrl = `${window.location.origin}/firmware/${brand.toLowerCase()}/${model.toUpperCase()}/${modelObj.firmwareFilename}`;

            bootUrlEl.textContent = bootUrl;

          }

          if (modelObj.isCached) {

            if (badge) {

              badge.textContent = `Stored Internally (${modelObj.fileSizeFormatted})`;

              badge.className = 'badge badge-firmware-cached';

            }

            if (purgeBtn) purgeBtn.classList.remove('hidden');

            if (autoBtn) autoBtn.innerHTML = 'Re-Download Package';

          } else {

            if (badge) {

              badge.textContent = 'Not Stored Internally';

              badge.className = 'badge badge-firmware-missing';

            }

            if (purgeBtn) purgeBtn.classList.add('hidden');

            if (autoBtn) autoBtn.innerHTML = 'Auto-Download to Server';

          }

        }

      }

    } catch (err) {

      console.warn('Could not check firmware status:', err);

    }

  }



  async function refreshRouterFirmwareStatus(brand, model) {

    const badge = document.getElementById('explorerRouterStorageBadge');

    const pathTag = document.getElementById('explorerRouterPathTag');

    const bootUrlEl = document.getElementById('explorerRouterBootUrl');

    const purgeBtn = document.getElementById('btnPurgeRouterFw');

    const autoBtn = document.getElementById('btnAutoDownloadRouterFw');



    const safeBrand = (brand || 'mikrotik').toLowerCase();

    const safeModel = (model || 'standard').toUpperCase().replace(/[^a-zA-Z0-9_-]/g, '_');

    if (pathTag) pathTag.textContent = `data/firmware/${safeBrand}/${safeModel}/`;



    try {

      const res = await fetchJson('/api/admin/firmware/status');

      if (res && res.ok && res.catalog) {

        const brandObj = res.catalog.routers?.find(b => b.id.toLowerCase() === brand.toLowerCase());

        const modelObj = brandObj?.models?.find(m => m.id.toLowerCase() === model.toLowerCase());

        if (modelObj) {

          if (bootUrlEl) {

            const bootUrl = `${window.location.origin}/firmware/${brand.toLowerCase()}/${model.toUpperCase()}/${modelObj.firmwareFilename}`;

            bootUrlEl.textContent = bootUrl;

          }

          if (modelObj.isCached) {

            if (badge) {

              badge.textContent = `Stored Internally (${modelObj.fileSizeFormatted})`;

              badge.className = 'badge badge-firmware-cached';

            }

            if (purgeBtn) purgeBtn.classList.remove('hidden');

            if (autoBtn) autoBtn.innerHTML = 'Re-Download Package';

          } else {

            if (badge) {

              badge.textContent = 'Not Stored Internally';

              badge.className = 'badge badge-firmware-missing';

            }

            if (purgeBtn) purgeBtn.classList.add('hidden');

            if (autoBtn) autoBtn.innerHTML = 'Auto-Download to Server';

          }

        }

      }

    } catch (err) {

      console.warn('Could not check firmware status:', err);

    }

  }



  async function updateHandsetExplorerPreview() {

    const brand = document.getElementById('explorerHandsetBrand')?.value || 'yealink';

    const model = document.getElementById('explorerHandsetModel')?.value || '';

    const ext = document.getElementById('explorerHandsetExt')?.value.trim() || '';

    const label = document.getElementById('explorerHandsetLabel')?.value.trim() || '';



    const brandMeta = deviceCatalogs.handsets.find(b => b.id === brand);

    const modelMeta = brandMeta?.models.find(m => m.id === model) || brandMeta?.models[0];

    const targetModelId = modelMeta ? modelMeta.id : model;



    // Update Firmware Banner

    const fwVer = document.getElementById('explorerHandsetFwVer');

    const fwFile = document.getElementById('explorerHandsetFwFile');

    const fwNotes = document.getElementById('explorerHandsetFwNotes');

    const fwLink = document.getElementById('explorerHandsetFwLink');

    if (modelMeta) {

      if (fwVer) fwVer.textContent = `Firmware: ${modelMeta.firmwareVersion || 'Latest Stable'}`;

      if (fwFile) fwFile.textContent = modelMeta.firmwareFilename || 'standard.rom';

      if (fwNotes) {
        const uploadOnly = !modelMeta.directDownloadUrl;
        const note = modelMeta.firmwareNotes || '';
        fwNotes.textContent = uploadOnly
          ? `(${note ? note + '. ' : ''}Upload only. No direct firmware file in this catalog.)`
          : (note ? `(${note})` : '');
      }

      if (fwLink) {

        fwLink.href = modelMeta.firmwareUrl || brandMeta?.vendorDocUrl || '#';

        fwLink.style.display = 'inline-flex';

      }

    }



    refreshHandsetFirmwareStatus(brand, targetModelId);



    try {

      const data = await fetchJson('/api/admin/catalogs/preview', {

        method: 'POST',

        headers: { 'Content-Type': 'application/json' },

        body: JSON.stringify({ type: 'handset', brand, model: targetModelId, extension: ext, displayName: label })

      });

      if (data && data.ok) {

        const txt = document.getElementById('explorerHandsetConfig');

        if (txt) txt.value = data.content;

      }

    } catch (e) {

      console.error('Error fetching handset preview:', e);

    }

  }



  async function updateRouterExplorerPreview() {

    const brand = document.getElementById('explorerRouterBrand')?.value || 'mikrotik';

    const model = document.getElementById('explorerRouterModel')?.value || '';

    const vlan = document.getElementById('explorerRouterVlan')?.value || '20';

    const subnet = document.getElementById('explorerRouterSubnet')?.value || '10.20.0.1/24';

    const alg = document.getElementById('explorerRouterAlg')?.checked ?? true;

    const qos = document.getElementById('explorerRouterQos')?.checked ?? true;



    const brandMeta = deviceCatalogs.routers.find(b => b.id === brand);

    const modelMeta = brandMeta?.models.find(m => m.id === model) || brandMeta?.models[0];

    const targetModelId = modelMeta ? modelMeta.id : model;



    // Update Firmware Banner

    const fwVer = document.getElementById('explorerRouterFwVer');

    const fwFile = document.getElementById('explorerRouterFwFile');

    const fwLink = document.getElementById('explorerRouterFwLink');

    if (modelMeta) {

      if (fwVer) fwVer.textContent = `Recommended OS: ${modelMeta.firmwareVersion || 'Latest Release'}`;

      if (fwFile) fwFile.textContent = modelMeta.firmwareFilename || 'firmware.bin';

      if (fwLink) {

        fwLink.href = modelMeta.firmwareUrl || brandMeta?.vendorDocUrl || '#';

        fwLink.style.display = 'inline-flex';

      }

    }



    refreshRouterFirmwareStatus(brand, targetModelId);



    try {

      const data = await fetchJson('/api/admin/catalogs/preview', {

        method: 'POST',

        headers: { 'Content-Type': 'application/json' },

        body: JSON.stringify({ type: 'router', brand, model: targetModelId, vlan, subnet, alg, qos })

      });

      if (data && data.ok) {

        const txt = document.getElementById('explorerRouterConfig');

        if (txt) txt.value = data.content;

      }

    } catch (e) {

      console.error('Error fetching router preview:', e);

    }

  }



  // Bind Handset Explorer Events

  document.getElementById('explorerHandsetBrand')?.addEventListener('change', () => {

    updateHandsetModelsDropdown();

    updateHandsetExplorerPreview();

  });

  document.getElementById('explorerHandsetModel')?.addEventListener('change', updateHandsetExplorerPreview);

  document.getElementById('explorerHandsetExt')?.addEventListener('input', updateHandsetExplorerPreview);

  document.getElementById('explorerHandsetLabel')?.addEventListener('input', updateHandsetExplorerPreview);



  document.getElementById('btnCopyHandsetExplorerConfig')?.addEventListener('click', () => {

    const content = document.getElementById('explorerHandsetConfig')?.value;

    if (content) {

      navigator.clipboard.writeText(content);

      window.showToast('Handset configuration copied to clipboard!', 'success');

    }

  });



  document.getElementById('btnDownloadHandsetExplorerConfig')?.addEventListener('click', () => {

    const content = document.getElementById('explorerHandsetConfig')?.value;

    const brand = document.getElementById('explorerHandsetBrand')?.value || 'handset';

    const model = document.getElementById('explorerHandsetModel')?.value || 'config';

    const brandMeta = deviceCatalogs.handsets.find(b => b.id === brand);

    const ext = brandMeta?.configExt || '.cfg';

    if (content) {

      downloadTextFile(`${brand}_${model}_profile${ext}`, content);

      window.showToast(`Downloaded ${brand}_${model}_profile${ext}`, 'success');

    }

  });



  // Bind Router Explorer Events

  document.getElementById('explorerRouterBrand')?.addEventListener('change', () => {

    updateRouterModelsDropdown();

    updateRouterExplorerPreview();

  });

  document.getElementById('explorerRouterModel')?.addEventListener('change', updateRouterExplorerPreview);

  document.getElementById('explorerRouterVlan')?.addEventListener('input', updateRouterExplorerPreview);

  document.getElementById('explorerRouterSubnet')?.addEventListener('input', updateRouterExplorerPreview);

  document.getElementById('explorerRouterAlg')?.addEventListener('change', updateRouterExplorerPreview);

  document.getElementById('explorerRouterQos')?.addEventListener('change', updateRouterExplorerPreview);



  document.getElementById('btnCopyRouterExplorerConfig')?.addEventListener('click', () => {

    const content = document.getElementById('explorerRouterConfig')?.value;

    if (content) {

      navigator.clipboard.writeText(content);

      window.showToast('Router script copied to clipboard!', 'success');

    }

  });



  document.getElementById('btnDownloadRouterExplorerConfig')?.addEventListener('click', () => {

    const content = document.getElementById('explorerRouterConfig')?.value;

    const brand = document.getElementById('explorerRouterBrand')?.value || 'router';

    const model = document.getElementById('explorerRouterModel')?.value || 'script';

    const brandMeta = deviceCatalogs.routers.find(b => b.id === brand);

    const ext = brandMeta?.configExt || '.rsc';

    if (content) {

      downloadTextFile(`${brand}_${model}_script${ext}`, content);

      window.showToast(`Downloaded ${brand}_${model}_script${ext}`, 'success');

    }

  });



  // --------------------------------------------------------------------------

  // Firmware Action Handlers (Auto-Download, Upload, Purge, Option 66 Copy)

  // --------------------------------------------------------------------------

  // Handset Auto-Download

  document.getElementById('btnAutoDownloadHandsetFw')?.addEventListener('click', async () => {

    const brand = document.getElementById('explorerHandsetBrand')?.value || 'yealink';

    const model = document.getElementById('explorerHandsetModel')?.value || '';

    const btn = document.getElementById('btnAutoDownloadHandsetFw');



    btn.disabled = true;

    btn.innerHTML = 'Downloading...';

    window.showToast(`Contacting vendor repository for ${brand.toUpperCase()} ${model} firmware...`, 'info');



    try {

      const res = await fetchJson('/api/admin/firmware/download', {

        method: 'POST',

        headers: { 'Content-Type': 'application/json' },

        body: JSON.stringify({ brand, model })

      });



      if (res && res.ok) {

        window.showToast(`Firmware ${res.result.filename} successfully downloaded and stored!`, 'success');

        refreshHandsetFirmwareStatus(brand, model);

      } else {

        window.showToast(res?.error || 'Failed to auto-download firmware.', 'error');

      }

    } catch (e) {

      window.showToast('Network error while requesting firmware download.', 'error');

    } finally {

      btn.disabled = false;

      btn.innerHTML = 'Auto-Download to Server';

    }

  });



  // Handset Upload

  document.getElementById('fileUploadHandsetFw')?.addEventListener('change', async (e) => {

    const file = e.target.files?.[0];

    if (!file) return;



    const brand = document.getElementById('explorerHandsetBrand')?.value || 'yealink';

    const model = document.getElementById('explorerHandsetModel')?.value || '';



    const formData = new FormData();

    formData.append('brand', brand);

    formData.append('model', model);

    formData.append('firmwareFile', file);



    window.showToast(`Uploading firmware ${file.name} to model directory...`, 'info');



    try {

      const token = getAuthToken();

      const res = await fetch('/api/admin/firmware/upload', {

        method: 'POST',

        headers: { 'Authorization': `Bearer ${token}` },

        body: formData

      });

      const data = await res.json();

      if (data && data.ok) {

        window.showToast(`Firmware ${data.result.filename} stored in internal model directory!`, 'success');

        refreshHandsetFirmwareStatus(brand, model);

      } else {

        window.showToast(data?.error || 'Upload failed.', 'error');

      }

    } catch (err) {

      window.showToast('Error uploading firmware file.', 'error');

    }

    e.target.value = '';

  });



  // Handset Purge

  document.getElementById('btnPurgeHandsetFw')?.addEventListener('click', async () => {

    const brand = document.getElementById('explorerHandsetBrand')?.value || 'yealink';

    const model = document.getElementById('explorerHandsetModel')?.value || '';

    if (!confirm(`Purge the locally stored firmware binary for ${brand.toUpperCase()} ${model}?`)) return;



    const res = await fetchJson(`/api/admin/firmware/${brand}/${model}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast(`Local firmware for ${brand.toUpperCase()} ${model} purged.`, 'success');

      refreshHandsetFirmwareStatus(brand, model);

    } else {

      window.showToast(res?.error || 'Failed to purge firmware.', 'error');

    }

  });



  // Handset Option 66 URL Copy

  document.getElementById('btnCopyHandsetBootUrl')?.addEventListener('click', () => {

    const url = document.getElementById('explorerHandsetBootUrl')?.textContent;

    if (url && url !== '--') {

      window.copyText(url, 'Copied Device Option 66 Firmware URL to clipboard!');

    }

  });



  // Router Auto-Download

  document.getElementById('btnAutoDownloadRouterFw')?.addEventListener('click', async () => {

    const brand = document.getElementById('explorerRouterBrand')?.value || 'mikrotik';

    const model = document.getElementById('explorerRouterModel')?.value || '';

    const btn = document.getElementById('btnAutoDownloadRouterFw');



    btn.disabled = true;

    btn.innerHTML = 'Downloading...';

    window.showToast(`Contacting vendor repository for ${brand.toUpperCase()} ${model} firmware...`, 'info');



    try {

      const res = await fetchJson('/api/admin/firmware/download', {

        method: 'POST',

        headers: { 'Content-Type': 'application/json' },

        body: JSON.stringify({ brand, model })

      });



      if (res && res.ok) {

        window.showToast(`Firmware ${res.result.filename} successfully downloaded and stored!`, 'success');

        refreshRouterFirmwareStatus(brand, model);

      } else {

        window.showToast(res?.error || 'Failed to auto-download firmware.', 'error');

      }

    } catch (e) {

      window.showToast('Network error while requesting firmware download.', 'error');

    } finally {

      btn.disabled = false;

      btn.innerHTML = 'Auto-Download to Server';

    }

  });



  // Router Upload

  document.getElementById('fileUploadRouterFw')?.addEventListener('change', async (e) => {

    const file = e.target.files?.[0];

    if (!file) return;



    const brand = document.getElementById('explorerRouterBrand')?.value || 'mikrotik';

    const model = document.getElementById('explorerRouterModel')?.value || '';



    const formData = new FormData();

    formData.append('brand', brand);

    formData.append('model', model);

    formData.append('firmwareFile', file);



    window.showToast(`Uploading firmware ${file.name} to model directory...`, 'info');



    try {

      const token = getAuthToken();

      const res = await fetch('/api/admin/firmware/upload', {

        method: 'POST',

        headers: { 'Authorization': `Bearer ${token}` },

        body: formData

      });

      const data = await res.json();

      if (data && data.ok) {

        window.showToast(`Firmware ${data.result.filename} stored in internal model directory!`, 'success');

        refreshRouterFirmwareStatus(brand, model);

      } else {

        window.showToast(data?.error || 'Upload failed.', 'error');

      }

    } catch (err) {

      window.showToast('Error uploading firmware file.', 'error');

    }

    e.target.value = '';

  });



  // Router Purge

  document.getElementById('btnPurgeRouterFw')?.addEventListener('click', async () => {

    const brand = document.getElementById('explorerRouterBrand')?.value || 'mikrotik';

    const model = document.getElementById('explorerRouterModel')?.value || '';

    if (!confirm(`Purge the locally stored firmware binary for ${brand.toUpperCase()} ${model}?`)) return;



    const res = await fetchJson(`/api/admin/firmware/${brand}/${model}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast(`Local firmware for ${brand.toUpperCase()} ${model} purged.`, 'success');

      refreshRouterFirmwareStatus(brand, model);

    } else {

      window.showToast(res?.error || 'Failed to purge firmware.', 'error');

    }

  });



  // Router Boot URL Copy

  document.getElementById('btnCopyRouterBootUrl')?.addEventListener('click', () => {

    const url = document.getElementById('explorerRouterBootUrl')?.textContent;

    if (url && url !== '--') {

      window.copyText(url, 'Copied Router Firmware URL to clipboard!');

    }

  });



  // Global Batch Auto-Download Sync Buttons

  const handleBatchFwSync = async () => {

    if (!confirm('Start automated background batch download of all vendor stable firmwares into internal model directories?')) return;

    window.showToast('Queued stable firmware packages for auto-download. Watch Shell for live progress.', 'info');

    const res = await fetchJson('/api/admin/firmware/sync-all', { method: 'POST' });

    if (res && res.ok) {

      window.showToast(res.message, 'success');

    }

  };



  document.getElementById('btnSyncAllHandsetFw')?.addEventListener('click', handleBatchFwSync);

  document.getElementById('btnSyncAllRouterFw')?.addEventListener('click', handleBatchFwSync);



  // Modal Brand Listeners

  document.getElementById('addHandsetBrand')?.addEventListener('change', updateHandsetModelsDropdown);

  document.getElementById('addRouterBrand')?.addEventListener('change', updateRouterModelsDropdown);



  function getHandsetProvisionUrl(brand, mac) {

    const cleanMac = mac.toLowerCase().replace(/[^0-9a-f]/g, '');

    const b = (brand || '').toLowerCase();

    if (b === 'grandstream') return `/provision/cfg${cleanMac}.xml`;

    if (b === 'fanvil' || b === 'snom' || b === 'gigaset') return `/provision/${cleanMac}.xml`;

    if (b === 'cisco') return `/provision/spa${cleanMac}.cfg`;

    return `/provision/${cleanMac}.cfg`;

  }



  let handsetCurrentPage = 1;
  let handsetPageSize = 25;
  let handsetFilteredList = [];

  window.gotoHandsetPage = function(p) {
    handsetCurrentPage = p;
    renderHandsetsTable(handsetFilteredList.length ? handsetFilteredList : cachedHandsets);
  };

  document.getElementById('handsetPageSize')?.addEventListener('change', function(e) {
    handsetPageSize = e.target.value;
    handsetCurrentPage = 1;
    renderHandsetsTable(handsetFilteredList.length ? handsetFilteredList : cachedHandsets);
  });

  function renderHandsetsTable(list) {
    const tbody = document.getElementById('handsetTableBody');
    const footer = document.getElementById('handsetPagination');
    if (!tbody) return;

    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center">No physical handsets match your search.</td></tr>';
      if (footer) footer.style.display = 'none';
      return;
    }

    const total = list.length;
    const numericSize = handsetPageSize === 'all' ? total : parseInt(handsetPageSize, 10);
    const totalPages = Math.ceil(total / numericSize);
    if (handsetCurrentPage > totalPages) handsetCurrentPage = totalPages;
    if (handsetCurrentPage < 1) handsetCurrentPage = 1;

    const startIdx = (handsetCurrentPage - 1) * numericSize;
    const endIdx = Math.min(startIdx + numericSize, total);
    const pageItems = list.slice(startIdx, endIdx);

    const canManage = hasPerm('manage_handsets');
    tbody.innerHTML = pageItems.map(h => {
      const cleanMac = h.mac_address.toLowerCase().replace(/[^0-9a-f]/g, '');
      const provUrl = getHandsetProvisionUrl(h.brand, cleanMac);
      const isCustom = h.custom_config && h.custom_config.trim().length > 0;
      const bMap = { yealink: 'Yealink', fanvil: 'Fanvil', grandstream: 'Grandstream', cisco: 'Cisco', polycom: 'Polycom', snom: 'Snom' };
      const displayBrand = bMap[(h.brand || '').toLowerCase()] || (h.brand ? h.brand.charAt(0).toUpperCase() + h.brand.slice(1) : '');
      const displayModel = (h.model || '').toUpperCase();

      return `
        <tr>
          <td>
            <span class="mac-badge">${escapeHtml(h.mac_address.toUpperCase())}</span>
            ${isCustom ? '<span class="tag badge-primary" style="margin-left:6px;font-size:10px;">Custom Profile</span>' : ''}
          </td>
          <td><span style="font-weight: 600; color: #1e293b;">${escapeHtml(displayBrand)} ${escapeHtml(displayModel)}</span></td>
          <td><span class="ext-badge">Ext ${escapeHtml(h.extension)}</span> ${h.display_name ? `<span style="margin-left: 4px; color: #475569;">(${escapeHtml(h.display_name)})</span>` : ''}</td>
          <td>${escapeHtml(h.line_label || 'Default')}</td>
          <td>${h.last_provisioned_at ? new Date(h.last_provisioned_at).toLocaleString() : '<span class="text-muted">Never fetched</span>'}${h.ip_address ? `<div style="font-size:11px;color:#64748b;margin-top:2px;">IP: <span class="subnet-badge" style="padding:1px 5px;font-size:11px;">${escapeHtml(h.ip_address)}</span></div>` : ''}</td>
          <td>
            <div class="table-actions-group" style="justify-content: flex-end;">
              <button class="btn btn-sm btn-secondary" onclick="window.viewDeviceLogs('${jsAttr(cleanMac)}', 'handset', { mac: '${jsAttr(cleanMac.toUpperCase())}', brand: '${jsAttr(h.brand)}', model: '${jsAttr(h.model || '')}', ext: '${jsAttr(h.extension)}', ip: '${jsAttr(h.ip_address || '')}' })" title="Live Telemetry & Logs">Logs</button>
              <button class="btn btn-sm btn-secondary" onclick="window.editHandsetBlf('${cleanMac}')">BLF</button>
              <button class="btn btn-sm btn-secondary" onclick="editHandsetConfig('${cleanMac}')">Edit Config</button>
              <a class="btn btn-sm btn-secondary" href="${escapeHtml(provUrl)}" target="_blank" rel="noopener noreferrer" title="Test Fetch Profile">Test</a>
              ${canManage ? `
                <button class="btn btn-sm btn-ghost-danger" onclick="deleteHandset('${cleanMac}')">Remove</button>
              ` : ''}
            </div>
          </td>
        </tr>
      `;
    }).join('');

    renderPagination('handset', total, handsetCurrentPage, handsetPageSize, 'window.gotoHandsetPage');
  }

  // Instant Live Search for Handsets
  document.getElementById('searchHandset')?.addEventListener('input', (e) => {
    const query = e.target.value.toLowerCase().trim();
    if (!query) {
      handsetFilteredList = cachedHandsets;
      handsetCurrentPage = 1;
      renderHandsetsTable(handsetFilteredList);
      loadDiscoveredDevices();
      return;
    }
    const filtered = cachedHandsets.filter(h =>
      (h.mac_address && h.mac_address.toLowerCase().includes(query)) ||
      (h.brand && h.brand.toLowerCase().includes(query)) ||
      (h.model && h.model.toLowerCase().includes(query)) ||
      (h.extension && String(h.extension).toLowerCase().includes(query)) ||
      (h.display_name && h.display_name.toLowerCase().includes(query)) ||
      (h.line_label && h.line_label.toLowerCase().includes(query))
    );
    handsetFilteredList = filtered;
    handsetCurrentPage = 1;
    renderHandsetsTable(handsetFilteredList);
  });



  async function loadHandsets() {

    const data = await fetchJson('/api/admin/handsets');

    const tbody = document.getElementById('handsetTableBody');

    const countEl = document.getElementById('handsetCountPill');

    const total = (data && data.handsets) ? data.handsets.length : 0;

    if (countEl) countEl.textContent = total;



    if (!data || !data.ok || !data.handsets.length) {

      if (tbody) tbody.innerHTML = '<tr><td colspan="6" class="text-center">No physical handsets registered. Click "+ Register Handset" to add one by MAC address.</td></tr>';

      cachedHandsets = [];

      return;

    }



    cachedHandsets = data.handsets;

    const searchVal = document.getElementById('searchHandset')?.value.toLowerCase().trim();

    if (searchVal) {

      document.getElementById('searchHandset').dispatchEvent(new Event('input'));

    } else {

      renderHandsetsTable(cachedHandsets);

    }

  }



  // Handset Config Editor Modal Handlers

  let activeHandsetMac = '';

  let activeHandsetDefaultConfig = '';



  window.editHandsetConfig = async (mac) => {

    activeHandsetMac = mac;

    const res = await fetchJson(`/api/admin/handsets/${mac}/preview`);

    if (!res || !res.ok) {

      window.showToast(res?.error || 'Failed to load handset configuration preview.', 'error');

      return;

    }



    document.getElementById('editHandsetTitle').textContent = `Edit Provisioning Profile &mdash; ${res.brand.toUpperCase()} ${res.model || ''}`;

    document.getElementById('editHandsetSub').textContent = `Device MAC: ${mac.toUpperCase()} | Assigned to Extension ${res.extension} (${res.displayName})`;



    const provUrl = getHandsetProvisionUrl(res.brand, mac);

    document.getElementById('editHandsetFileTag').textContent = provUrl.replace('/provision/', '');

    document.getElementById('btnTestFetchHandset').href = provUrl;



    const badge = document.getElementById('editHandsetStatusBadge');

    if (res.isCustomized) {

      badge.textContent = 'Customized Profile Active';

      badge.className = 'badge badge-primary';

    } else {

      badge.textContent = 'Standard Brand Default';

      badge.className = 'badge badge-secondary';

    }



    activeHandsetDefaultConfig = res.defaultContent;

    document.getElementById('handsetConfigEditor').value = res.content;

    openModal('modalEditHandsetConfig');

  };



  document.getElementById('btnResetHandsetDefault')?.addEventListener('click', () => {

    if (confirm('Reset this handset configuration to the standard manufacturer default template?')) {

      document.getElementById('handsetConfigEditor').value = activeHandsetDefaultConfig;

      const badge = document.getElementById('editHandsetStatusBadge');

      badge.textContent = 'Standard Brand Default';

      badge.className = 'badge badge-secondary';

      window.showToast('Reset to manufacturer default template', 'info');

    }

  });



  document.getElementById('btnCopyHandsetConfig')?.addEventListener('click', () => {

    const val = document.getElementById('handsetConfigEditor').value;

    navigator.clipboard.writeText(val);

    window.showToast('Handset configuration copied to clipboard!', 'success');

  });



  document.getElementById('btnSaveHandsetConfig')?.addEventListener('click', async () => {

    const content = document.getElementById('handsetConfigEditor').value;

    const btn = document.getElementById('btnSaveHandsetConfig');

    btn.disabled = true;

    btn.textContent = 'Saving...';



    const toSave = content.trim() === activeHandsetDefaultConfig.trim() ? '' : content;



    const res = await fetchJson(`/api/admin/handsets/${activeHandsetMac}/config`, {

      method: 'PUT',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({ customConfig: toSave })

    });



    btn.disabled = false;

    btn.textContent = 'Save Custom Profile';



    if (res && res.ok) {

      window.showToast('Handset provisioning profile saved successfully!', 'success');

      closeModal('modalEditHandsetConfig');

      loadHandsets();

    } else if (res) {

      window.showToast(res.error || 'Failed to save configuration.', 'error');

    }

  });



  window.deleteHandset = async (mac) => {

    if (!confirm(`Remove handset with MAC [${mac}]?`)) return;

    const res = await fetchJson(`/api/admin/handsets/${mac}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast(`Handset [${mac}] removed.`, 'info');

      loadHandsets();

    }

  };



  function blfRowHtml(key) {
    const ext = key && key.extension ? String(key.extension) : '';
    const label = key && key.label ? String(key.label) : '';
    const index = key && key.key ? String(key.key) : '';
    return `<div class="blf-key-row" style="display:grid;grid-template-columns:72px 1fr 1fr auto;gap:8px;margin-bottom:8px;">
      <input data-blf-index type="number" min="1" max="60" placeholder="#" value="${escapeHtml(index)}" title="Key index">
      <input data-blf-ext type="text" inputmode="numeric" placeholder="Extension" value="${escapeHtml(ext)}">
      <input data-blf-label type="text" placeholder="Label" value="${escapeHtml(label)}">
      <button type="button" class="btn btn-sm btn-ghost-danger" data-blf-remove>Remove</button>
    </div>`;
  }

  function renderBlfEditor(containerId, keys) {
    const el = document.getElementById(containerId);
    if (!el) return;
    const list = Array.isArray(keys) ? keys : [];
    el.innerHTML = list.map(blfRowHtml).join('');
    el.querySelectorAll('[data-blf-remove]').forEach(btn => {
      btn.addEventListener('click', () => btn.closest('.blf-key-row')?.remove());
    });
  }

  function readBlfEditor(containerId) {
    const el = document.getElementById(containerId);
    if (!el) return [];
    const keys = [];
    el.querySelectorAll('.blf-key-row').forEach((row, i) => {
      const extension = row.querySelector('[data-blf-ext]')?.value.trim() || '';
      const label = row.querySelector('[data-blf-label]')?.value.trim() || '';
      const key = parseInt(row.querySelector('[data-blf-index]')?.value, 10);
      if (!extension) return;
      keys.push({ key: Number.isInteger(key) && key > 0 ? key : i + 1, extension, label });
    });
    return keys;
  }

  function bindBlfAdd(buttonId, containerId) {
    document.getElementById(buttonId)?.addEventListener('click', () => {
      const el = document.getElementById(containerId);
      if (!el) return;
      const count = el.querySelectorAll('.blf-key-row').length;
      const wrap = document.createElement('div');
      wrap.innerHTML = blfRowHtml({ key: count + 1 });
      const row = wrap.firstElementChild;
      row.querySelector('[data-blf-remove]')?.addEventListener('click', () => row.remove());
      el.appendChild(row);
    });
  }

  bindBlfAdd('btnAddHandsetBlf', 'addHandsetBlf');
  bindBlfAdd('btnAddAdoptBlf', 'adoptHandsetBlf');
  bindBlfAdd('btnAddEditBlf', 'editHandsetBlf');

  let editingBlfMac = '';
  window.editHandsetBlf = (mac) => {
    editingBlfMac = mac;
    const handset = (cachedHandsets || []).find(h => String(h.mac_address || '').toLowerCase().replace(/[^0-9a-f]/g, '') === mac);
    let keys = [];
    try { keys = JSON.parse(handset?.blf_keys_json || '[]'); } catch {}
    const title = document.getElementById('handsetBlfTitle');
    if (title) title.textContent = `Busy lamp keys · ${String(mac).toUpperCase()}`;
    renderBlfEditor('editHandsetBlf', Array.isArray(keys) ? keys : []);
    openModal('modalHandsetBlf');
  };

  document.getElementById('btnSaveHandsetBlf')?.addEventListener('click', async () => {
    if (!editingBlfMac) return;
    const blfKeys = readBlfEditor('editHandsetBlf');
    const res = await fetchJson(`/api/admin/handsets/${editingBlfMac}/blf`, {
      method: 'PUT',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ blfKeys })
    });
    if (res && res.ok) {
      window.showToast(res.message || 'Busy lamp keys saved.', 'success');
      closeModal('modalHandsetBlf');
      loadHandsets();
    } else if (res) {
      window.showToast(res.error || 'Could not save busy lamp keys.', 'error');
    }
  });

  document.getElementById('btnOpenAddHandsetModal')?.addEventListener('click', async () => {

    document.getElementById('formAddHandset')?.reset();
    renderBlfEditor('addHandsetBlf', []);

    updateHandsetModelsDropdown();

    

    // Ensure extensions are fetched and populated in dropdown

    if (!cachedExtensions || !cachedExtensions.length) {

      const extData = await fetchJson('/api/admin/extensions');

      if (extData && extData.ok && extData.extensions) {

        cachedExtensions = extData.extensions;

      }

    }



    const sel = document.getElementById('addHandsetExt');

    if (sel) {

      if (cachedExtensions && cachedExtensions.length) {

        sel.innerHTML = '<option value="">Select an extension...</option>' + cachedExtensions.map(e => `

          <option value="${e.extension}">Ext ${e.extension} (${e.display_name})</option>

        `).join('');

      } else {

        sel.innerHTML = '<option value="">No extensions found - create one first</option>';

      }

    }

    openModal('modalAddHandset');

  });



  document.getElementById('formAddHandset')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const mac = document.getElementById('addHandsetMac').value.trim();

    const brand = document.getElementById('addHandsetBrand').value;

    const model = document.getElementById('addHandsetModel').value.trim();

    const ext = document.getElementById('addHandsetExt').value;

    const label = document.getElementById('addHandsetLabel').value.trim();

    const cleanMac = mac.toLowerCase().replace(/[:.\-\s]/g, '');
    if (!/^[0-9a-f:.\-\s]+$/i.test(mac) || !/^[0-9a-f]{12}$/.test(cleanMac)) {
      window.showToast('MAC address must be 12 hex digits.', 'error');
      return;
    }
    if (!ext) {
      window.showToast('Select an extension before registering the handset.', 'error');
      return;
    }
    if (!brand || !model) {
      window.showToast('Phone brand and model are required.', 'error');
      return;
    }

    const res = await fetchJson('/api/admin/handsets', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({ macAddress: mac, brand, model, extension: ext, lineLabel: label, blfKeys: readBlfEditor('addHandsetBlf') })

    });



    if (res && res.ok) {

      window.showToast(`Handset ${mac.toUpperCase()} registered successfully!`, 'success');

      closeModal('modalAddHandset');

      loadHandsets();

    } else if (res) {

      window.showToast(`Error: ${res.error || 'Failed to register handset'}`, 'error');

    }

  });



  // --------------------------------------------------------------------------

  // 7. TAB 4: Routers & Network Gateways (14 Platforms Supported)

  // --------------------------------------------------------------------------

  cachedRouters = [];



  function renderRoutersTable(list) {

    const tbody = document.getElementById('routerTableBody');

    if (!tbody) return;

    if (!list.length) {

      tbody.innerHTML = '<tr><td colspan="7" class="text-center">No router profiles generated yet. Click "+ New Router Profile" to create a VoIP-optimized setup.</td></tr>';

      return;

    }



    const canManage = hasPerm('manage_routers');

    tbody.innerHTML = list.map(r => {

      const isCustom = r.custom_script && r.custom_script.trim().length > 0;

      return `

        <tr>

          <td>

            <span style="font-weight: 500;">${escapeHtml(r.site_name)}</span>

            ${isCustom ? '<span class="tag badge-primary" style="margin-left:6px;font-size:10px;">Custom Script</span>' : ''}

            ${r.last_fetched_at ? `<div style="font-size:11px;color:#64748b;margin-top:2px;">Booted: ${new Date(r.last_fetched_at).toLocaleDateString()} ${r.last_ip ? `(${escapeHtml(r.last_ip)})` : ''}</div>` : ''}

          </td>

          <td>
            <span style="font-weight: 600; color: #1e293b;">${(() => {
              const bMap = { technicolor: 'Technicolor', tplink: 'TP-Link', yealink: 'Yealink', fanvil: 'Fanvil', grandstream: 'Grandstream', cisco: 'Cisco', draytek: 'DrayTek', mikrotik: 'MikroTik' };
              const b = bMap[(r.brand || '').toLowerCase()] || (r.brand ? r.brand.charAt(0).toUpperCase() + r.brand.slice(1) : '');
              const m = (r.model || '').toUpperCase();
              return `${b} ${m}`;
            })()}</span>
          </td>

          <td>VLAN ${r.voice_vlan_id}</td>

          <td><span class="subnet-badge">${escapeHtml(r.voice_subnet)}</span></td>

          <td><span class="badge ${r.disable_sip_alg ? 'badge-primary' : 'badge-secondary'}">${r.disable_sip_alg ? 'Disabled' : 'Active'}</span></td>

          <td><span class="badge ${r.enable_qos ? 'badge-primary' : 'badge-secondary'}">${r.enable_qos ? 'DSCP 46 / EF' : 'Off'}</span></td>

          <td>

            <div style="display: flex; gap: 4px; flex-wrap: wrap;">

              <button class="btn btn-sm btn-outline" onclick="window.viewDeviceLogs('${jsAttr(r.site_name)}', 'router', { site: '${jsAttr(r.site_name)}', brand: '${jsAttr(r.brand)}', id: ${Number(r.id) || 0} })" title="Live Telemetry & Logs">Logs</button>

              <button class="btn btn-sm btn-secondary" onclick="editRouterScript(${Number(r.id) || 0})">Edit Script</button>

              <button class="btn btn-sm btn-secondary" onclick="downloadRouterScript(${Number(r.id) || 0}, '${jsAttr(r.site_name)}', '${jsAttr(r.brand)}')">Download</button>

              <button class="btn btn-sm btn-secondary" onclick="copyRouterUrl(${r.id})">Boot URL</button>

              ${canManage ? `<button class="btn btn-sm btn-ghost-danger" onclick="deleteRouter(${r.id})">Delete</button>` : ''}

            </div>

          </td>

        </tr>

      `;

    }).join('');

  }



  // Instant Live Search for Routers

  document.getElementById('searchRouter')?.addEventListener('input', (e) => {

    const query = e.target.value.toLowerCase().trim();

    if (!query) {

      renderRoutersTable(cachedRouters);

      return;

    }

    const filtered = cachedRouters.filter(r =>

      (r.site_name && r.site_name.toLowerCase().includes(query)) ||

      (r.brand && r.brand.toLowerCase().includes(query)) ||

      (r.model && r.model.toLowerCase().includes(query)) ||

      (r.voice_subnet && r.voice_subnet.toLowerCase().includes(query)) ||

      (r.voice_vlan_id && String(r.voice_vlan_id).includes(query))

    );

    renderRoutersTable(filtered);

  });



  async function loadRouters() {

    const data = await fetchJson('/api/admin/routers');

    const tbody = document.getElementById('routerTableBody');

    const countEl = document.getElementById('routerCountPill');

    const total = (data && data.routers) ? data.routers.length : 0;

    if (countEl) countEl.textContent = total;



    if (!data || !data.ok || !data.routers.length) {

      if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="text-center">No router profiles generated yet. Click "+ New Router Profile" to create a VoIP-optimized setup.</td></tr>';

      cachedRouters = [];

      return;

    }



    cachedRouters = data.routers;

    const searchVal = document.getElementById('searchRouter')?.value.toLowerCase().trim();

    if (searchVal) {

      document.getElementById('searchRouter').dispatchEvent(new Event('input'));

    } else {

      renderRoutersTable(cachedRouters);

    }

  }



  // Router Script Editor Modal Handlers

  let activeRouterId = 0;

  let activeRouterDefaultScript = '';

  let activeRouterFilename = '';



  window.editRouterScript = async (id) => {

    activeRouterId = id;

    const res = await fetchJson(`/api/admin/routers/${id}/preview`);

    if (!res || !res.ok) {

      window.showToast(res?.error || 'Failed to load router configuration script.', 'error');

      return;

    }



    document.getElementById('editRouterTitle').textContent = `Edit VoIP Script &mdash; ${res.siteName} (${res.brand.toUpperCase()} ${res.model || ''})`;

    document.getElementById('editRouterSub').textContent = `Target Platform: ${res.brand.toUpperCase()} | File: ${res.filename}`;

    document.getElementById('editRouterFileTag').textContent = res.filename;



    const bootUrl = `${window.location.origin}/provision/router/${id}.rsc`;

    document.getElementById('btnTestFetchRouter').href = bootUrl;



    const badge = document.getElementById('editRouterStatusBadge');

    if (res.isCustomized) {

      badge.textContent = 'Customized Script Active';

      badge.className = 'badge badge-primary';

    } else {

      badge.textContent = 'Platform Standard Default';

      badge.className = 'badge badge-secondary';

    }



    activeRouterDefaultScript = res.defaultContent;

    activeRouterFilename = res.filename;

    document.getElementById('routerScriptEditor').value = res.content;

    openModal('modalEditRouterScript');

  };



  document.getElementById('btnResetRouterDefault')?.addEventListener('click', () => {

    if (confirm('Reset this router configuration script to the platform default template?')) {

      document.getElementById('routerScriptEditor').value = activeRouterDefaultScript;

      const badge = document.getElementById('editRouterStatusBadge');

      badge.textContent = 'Platform Standard Default';

      badge.className = 'badge badge-secondary';

    }

  });



  document.getElementById('btnCopyRouterScript')?.addEventListener('click', () => {

    const val = document.getElementById('routerScriptEditor').value;

    navigator.clipboard.writeText(val);

    window.showToast('Router script copied to clipboard!', 'success');

  });



  document.getElementById('btnDownloadRouterScriptModal')?.addEventListener('click', () => {

    const val = document.getElementById('routerScriptEditor').value;

    const blob = new Blob([val], { type: 'text/plain' });

    const url = window.URL.createObjectURL(blob);

    const a = document.createElement('a');

    a.href = url;

    a.download = activeRouterFilename || `router-config-${activeRouterId}.txt`;

    document.body.appendChild(a);

    a.click();

    a.remove();

    window.URL.revokeObjectURL(url);

  });



  document.getElementById('btnSaveRouterScript')?.addEventListener('click', async () => {

    const content = document.getElementById('routerScriptEditor').value;

    const btn = document.getElementById('btnSaveRouterScript');

    btn.disabled = true;

    btn.textContent = 'Saving...';



    const toSave = content.trim() === activeRouterDefaultScript.trim() ? '' : content;



    const res = await fetchJson(`/api/admin/routers/${activeRouterId}/script`, {

      method: 'PUT',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({ customScript: toSave })

    });



    btn.disabled = false;

    btn.textContent = 'Save Custom Script';



    if (res && res.ok) {

      window.showToast('Router deployment script saved successfully!', 'success');

      closeModal('modalEditRouterScript');

      loadRouters();

    } else if (res) {

      window.showToast(res.error || 'Failed to save router script.', 'error');

    }

  });



  window.downloadRouterScript = async (id, siteName, brand) => {

    const token = getAuthToken();

    try {

      const res = await fetch(`/api/admin/routers/${id}/script?token=${encodeURIComponent(token)}`, {

        headers: { 'Authorization': `Bearer ${token}` }

      });

      if (!res.ok) throw new Error('Failed to download script');

      const blob = await res.blob();

      const url = window.URL.createObjectURL(blob);

      const a = document.createElement('a');

      a.href = url;

      const b = (brand || '').toLowerCase();

      const ext = (b.includes('ubiquiti') || b.includes('linux')) ? 'sh' : (b.includes('cisco') || b.includes('switch')) ? 'cfg' : (b.includes('fortinet')) ? 'conf' : (b.includes('pfsense') || b.includes('opnsense') || b.includes('meraki') || b.includes('draytek') || b.includes('sonicwall') || b.includes('sophos') || b.includes('omada')) ? 'txt' : 'rsc';

      a.download = `${siteName.replace(/[^a-zA-Z0-9_-]/g, '_')}_voip.${ext}`;

      document.body.appendChild(a);

      a.click();

      a.remove();

      window.URL.revokeObjectURL(url);

    } catch (e) {

      window.showToast('Failed to download router script. Ensure you are authenticated.', 'error');

    }

  };



  window.copyRouterUrl = (id) => {

    const url = `${window.location.origin}/provision/router/${id}.rsc`;

    window.copyText(url, 'Copied Router Bootstrap Provisioning URL to clipboard!');

  };



  window.deleteRouter = async (id) => {

    if (!confirm('Are you sure you want to remove this router profile?')) return;

    const res = await fetchJson(`/api/admin/routers/${id}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast('Router profile removed successfully.', 'success');

      loadRouters();

    }

  };



  document.getElementById('btnOpenAddRouterModal')?.addEventListener('click', () => {

    document.getElementById('formAddRouter')?.reset();

    updateRouterModelsDropdown();

    openModal('modalAddRouter');

  });



  document.getElementById('formAddRouter')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const site = document.getElementById('addRouterSite').value.trim();

    const brand = document.getElementById('addRouterBrand').value;

    const model = document.getElementById('addRouterModel').value.trim();

    const vlan = parseInt(document.getElementById('addRouterVlan').value || '20', 10);

    const subnet = document.getElementById('addRouterSubnet').value.trim() || '10.20.0.1/24';

    const alg = document.getElementById('addRouterAlg').checked;

    const qos = document.getElementById('addRouterQos').checked;



    const res = await fetchJson('/api/admin/routers', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({

        siteName: site,

        brand,

        model,

        voiceVlanId: vlan,

        voiceSubnet: subnet,

        disableSipAlg: alg,

        enableQos: qos

      })

    });



    if (res && res.ok) {

      window.showToast('Router profile generated successfully!', 'success');

      closeModal('modalAddRouter');

      loadRouters();

    } else if (res) {

      window.showToast(res.error || 'Failed to generate router profile', 'error');

    }

  });



  // --------------------------------------------------------------------------

  // 8. TAB 5: Branding & Customization

  // --------------------------------------------------------------------------

  async function loadBranding() {

    const data = await fetchJson('/api/admin/branding');

    if (!data || !data.ok) return;



    const b = data.branding;

    document.getElementById('brandName').value = b.brandName || 'MerlinSIP';

    document.getElementById('primaryColorPicker').value = b.primaryColor || '#2563eb';

    document.getElementById('primaryColorText').value = (b.primaryColor || '#2563EB').toUpperCase();

    document.getElementById('accentColorPicker').value = b.accentColor || '#38bdf8';

    document.getElementById('accentColorText').value = (b.accentColor || '#38BDF8').toUpperCase();

    document.getElementById('logoUrl').value = b.logoUrl || '';



    updateLivePreview(b.brandName, b.primaryColor, b.accentColor, b.logoUrl);

  }



  function updateLivePreview(name, primary, accent, logo) {

    if (name) document.getElementById('previewBrandTitle').textContent = name;

    if (primary) {

      document.getElementById('previewLogoBox').style.backgroundColor = primary;

      document.getElementById('previewCallBtn').style.backgroundColor = primary;

    }

    if (accent) {

      document.getElementById('previewAccentBadge').style.backgroundColor = accent;

    }

    const img = document.getElementById('previewLogoImg');

    const fallback = document.getElementById('previewLogoFallback');

    if (logo) {

      img.src = logo;

      img.style.display = 'block';

      fallback.style.display = 'none';

    } else {

      img.style.display = 'none';

      fallback.style.display = 'block';

    }

  }



  // Color picker sync listeners

  document.getElementById('primaryColorPicker')?.addEventListener('input', (e) => {

    document.getElementById('primaryColorText').value = e.target.value.toUpperCase();

    updateLivePreview(null, e.target.value, null, null);

  });

  document.getElementById('primaryColorText')?.addEventListener('input', (e) => {

    document.getElementById('primaryColorPicker').value = e.target.value;

    updateLivePreview(null, e.target.value, null, null);

  });

  document.getElementById('accentColorPicker')?.addEventListener('input', (e) => {

    document.getElementById('accentColorText').value = e.target.value.toUpperCase();

    updateLivePreview(null, null, e.target.value, null);

  });

  document.getElementById('accentColorText')?.addEventListener('input', (e) => {

    document.getElementById('accentColorPicker').value = e.target.value;

    updateLivePreview(null, null, e.target.value, null);

  });

  document.getElementById('brandName')?.addEventListener('input', (e) => {

    updateLivePreview(e.target.value, null, null, null);

  });

  document.getElementById('logoUrl')?.addEventListener('input', (e) => {

    updateLivePreview(null, null, null, e.target.value);

  });



  // Logo file upload

  document.getElementById('btnUploadLogo')?.addEventListener('click', () => {

    document.getElementById('logoFileInput')?.click();

  });



  document.getElementById('logoFileInput')?.addEventListener('change', async (e) => {

    const file = e.target.files[0];

    if (!file) return;



    document.getElementById('logoFileName').textContent = file.name;

    const formData = new FormData();

    formData.append('logo', file);



    const token = getAuthToken();

    try {

      const res = await fetch('/api/admin/branding/logo', {

        method: 'POST',

        headers: { 'Authorization': `Bearer ${token}` },

        body: formData

      });

      const data = await res.json();

      if (data && data.ok) {

        document.getElementById('logoUrl').value = data.logoUrl;

        updateLivePreview(null, null, null, data.logoUrl);

        window.showToast('Logo uploaded successfully and applied to softphone preview!', 'success');

      } else {

        window.showToast(`Logo upload failed: ${data.error || 'Server rejected file'}`, 'error');

      }

    } catch (err) {

      window.showToast('Error uploading logo image.', 'error');

    }

  });



  document.getElementById('formBranding')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const payload = {

      brandName: document.getElementById('brandName').value.trim(),

      primaryColor: document.getElementById('primaryColorText').value.trim(),

      accentColor: document.getElementById('accentColorText').value.trim(),

      logoUrl: document.getElementById('logoUrl').value.trim()

    };



    const res = await fetchJson('/api/admin/branding', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    if (res && res.ok) {

      window.showToast('Custom branding and colors saved successfully!', 'success');

      loadBranding();

    } else if (res) {

      window.showToast(`Error saving branding: ${res.error}`, 'error');

    }

  });



  // --------------------------------------------------------------------------

  // 9. TAB 6: PBX & Gateways Config

  // --------------------------------------------------------------------------

  function updateCfgPbxTypeFields() {

    const pbxType = document.getElementById('cfgPbxType')?.value || 'yeastar_api';

    const portInput = document.getElementById('cfgApiPort');

    const rowProtocol = document.getElementById('rowCfgProtocol');

    const lblPort = document.getElementById('lblCfgApiPort');

    const lblUser = document.getElementById('lblCfgApiUser');

    const lblSecret = document.getElementById('lblCfgApiSecret');



    // Ports served by the Yeastar REST API / web stack. AMI never runs on them,
    // so they are replaced whenever an AMI engine is selected.
    const REST_API_PORTS = ['443', '8088', '8260'];

    if (pbxType === 'yeastar_api') {

      if (portInput && (!portInput.value || portInput.value === '5038')) portInput.value = '8088';

      if (lblPort) lblPort.textContent = 'API Port';

      if (lblUser) lblUser.textContent = 'API Username *';

      if (lblSecret) lblSecret.textContent = 'API Password / Secret *';

      if (rowProtocol) rowProtocol.style.display = 'flex';

    } else {

      if (portInput && (!portInput.value || REST_API_PORTS.includes(portInput.value))) portInput.value = '5038';

      if (lblPort) lblPort.textContent = 'AMI Port';

      if (lblUser) lblUser.textContent = 'AMI Username *';

      if (lblSecret) lblSecret.textContent = 'AMI Secret *';

      if (rowProtocol) rowProtocol.style.display = 'none';

    }

  }



  document.getElementById('cfgPbxType')?.addEventListener('change', updateCfgPbxTypeFields);



  async function loadConfig() {
    loadPbxInstances();
    loadAlertConfig();
    loadBackups();

    const data = await fetchJson('/api/admin/config');

    if (!data || !data.ok) return;



    const c = data.config;

    cachedPbxConfig = c;



    if (document.getElementById('cfgPbxServer')) document.getElementById('cfgPbxServer').value = c.pbx_server || '';

    if (document.getElementById('cfgPbxPort')) document.getElementById('cfgPbxPort').value = c.pbx_port || 5060;

    if (document.getElementById('cfgPbxTransport')) document.getElementById('cfgPbxTransport').value = c.pbx_transport || 'UDP';

    if (document.getElementById('cfgDataHandlerUrl')) document.getElementById('cfgDataHandlerUrl').value = c.data_handler_url || '';

    // Show the real data handler host in the terminal prompt (never a placeholder).
    const shellPromptHost = document.getElementById('shellPromptHost');
    if (shellPromptHost) {
      let handlerHost = '';
      try { handlerHost = new URL(c.data_handler_url).host; } catch {}
      shellPromptHost.textContent = handlerHost
        ? `ckm-handler@${handlerHost}: ~/device-connectivity-logs`
        : 'ckm-handler: ~/device-connectivity-logs';
    }

    if (document.getElementById('cfgApiKey')) document.getElementById('cfgApiKey').value = c.api_key || '';



    // Master PBX Integration & Credentials

    if (document.getElementById('cfgPbxType')) document.getElementById('cfgPbxType').value = c.pbx_type || 'yeastar_api';

    if (document.getElementById('cfgApiHost')) document.getElementById('cfgApiHost').value = c.api_host || c.pbx_server || '';

    if (document.getElementById('cfgApiPort')) document.getElementById('cfgApiPort').value = c.api_port || (c.pbx_type === 'yeastar_api' ? 8088 : 5038);

    if (document.getElementById('cfgApiProtocol')) document.getElementById('cfgApiProtocol').value = c.api_protocol || 'https';

    if (document.getElementById('cfgApiPath')) document.getElementById('cfgApiPath').value = c.api_path || 'api/v2.0.0';

    if (document.getElementById('cfgApiUser')) document.getElementById('cfgApiUser').value = c.api_user || '';

    const apiSecretEl = document.getElementById('cfgApiSecret');
    if (apiSecretEl) {
      apiSecretEl.value = '';
      apiSecretEl.placeholder = c.has_api_secret ? 'Saved (leave blank to keep unchanged)' : 'Enter Yeastar API / AMI password';
    }

    if (document.getElementById('cfgVerifySsl')) document.getElementById('cfgVerifySsl').checked = !!c.verify_ssl;

    if (document.getElementById('cfgSmtpHost')) document.getElementById('cfgSmtpHost').value = c.smtp_host || '';
    if (document.getElementById('cfgSmtpPort')) document.getElementById('cfgSmtpPort').value = c.smtp_port || 587;
    if (document.getElementById('cfgSmtpSecure')) document.getElementById('cfgSmtpSecure').value = String(c.smtp_secure !== undefined ? c.smtp_secure : 0);
    if (document.getElementById('cfgSmtpUser')) document.getElementById('cfgSmtpUser').value = c.smtp_user || '';
    if (document.getElementById('cfgSmtpPass')) document.getElementById('cfgSmtpPass').value = '';
    if (document.getElementById('cfgSmtpFrom')) document.getElementById('cfgSmtpFrom').value = c.smtp_from || '';

    updateCfgPbxTypeFields();

    updateCurlExample(c.data_handler_url, c.api_key);

  }



  function updateCurlExample(url, key) {

    const curlEl = document.getElementById('curlExample');

    if (!curlEl) return;

    const base = url || window.location.origin;

    curlEl.textContent = `curl -X POST "${base}/api/v1/billing/reset-pin" \
  -H "X-API-Key: ${key || 'YOUR_API_KEY'}" \
  -H "Content-Type: application/json" \
  -d '{"extension":"101","email":"customer@company.com","dispatchEmail":true}'`;

  }



  document.getElementById('formConfig')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const payload = {

      pbxServer: document.getElementById('cfgPbxServer').value.trim(),

      pbxPort: parseInt(document.getElementById('cfgPbxPort').value, 10),

      pbxTransport: document.getElementById('cfgPbxTransport').value,

      dataHandlerUrl: document.getElementById('cfgDataHandlerUrl').value.trim(),

      pbxType: document.getElementById('cfgPbxType')?.value || 'yeastar_api',

      apiHost: document.getElementById('cfgApiHost')?.value?.trim() || document.getElementById('cfgPbxServer').value.trim(),

      apiPort: (() => { const v = document.getElementById('cfgApiPort')?.value.trim(); return v ? parseInt(v, 10) : undefined; })(),

      apiProtocol: document.getElementById('cfgApiProtocol')?.value || 'https',

      apiPath: document.getElementById('cfgApiPath')?.value?.trim() || undefined,

      apiUser: document.getElementById('cfgApiUser')?.value?.trim() || '',

      apiSecret: document.getElementById('cfgApiSecret')?.value || '',

      verifySsl: document.getElementById('cfgVerifySsl')?.checked ? 1 : 0,
      smtpHost: document.getElementById('cfgSmtpHost')?.value?.trim() || '',
      smtpPort: parseInt(document.getElementById('cfgSmtpPort')?.value || '587', 10),
      smtpSecure: parseInt(document.getElementById('cfgSmtpSecure')?.value || '0', 10),
      smtpUser: document.getElementById('cfgSmtpUser')?.value?.trim() || '',
      smtpPass: document.getElementById('cfgSmtpPass')?.value || '',
      smtpFrom: document.getElementById('cfgSmtpFrom')?.value?.trim() || ''
    };



    const res = await fetchJson('/api/admin/config', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    if (res && res.ok) {

      window.showToast('Global PBX & VoIP configuration saved successfully!', 'success');

      loadConfig();

    } else {

      window.showToast(res?.error || 'Failed to save configuration', 'error');

    }

  });



  // Test PBX Connection from Global Settings

  document.getElementById('btnTestSmtpConfig')?.addEventListener('click', async () => {
    const targetEmail = await window.openPromptModal({
      title: 'Send SMTP Test Email',
      label: 'Destination Email Address',
      type: 'email',
      placeholder: 'admin@company.com',
      confirmText: 'Send Test'
    });
    if (!targetEmail || !targetEmail.trim()) return;

    const out = document.getElementById('cfgSmtpTestOutput');
    if (out) {
      out.classList.remove('hidden');
      out.style.background = '#f8fafc';
      out.style.borderColor = '#e2e8f0';
      out.style.color = '#334155';
      out.textContent = 'Connecting to SMTP gateway and dispatching test message...';
    }

    const payload = {
      host: document.getElementById('cfgSmtpHost')?.value?.trim(),
      port: parseInt(document.getElementById('cfgSmtpPort')?.value || '587', 10),
      secure: parseInt(document.getElementById('cfgSmtpSecure')?.value || '0', 10),
      user: document.getElementById('cfgSmtpUser')?.value?.trim(),
      pass: document.getElementById('cfgSmtpPass')?.value,
      from: document.getElementById('cfgSmtpFrom')?.value?.trim(),
      targetEmail: targetEmail.trim()
    };

    try {
      const res = await fetchJson('/api/admin/smtp/test', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify(payload)
      });

      if (res && res.ok) {
        if (out) {
          out.style.background = '#f0fdf4';
          out.style.borderColor = '#bbf7d0';
          out.style.color = '#166534';
          out.textContent = `SMTP Test Succeeded: ${res.message}`;
        }
        window.showToast?.('Test email sent successfully!', 'success');
      } else {
        if (out) {
          out.style.background = '#fef2f2';
          out.style.borderColor = '#fecaca';
          out.style.color = '#991b1b';
          out.textContent = `SMTP Test Failed: ${res?.error || res?.message || 'Connection failed'}`;
        }
        window.showToast?.(res?.error || 'SMTP test failed', 'error');
      }
    } catch (err) {
      if (out) {
        out.style.background = '#fef2f2';
        out.style.borderColor = '#fecaca';
        out.style.color = '#991b1b';
        out.textContent = `Network Error: ${err.message}`;
      }
    }
  });

  document.getElementById('btnTestPbxConfig')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnTestPbxConfig');

    const out = document.getElementById('cfgPbxTestOutput');

    if (!out) return;



    btn.disabled = true;

    btn.textContent = 'Testing Connection...';

    out.classList.remove('hidden');

    out.style.background = '#f8fafc';

    out.style.borderColor = '#cbd5e1';

    out.style.color = '#334155';

    out.textContent = 'Connecting to PBX and querying extension status...';



    const pbxType = document.getElementById('cfgPbxType')?.value || 'yeastar_api';

    const formPort = parseInt(document.getElementById('cfgApiPort')?.value || '', 10);

    const payload = {

      pbxType: pbxType,

      amiHost: document.getElementById('cfgApiHost')?.value?.trim() || document.getElementById('cfgPbxServer')?.value?.trim() || '',

      amiPort: Number.isFinite(formPort) && formPort > 0 ? formPort : (pbxType === 'yeastar_api' ? 8260 : 5038),

      amiUser: document.getElementById('cfgApiUser')?.value?.trim() || '',

      amiSecret: document.getElementById('cfgApiSecret')?.value || '',

      apiProtocol: document.getElementById('cfgApiProtocol')?.value || 'https',

      apiPath: document.getElementById('cfgApiPath')?.value?.trim() || 'api/v2.0.0',

      verifySsl: document.getElementById('cfgVerifySsl')?.checked ? 1 : 0

    };



    const res = await fetchJson('/api/admin/pbx/sync', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    btn.disabled = false;

    btn.textContent = 'Test PBX Connection';



    if (res && res.ok) {

      out.style.background = '#f0fdf4';

      out.style.borderColor = '#bbf7d0';

      out.style.color = '#15803d';

      out.textContent = `Success: ${res.message}`;

      window.showToast?.(res.message, 'success');

      loadExtensions();

    } else {

      out.style.background = '#fef2f2';

      out.style.borderColor = '#fecaca';

      out.style.color = '#991b1b';

      out.textContent = `Connection Error: ${res?.error || 'Failed to connect to PBX.'}`;

      window.showToast?.(res?.error || 'Connection failed', 'error');

    }

  });



  document.getElementById('btnCopyApiKey')?.addEventListener('click', () => {

    const key = document.getElementById('cfgApiKey').value;

    window.copyText(key, 'API Key copied to clipboard!');

  });



  document.getElementById('btnRegenApiKey')?.addEventListener('click', async () => {

    if (!confirm('Regenerate server API key? Any existing billing/CRM integration using the old key will need to be updated.')) return;

    const res = await fetchJson('/api/admin/config/regenerate-api-key', { method: 'POST' });

    if (res && res.ok) {

      document.getElementById('cfgApiKey').value = res.apiKey;

      updateCurlExample(document.getElementById('cfgDataHandlerUrl').value, res.apiKey);

      window.showToast('New API Key generated successfully!', 'success');

    }

  });



  // --------------------------------------------------------------------------

  // 10. TAB 7: GDPR Compliance & Retention Vault

  // --------------------------------------------------------------------------

  async function loadGdprPolicy() {

    const data = await fetchJson('/api/admin/gdpr/policy');

    if (!data || !data.ok) return;



    const p = data.policy;

    document.getElementById('gdprChatDays').value = p.chat_retention_days;

    document.getElementById('gdprMediaDays').value = p.media_retention_days;

    document.getElementById('gdprAutoPrune').checked = !!p.auto_prune_enabled;

  }



  document.getElementById('formGdprPolicy')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const payload = {

      chatDays: parseInt(document.getElementById('gdprChatDays').value, 10),

      mediaDays: parseInt(document.getElementById('gdprMediaDays').value, 10),

      autoPrune: document.getElementById('gdprAutoPrune').checked

    };



    const res = await fetchJson('/api/admin/gdpr/policy', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    if (res && res.ok) {

      window.showToast('GDPR Retention Policy saved successfully!', 'success');

      loadGdprPolicy();

    }

  });



  document.getElementById('btnExecutePurge')?.addEventListener('click', async () => {

    const ext = document.getElementById('purgeExt').value.trim();

    if (!ext) {

      window.showToast('Please enter an extension number to purge.', 'error');

      return;

    }

    if (!confirm(`CAUTION: Permanently erase all GDPR communications records and files for Extension ${ext}? This action is irreversible.`)) return;



    const res = await fetchJson(`/api/v1/gdpr/user/${ext}`, { method: 'DELETE' });

    const resultBox = document.getElementById('purgeResult');

    if (res && res.ok) {

      resultBox.classList.remove('hidden');

      resultBox.innerHTML = `<span style="font-weight: 600;">Article 17 Erasure Executed</span><br>SHA-256 Audit Certificate: <code>${res.certificateHash || 'Generated'}</code>`;

      window.showToast(`Extension ${ext} records purged under GDPR Article 17`, 'success');

      loadOverview();

    } else if (res) {

      window.showToast(`Purge failed: ${res.error || 'Check extension'}`, 'error');

    }

  });



  document.getElementById('btnPurgeVaultTestRecords')?.addEventListener('click', async () => {

    if (!confirm('Are you sure you want to purge all stored messages and vault media files? This will reset all message and file counts to 0.')) return;

    const res = await fetchJson('/api/admin/vault/purge', { method: 'POST' });

    if (res && res.ok) {

      window.showToast('All vault messages and files successfully purged to 0.', 'success');

      loadOverview();

    } else {

      window.showToast(res?.message || 'Purge failed', 'error');

    }

  });



  // --------------------------------------------------------------------------

  // 11. TAB 8: Administrator Users & RBAC Permissions

  // --------------------------------------------------------------------------

  cachedUsers = [];



  function renderUsersTable(list) {

    const tbody = document.getElementById('userTableBody');

    if (!tbody) return;

    if (!list.length) {

      tbody.innerHTML = '<tr><td colspan="7" class="text-center">No administrator accounts match your search.</td></tr>';

      return;

    }



    tbody.innerHTML = list.map(u => {

      const isSuper = u.role === 'superadmin';

      const perms = isSuper ? ['Full Superadmin Access'] : (u.permissions || []);

      const permPills = perms.map(p => `<span class="tag" style="margin: 2px 2px 2px 0;">${escapeHtml(String(p))}</span>`).join('');

      const isSelf = currentUser && currentUser.id === u.id;



      return `

        <tr>

          <td style="font-weight: 500; white-space: nowrap;">${escapeHtml(u.username)} ${isSelf ? '<span class="badge badge-secondary" style="font-size:10px; margin-left: 6px; vertical-align: middle;">YOU</span>' : ''}</td>

          <td>${escapeHtml(u.display_name)}</td>

          <td><span class="badge ${isSuper ? 'badge-primary' : 'badge-secondary'}">${escapeHtml(String(u.role).toUpperCase())}</span></td>

          <td style="max-width: 280px;">${permPills}</td>

          <td><span class="badge ${u.is_active ? 'badge-primary' : 'badge-secondary'}">${u.is_active ? 'Active' : 'Disabled'}</span></td>

          <td>${u.last_login_at ? new Date(u.last_login_at).toLocaleString() : '<span class="muted">Never logged in</span>'}</td>

          <td>

            <button class="btn btn-sm btn-secondary" onclick="editUser(${u.id})">Edit</button>

            ${!isSelf ? `<button class="btn btn-sm btn-danger" onclick="deleteUser(${u.id}, '${jsAttr(u.username)}')">Delete</button>` : ''}

          </td>

        </tr>

      `;

    }).join('');

  }



  // Instant Live Search for Admin Users

  document.getElementById('searchUser')?.addEventListener('input', (e) => {

    const query = e.target.value.toLowerCase().trim();

    if (!query) {

      renderUsersTable(cachedUsers);

      return;

    }

    const filtered = cachedUsers.filter(u =>

      (u.username && u.username.toLowerCase().includes(query)) ||

      (u.display_name && u.display_name.toLowerCase().includes(query)) ||

      (u.role && u.role.toLowerCase().includes(query))

    );

    renderUsersTable(filtered);

  });



  async function loadUsers() {

    const data = await fetchJson('/api/admin/users');

    const tbody = document.getElementById('userTableBody');

    if (!data || !data.ok || !data.users.length) {

      if (tbody) tbody.innerHTML = '<tr><td colspan="7" class="text-center">No admin accounts found.</td></tr>';

      cachedUsers = [];

      return;

    }



    cachedUsers = data.users;

    const searchVal = document.getElementById('searchUser')?.value.toLowerCase().trim();

    if (searchVal) {

      document.getElementById('searchUser')?.dispatchEvent(new Event('input'));

    } else {

      renderUsersTable(cachedUsers);

    }

  }



  // Role Preset Change Listener (Check/Uncheck Permissions automatically)

  document.getElementById('userRole')?.addEventListener('change', (e) => {

    const role = e.target.value;

    const checks = document.querySelectorAll('.perm-check');

    if (role === 'superadmin') {

      checks.forEach(c => c.checked = true);

    } else if (role === 'technician') {

      checks.forEach(c => {

        c.checked = ['manage_extensions', 'manage_handsets', 'manage_routers'].includes(c.value);

      });

    } else if (role === 'support') {

      checks.forEach(c => c.checked = false);

    }

  });



  // Open Create User Modal

  document.getElementById('btnOpenAddUserModal')?.addEventListener('click', () => {

    document.getElementById('formAddUser')?.reset();

    document.getElementById('editUserId').value = '';

    document.getElementById('modalUserTitle').textContent = '+ Create Administrator Account';

    document.getElementById('userUsername').disabled = false;

    document.getElementById('userPassword').required = true;

    document.getElementById('userPasswordLabel').textContent = 'Password *';

    document.getElementById('userPasswordHelp').textContent = 'Enter a secure password for this user.';

    document.getElementById('activeStatusGroup').style.display = 'none';



    // Trigger role preset defaults

    document.getElementById('userRole').value = 'technician';

    document.getElementById('userRole').dispatchEvent(new Event('change'));



    openModal('modalAddUser');

  });



  // Open Edit User Modal

  window.editUser = (id) => {

    const u = cachedUsers.find(x => x.id === id);

    if (!u) return;



    document.getElementById('editUserId').value = u.id;

    document.getElementById('modalUserTitle').textContent = `Edit Administrator: ${u.username}`;

    document.getElementById('userUsername').value = u.username;

    document.getElementById('userUsername').disabled = true;

    document.getElementById('userDisplayName').value = u.display_name;

    document.getElementById('userPassword').value = '';

    document.getElementById('userPassword').required = false;

    document.getElementById('userPasswordLabel').textContent = 'New Password (Optional)';

    document.getElementById('userPasswordHelp').textContent = 'Leave blank to preserve current password.';

    document.getElementById('userRole').value = u.role;

    document.getElementById('userIsActive').checked = !!u.is_active;

    document.getElementById('activeStatusGroup').style.display = 'block';



    const checks = document.querySelectorAll('.perm-check');

    const userPerms = u.permissions || [];

    checks.forEach(c => {

      c.checked = u.role === 'superadmin' || userPerms.includes('*') || userPerms.includes(c.value);

    });



    openModal('modalAddUser');

  };



  // Submit Add / Edit User Form

  document.getElementById('formAddUser')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const editId = document.getElementById('editUserId').value;

    const u = document.getElementById('userUsername').value.trim();

    const dName = document.getElementById('userDisplayName').value.trim();

    const pass = document.getElementById('userPassword').value;

    const role = document.getElementById('userRole').value;

    const isActive = document.getElementById('userIsActive').checked;



    const perms = [];

    document.querySelectorAll('.perm-check:checked').forEach(c => perms.push(c.value));



    const payload = {

      username: u,

      displayName: dName,

      role,

      permissions: role === 'superadmin' ? ['*'] : perms,

      isActive

    };

    if (pass) payload.password = pass;



    const url = editId ? `/api/admin/users/${editId}` : '/api/admin/users';

    const method = editId ? 'PUT' : 'POST';



    const res = await fetchJson(url, {

      method,

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify(payload)

    });



    if (res && res.ok) {

      closeModal('modalAddUser');

      window.showToast('Administrator account saved successfully!', 'success');

      loadUsers();

      // If we updated ourselves, refresh current user state

      if (editId && currentUser && currentUser.id === parseInt(editId, 10)) {

        loadMe();

      }

    } else if (res) {

      window.showToast(res.error || 'Failed to save user account', 'error');

    }

  });



  // Delete User

  window.deleteUser = async (id, username) => {

    if (!confirm(`Are you sure you want to delete administrator account [${username}]? This cannot be undone.`)) return;

    const res = await fetchJson(`/api/admin/users/${id}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast(`User ${username} removed successfully.`, 'success');

      loadUsers();

    } else if (res) {

      window.showToast(res.error || 'Delete failed', 'error');

    }

  };



  // Topbar Shortcut: Jump directly to Users & Permissions Tab

  document.getElementById('btnTopbarUser')?.addEventListener('click', () => {

    window.switchTab('settings', 'settings-security');

  });



  // Self-Service Change Password Modal Handlers

  document.getElementById('btnOpenChangePassModal')?.addEventListener('click', () => {

    document.getElementById('formChangePass')?.reset();

    document.getElementById('changePassError')?.classList.add('hidden');

    document.getElementById('changePassSuccess')?.classList.add('hidden');

    openModal('modalChangePass');

  });



  document.getElementById('formChangePass')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const curPass = document.getElementById('curPassword').value;

    const newPass = document.getElementById('newPassword').value;

    const confirmPass = document.getElementById('confirmNewPassword').value;

    const errBox = document.getElementById('changePassError');

    const succBox = document.getElementById('changePassSuccess');

    const btn = document.getElementById('btnSubmitChangePass');



    errBox?.classList.add('hidden');

    succBox?.classList.add('hidden');



    if (newPass !== confirmPass) {

      if (errBox) {

        errBox.textContent = 'New passwords do not match.';

        errBox.classList.remove('hidden');

      }

      return;

    }

    if (newPass.length < 6) {

      if (errBox) {

        errBox.textContent = 'New password must be at least 6 characters.';

        errBox.classList.remove('hidden');

      }

      return;

    }



    btn.disabled = true;

    btn.textContent = 'Updating...';



    const res = await fetchJson('/api/admin/change-password', {

      method: 'POST',

      headers: { 'Content-Type': 'application/json' },

      body: JSON.stringify({ currentPassword: curPass, newPassword: newPass })

    });



    btn.disabled = false;

    btn.textContent = 'Update Password';



    if (res && res.ok) {

      if (succBox) {

        succBox.textContent = 'Password changed successfully!';

        succBox.classList.remove('hidden');

      }

      setTimeout(() => {

        closeModal('modalChangePass');

      }, 1500);

    } else if (res) {

      if (errBox) {

        errBox.textContent = res.error || 'Failed to change password.';

        errBox.classList.remove('hidden');

      }

    }

  });



  // ==============================================================================

  // 12. Real-Time Device Connectivity Shell & Live SSE Telemetry Engine

  // ==============================================================================

  let shellLogs = [];

  let activeShellFilter = 'ALL';

  let isShellPaused = false;

  let shellEventSource = null;

  let shellStreamPending = false;

  let activeDeviceModalFilter = '';

  let activeDeviceLogSource = 'shell';

  let deviceLogPollTimer = null;

  let activeDeviceLogs = [];

  window.stopDeviceLogPoll = function() {

    if (deviceLogPollTimer) {

      clearInterval(deviceLogPollTimer);

      deviceLogPollTimer = null;

    }

  };



  function isDeviceModalOpen() {

    const modal = document.getElementById('modalDeviceTelemetry');

    return modal && !modal.classList.contains('hidden');

  }



  function initShellStream() {

    const token = getAuthToken();

    if (!token || shellEventSource || shellStreamPending) return;

    shellStreamPending = true;

    // Exchange the long-lived bearer token for a short-lived, stream-scoped
    // ticket: the session token must never end up in a URL (and access logs).
    fetch('/api/admin/shell/stream-ticket', { method: 'POST', headers: { Authorization: `Bearer ${token}` } })
      .then((r) => r.json())
      .then((ticketRes) => {
        if (!ticketRes || !ticketRes.ok || !ticketRes.ticket) return;
        try {
          shellEventSource = new EventSource(`/api/admin/shell/stream?token=${encodeURIComponent(ticketRes.ticket)}`);

          shellEventSource.onmessage = (e) => {

            if (!e.data || e.data.startsWith(':')) return;

            try {

              const event = JSON.parse(e.data);

              appendShellLog(event);

            } catch {}

          };

          shellEventSource.onerror = () => {

            // EventSource will automatically retry connection

          };

        } catch (err) {

          console.warn('Could not initialize SSE shell stream:', err);

        }
      })
      .catch(() => {})
      .finally(() => { shellStreamPending = false; });

  }



  function appendShellLog(event) {

    shellLogs.push(event);

    if (shellLogs.length > 1000) shellLogs.shift();



    if (!isShellPaused) {

      renderShellEvents();

    }



    if (activeDeviceLogSource !== 'device-record' && activeDeviceModalFilter && isDeviceModalOpen()) {

      const matchMac = (event.deviceIdentifier || '').toLowerCase().replace(/[^a-z0-9]/g, '');

      const matchMsg = (event.message || '').toLowerCase();

      const matchIp = (event.ipAddress || '').toLowerCase();

      if (matchMac.includes(activeDeviceModalFilter) || matchMsg.includes(activeDeviceModalFilter) || matchIp.includes(activeDeviceModalFilter)) {

        activeDeviceLogs.push(event);

        if (activeDeviceLogs.length > 500) activeDeviceLogs.shift();

        renderDeviceModalEvents();

      }

    }

  }



  function renderShellEvents() {

    const term = document.getElementById('shellTerminal');

    const drawer = document.getElementById('drawerTerminal');

    const searchVal = document.getElementById('shellSearchInput')?.value.toLowerCase().trim() || '';



    const filtered = shellLogs.filter(item => {

      if (activeShellFilter !== 'ALL' && item.category !== activeShellFilter) {

        return false;

      }

      if (searchVal) {

        const text = `${item.timestamp} ${item.category} ${item.level} ${item.deviceIdentifier} ${item.ipAddress} ${item.message}`.toLowerCase();

        if (!text.includes(searchVal)) return false;

      }

      return true;

    });



    const html = filtered.map(item => {

      const d = new Date(item.timestamp);

      const hours = String(d.getHours()).padStart(2, '0');

      const minutes = String(d.getMinutes()).padStart(2, '0');

      const seconds = String(d.getSeconds()).padStart(2, '0');

      const ms = String(d.getMilliseconds()).padStart(3, '0');

      const time = `${hours}:${minutes}:${seconds}.${ms}`;

      // Never interpolate log content raw: messages can embed PBX/device/URL input.
      const safeCategory = String(item.category || 'SYSTEM').replace(/[^A-Za-z0-9 _-]/g, '') || 'SYSTEM';

      const catClass = `shell-cat-${safeCategory.toLowerCase().replace(/\s+/g, '-')}`;

      const lvlClass = `shell-lvl-${String(item.level || 'INFO').replace(/[^A-Za-z]/g, '') || 'INFO'}`;

      const devBadge = item.deviceIdentifier ? `<span class="shell-dev">[${escapeHtmlSafe(item.deviceIdentifier)}]</span> ` : '';



      return `

        <div class="shell-entry">

          <span class="shell-time">${time}</span>

          <span class="shell-cat ${catClass}">${escapeHtmlSafe(safeCategory)}</span>

          <span class="shell-msg ${lvlClass}">${devBadge}${escapeHtmlSafe(item.message)}</span>

          <span class="shell-ip">${escapeHtmlSafe(item.ipAddress || '')}</span>

        </div>

      `;

    }).join('');



    if (term) {

      term.innerHTML = html || '<div class="shell-entry"><span class="shell-time">--:--:--.---</span><span class="shell-cat shell-cat-system">SYSTEM</span><span class="shell-msg shell-lvl-INFO">No connectivity events match current filter.</span><span class="shell-ip"></span></div>';

      if (document.getElementById('shellAutoScroll')?.checked) {

        term.scrollTop = term.scrollHeight;

      }

    }



    if (drawer) {

      drawer.innerHTML = html || '<div class="shell-entry"><span class="shell-time">--:--:--.---</span><span class="shell-cat shell-cat-system">SYSTEM</span><span class="shell-msg shell-lvl-INFO">Waiting for device events...</span><span class="shell-ip"></span></div>';

      drawer.scrollTop = drawer.scrollHeight;

    }



    // Update stats bar

    const statsEl = document.getElementById('shellStats');

    if (statsEl) {

      statsEl.textContent = `Stream: ${isShellPaused ? 'PAUSED' : 'LIVE'} | Showing ${filtered.length} of ${shellLogs.length} events | Buffer: ${shellLogs.length}/1000`;

    }



    const drawerCount = document.getElementById('drawerEventCounter');

    if (drawerCount) {

      drawerCount.textContent = `${shellLogs.length} events`;

    }

  }



  async function loadShellHistory() {

    initShellStream();

    const data = await fetchJson('/api/admin/shell/history?limit=300');

    if (data && data.ok && data.logs) {

      shellLogs = data.logs;

      renderShellEvents();

    }

  }



  // Filter Buttons

  document.querySelectorAll('.shell-filter-btn').forEach(btn => {

    btn.addEventListener('click', () => {

      document.querySelectorAll('.shell-filter-btn').forEach(b => b.classList.remove('active'));

      btn.classList.add('active');

      activeShellFilter = btn.dataset.filter;

      renderShellEvents();

    });

  });



  // Search grep filter

  document.getElementById('shellSearchInput')?.addEventListener('input', () => {

    renderShellEvents();

  });



  // Pause / Resume

  document.getElementById('btnPauseShell')?.addEventListener('click', () => {

    isShellPaused = !isShellPaused;

    const btn = document.getElementById('btnPauseShell');

    if (isShellPaused) {

      btn.textContent = 'Resume Stream';

      btn.className = 'btn btn-sm btn-primary';

    } else {

      btn.textContent = 'Pause Stream';

      btn.className = 'btn btn-sm btn-secondary';

      renderShellEvents();

    }

  });



  // Clear Console

  document.getElementById('btnClearShell')?.addEventListener('click', async () => {

    if (confirm('Clear the in-memory device connectivity log buffer?')) {

      await fetchJson('/api/admin/shell/clear', { method: 'POST' });

      shellLogs = [];

      renderShellEvents();

    }

  });



  // Export .log file

  document.getElementById('btnExportShellLogs')?.addEventListener('click', () => {

    if (!shellLogs.length) {

      window.showToast('No log events to export.', 'info');

      return;

    }

    const lines = shellLogs.map(l => `[${l.timestamp}] [${l.category}] [${l.level}] [${l.ipAddress}] ${l.deviceIdentifier ? `(${l.deviceIdentifier}) ` : ''}${l.message}`);

    const blob = new Blob([lines.join('\r\n')], { type: 'text/plain' });

    const url = window.URL.createObjectURL(blob);

    const a = document.createElement('a');

    a.href = url;

    a.download = `ckm-handler-device-connectivity-${Date.now()}.log`;

    document.body.appendChild(a);

    a.click();

    a.remove();

    window.URL.revokeObjectURL(url);

    window.showToast('Device connectivity logs exported successfully.', 'success');

  });



  // Global Drawer Terminal Controls

  const shellDrawer = document.getElementById('shellDrawer');

  document.getElementById('btnToggleShellDrawer')?.addEventListener('click', () => {

    if (!shellDrawer) return;

    initShellStream();

    shellDrawer.classList.toggle('hidden');

    if (!shellDrawer.classList.contains('hidden')) {

      renderShellEvents();

    }

  });



  document.getElementById('btnCloseDrawer')?.addEventListener('click', () => {

    shellDrawer?.classList.add('hidden');

  });



  document.getElementById('btnMinimizeDrawer')?.addEventListener('click', () => {

    if (!shellDrawer) return;

    shellDrawer.classList.toggle('minimized');

    const btn = document.getElementById('btnMinimizeDrawer');

    btn.textContent = shellDrawer.classList.contains('minimized') ? 'Expand' : 'Minimize';

  });



  // --------------------------------------------------------------------------

  // Dedicated Device Telemetry Modal & Service Logs Direct Filtering

  // --------------------------------------------------------------------------

  function renderDeviceModalEvents() {

    const term = document.getElementById('devTelemTerminal');

    if (!term) return;



    const searchVal = document.getElementById('devTelemSearch')?.value.toLowerCase().trim() || '';

    const filtered = activeDeviceLogs.filter(item => {

      if (!searchVal) return true;

      const text = `${item.timestamp} ${item.category} ${item.level} ${item.deviceIdentifier} ${item.ipAddress} ${item.message}`.toLowerCase();

      return text.includes(searchVal);

    });



    if (!filtered.length) {

      term.innerHTML = `

        <div class="shell-entry" style="opacity: 0.75; font-style: italic;">

          <span class="shell-time">--:--:--.---</span>

          <span class="shell-cat shell-cat-system">STREAM</span>

          <span class="shell-lvl-INFO">${activeDeviceLogSource === 'device-record' ? 'No provision events stored on this handset yet. Fetches and errors for this MAC stay on this device.' : 'No events recorded for this device yet.'}</span>

        </div>

      `;

    } else {

      term.innerHTML = filtered.map(item => {

        const d = new Date(item.timestamp);

        const hours = String(d.getHours()).padStart(2, '0');

        const minutes = String(d.getMinutes()).padStart(2, '0');

        const seconds = String(d.getSeconds()).padStart(2, '0');

        const ms = String(d.getMilliseconds()).padStart(3, '0');

        const time = `${hours}:${minutes}:${seconds}.${ms}`;

        const catClass = `shell-cat-${(item.category || 'system').toLowerCase()}`;

        const lvlClass = `shell-lvl-${item.level || 'INFO'}`;

        const devBadge = item.deviceIdentifier ? `<span class="shell-dev">[${item.deviceIdentifier}]</span> ` : '';



        return `

          <div class="shell-entry">

            <span class="shell-time">${time}</span>

            <span class="shell-cat ${catClass}">${item.category}</span>

            <span class="shell-msg ${lvlClass}">${devBadge}${escapeHtml(item.message)}</span>

            <span class="shell-ip">${item.ipAddress || ''}</span>

          </div>

        `;

      }).join('');

    }



    const autoScroll = document.getElementById('devTelemAutoScroll')?.checked;

    if (autoScroll !== false) {

      term.scrollTop = term.scrollHeight;

    }



    const countElem = document.getElementById('devTelemEventCount');

    if (countElem) {

      countElem.textContent = `${filtered.length} event${filtered.length === 1 ? '' : 's'}`;

    }

  }



  window.viewDeviceLogs = async function(identifier, type, extraMeta = {}) {

    initShellStream();

    activeDeviceModalFilter = String(identifier).toLowerCase().replace(/[^a-z0-9]/g, '');



    const title = document.getElementById('devTelemTitle');

    const brandBadge = document.getElementById('devTelemBadgeBrand');

    const idElem = document.getElementById('devTelemIdentifier');

    const metaElem = document.getElementById('devTelemMetaExtra');

    const termHeader = document.getElementById('devTelemTerminalHeader');

    const fetchDirectBtn = document.getElementById('btnDevTelemFetchDirect');



    const brand = (extraMeta.brand || type || 'Device').toUpperCase();

    if (title) title.innerHTML = `<span class="status-pulse" style="background: #22c55e;"></span><span>Live Telemetry: ${escapeHtml(extraMeta.name || extraMeta.mac || identifier)}</span>`;

    if (brandBadge) brandBadge.textContent = brand;

    if (idElem) idElem.textContent = identifier;

    if (metaElem) {

      const parts = [];

      if (extraMeta.ext) parts.push(`Ext ${extraMeta.ext}`);

      if (extraMeta.model) parts.push(extraMeta.model);

      if (extraMeta.ip) parts.push(`IP: ${extraMeta.ip}`);

      if (extraMeta.sip) parts.push(`SIP: ${extraMeta.sip}`);

      if (extraMeta.site) parts.push(`Site: ${extraMeta.site}`);

      metaElem.textContent = parts.length ? `• ${parts.join(' | ')}` : '';

    }

    if (termHeader) termHeader.textContent = `telemetry@ckm-handler: live stream [${identifier}]`;



    if (fetchDirectBtn) {

      if (type === 'handset' || extraMeta.mac) {

        const cleanMac = (extraMeta.mac || identifier).toLowerCase().replace(/[^0-9a-f]/g, '');

        fetchDirectBtn.href = getHandsetProvisionUrl(extraMeta.brand || 'yealink', cleanMac);

        fetchDirectBtn.style.display = 'inline-block';

        fetchDirectBtn.textContent = 'Fetch Config (Option 66)';

      } else if (type === 'router' || extraMeta.id) {

        fetchDirectBtn.href = `/provision/router/${extraMeta.id || identifier}`;

        fetchDirectBtn.style.display = 'inline-block';

        fetchDirectBtn.textContent = 'Test Router Boot Script';

      } else {

        fetchDirectBtn.style.display = 'none';

      }

    }



    window.stopDeviceLogPoll();

    const deviceMac = String(extraMeta.mac || identifier || '').toLowerCase().replace(/[^0-9a-f]/g, '');

    activeDeviceLogSource = (type === 'handset' || type === 'discovered') && deviceMac.length === 12 ? 'device-record' : 'shell';

    const status = document.getElementById('devTelemStatusText');

    const subtitle = document.getElementById('devTelemSubtitle');



    if (activeDeviceLogSource === 'device-record') {

      const loadDeviceLog = async () => {

        if (!isDeviceModalOpen() || activeDeviceLogSource !== 'device-record') return;

        const data = await fetchJson(`/api/admin/handsets/${encodeURIComponent(deviceMac)}/log?limit=40`);

        if (!data || !data.ok || !Array.isArray(data.logs)) return;

        activeDeviceLogs = data.logs;

        renderDeviceModalEvents();

        if (status) status.textContent = `This handset only · ${data.store === 'discovered_devices' ? 'discovery record' : 'handset record'} · refreshed ${new Date().toLocaleTimeString()}`;

      };

      activeDeviceLogs = [];

      if (subtitle) subtitle.textContent = 'Provision fetches and errors stored on this handset. Other phones are not included.';

      if (status) status.textContent = 'Loading this handset’s log…';

      renderDeviceModalEvents();

      openModal('modalDeviceTelemetry');

      try {

        await loadDeviceLog();

      } catch (err) {

        console.warn('Could not fetch this handset log:', err);

      }

      deviceLogPollTimer = setInterval(() => {

        loadDeviceLog().catch(() => {});

      }, 5000);

      return;

    }



    if (subtitle) subtitle.textContent = 'Streaming real-time provisioning events and diagnostic logs';

    activeDeviceLogs = shellLogs.filter(item => {

      const matchMac = (item.deviceIdentifier || '').toLowerCase().replace(/[^a-z0-9]/g, '');

      const matchMsg = (item.message || '').toLowerCase();

      const matchIp = (item.ipAddress || '').toLowerCase();

      return matchMac.includes(activeDeviceModalFilter) || matchMsg.includes(activeDeviceModalFilter) || matchIp.includes(activeDeviceModalFilter);

    });



    renderDeviceModalEvents();

    openModal('modalDeviceTelemetry');



    try {

      const data = await fetchJson(`/api/admin/telemetry/device/${encodeURIComponent(identifier)}?limit=100`);

      if (data && data.logs && Array.isArray(data.logs)) {

        const existingIds = new Set(activeDeviceLogs.map(l => l.id));

        for (const log of data.logs) {

          if (!existingIds.has(log.id)) {

            activeDeviceLogs.push(log);

          }

        }

        activeDeviceLogs.sort((a, b) => (a.id || 0) - (b.id || 0));

        renderDeviceModalEvents();

      }

    } catch (err) {

      console.warn('Could not fetch server-side device telemetry history:', err);

    }

  };



  window.clearDeviceModalLogs = function() {

    if (activeDeviceLogSource === 'device-record') {

      window.showToast('This phone’s log stays on the handset and was not erased.', 'info');

      return;

    }

    activeDeviceLogs = [];

    renderDeviceModalEvents();

  };



  window.copyDeviceLogs = function() {

    if (!activeDeviceLogs.length) {

      window.showToast('No device logs to copy.', 'info');

      return;

    }

    const lines = activeDeviceLogs.map(l => `[${l.timestamp}] [${l.category}] [${l.level}] [${l.ipAddress}] ${l.deviceIdentifier ? `(${l.deviceIdentifier}) ` : ''}${l.message}`);

    navigator.clipboard.writeText(lines.join('\r\n')).then(() => {

      window.showToast('Device telemetry copied to clipboard.', 'success');

    }).catch(() => {

      window.showToast('Failed to copy to clipboard.', 'error');

    });

  };



  window.viewServiceLogs = function(serviceId) {

    const catMap = {

      'api': 'SYSTEM',

      'socket': 'SOCKET',

      'system_db': 'SYSTEM',

      'vault_db': 'SYSTEM',

      'softphone_prov': 'SOFTPHONE',

      'deskphone_prov': 'DESKPHONE',

      'router_engine': 'ROUTER',

      'firmware_repo': 'FIRMWARE',

      'pbx_sip': 'PBX',

      'gdpr_daemon': 'SYSTEM'

    };

    const category = catMap[serviceId] || 'ALL';

    initShellStream();

    window.switchTab('shell');

    const filterBtn = document.querySelector(`.shell-filter-btn[data-filter="${category}"]`);

    if (filterBtn) {

      filterBtn.click();

    }

  };



  document.getElementById('devTelemSearch')?.addEventListener('input', () => {

    renderDeviceModalEvents();

  });



  // --------------------------------------------------------------------------

  // 13. Initial Application Boot & Telemetry Loop

  // --------------------------------------------------------------------------

  async function loadMe() {

    const data = await fetchJson('/api/admin/me');

    if (data && data.ok && data.user) {

      currentUser = data.user;

      sessionStorage.setItem('ckm_admin_user', JSON.stringify(data.user));

      applyUserPermissions();

    }

  }



  // Initialize segmented subviews (Fleet vs Explorer)

  initSubviews();

    initSettingsSubnav();



  const initialToken = getAuthToken();

  if (!initialToken) {

    showLogin();

  } else {

    hideLogin();

    currentUser = getStoredUser();

    applyUserPermissions();

    loadMe();

    loadCatalogs();

    initShellStream();

    loadOverview();

  }



// Periodic telemetry managed via initTelemetryLoop()



  // ==============================================================================

  // 14. Command Palette (Ctrl+K) & Instant Global Search

  // ==============================================================================

  activePaletteIndex = 0;
  paletteItemsList = [];
  const paletteResults = document.getElementById('paletteResults');

  function openCommandPalette() {
    const modal = document.getElementById('modalCommandPalette');
    if (!modal) return;
    openModal('modalCommandPalette');
    const input = document.getElementById('paletteSearchInput');
    if (input) {
      input.value = '';
      setTimeout(() => input.focus(), 60);
    }
    renderPaletteResults('');
  }

  function closeCommandPalette() {
    closeModal('modalCommandPalette');
  }

  document.getElementById('btnOpenCommandPalette')?.addEventListener('click', openCommandPalette);
  document.getElementById('btnClosePalette')?.addEventListener('click', closeCommandPalette);

  // Global Ctrl+K / Cmd+K listener
  window.addEventListener('keydown', (e) => {
    if ((e.ctrlKey || e.metaKey) && e.key.toLowerCase() === 'k') {
      e.preventDefault();
      const modal = document.getElementById('modalCommandPalette');
      if (modal && !modal.classList.contains('hidden')) {
        closeCommandPalette();
      } else {
        openCommandPalette();
      }
    } else if (e.key === 'Escape') {
      const modal = document.getElementById('modalCommandPalette');
      if (modal && !modal.classList.contains('hidden')) {
        closeCommandPalette();
      } else {
        const openModals = Array.from(document.querySelectorAll('.modal-backdrop:not(.hidden)'));
        const closable = openModals.filter(m => m.id !== 'modalLogin');
        if (closable.length) {
          closable[closable.length - 1].classList.add('hidden');
        }
      }
    }
  });

  function renderPaletteResults(query) {

    if (!paletteResults) return;

    const q = (query || '').toLowerCase().trim();



    const staticCommands = [

      { type: 'nav', id: 'overview', title: 'System Overview & Telemetry', tag: 'Navigation', icon: 'STAT' },

      { type: 'nav', id: 'extensions', title: 'SIP Extensions & Softphone PINs', tag: 'Navigation', icon: 'SIP' },

      { type: 'nav', id: 'handsets', title: 'Physical Deskphone Fleet & Profiles', tag: 'Navigation', icon: 'TEL' },

      { type: 'nav', id: 'routers', title: 'Network Gateways & Firewall Scripts', tag: 'Navigation', icon: 'NET' },

      { type: 'nav', id: 'shell', title: 'Live Device Connectivity Stream', tag: 'Navigation', icon: 'LOG' },

      { type: 'nav', id: 'users', title: 'Administrator Accounts & RBAC', tag: 'Navigation', icon: 'SEC' },

      { type: 'nav', id: 'branding', title: 'Whitelabel Branding & Assets', tag: 'Navigation', icon: 'UI' },

      { type: 'nav', id: 'config', title: 'PBX Core & Integration Settings', tag: 'Navigation', icon: 'CFG' },

      { type: 'nav', id: 'gdpr', title: 'GDPR Compliance & Storage Vault', tag: 'Navigation', icon: 'VAULT' },

      { type: 'action', action: 'addExt', title: 'Create New SIP Extension', tag: 'Action', icon: 'ADD' },

      { type: 'action', action: 'addHandset', title: 'Register Physical Deskphone MAC', tag: 'Action', icon: 'ADD' },

      { type: 'action', action: 'addRouter', title: 'Create New Router Profile', tag: 'Action', icon: 'ADD' },

      { type: 'action', action: 'syncPbx', title: 'Synchronize All PBX Accounts', tag: 'Action', icon: 'SYNC' },

      { type: 'action', action: 'clearShell', title: 'Clear Device Log Buffer', tag: 'Action', icon: 'PURGE' },

      { type: 'action', action: 'exportLogs', title: 'Export Device Connectivity Logs', tag: 'Action', icon: 'EXPORT' }

    ];



    // Filter static commands

    let filtered = staticCommands.filter(c => c.title.toLowerCase().includes(q) || c.tag.toLowerCase().includes(q));



    // Append dynamic extension records

    if (cachedExtensions && cachedExtensions.length) {

      const extMatches = cachedExtensions

        .filter(e => String(e.extension).includes(q) || (e.display_name && e.display_name.toLowerCase().includes(q)))

        .slice(0, 5)

        .map(e => ({

          type: 'record',

          recordType: 'extension',

          id: e.extension,

          title: `Ext ${e.extension} &mdash; ${e.display_name || 'Extension'}`,

          tag: 'Extension',

          icon: 'EXT'

        }));

      filtered = filtered.concat(extMatches);

    }



    // Append dynamic handset records

    if (cachedHandsets && cachedHandsets.length) {

      const handsetMatches = cachedHandsets

        .filter(h => (h.mac_address && h.mac_address.toLowerCase().includes(q)) || (h.brand && h.brand.toLowerCase().includes(q)))

        .slice(0, 5)

        .map(h => ({

          type: 'record',

          recordType: 'handset',

          id: h.mac_address,

          title: `${h.mac_address} (${(h.brand || '').toUpperCase()} ${h.model || ''})`,

          tag: 'Handset',

          icon: 'PHONE'

        }));

      filtered = filtered.concat(handsetMatches);

    }



    // Append dynamic router records

    if (cachedRouters && cachedRouters.length) {

      const routerMatches = cachedRouters

        .filter(r => (r.site_name && r.site_name.toLowerCase().includes(q)) || (r.brand && r.brand.toLowerCase().includes(q)))

        .slice(0, 5)

        .map(r => ({

          type: 'record',

          recordType: 'router',

          id: r.id,

          title: `${r.site_name} (${(r.brand || '').toUpperCase()} ${r.model || ''})`,

          tag: 'Router',

          icon: 'GATEWAY'

        }));

      filtered = filtered.concat(routerMatches);

    }



    paletteItemsList = filtered;

    activePaletteIndex = 0;



    if (!filtered.length) {

      paletteResults.innerHTML = '<div style="padding: 24px; text-align: center; color: var(--text-muted);">No commands or records match your search.</div>';

      return;

    }



    paletteResults.innerHTML = filtered.map((item, idx) => `

      <div class="palette-item ${idx === 0 ? 'active' : ''}" data-idx="${idx}">

        <div class="palette-item-left">

          <span class="palette-item-icon">${item.icon}</span>

          <span>${item.title}</span>

        </div>

        <span class="palette-item-tag">${item.tag}</span>

      </div>

    `).join('');



    paletteResults.querySelectorAll('.palette-item').forEach(el => {

      el.addEventListener('click', () => {

        executePaletteItem(parseInt(el.dataset.idx, 10));

      });

    });

  }



  function executePaletteItem(index) {

    const item = paletteItemsList[index];

    if (!item) return;

    closeCommandPalette();



    if (item.type === 'nav') {

      const btn = document.querySelector(`.nav-btn[data-tab="${item.id}"]`);

      btn?.click();

    } else if (item.type === 'action') {

      if (item.action === 'addExt') document.getElementById('btnOpenAddExtModal')?.click();

      else if (item.action === 'addHandset') document.getElementById('btnOpenAddHandsetModal')?.click();

      else if (item.action === 'addRouter') document.getElementById('btnOpenAddRouterModal')?.click();

      else if (item.action === 'syncPbx') document.getElementById('btnSyncPbx')?.click();

      else if (item.action === 'clearShell') document.getElementById('btnClearShell')?.click();

      else if (item.action === 'exportLogs') document.getElementById('btnExportShellLogs')?.click();

    } else if (item.type === 'record') {

      if (item.recordType === 'extension') {

        document.querySelector('.nav-btn[data-tab="extensions"]')?.click();

        const search = document.getElementById('searchExt');

        if (search) {

          search.value = item.id;

          search.dispatchEvent(new Event('input'));

        }

      } else if (item.recordType === 'handset') {

        document.querySelector('.nav-btn[data-tab="handsets"]')?.click();

        const search = document.getElementById('searchHandset');

        if (search) {

          search.value = item.id;

          search.dispatchEvent(new Event('input'));

        }

      } else if (item.recordType === 'router') {

        document.querySelector('.nav-btn[data-tab="routers"]')?.click();

        const search = document.getElementById('searchRouter');

        if (search) {

          search.value = item.id;

          search.dispatchEvent(new Event('input'));

        }

      }

    }

  }



  const paletteInput = document.getElementById('paletteSearchInput');

  paletteInput?.addEventListener('input', (e) => {
    renderPaletteResults(e.target.value);
  });



  paletteInput?.addEventListener('keydown', (e) => {

    if (e.key === 'ArrowDown') {

      e.preventDefault();

      if (paletteItemsList.length > 0) {

        activePaletteIndex = (activePaletteIndex + 1) % paletteItemsList.length;

        updatePaletteActiveState();

      }

    } else if (e.key === 'ArrowUp') {

      e.preventDefault();

      if (paletteItemsList.length > 0) {

        activePaletteIndex = (activePaletteIndex - 1 + paletteItemsList.length) % paletteItemsList.length;

        updatePaletteActiveState();

      }

    } else if (e.key === 'Enter') {

      e.preventDefault();

      executePaletteItem(activePaletteIndex);

    }

  });



  function updatePaletteActiveState() {

    paletteResults?.querySelectorAll('.palette-item').forEach((el, idx) => {

      el.classList.toggle('active', idx === activePaletteIndex);

      if (idx === activePaletteIndex) {

        el.scrollIntoView({ block: 'nearest' });

      }

    });

  }



  // ==============================================================================

  // 15. CSV Export Engine for Extensions, Handsets, Routers, and Audit Logs

  // ==============================================================================

  function exportToCsv(filename, headers, rows) {

    if (!rows || !rows.length) {

      window.showToast('No records available to export.', 'info');

      return;

    }



    const escapeCsv = (val) => {

      if (val === null || val === undefined) return '""';

      const str = String(val).replace(/"/g, '""');

      return `"${str}"`;

    };



    const csvContent = [

      headers.map(escapeCsv).join(','),

      ...rows.map(row => row.map(escapeCsv).join(','))

    ].join('\r\n');



    const blob = new Blob([csvContent], { type: 'text/csv;charset=utf-8;' });

    const url = URL.createObjectURL(blob);

    const link = document.createElement('a');

    link.setAttribute('href', url);

    link.setAttribute('download', filename);

    document.body.appendChild(link);

    link.click();

    document.body.removeChild(link);

    URL.revokeObjectURL(url);

    window.showToast(`Successfully exported ${rows.length} records to ${filename}`, 'success');

  }



  // Extensions CSV Export

  document.getElementById('btnExportExtCsv')?.addEventListener('click', () => {

    if (!cachedExtensions || !cachedExtensions.length) {

      window.showToast('No extensions available to export.', 'info');

      return;

    }

    const headers = ['Extension', 'Display Name', 'SIP Username', 'Assigned PIN', 'Bound Handsets', 'Status', 'Created At'];

    const rows = cachedExtensions.map(e => [

      e.extension,

      e.display_name || '',

      e.sip_username || '',

      e.assigned_pin || '',

      e.bound_handsets_count || 0,

      e.is_active ? 'Active' : 'Deactivated',

      e.created_at || ''

    ]);

    exportToCsv(`ckm-extensions-${Date.now()}.csv`, headers, rows);

  });



  // Handsets CSV Export

  document.getElementById('btnExportHandsetCsv')?.addEventListener('click', () => {

    if (!cachedHandsets || !cachedHandsets.length) {

      window.showToast('No physical handsets registered to export.', 'info');

      return;

    }

    const headers = ['MAC Address', 'Brand', 'Model', 'Assigned Extension', 'Line Label', 'Last Provisioned', 'Created At'];

    const rows = cachedHandsets.map(h => [

      h.mac_address,

      (h.brand || '').toUpperCase(),

      h.model || '',

      h.extension || '',

      h.line_label || '',

      h.last_provisioned_at || 'Never',

      h.created_at || ''

    ]);

    exportToCsv(`ckm-handsets-${Date.now()}.csv`, headers, rows);

  });



  // Routers CSV Export

  document.getElementById('btnExportRouterCsv')?.addEventListener('click', () => {

    if (!cachedRouters || !cachedRouters.length) {

      window.showToast('No router profiles available to export.', 'info');

      return;

    }

    const headers = ['ID', 'Site Name', 'Platform', 'Model', 'Voice VLAN', 'Voice Subnet', 'SIP ALG Disabled', 'QoS Enabled', 'Provision URL'];

    const rows = cachedRouters.map(r => [

      r.id,

      r.site_name,

      (r.brand || '').toUpperCase(),

      r.model || '',

      r.voice_vlan_id || 20,

      r.voice_subnet || '10.20.0.1/24',

      r.disable_sip_alg ? 'Yes' : 'No',

      r.enable_qos ? 'Yes' : 'No',

      `${window.location.origin}/provision/router/${r.id}.rsc`

    ]);

    exportToCsv(`ckm-routers-${Date.now()}.csv`, headers, rows);

  });



  // Audit Logs CSV Export

  document.getElementById('btnExportAuditCsv')?.addEventListener('click', async () => {

    const data = await fetchJson('/api/admin/audit-logs');

    if (!data || !data.ok || !data.logs || !data.logs.length) {

      window.showToast('No audit logs available to export.', 'info');

      return;

    }

    const headers = ['ID', 'Action', 'Details', 'IP Address', 'Timestamp'];

    const rows = data.logs.map(l => [

      l.id,

      l.action,

      l.details || '',

      l.ip_address || '',

      l.created_at || ''

    ]);

    exportToCsv(`ckm-audit-log-${Date.now()}.csv`, headers, rows);

  });



  // ==============================================================================

  // 16. Console & Telemetry Preferences Management

  // ==============================================================================

  let telemetryIntervalMs = parseInt(localStorage.getItem('ckm_pref_poll_rate') || '15000', 10);

  let telemetryTimer = null;



  function initTelemetryLoop() {

    if (telemetryTimer) clearInterval(telemetryTimer);

    if (telemetryIntervalMs > 0) {

      telemetryTimer = setInterval(() => {

        if (!getAuthToken()) return;

        const activeBtn = document.querySelector('.nav-btn.active');

        const currentTab = activeBtn?.dataset?.tab;



        if (currentTab === 'overview') {

          loadOverview();

        } else if (currentTab === 'handsets') {

          loadDiscoveredDevices();

        }



        // Always check discovered devices in real-time to update top nav badge

        if (currentTab !== 'handsets') {

          fetchJson('/api/admin/discovered-devices').then(data => {

            if (data && data.devices) {

              const count = data.devices.length;

              const navBadge = document.getElementById('navBadgeDiscovered');

              if (navBadge) {

                navBadge.textContent = `${count} New`;

                if (count > 0) navBadge.classList.remove('hidden');

                else navBadge.classList.add('hidden');

              }

            }

          }).catch(() => {});

        }

      }, telemetryIntervalMs);

    }

  }



  // Open & Close Preferences Modal

  document.getElementById('btnOpenPreferences')?.addEventListener('click', () => {

    const rateSel = document.getElementById('prefPollRate');

    const bufSel = document.getElementById('prefShellBuffer');

    const autoScroll = document.getElementById('prefShellAutoScroll');



    if (rateSel) rateSel.value = String(telemetryIntervalMs);

    if (bufSel) bufSel.value = localStorage.getItem('ckm_pref_shell_buf') || '300';

    if (autoScroll) autoScroll.checked = localStorage.getItem('ckm_pref_auto_scroll') !== 'false';



    openModal('modalPreferences');

  });



  document.getElementById('btnClosePreferences')?.addEventListener('click', () => closeModal('modalPreferences'));

  document.getElementById('btnCancelPreferences')?.addEventListener('click', () => closeModal('modalPreferences'));



  document.getElementById('formPreferences')?.addEventListener('submit', (e) => {

    e.preventDefault();

    const rateVal = parseInt(document.getElementById('prefPollRate')?.value || '15000', 10);

    const bufVal = document.getElementById('prefShellBuffer')?.value || '300';

    const autoScroll = document.getElementById('prefShellAutoScroll')?.checked;



    telemetryIntervalMs = rateVal;

    localStorage.setItem('ckm_pref_poll_rate', String(rateVal));

    localStorage.setItem('ckm_pref_shell_buf', bufVal);

    localStorage.setItem('ckm_pref_auto_scroll', String(autoScroll));



    initTelemetryLoop();

    closeModal('modalPreferences');

    window.showToast('Preferences updated and applied successfully.', 'success');

  });



  // Start telemetry loop with user preference

  initTelemetryLoop();



  // ==========================================================================

  // Omada / GenieACS Zero-Touch Device Discovery & Adoption Engine

  // ==========================================================================

  cachedDiscoveredDevices = [];



  async function loadDiscoveredDevices() {

    const data = await fetchJson('/api/admin/discovered-devices');

    const banner = document.getElementById('bannerDiscoveredDevices');

    const bannerCount = document.getElementById('discoveredCountBanner');

    const navBadge = document.getElementById('navBadgeDiscovered');

    const pendingSection = document.getElementById('sectionPendingAdoption');

    const pendingBody = document.getElementById('discoveredTableBody');

    const statDiscovered = document.getElementById('statDiscovered');

    const pendingBadge = document.getElementById('pendingBadgeCount');



    const devices = (data && data.devices) ? data.devices : [];

    cachedDiscoveredDevices = devices;

    const count = devices.length;



    if (bannerCount) bannerCount.textContent = count;

    if (statDiscovered) statDiscovered.textContent = count;

    if (pendingBadge) pendingBadge.textContent = `${count} Device${count === 1 ? '' : 's'}`;



    if (navBadge) {

      navBadge.textContent = `${count} New`;

      if (count > 0) navBadge.classList.remove('hidden');

      else navBadge.classList.add('hidden');

    }



    if (count > 0) {

      if (banner) banner.classList.remove('hidden');

      if (pendingSection) pendingSection.classList.remove('hidden');

    } else {

      if (banner) banner.classList.add('hidden');

      if (pendingSection) pendingSection.classList.add('hidden');

    }



    if (pendingBody) {

      if (count === 0) {

        pendingBody.innerHTML = '<tr><td colspan="6" class="text-center muted">No unadopted devices on network. Plug a deskphone into LAN to discover.</td></tr>';

        return;

      }

      pendingBody.innerHTML = devices.map(d => `

        <tr>

          <td><code style="font-weight: 500;">${escapeHtml(d.mac_address)}</code></td>

          <td>${escapeHtml((d.brand || 'Yealink').toUpperCase())} ${escapeHtml(d.model || '')}</td>

          <td><span class="font-mono">${escapeHtml(d.ip_address)}</span></td>

          <td><span class="badge" style="background: #fef3c7; color: #b45309; border: 1px solid #fde68a;">Pending Adoption</span></td>

          <td>${new Date(d.last_seen_at).toLocaleTimeString()}</td>

          <td style="text-align: right;">

            <div style="display: inline-flex; gap: 4px;">

              <button class="btn btn-sm btn-outline" onclick="window.viewDeviceLogs('${jsAttr(d.mac_address)}', 'discovered', { mac: '${jsAttr(d.mac_address)}', brand: '${jsAttr(d.brand)}', ip: '${jsAttr(d.ip_address)}' })">Logs</button>

              <button class="btn btn-sm btn-primary" onclick="window.openAdoptModal('${jsAttr(d.mac_address)}', '${jsAttr(d.brand)}', '${jsAttr(d.model)}')">Adopt Device</button>

              <button class="btn btn-sm btn-secondary" onclick="window.ignoreDiscoveredDevice('${jsAttr(d.mac_address)}')">Dismiss</button>

            </div>

          </td>

        </tr>

      `).join('');

    }

  }



  window.openAdoptModal = async (mac, brand, model) => {

    document.getElementById('adoptDeviceMac').value = mac;

    document.getElementById('adoptDisplayMac').value = mac;

    document.getElementById('adoptDisplayBrand').value = (brand || 'Yealink').toUpperCase();

    document.getElementById('adoptDisplayModel').value = model || 'T46U';

    document.getElementById('adoptLineLabel').value = '';
    renderBlfEditor('adoptHandsetBlf', []);



    // Populate available extensions

    const sel = document.getElementById('adoptExtensionSelect');

    sel.innerHTML = '<option value="">Loading extensions...</option>';

    const extData = await fetchJson('/api/admin/extensions');

    if (extData && extData.extensions && extData.extensions.length) {

      sel.innerHTML = '<option value="">Select an extension...</option>' + 

        extData.extensions.map(e => `<option value="${e.extension}">Ext ${e.extension} &mdash; ${e.display_name} (${e.sip_username})</option>`).join('');

    } else {

      sel.innerHTML = '<option value="">No extensions available</option>';

    }



    openModal('modalAdoptDevice');

  };



  window.ignoreDiscoveredDevice = async (mac) => {

    if (!confirm(`Dismiss device ${mac} from pending adoption?`)) return;

    const res = await fetchJson(`/api/admin/discovered-devices/${mac}`, { method: 'DELETE' });

    if (res && res.ok) {

      window.showToast('Device dismissed.', 'info');

      loadDiscoveredDevices();

    }

  };



  // Handle Adopt Device Form Submission

  document.getElementById('formAdoptDevice')?.addEventListener('submit', async (e) => {

    e.preventDefault();

    const mac = document.getElementById('adoptDeviceMac').value;

    const brand = document.getElementById('adoptDisplayBrand').value;

    const model = document.getElementById('adoptDisplayModel').value;

    const extension = document.getElementById('adoptExtensionSelect').value;

    const lineLabel = document.getElementById('adoptLineLabel').value;



    if (!extension) {
      window.showToast('Please select an extension.', 'warning');
      return;
    }



    const res = await fetchJson(`/api/admin/discovered-devices/${mac}/adopt`, {

      method: 'POST',

      body: JSON.stringify({ extension, brand, model, lineLabel, blfKeys: readBlfEditor('adoptHandsetBlf') })

    });



    if (res && res.ok) {

      window.showToast(`Device ${mac} successfully adopted and provisioned!`, 'success');

      closeModal('modalAdoptDevice');

      loadDiscoveredDevices();

      loadHandsets();

      loadOverview();

    } else {

      window.showToast(res?.error || 'Adoption failed.', 'error');

    }

  });



  // Zero-Touch Auto-Adoption Policy Toggle Handler

  document.getElementById('chkAutoAdoptPolicy')?.addEventListener('change', async (e) => {

    const enabled = e.target.checked;

    const res = await fetchJson('/api/admin/auto-adopt/toggle', {

      method: 'POST',

      body: JSON.stringify({ enabled })

    });

    if (res && res.ok) {

      window.showToast(`Zero-Touch Auto-Adoption ${enabled ? 'Enabled' : 'Disabled'}`, 'info');

      const settingsAdopt = document.getElementById('settingsAutoAdoptToggle');

      if (settingsAdopt) settingsAdopt.checked = enabled;

      const badge = document.getElementById('chipAutoAdoptStatus');

      if (badge) badge.textContent = `Auto-Adopt: ${enabled ? 'Active' : 'Disabled'}`;

      const engineBadge = document.getElementById('engineAutoAdoptBadge');

      if (engineBadge) {

        engineBadge.textContent = enabled ? 'Zero-Touch Active' : 'Approval Required';

        engineBadge.className = enabled ? 'badge badge-success' : 'badge';

      }

    }

  });



  document.getElementById('btnToggleAutoAdoptEngine')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnToggleAutoAdoptEngine');

    btn.disabled = true;

    try {

      const currentVal = document.getElementById('settingsAutoAdoptToggle')?.checked ?? document.getElementById('chkAutoAdoptPolicy')?.checked ?? false;

      const nextVal = !currentVal;

      const res = await fetchJson('/api/admin/auto-adopt/toggle', {

        method: 'POST',

        body: JSON.stringify({ enabled: nextVal })

      });

      if (res && res.ok) {

        window.showToast(`Zero-Touch Auto-Adoption ${nextVal ? 'Enabled' : 'Disabled'}`, 'info');

        const chk1 = document.getElementById('chkAutoAdoptPolicy');

        if (chk1) chk1.checked = nextVal;

        const chk2 = document.getElementById('settingsAutoAdoptToggle');

        if (chk2) chk2.checked = nextVal;

        const engineBadge = document.getElementById('engineAutoAdoptBadge');

        if (engineBadge) {

          engineBadge.textContent = nextVal ? 'Zero-Touch Active' : 'Approval Required';

          engineBadge.className = nextVal ? 'badge badge-success' : 'badge';

        }

        const chip = document.getElementById('chipAutoAdoptStatus');

        if (chip) chip.textContent = `Auto-Adopt: ${nextVal ? 'Active' : 'Disabled'}`;

      } else {

        window.showToast(res?.error || 'Failed to toggle Auto-Adopt.', 'error');

      }

    } finally {

      btn.disabled = false;

    }

  });



  // Endpoints modal triggers

  document.getElementById('btnOpenEndpointsModal')?.addEventListener('click', () => {

    openModal('modalEndpoints');

  });



  document.getElementById('btnGoToAdoption')?.addEventListener('click', () => {

    switchTab('handsets');

  });



  document.getElementById('btnTriggerQuickSync')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnTriggerQuickSync');

    btn.textContent = 'Syncing...';

    btn.disabled = true;

    try {

      const res = await fetchJson('/api/admin/pbx/sync', { method: 'POST', body: JSON.stringify({}) });

      if (res && res.ok) {

        window.showToast(`PBX Sync successful: ${res.count ?? 0} extensions synced.`, 'success');

        loadExtensions();

        loadOverview();

      } else {

        window.showToast(res?.error || 'Sync failed.', 'error');

      }

    } finally {

      btn.textContent = 'Force Sync Now';

      btn.disabled = false;

    }

  });

  document.getElementById('btnRunRetentionQuick')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnRunRetentionQuick');
    btn.textContent = 'Scrubbing...';
    btn.disabled = true;
    try {
      const res = await fetchJson('/api/admin/retention/run', { method: 'POST', body: JSON.stringify({}) });
      if (res && res.ok) {
        window.showToast(res.message || 'GDPR cryptographic scrub completed successfully.', 'success');
        loadOverview();
      } else {
        window.showToast(res?.error || 'Retention scrub failed.', 'error');
      }
    } catch {
      window.showToast('Error communicating with retention daemon.', 'error');
    } finally {
      btn.textContent = 'Run Scrub Now';
      btn.disabled = false;
    }
  });



  // Direct file uploader for models requiring manual vendor binary files
  window.openFirmwareUploadModal = function(brandId, modelId, brandName, modelName) {
    const input = document.createElement('input');
    input.type = 'file';
    input.accept = '.rom,.bin,.zip,.tar,.img,.ld,.npk,.all,.rbi';
    input.onchange = async (e) => {
      const file = e.target.files?.[0];
      if (!file) return;
      window.showToast?.(`Uploading ${file.name} for ${brandName} ${modelName}...`, 'info');
      const formData = new FormData();
      formData.append('brand', brandId);
      formData.append('model', modelId);
      formData.append('firmwareFile', file);
      try {
        const token = getAuthToken();
        const res = await fetch('/api/admin/firmware/upload', {
          method: 'POST',
          headers: { 'Authorization': `Bearer ${token}` },
          body: formData
        });
        const data = await res.json();
        if (data && data.ok) {
          window.showToast?.(`Firmware ${data.result?.filename || file.name} cached locally for Option 66!`, 'success');
          loadFirmwareRepository();
        } else {
          window.showToast?.(`Upload failed: ${data?.error || 'Unknown error'}`, 'error');
        }
      } catch (err) {
        window.showToast?.(`Upload error: ${err.message || err}`, 'error');
      }
    };
    input.click();
  };

  // Direct custom URL prompt for vendor binaries hosted on internal/mirror servers
  window.promptCustomFirmwareUrl = async function(brandId, modelId, brandName, modelName) {
    const url = await window.openPromptModal({
      title: `Custom Firmware URL — ${brandName} ${modelName}`,
      label: 'Direct Download URL (.rom / .bin)',
      type: 'url',
      placeholder: 'https://downloads.vendor.com/firmware.rom',
      confirmText: 'Download'
    });
    if (!url || !url.trim()) return;
    window.showToast?.(`Downloading firmware from custom URL...`, 'info');
    try {
      const res = await fetchJson('/api/admin/firmware/download', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ brand: brandId, model: modelId, customUrl: url.trim() })
      });
      if (res && res.ok) {
        window.showToast?.(`Firmware successfully downloaded and cached!`, 'success');
        loadFirmwareRepository();
      } else {
        window.showToast?.(`Download failed: ${res?.error || 'Unknown error'}`, 'error');
      }
    } catch (err) {
      window.showToast?.(`Download error: ${err.message || err}`, 'error');
    }
  };

  // Global handler to trigger local download of a firmware binary
  window.autoDownloadFirmware = async function(brand, model) {
    if (!brand || !model) return;
    window.showToast?.(`Caching firmware for ${brand.toUpperCase()} ${model}...`, 'info');
    try {
      const res = await fetchJson('/api/admin/firmware/download', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ brand, model })
      });
      if (res && res.ok) {
        window.showToast?.(`Successfully cached firmware for ${brand.toUpperCase()} ${model}!`, 'success');
        loadFirmwareRepository();
      } else {
        window.showToast?.(res?.error || 'Failed to download firmware.', 'error');
      }
    } catch (err) {
      window.showToast?.(`Error downloading firmware: ${err.message || err}`, 'error');
    }
  };

  let cachedFirmwareList = [];

  function renderFirmwareTable() {
    const tbody = document.getElementById('firmwareTableBody');
    const countBadge = document.getElementById('fwCountBadge');
    if (!tbody) return;

    const q = (document.getElementById('searchFirmware')?.value || '').toLowerCase().trim();
    const vendorFilter = (document.getElementById('filterFwVendor')?.value || '').toLowerCase();
    const statusFilter = (document.getElementById('filterFwStatus')?.value || '').toLowerCase();

    const filtered = cachedFirmwareList.filter(f => {
      if (vendorFilter && String(f.brandName || '').toLowerCase() !== vendorFilter) return false;
      if (statusFilter === 'cached' && !f.isDownloaded) return false;
      if (statusFilter === 'cloud' && (f.isDownloaded || !f.directDownloadUrl)) return false;
      if (statusFilter === 'portal' && (f.isDownloaded || f.directDownloadUrl)) return false;
      if (q) {
        const hay = `${f.brandName} ${f.modelName} ${f.version} ${f.filename}`.toLowerCase();
        if (!hay.includes(q)) return false;
      }
      return true;
    });

    if (countBadge) {
      countBadge.textContent = filtered.length === cachedFirmwareList.length
        ? `${cachedFirmwareList.length} images`
        : `${filtered.length} / ${cachedFirmwareList.length} images`;
    }

    if (!filtered.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center muted">No firmware images match your filter.</td></tr>';
      return;
    }

    tbody.innerHTML = filtered.map(f => {
      const isDownloaded = f.isDownloaded;
      const statusBadge = isDownloaded
        ? '<span class="badge badge-success">Cached Locally</span>'
        : f.directDownloadUrl
          ? '<span class="badge badge-warning">Vendor Cloud</span>'
          : '<span class="badge" style="background: #f1f5f9; color: #475569; border: 1px solid #cbd5e1;">Vendor Portal</span>';

      const sizeDisplay = (!f.fileSizeFormatted || f.fileSizeFormatted === '--' || f.fileSizeFormatted === '0 MB' || f.fileSizeFormatted === '0.0 MB')
        ? '<span class="muted">&mdash;</span>'
        : escapeHtml(f.fileSizeFormatted);

      return `
        <tr>
          <td><span class="fw-vendor-badge">${escapeHtml(f.brandName)}</span><span style="font-weight: 500; color: #0f172a;">${escapeHtml(f.modelName)}</span></td>
          <td><code>${escapeHtml(f.version)}</code></td>
          <td><code class="text-xs">${escapeHtml(f.filename)}</code></td>
          <td>${statusBadge}</td>
          <td style="white-space: nowrap;">${sizeDisplay}</td>
          <td style="text-align: right; white-space: nowrap;">
            ${isDownloaded
              ? '<span class="text-xs muted" style="color: #10b981; font-weight: 600;">Option 66 Ready</span>'
              : f.directDownloadUrl
                ? `<button class="btn btn-xs btn-primary" onclick="autoDownloadFirmware('${jsAttr(f.brandId)}', '${jsAttr(f.id)}')">Cache Locally</button>`
                : `<div style="display: inline-flex; gap: 6px;">
                     <button class="btn btn-xs btn-primary" onclick="window.openFirmwareUploadModal('${jsAttr(f.brandId)}', '${jsAttr(f.id)}', '${jsAttr(f.brandName)}', '${jsAttr(f.modelName)}')" title="Upload official binary file (.rom / .bin)">Upload</button>
                     <button class="btn btn-xs btn-secondary" onclick="window.promptCustomFirmwareUrl ? window.promptCustomFirmwareUrl('${jsAttr(f.brandId)}', '${jsAttr(f.id)}', '${jsAttr(f.brandName)}', '${jsAttr(f.modelName)}') : promptCustomFirmwareUrl('${jsAttr(f.brandId)}', '${jsAttr(f.id)}', '${jsAttr(f.brandName)}', '${jsAttr(f.modelName)}')" title="Enter custom direct download URL">URL</button>
                     ${f.portalUrl ? `<a href="${escapeHtml(f.portalUrl)}" target="_blank" rel="noopener noreferrer" class="btn btn-xs btn-secondary" title="Open vendor support portal in new tab" style="text-decoration: none;">Portal</a>` : ''}
                   </div>`
            }
          </td>
        </tr>
      `;
    }).join('');
  }

  document.getElementById('searchFirmware')?.addEventListener('input', renderFirmwareTable);
  document.getElementById('filterFwVendor')?.addEventListener('change', renderFirmwareTable);
  document.getElementById('filterFwStatus')?.addEventListener('change', renderFirmwareTable);

  // Load firmware repository table
  async function loadFirmwareRepository() {
    const tbody = document.getElementById('firmwareTableBody');
    if (!tbody) return;

    const data = await fetchJson('/api/admin/firmware/status');
    const catalog = data?.catalog || {};

    // Flatten models from each brand across handsets and routers
    const list = [];
    if (Array.isArray(catalog.handsets)) {
      catalog.handsets.forEach(b => {
        const brandName = b.name || b.id || 'Vendor';
        const brandId = b.id || brandName.toLowerCase();
        if (Array.isArray(b.models)) {
          b.models.forEach(m => {
            list.push({
              ...m,
              brandId: brandId,
              brandName: brandName,
              modelName: m.name || m.id,
              version: m.firmwareVersion || 'Latest',
              filename: m.firmwareFilename || '--',
              directDownloadUrl: m.directDownloadUrl || null,
              portalUrl: m.firmwareUrl || null,
              fileSizeFormatted: m.fileSizeFormatted || (m.fileSizeBytes ? (m.fileSizeBytes / (1024 * 1024)).toFixed(1) + ' MB' : '--'),
              isDownloaded: m.isCached || m.status === 'AVAILABLE' || m.status === 'DOWNLOADED'
            });
          });
        }
      });
    }

    if (Array.isArray(catalog.routers)) {
      catalog.routers.forEach(b => {
        const brandName = b.name || b.id || 'Vendor';
        const brandId = b.id || brandName.toLowerCase();
        if (Array.isArray(b.models)) {
          b.models.forEach(m => {
            list.push({
              ...m,
              brandId: brandId,
              brandName: brandName,
              modelName: m.name || m.id,
              version: m.firmwareVersion || 'Latest',
              filename: m.firmwareFilename || '--',
              directDownloadUrl: m.directDownloadUrl || null,
              portalUrl: m.firmwareUrl || null,
              fileSizeFormatted: m.fileSizeFormatted || (m.fileSizeBytes ? (m.fileSizeBytes / (1024 * 1024)).toFixed(1) + ' MB' : '--'),
              isDownloaded: m.isCached || m.status === 'AVAILABLE' || m.status === 'DOWNLOADED'
            });
          });
        }
      });
    }

    cachedFirmwareList = list;

    // Sync Firmware page top KPI strip
    const fwTotalEl = document.getElementById('fwKpiTotal');
    const fwCachedEl = document.getElementById('fwKpiCached');
    const fwRemoteEl = document.getElementById('fwKpiRemote');
    const cachedCnt = list.filter(f => f.isDownloaded).length;
    if (fwTotalEl) fwTotalEl.textContent = String(list.length);
    if (fwCachedEl) fwCachedEl.textContent = String(cachedCnt);
    if (fwRemoteEl) fwRemoteEl.textContent = String(Math.max(list.length - cachedCnt, 0));

    // Populate manufacturer filter options dynamically
    const vendorSel = document.getElementById('filterFwVendor');
    if (vendorSel) {
      const prev = vendorSel.value;
      const vendors = Array.from(new Set(list.map(f => f.brandName).filter(Boolean))).sort((a, b) => a.localeCompare(b));
      vendorSel.innerHTML = '<option value="">All Manufacturers</option>' + vendors.map(v => `<option value="${escapeHtml(v)}">${escapeHtml(v)}</option>`).join('');
      if (vendors.includes(prev)) vendorSel.value = prev;
    }

    if (!list.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center muted">No firmware images cataloged.</td></tr>';
      return;
    }

    renderFirmwareTable();
  }

  document.getElementById('btnSyncAllFwRepository')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnSyncAllFwRepository');

    btn.textContent = 'Downloading...';

    btn.disabled = true;

    try {

      const res = await fetchJson('/api/admin/firmware/sync-all', { method: 'POST' });

      if (res && res.ok) {

        window.showToast('Firmware binaries sync started in background.', 'success');

        loadFirmwareRepository();

      }

    } finally {

      btn.textContent = 'Auto-Cache All Recommended Binaries';

      btn.disabled = false;

    }

  });



  document.getElementById('btnSyncAllFwQuick')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnSyncAllFwQuick');

    btn.textContent = 'Syncing...';

    btn.disabled = true;

    try {

      const res = await fetchJson('/api/admin/firmware/sync-all', { method: 'POST' });

      if (res && res.ok) {

        window.showToast('Firmware binaries sync started in background.', 'success');

        loadFirmwareRepository();

      } else {

        window.showToast(res?.error || 'Failed to trigger firmware sync.', 'error');

      }

    } finally {

      btn.textContent = 'Sync Binaries';

      btn.disabled = false;

    }

  });





  // ==========================================================================

  // FreePBX Style Variable Insertion Engine

  // ==========================================================================

  window.insertVariableIntoEditor = function(tag) {

    const editor = document.getElementById('handsetConfigEditor');

    if (!editor) return;



    const startPos = editor.selectionStart;

    const endPos = editor.selectionEnd;

    const currentVal = editor.value;



    editor.value = currentVal.substring(0, startPos) + tag + currentVal.substring(endPos, currentVal.length);

    editor.selectionStart = startPos + tag.length;

    editor.selectionEnd = startPos + tag.length;

    editor.focus();

    window.showToast(`Inserted ${tag} at cursor`, 'info');

  };



  // ==========================================================================

  // Master Settings Subtab Navigation & Daemon Controller

  // ==========================================================================

  function initSettingsSubnav() {

    const btns = document.querySelectorAll('.settings-nav-btn');

    btns.forEach(btn => {

      btn.addEventListener('click', () => {

        btns.forEach(b => b.classList.remove('active'));

        btn.classList.add('active');



        const target = btn.dataset.subtab;

        document.querySelectorAll('.settings-subpane').forEach(p => p.classList.remove('active'));

        const pane = document.getElementById('subpane-' + target);

        if (pane) pane.classList.add('active');



        if (target === 'settings-pbx') loadConfig();

        else if (target === 'settings-automation') loadAutomationDaemonSettings();

        else if (target === 'settings-branding') loadBranding();

        else if (target === 'settings-security') loadUsers();

        else if (target === 'settings-gdpr') loadGdprPolicy();

      });

    });

  }



  // Load automation daemon settings in settings pane

  async function loadAutomationDaemonSettings() {

    const res = await fetchJson('/api/admin/overview');

    if (!res || !res.ok || !res.stats) return;

    const s = res.stats;



    const chkAdopt = document.getElementById('settingsAutoAdoptToggle');

    if (chkAdopt) chkAdopt.checked = !!s.autoAdoptEnabled;



    const chkSync = document.getElementById('settingsAutoSyncToggle');

    if (chkSync) chkSync.checked = s.autoSync ? !!s.autoSync.enabled : true;



    const selInterval = document.getElementById('settingsSyncInterval');

    if (selInterval && s.autoSync) selInterval.value = String(s.autoSync.intervalMins || 5);

  }



  // Interactive Live Change Listeners for Settings Controls

  document.getElementById('settingsAutoAdoptToggle')?.addEventListener('change', async (e) => {

    const enabled = e.target.checked;

    const res = await fetchJson('/api/admin/auto-adopt/toggle', {

      method: 'POST',

      body: JSON.stringify({ enabled })

    });

    if (res && res.ok) {

      window.showToast(`Zero-Touch Auto-Adoption ${enabled ? 'Enabled' : 'Disabled'}`, 'info');

      const chk = document.getElementById('chkAutoAdoptPolicy');

      if (chk) chk.checked = enabled;

      const engineBadge = document.getElementById('engineAutoAdoptBadge');

      if (engineBadge) {

        engineBadge.textContent = enabled ? 'Zero-Touch Active' : 'Approval Required';

        engineBadge.className = enabled ? 'badge badge-success' : 'badge';

      }

      const chip = document.getElementById('chipAutoAdoptStatus');

      if (chip) chip.textContent = `Auto-Adopt: ${enabled ? 'Active' : 'Disabled'}`;

    }

  });



  document.getElementById('settingsAutoSyncToggle')?.addEventListener('change', async (e) => {

    const enabled = e.target.checked;

    const intervalMins = document.getElementById('settingsSyncInterval')?.value || '5';

    const res = await fetchJson('/api/admin/auto-sync/toggle', {

      method: 'POST',

      body: JSON.stringify({ enabled, intervalMins })

    });

    if (res && res.ok) {

      window.showToast(`PBX Auto-Sync ${enabled ? 'Enabled' : 'Disabled'}`, 'info');

      const engineBadge = document.getElementById('enginePbxSyncBadge');

      if (engineBadge) {

        engineBadge.textContent = enabled ? `Automated (${intervalMins}m)` : 'Manual Only';

        engineBadge.className = enabled ? 'badge badge-success' : 'badge badge-secondary';

      }

    }

  });



  document.getElementById('settingsSyncInterval')?.addEventListener('change', async (e) => {

    const intervalMins = e.target.value;

    const enabled = document.getElementById('settingsAutoSyncToggle')?.checked !== false;

    const res = await fetchJson('/api/admin/auto-sync/toggle', {

      method: 'POST',

      body: JSON.stringify({ enabled, intervalMins })

    });

    if (res && res.ok) {

      window.showToast(`PBX Auto-Sync interval set to ${intervalMins} minutes`, 'info');

      const engineBadge = document.getElementById('enginePbxSyncBadge');

      if (engineBadge && enabled) {

        engineBadge.textContent = `Automated (${intervalMins}m)`;

      }

    }

  });



  // Save Daemon Settings (Form Submission & Button Click Handler)

  async function saveAutomationDaemonSettings(e) {

    if (e && e.preventDefault) e.preventDefault();

    const btn = document.getElementById('btnSaveAutomationSettings');

    if (btn) {

      btn.textContent = 'Saving...';

      btn.disabled = true;

    }

    try {

      const autoAdopt = !!document.getElementById('settingsAutoAdoptToggle')?.checked;

      const autoSync = !!document.getElementById('settingsAutoSyncToggle')?.checked;

      const intervalMins = document.getElementById('settingsSyncInterval')?.value || '5';



      const res = await fetchJson('/api/admin/automation/settings', {

        method: 'POST',

        body: JSON.stringify({

          autoAdoptEnabled: autoAdopt,

          autoSyncEnabled: autoSync,

          autoSyncIntervalMins: intervalMins

        })

      });



      if (!res || !res.ok) {

        window.showToast(res?.error || 'Failed to save autonomous daemon settings.', 'error');

        return;

      }



      window.showToast('Autonomous daemon and background settings saved successfully!', 'success');



      // Synchronize badges & chips across dashboard

      const chkPolicy = document.getElementById('chkAutoAdoptPolicy');

      if (chkPolicy) chkPolicy.checked = autoAdopt;



      const engineAdoptBadge = document.getElementById('engineAutoAdoptBadge');

      if (engineAdoptBadge) {

        engineAdoptBadge.textContent = autoAdopt ? 'Zero-Touch Active' : 'Approval Required';

        engineAdoptBadge.className = autoAdopt ? 'badge badge-success' : 'badge';

      }



      const chipAdopt = document.getElementById('chipAutoAdoptStatus');

      if (chipAdopt) chipAdopt.textContent = `Auto-Adopt: ${autoAdopt ? 'Active' : 'Disabled'}`;



      const engineSyncBadge = document.getElementById('enginePbxSyncBadge');

      if (engineSyncBadge) {

        engineSyncBadge.textContent = autoSync ? `Automated (${intervalMins}m)` : 'Manual Only';

        engineSyncBadge.className = autoSync ? 'badge badge-success' : 'badge badge-secondary';

      }



      const chipSync = document.getElementById('chipAutoSyncStatus');

      if (chipSync) chipSync.textContent = `Auto-Sync: ${autoSync ? `Active (${intervalMins}m)` : 'Disabled'}`;



      loadOverview();

    } catch (err) {

      window.showToast('Failed to save daemon settings: ' + (err.message || 'Network error'), 'error');

    } finally {

      if (btn) {

        btn.textContent = 'Save Daemon Settings';

        btn.disabled = false;

      }

    }

  }



  document.getElementById('formAutomationDaemons')?.addEventListener('submit', saveAutomationDaemonSettings);

  document.getElementById('btnSaveAutomationSettings')?.addEventListener('click', saveAutomationDaemonSettings);



  // Force PBX Sync From Settings Button Handler

  document.getElementById('btnForcePbxSyncFromSettings')?.addEventListener('click', async () => {

    const btn = document.getElementById('btnForcePbxSyncFromSettings');

    btn.textContent = 'Syncing PBX...';

    btn.disabled = true;

    try {

      const res = await fetchJson('/api/admin/pbx/sync', { method: 'POST', body: JSON.stringify({}) });

      if (res && res.ok) {

        window.showToast(`PBX Sync successful: ${res.count ?? 0} extensions synced.`, 'success');

        loadExtensions();

        loadOverview();

      } else {

        window.showToast(res?.error || 'PBX Sync failed. Ensure Asterisk AMI is online.', 'error');

      }

    } catch (err) {

      window.showToast('PBX Sync error: ' + (err.message || 'Network error'), 'error');

    } finally {

      btn.textContent = 'Force PBX Sync Now';

      btn.disabled = false;

    }

  });

  // ==============================================================================
  // Multi-PBX Cluster & Core Management Engine
  // ==============================================================================
  async function loadPbxInstances() {
    const data = await fetchJson('/api/admin/pbx-instances');
    if (!data || !data.ok || !data.instances) return;
    cachedPbxInstances = data.instances;
    renderPbxInstancesTable(cachedPbxInstances);
    renderPbxPills(cachedPbxInstances);
    updatePbxSelectDropdowns(cachedPbxInstances);
  }

  function renderPbxPills(instances) {
    const container = document.getElementById('pbxPillStrip');
    if (!container) return;
    if (!instances || !instances.length) {
      container.innerHTML = '<span class="muted" style="font-size:12px; padding: 4px 8px;">No PBX cores connected</span>';
      return;
    }

    container.innerHTML = instances.map(p => {
      const isSel = p.id === selectedPbxId;
      const dotStatus = p.last_ping_status === 'CONNECTED' ? '' : (p.last_ping_status === 'FAILED' ? 'degraded' : 'pending');
      const rttBadge = p.last_ping_rtt ? `${p.last_ping_rtt}ms` : '<1ms';
      return `
        <button type="button" class="pbx-pill ${isSel ? 'active' : ''}" data-id="${p.id}" onclick="window.selectPbxCore('${p.id}')">
          <span class="dot ${dotStatus}"></span>
          <span>${p.name}</span>
          <span class="pbx-pill-badge">${p.sip_port}/${p.sip_transport}</span>
          <span class="pbx-pill-badge" style="opacity:0.85;">${rttBadge}</span>
        </button>
      `;
    }).join('') + `
      <button type="button" class="pbx-pill" style="border-style:dashed; background:transparent;" onclick="window.openPbxModal()" title="Connect a new PBX core">
        <span>+ Add PBX Core</span>
      </button>
    `;
  }

  window.selectPbxCore = (id) => {
    selectedPbxId = id;
    renderPbxPills(cachedPbxInstances);
    const inst = cachedPbxInstances.find(p => p.id === id);
    if (!inst) return;

    const targetEl = document.getElementById('pingPbxTarget');
    if (targetEl) targetEl.textContent = `${inst.host}:${inst.sip_port} (${inst.sip_transport})`;

    const pill = document.getElementById('pingStatusPill');
    if (pill) {
      if (inst.last_ping_status === 'CONNECTED') {
        pill.className = 'status-pill operational';
        pill.textContent = 'Operational';
      } else if (inst.last_ping_status === 'FAILED') {
        pill.className = 'status-pill degraded';
        pill.textContent = 'Unreachable';
      } else {
        pill.className = 'status-pill connecting';
        pill.textContent = 'Testing...';
      }
    }

    const latEl = document.getElementById('pingLatencyVal');
    if (latEl) latEl.textContent = (inst.last_ping_rtt !== null && inst.last_ping_rtt !== undefined && inst.last_ping_rtt !== '') ? `${inst.last_ping_rtt} ms` : (inst.last_ping_status === 'CONNECTED' ? '< 1 ms' : '—');

    const details = document.getElementById('pingDetails');
    if (details) details.textContent = `[${inst.name}] Protocol: SIP RFC 3261 · Target: ${inst.host}:${inst.sip_port} (${inst.sip_transport}) · ${inst.extension_count || 0} extensions assigned${inst.last_ping_rtt ? ` · RTT: ${inst.last_ping_rtt} ms` : ''}.`;
  };

  function renderPbxInstancesTable(instances) {
    const tbody = document.getElementById('tbodyPbxInstances');
    if (!tbody) return;
    if (!instances || !instances.length) {
      tbody.innerHTML = '<tr><td colspan="8" class="text-center">No PBX instances configured. Click "+ Connect New PBX Core" above.</td></tr>';
      return;
    }

    tbody.innerHTML = instances.map(p => {
      const isDef = p.is_default === 1 || p.id === 'default';
      const engineLabel = p.pbx_type === 'yeastar_api' ? 'Yeastar REST API' : (p.pbx_type === 'yeastar_ami' ? 'Yeastar AMI' : 'Asterisk / FreePBX AMI');
      const syncBadge = p.auto_sync_enabled ? `<span class="badge badge-primary">Active (${p.auto_sync_interval_mins || 5}m)</span>` : '<span class="badge badge-secondary">Disabled</span>';
      const isConnected = p.last_ping_status === 'CONNECTED';
      const rttText = p.last_ping_rtt ? `${p.last_ping_rtt} ms` : (isConnected ? '< 1 ms' : 'Timeout');

      return `
        <tr>
          <td>
            <div style="display: flex; align-items: center; gap: 8px;">
              <span style="font-weight: 500;">${p.name}</span>
              ${isDef ? '<span class="badge-default-core">Primary</span>' : '<span class="badge-cluster-node">Node</span>'}
            </div>
          </td>
          <td><code>${p.host}:${p.sip_port}</code></td>
          <td><span class="badge badge-secondary">${p.sip_transport}</span></td>
          <td><span style="font-size: 12px; color: #475569;">${engineLabel}</span></td>
          <td>${p.extension_count || 0} ext</td>
          <td>${syncBadge}</td>
          <td>
            <span class="status-pill status-pill-ms ${p.last_ping_status === 'FAILED' ? 'degraded' : 'operational'}" style="font-size: 11px; padding: 2px 8px;">
              ${rttText}
            </span>
          </td>
          <td style="text-align: right;">
            <div style="display: flex; gap: 6px; justify-content: flex-end;">
              <button type="button" class="btn btn-sm btn-light" onclick="window.pingPbxInstance('${p.id}')" title="Test SIP latency probe">Ping</button>
              <button type="button" class="btn btn-sm btn-light" onclick="window.syncPbxInstance('${p.id}')" title="Synchronize extensions from PBX">Sync</button>
              <button type="button" class="btn btn-sm btn-secondary" onclick="window.openPbxModal('${p.id}')" title="Edit PBX settings">Edit</button>
              <button type="button" class="btn btn-sm btn-danger" onclick="window.deletePbxInstance('${p.id}')" title="Delete PBX core">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  function updatePbxSelectDropdowns(instances) {
    const filterSelect = document.getElementById('filterExtPbx');
    if (filterSelect) {
      const cur = filterSelect.value;
      filterSelect.innerHTML = '<option value="">All PBX Cores</option>' +
        instances.map(p => `<option value="${p.id}" ${p.id === cur ? 'selected' : ''}>${p.name} (${p.extension_count || 0})</option>`).join('');
    }

    const addSelect = document.getElementById('addExtPbx');
    if (addSelect) {
      const cur = addSelect.value;
      addSelect.innerHTML = instances.map(p =>
        `<option value="${p.id}" ${p.id === cur || (!cur && p.is_default) ? 'selected' : ''}>${p.name} (${p.host}:${p.sip_port})</option>`
      ).join('');
    }
  }

  window.openPbxModal = (id) => {
    const modal = document.getElementById('modalPbxInstance');
    if (!modal) return;
    const form = document.getElementById('formPbxInstance');
    form?.reset();
    document.getElementById('pbxInstTestOutput')?.classList.add('hidden');

    if (id) {
      const inst = cachedPbxInstances.find(p => p.id === id);
      if (inst) {
        document.getElementById('modalPbxTitle').textContent = `Edit PBX Core: ${inst.name}`;
        document.getElementById('pbxInstId').value = inst.id;
        document.getElementById('pbxInstName').value = inst.name;
        document.getElementById('pbxInstType').value = inst.pbx_type || 'yeastar_api';
        document.getElementById('pbxInstHost').value = inst.host;
        document.getElementById('pbxInstPort').value = inst.sip_port || 5060;
        document.getElementById('pbxInstTransport').value = inst.sip_transport || 'UDP';
        document.getElementById('pbxInstApiHost').value = inst.api_host || '';
        document.getElementById('pbxInstApiPort').value = inst.api_port || '';
        document.getElementById('pbxInstApiProtocol').value = inst.api_protocol || 'https';
        document.getElementById('pbxInstApiPath').value = inst.api_path || '';
        document.getElementById('pbxInstApiUser').value = inst.api_user || '';
        document.getElementById('pbxInstApiSecret').value = '';
        document.getElementById('pbxInstVerifySsl').checked = !!inst.verify_ssl;
        document.getElementById('pbxInstAutoSync').checked = inst.auto_sync_enabled !== 0;
        document.getElementById('pbxInstInterval').value = inst.auto_sync_interval_mins || 5;
        document.getElementById('pbxInstIsDefault').checked = !!inst.is_default;
        const tz = document.getElementById('pbxInstTimezone');
        if (tz) tz.value = inst.timezone || '';
        const dial = document.getElementById('pbxInstDialPlan');
        if (dial) dial.value = inst.dial_plan || '';
      }
    } else {
      document.getElementById('modalPbxTitle').textContent = '+ Connect New PBX Core';
      document.getElementById('pbxInstId').value = '';
    }

    syncPbxInstTypeFields(false);
    openModal('modalPbxInstance');
  };

  function syncPbxInstTypeFields(updatePortDefault = true) {
    const type = document.getElementById('pbxInstType')?.value || 'yeastar_api';
    const protoRow = document.getElementById('rowPbxInstApiProtocol');
    const portInput = document.getElementById('pbxInstApiPort');
    const isRest = type === 'yeastar_api';
    if (protoRow) protoRow.style.display = isRest ? 'flex' : 'none';
    if (updatePortDefault && portInput) {
      const cur = String(portInput.value || '').trim();
      if (isRest && (cur === '' || cur === '5038')) portInput.value = '8088';
      if (!isRest && (cur === '' || cur === '443' || cur === '8088' || cur === '8260')) portInput.value = '5038';
    }
  }

  document.getElementById('pbxInstType')?.addEventListener('change', () => syncPbxInstTypeFields(true));

  document.getElementById('btnOpenAddPbxModal')?.addEventListener('click', () => window.openPbxModal());

  // Test PBX Connection in Modal: SIP reachability + a real API/AMI login probe (nothing is saved)
  document.getElementById('btnTestPbxInstance')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnTestPbxInstance');
    const out = document.getElementById('pbxInstTestOutput');
    const host = document.getElementById('pbxInstHost')?.value.trim();
    const port = document.getElementById('pbxInstPort')?.value.trim();
    const transport = document.getElementById('pbxInstTransport')?.value || 'UDP';

    if (!host) {
      window.showToast('Please enter a PBX Server Hostname first.', 'warning');
      return;
    }

    btn.disabled = true;
    btn.textContent = 'Testing...';
    out.classList.remove('hidden');
    out.style.background = '#f8fafc';
    out.style.borderColor = '#cbd5e1';
    out.textContent = `Testing ${host}...`;

    const lines = [];
    let anySuccess = false;

    // 1. SIP OPTIONS probe on the SIP signalling port
    try {
      const res = await fetchJson('/api/admin/pbx/ping', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ host, port: port ? parseInt(port, 10) : 5060, transport })
      });
      if (res && res.reachable) {
        anySuccess = true;
        lines.push(`SIP ${transport} ${host}:${port || 5060} - OK (${res.latencyMs}ms)\n  ${res.message}`);
      } else {
        lines.push(`SIP ${transport} ${host}:${port || 5060} - FAILED\n  ${res?.error || res?.message || 'No SIP response'}`);
      }
    } catch (err) {
      lines.push(`SIP probe error: ${err.message || err}`);
    }

    // 2. API / AMI login probe using the values currently in the form
    const engine = document.getElementById('pbxInstType')?.value || 'yeastar_api';
    const apiHost = document.getElementById('pbxInstApiHost')?.value.trim() || host;
    const apiPort = document.getElementById('pbxInstApiPort')?.value.trim();
    const apiUser = document.getElementById('pbxInstApiUser')?.value.trim();
    const apiSecret = document.getElementById('pbxInstApiSecret')?.value;
    const engineLabel = engine === 'yeastar_api' ? 'REST API' : 'AMI';
    try {
      const syncRes = await fetchJson('/api/admin/pbx/sync', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({
          pbxType: engine,
          amiHost: apiHost,
          amiPort: apiPort ? parseInt(apiPort, 10) : undefined,
          amiUser: apiUser,
          amiSecret: apiSecret,
          apiProtocol: document.getElementById('pbxInstApiProtocol')?.value || 'https',
          apiPath: document.getElementById('pbxInstApiPath')?.value.trim() || undefined,
          verifySsl: document.getElementById('pbxInstVerifySsl')?.checked ? 1 : 0
        })
      });
      if (syncRes && syncRes.ok) {
        anySuccess = true;
        lines.push(`${engineLabel} ${apiHost}${apiPort ? ':' + apiPort : ''} - OK\n  ${syncRes.message}`);
      } else {
        lines.push(`${engineLabel} ${apiHost}${apiPort ? ':' + apiPort : ''} - FAILED\n  ${syncRes?.error || 'No response from the PBX'}`);
      }
    } catch (err) {
      lines.push(`${engineLabel} probe error: ${err.message || err}`);
    }

    out.style.background = anySuccess ? '#f0fdf4' : '#fef2f2';
    out.style.borderColor = anySuccess ? '#86efac' : '#fca5a5';
    out.textContent = lines.join('\n\n');

    btn.disabled = false;
    btn.textContent = 'Test Connection';
  });

  // Save PBX Instance Form
  document.getElementById('formPbxInstance')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('pbxInstId')?.value;
    const name = document.getElementById('pbxInstName')?.value.trim();
    const host = document.getElementById('pbxInstHost')?.value.trim();
    const port = parseInt(document.getElementById('pbxInstPort')?.value || '5060', 10);
    const transport = document.getElementById('pbxInstTransport')?.value || 'UDP';
    const type = document.getElementById('pbxInstType')?.value || 'yeastar_api';
    const apiHost = document.getElementById('pbxInstApiHost')?.value.trim();
    const apiPortRaw = document.getElementById('pbxInstApiPort')?.value.trim();
    const apiProto = document.getElementById('pbxInstApiProtocol')?.value || 'https';
    const apiPathRaw = document.getElementById('pbxInstApiPath')?.value.trim();
    const apiUser = document.getElementById('pbxInstApiUser')?.value.trim();
    const apiSecret = document.getElementById('pbxInstApiSecret')?.value;
    const verifySsl = document.getElementById('pbxInstVerifySsl')?.checked;
    const autoSync = document.getElementById('pbxInstAutoSync')?.checked;
    const interval = parseInt(document.getElementById('pbxInstInterval')?.value || '5', 10);
    const isDef = document.getElementById('pbxInstIsDefault')?.checked ? 1 : 0;

    const payload = {
      name, host, sip_port: port, sip_transport: transport, pbx_type: type,
      api_host: apiHost, api_protocol: apiProto,
      api_user: apiUser, verify_ssl: verifySsl, auto_sync_enabled: autoSync,
      auto_sync_interval_mins: interval, is_default: isDef
    };
    // Only send values the user actually set; the server resolves the rest per engine.
    if (apiPortRaw) payload.api_port = parseInt(apiPortRaw, 10);
    if (apiPathRaw) payload.api_path = apiPathRaw;
    const tzVal = document.getElementById('pbxInstTimezone')?.value;
    const dialVal = document.getElementById('pbxInstDialPlan')?.value.trim();
    if (tzVal) payload.timezone = tzVal;
    if (dialVal) payload.dial_plan = dialVal;
    if (apiSecret) payload.api_secret = apiSecret;

    const url = id ? `/api/admin/pbx-instances/${encodeURIComponent(id)}` : '/api/admin/pbx-instances';
    const method = id ? 'PUT' : 'POST';

    const res = await fetchJson(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (res && res.ok) {
      window.showToast(id ? `PBX Core [${name}] updated successfully.` : `PBX Core [${name}] registered.`, 'success');
      // Keep the dialog open after saving. After the first save of a new core,
      // switch the form into edit mode so a second click updates it instead of
      // creating a duplicate.
      if (!id && res.instance && res.instance.id) {
        document.getElementById('pbxInstId').value = res.instance.id;
        document.getElementById('modalPbxTitle').textContent = `Edit PBX Core: ${res.instance.name}`;
        const secretEl = document.getElementById('pbxInstApiSecret');
        if (secretEl) {
          secretEl.value = '';
          secretEl.placeholder = 'Saved (leave blank to keep unchanged)';
        }
      }
      loadPbxInstances();
      loadOverview();
    } else {
      window.showToast(res?.error || 'Failed to save PBX instance.', 'error');
    }
  });

  window.pingPbxInstance = async (id) => {
    window.showToast('Dispatching SIP ping probe...', 'info');
    const res = await fetchJson(`/api/admin/pbx-instances/${encodeURIComponent(id)}/ping`, { method: 'POST' });
    if (res && res.ok) {
      window.showToast(`[${res.name}] Response in ${res.latencyMs}ms (${res.reachable ? 'CONNECTED' : 'FAILED'})`, res.reachable ? 'success' : 'error');
      loadPbxInstances();
      if (selectedPbxId === id) selectPbxCore(id);
    } else {
      window.showToast(res?.error || 'Failed to ping PBX.', 'error');
    }
  };

  window.syncPbxInstance = async (id) => {
    window.showToast('Triggering on-demand extension sync...', 'info');
    const res = await fetchJson(`/api/admin/pbx-instances/${encodeURIComponent(id)}/sync`, { method: 'POST' });
    if (res && res.ok) {
      window.showToast(res.message || `Synced ${res.count} extension(s)!`, 'success');
      loadPbxInstances();
      loadExtensions();
      loadOverview();
    } else {
      window.showToast(res?.error || res?.message || 'Sync failed. Verify API credentials.', 'error');
    }
  };

  window.deletePbxInstance = async (id) => {
    const inst = cachedPbxInstances.find(p => p.id === id);
    const name = inst ? inst.name : id;
    if (!confirm(`Are you sure you want to delete PBX core [${name}]?\n\nExtensions mapped to this PBX will be moved to the remaining default core, or to Global Settings if none is left.`)) {
      return;
    }
    const res = await fetchJson(`/api/admin/pbx-instances/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res && res.ok) {
      window.showToast(res.message || 'PBX instance deleted.', 'success');
      if (selectedPbxId === id) selectedPbxId = '';
      loadPbxInstances();
      loadExtensions();
      loadOverview();
    } else {
      window.showToast(res?.error || 'Failed to delete PBX instance.', 'error');
    }
  };

  // Ping All Cores button
  document.getElementById('btnPingAllPbx')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnPingAllPbx');
    btn.disabled = true;
    btn.textContent = 'Probing All...';
    try {
      const res = await fetchJson('/api/admin/pbx/ping', { method: 'POST' });
      if (res && res.ok) {
        const cores = Array.isArray(res.instances) && res.instances.length ? res.instances : [res];
        const answered = cores.filter(core => core.reachable).length;
        window.showToast(
          answered ? `${answered} of ${cores.length} PBX cores answered.` : `None of ${cores.length} PBX cores answered.`,
          answered ? 'success' : 'warning'
        );
        loadPbxInstances();
        loadOverview();
      } else {
        window.showToast(res?.error || 'Failed to probe PBX cores.', 'error');
      }
    } finally {
      btn.disabled = false;
      btn.textContent = 'Probe All';
    }
  });


  // Live Billing PIN Reset Console Tester
  document.getElementById('btnTestBillingReset')?.addEventListener('click', async () => {
    const btn = document.getElementById('btnTestBillingReset');
    const out = document.getElementById('testBillingOutput');
    const ext = document.getElementById('testBillingExt')?.value.trim();
    const email = document.getElementById('testBillingEmail')?.value.trim();
    const dispatchEmail = document.getElementById('testBillingDispatchEmail')?.checked;
    const apiKey = document.getElementById('cfgApiKey')?.value.trim();

    if (!ext && !email) {
      window.showToast('Please enter an Extension Number or Customer Email.', 'warning');
      return;
    }

    btn.disabled = true;
    btn.textContent = 'Executing...';
    out.classList.remove('hidden');
    out.style.background = '#090e1a';
    out.style.color = '#38bdf8';
    out.style.borderColor = '#1e293b';
    out.textContent = 'Calling POST /api/v1/billing/reset-pin with X-API-Key authentication...';

    try {
      const payload = { dispatchEmail };
      if (ext) payload.extension = ext;
      if (email) payload.email = email;

      const res = await fetchJson('/api/v1/billing/reset-pin', {
        method: 'POST',
        headers: {
          'Content-Type': 'application/json',
          'X-API-Key': apiKey
        },
        body: JSON.stringify(payload)
      });

      if (res && res.ok) {
        out.style.background = '#052e16';
        out.style.color = '#86efac';
        out.style.borderColor = '#166534';
        out.textContent = JSON.stringify(res, null, 2);
        window.showToast(`PIN for Ext ${res.extension} reset: ${res.pin}`, 'success');
        loadExtensions();
      } else {
        out.style.background = '#450a0a';
        out.style.color = '#fca5a5';
        out.style.borderColor = '#991b1b';
        out.textContent = JSON.stringify(res || { error: 'Unknown API failure' }, null, 2);
        window.showToast(res?.error || 'API call failed.', 'error');
      }
    } catch (err) {
      out.style.background = '#450a0a';
      out.style.color = '#fca5a5';
      out.style.borderColor = '#991b1b';
      out.textContent = 'Network error executing API: ' + (err.message || 'Unknown error');
    } finally {
      btn.disabled = false;
      btn.textContent = 'Execute API Request';
    }
  });

  // ==============================================================================
  // Global Shared Address Books & Customer CSV Contact Upload Engine (GDPR Isolated)
  // ==============================================================================
  cachedAddressBooks = [];
  activeAddressBookId = null;
  activeAddressBookData = null;
  selectedModalExtensions = new Set();

  function escapeHtmlSafe(str) {
    return String(str ?? '')
      .replace(/&/g, '&amp;')
      .replace(/</g, '&lt;')
      .replace(/>/g, '&gt;')
      .replace(/"/g, '&quot;')
      .replace(/'/g, '&#39;');
  }

  async function loadAddressBooks() {
    const data = await fetchJson('/api/admin/address-books');
    if (!data || !data.ok) return;
    cachedAddressBooks = data.addressBooks || [];
    renderAddressBooksTable(cachedAddressBooks);
    if (activeAddressBookId) {
      const stillExists = cachedAddressBooks.some(b => b.id === activeAddressBookId);
      if (stillExists) {
        await window.selectAddressBook(activeAddressBookId, false);
      } else {
        activeAddressBookId = null;
        activeAddressBookData = null;
        document.getElementById('addressBookDetailCard')?.classList.add('hidden');
      }
    }
  }

  function renderAddressBooksTable(books) {
    const tbody = document.getElementById('addressBooksTableBody');
    if (!tbody) return;

    if (!books.length) {
      tbody.innerHTML = '<tr><td colspan="7" class="text-center" style="padding: 24px;">No shared address books created yet. Click <strong>+ New Address Book</strong> above to create an isolated customer directory and assign extensions.</td></tr>';
      return;
    }

    const origin = window.location.origin;
    tbody.innerHTML = books.map(b => {
      const exts = Array.isArray(b.extensions) ? b.extensions : [];
      const extBadges = exts.length === 0
        ? '<span class="muted" style="font-size: 12px;">No extensions assigned</span>'
        : exts.slice(0, 6).map(e => `<span class="badge badge-secondary" style="margin-right: 4px; margin-bottom: 2px;">Ext ${escapeHtmlSafe(e)}</span>`).join('') +
          (exts.length > 6 ? `<span class="badge badge-primary">+${exts.length - 6} more</span>` : '');

      const syncBadge = b.include_assigned_extensions === 1
        ? '<span class="badge badge-primary" title="Assigned extensions can also see each other as internal colleagues">Colleagues + Contacts</span>'
        : '<span class="badge badge-secondary" title="Only manually added or CSV-imported contacts are shown">Contacts Only</span>';

      const isSel = b.id === activeAddressBookId;
      const jsonUrl = `${origin}/api/v1/contacts?book_id=${b.id}`;
      const xmlUrl = `${origin}/phonebook/yealink.xml?book_id=${b.id}`;

      return `
        <tr style="${isSel ? 'background: #eff6ff;' : ''}">
          <td>
            <div style="font-weight: 600; color: #0f172a;">${escapeHtmlSafe(b.name)}</div>
            <div class="muted" style="font-size: 11px;">Book ID #${b.id}</div>
          </td>
          <td><span style="font-size: 13px; color: #334155;">${escapeHtmlSafe(b.description || '—')}</span></td>
          <td style="max-width: 280px;">${extBadges}</td>
          <td>${syncBadge}</td>
          <td><span class="badge badge-primary">${b.contact_count || 0} contacts</span></td>
          <td>
            <div style="display: flex; gap: 4px;">
              <button type="button" class="btn btn-xs btn-secondary" onclick="window.copyToClipboard('${jsonUrl}', 'Copied JSON feed URL!')" title="Copy Scoped Softphone JSON URL">Copy JSON</button>
              <button type="button" class="btn btn-xs btn-secondary" onclick="window.copyToClipboard('${xmlUrl}', 'Copied Yealink XML Phonebook URL!')" title="Copy Scoped Deskphone XML URL">Copy XML</button>
            </div>
          </td>
          <td style="text-align: right;">
            <div style="display: flex; gap: 6px; justify-content: flex-end;">
              <button type="button" class="btn btn-sm btn-primary" onclick="window.selectAddressBook(${b.id}, true)">Manage Contacts &amp; CSV</button>
              <button type="button" class="btn btn-sm btn-secondary" onclick="window.openAddressBookModal(${b.id})">Edit / Assign Exts</button>
              <button type="button" class="btn btn-sm btn-danger" onclick="window.deleteAddressBook(${b.id})">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  window.selectAddressBook = async (id, scrollToCard = true) => {
    const res = await fetchJson(`/api/admin/address-books/${encodeURIComponent(id)}`);
    if (!res || !res.ok || !res.addressBook) {
      window.showToast(res?.error || 'Failed to load address book details.', 'error');
      return;
    }

    activeAddressBookId = res.addressBook.id;
    activeAddressBookData = res.addressBook;
    renderAddressBooksTable(cachedAddressBooks);

    const card = document.getElementById('addressBookDetailCard');
    if (card) {
      card.classList.remove('hidden');
      if (scrollToCard) {
        card.scrollIntoView({ behavior: 'smooth', block: 'nearest' });
      }
    }

    const titleEl = document.getElementById('abDetailTitle');
    if (titleEl) titleEl.textContent = `${res.addressBook.name} — Contacts`;

    const badgeEl = document.getElementById('abDetailExtCountBadge');
    const exts = res.addressBook.extensions || [];
    if (badgeEl) {
      badgeEl.textContent = exts.length
        ? `Attached to ${exts.length} Extension(s): ${exts.slice(0, 8).join(', ')}${exts.length > 8 ? '…' : ''}`
        : 'No Extensions Attached';
    }

    const subEl = document.getElementById('abDetailSubtitle');
    if (subEl) {
      subEl.textContent = res.addressBook.description
        ? `${res.addressBook.description} · Strictly isolated to assigned extensions only.`
        : 'Strictly isolated to assigned extensions only (GDPR multi-tenant safe).';
    }

    renderActiveAddressBookContacts();
  };

  function renderActiveAddressBookContacts() {
    const tbody = document.getElementById('abContactsTableBody');
    if (!tbody || !activeAddressBookData) return;

    const query = (document.getElementById('searchAbContacts')?.value || '').trim().toLowerCase();
    const allContacts = activeAddressBookData.contacts || [];
    const filtered = !query
      ? allContacts
      : allContacts.filter(c =>
          (c.name || '').toLowerCase().includes(query) ||
          (c.number || '').toLowerCase().includes(query) ||
          (c.extension || '').toLowerCase().includes(query) ||
          (c.mobile || '').toLowerCase().includes(query) ||
          (c.email || '').toLowerCase().includes(query) ||
          (c.company || '').toLowerCase().includes(query) ||
          (c.department || '').toLowerCase().includes(query)
        );

    if (!filtered.length) {
      tbody.innerHTML = `<tr><td colspan="8" class="text-center" style="padding: 20px;">${
        allContacts.length === 0
          ? 'No contacts in this address book yet. Click <strong>Upload / Import CSV</strong> or <strong>+ Add Contact</strong> above.'
          : 'No contacts match your filter.'
      }</td></tr>`;
      return;
    }

    tbody.innerHTML = filtered.map(c => `
      <tr>
        <td style="font-weight: 500; color: #0f172a;">${escapeHtmlSafe(c.name)}</td>
        <td><code>${escapeHtmlSafe(c.number)}</code></td>
        <td>${c.extension ? `<span class="badge badge-secondary">${escapeHtmlSafe(c.extension)}</span>` : '—'}</td>
        <td>${escapeHtmlSafe(c.mobile || '—')}</td>
        <td>${escapeHtmlSafe(c.email || '—')}</td>
        <td>${escapeHtmlSafe([c.company, c.department].filter(Boolean).join(' · ') || '—')}</td>
        <td style="max-width: 180px; overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">${escapeHtmlSafe(c.notes || '—')}</td>
        <td style="text-align: right;">
          <div style="display: flex; gap: 6px; justify-content: flex-end;">
            <button type="button" class="btn btn-xs btn-secondary" onclick="window.openAbContactModal(${c.id})">Edit</button>
            <button type="button" class="btn btn-xs btn-danger" onclick="window.deleteAbContact(${c.id})">Delete</button>
          </div>
        </td>
      </tr>
    `).join('');
  }

  document.getElementById('searchAbContacts')?.addEventListener('input', renderActiveAddressBookContacts);

  function renderAddressBookExtensionsChecklist() {
    const container = document.getElementById('abExtensionsChecklist');
    const countEl = document.getElementById('abSelectedExtCount');
    if (countEl) countEl.textContent = String(selectedModalExtensions.size);
    if (!container) return;

    const filter = (document.getElementById('abExtSearchInput')?.value || '').trim().toLowerCase();
    const list = (cachedExtensions || []).filter(e => {
      if (!filter) return true;
      return (
        String(e.extension || '').toLowerCase().includes(filter) ||
        String(e.display_name || '').toLowerCase().includes(filter) ||
        String(e.pbx_id || '').toLowerCase().includes(filter)
      );
    });

    if (!list.length) {
      container.innerHTML = '<div class="muted" style="padding: 8px; font-size: 12px; grid-column: 1 / -1;">No matching extensions found.</div>';
      return;
    }

    container.innerHTML = list.map(e => {
      const extStr = String(e.extension);
      const checked = selectedModalExtensions.has(extStr) ? 'checked' : '';
      return `
        <label style="display: flex; align-items: center; gap: 8px; padding: 6px 8px; border: 1px solid ${checked ? '#93c5fd' : '#e2e8f0'}; background: ${checked ? '#eff6ff' : '#f8fafc'}; border-radius: 5px; font-size: 12px; cursor: pointer; margin: 0;">
          <input type="checkbox" class="ab-ext-checkbox" value="${escapeHtmlSafe(extStr)}" ${checked}>
          <div style="overflow: hidden; text-overflow: ellipsis; white-space: nowrap;">
            <strong style="color: #0f172a;">Ext ${escapeHtmlSafe(extStr)}</strong>
            <span class="muted" style="margin-left: 4px;">${escapeHtmlSafe(e.display_name || '')}</span>
          </div>
        </label>
      `;
    }).join('');

    container.querySelectorAll('.ab-ext-checkbox').forEach(cb => {
      cb.addEventListener('change', (ev) => {
        const val = ev.target.value;
        if (ev.target.checked) selectedModalExtensions.add(val);
        else selectedModalExtensions.delete(val);
        renderAddressBookExtensionsChecklist();
      });
    });
  }

  document.getElementById('abExtSearchInput')?.addEventListener('input', renderAddressBookExtensionsChecklist);

  document.getElementById('btnAbSelectAllExts')?.addEventListener('click', () => {
    const filter = (document.getElementById('abExtSearchInput')?.value || '').trim().toLowerCase();
    (cachedExtensions || []).forEach(e => {
      if (
        !filter ||
        String(e.extension || '').toLowerCase().includes(filter) ||
        String(e.display_name || '').toLowerCase().includes(filter) ||
        String(e.pbx_id || '').toLowerCase().includes(filter)
      ) {
        selectedModalExtensions.add(String(e.extension));
      }
    });
    renderAddressBookExtensionsChecklist();
  });

  document.getElementById('btnAbClearAllExts')?.addEventListener('click', () => {
    selectedModalExtensions.clear();
    renderAddressBookExtensionsChecklist();
  });

  window.openAddressBookModal = async (bookId) => {
    if (!cachedExtensions || !cachedExtensions.length) {
      const extData = await fetchJson('/api/admin/extensions');
      if (extData && Array.isArray(extData.extensions)) {
        cachedExtensions = extData.extensions;
      }
    }

    const form = document.getElementById('formAddressBook');
    form?.reset();
    document.getElementById('abExtSearchInput').value = '';
    selectedModalExtensions = new Set();

    if (bookId) {
      const book = cachedAddressBooks.find(b => b.id === bookId);
      if (book) {
        document.getElementById('modalAddressBookTitle').textContent = `Edit Shared Address Book: ${book.name}`;
        document.getElementById('abId').value = String(book.id);
        document.getElementById('abName').value = book.name || '';
        document.getElementById('abDescription').value = book.description || '';
        document.getElementById('abIncludeAssignedExts').checked = book.include_assigned_extensions === 1;
        (book.extensions || []).forEach(e => selectedModalExtensions.add(String(e)));
      }
    } else {
      document.getElementById('modalAddressBookTitle').textContent = '+ New Shared Address Book';
      document.getElementById('abId').value = '';
      document.getElementById('abIncludeAssignedExts').checked = true;
    }

    renderAddressBookExtensionsChecklist();
    openModal('modalAddressBook');
  };

  document.getElementById('btnOpenAddAddressBookModal')?.addEventListener('click', () => window.openAddressBookModal(null));

  document.getElementById('formAddressBook')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const id = document.getElementById('abId')?.value.trim();
    const name = document.getElementById('abName')?.value.trim();
    const description = document.getElementById('abDescription')?.value.trim();
    const includeAssigned = document.getElementById('abIncludeAssignedExts')?.checked ? 1 : 0;
    const extensions = Array.from(selectedModalExtensions);

    if (!name) {
      window.showToast('Please enter an Address Book Name.', 'warning');
      return;
    }

    const url = id ? `/api/admin/address-books/${encodeURIComponent(id)}` : '/api/admin/address-books';
    const method = id ? 'PUT' : 'POST';

    const res = await fetchJson(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({
        name,
        description,
        include_assigned_extensions: includeAssigned,
        extensions
      })
    });

    if (res && res.ok) {
      window.showToast(res.message || 'Shared Address Book saved.', 'success');
      closeModal('modalAddressBook');
      if (!id && res.id) {
        activeAddressBookId = res.id;
      }
      await loadAddressBooks();
    } else {
      window.showToast(res?.error || 'Failed to save address book.', 'error');
    }
  });

  window.deleteAddressBook = async (id) => {
    const book = cachedAddressBooks.find(b => b.id === id);
    const name = book ? book.name : `#${id}`;
    if (!confirm(`Are you sure you want to delete Shared Address Book "${name}" and all contacts inside it?`)) {
      return;
    }

    const res = await fetchJson(`/api/admin/address-books/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res && res.ok) {
      window.showToast(res.message || 'Address book deleted.', 'success');
      if (activeAddressBookId === id) {
        activeAddressBookId = null;
        activeAddressBookData = null;
        document.getElementById('addressBookDetailCard')?.classList.add('hidden');
      }
      await loadAddressBooks();
    } else {
      window.showToast(res?.error || 'Failed to delete address book.', 'error');
    }
  };

  // Add / Edit Single Contact in Active Address Book
  window.openAbContactModal = (contactId) => {
    if (!activeAddressBookId || !activeAddressBookData) {
      window.showToast('Please select an address book first.', 'warning');
      return;
    }
    const form = document.getElementById('formAddressBookContact');
    form?.reset();

    if (contactId) {
      const c = (activeAddressBookData.contacts || []).find(item => item.id === contactId);
      if (c) {
        document.getElementById('modalAbContactTitle').textContent = `Edit Contact: ${c.name}`;
        document.getElementById('abContactId').value = String(c.id);
        document.getElementById('abContactName').value = c.name || '';
        document.getElementById('abContactNumber').value = c.number || '';
        document.getElementById('abContactExt').value = c.extension || '';
        document.getElementById('abContactMobile').value = c.mobile || '';
        document.getElementById('abContactEmail').value = c.email || '';
        document.getElementById('abContactCompany').value = c.company || '';
        document.getElementById('abContactDept').value = c.department || '';
        document.getElementById('abContactNotes').value = c.notes || '';
      }
    } else {
      document.getElementById('modalAbContactTitle').textContent = `+ Add Contact to ${activeAddressBookData.name}`;
      document.getElementById('abContactId').value = '';
      document.getElementById('abContactCompany').value = activeAddressBookData.name || '';
    }

    openModal('modalAddressBookContact');
  };

  document.getElementById('btnOpenAddAbContactModal')?.addEventListener('click', () => window.openAbContactModal(null));

  document.getElementById('formAddressBookContact')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!activeAddressBookId) return;

    const contactId = document.getElementById('abContactId')?.value.trim();
    const payload = {
      name: document.getElementById('abContactName')?.value.trim(),
      number: document.getElementById('abContactNumber')?.value.trim(),
      extension: document.getElementById('abContactExt')?.value.trim(),
      mobile: document.getElementById('abContactMobile')?.value.trim(),
      email: document.getElementById('abContactEmail')?.value.trim(),
      company: document.getElementById('abContactCompany')?.value.trim(),
      department: document.getElementById('abContactDept')?.value.trim(),
      notes: document.getElementById('abContactNotes')?.value.trim()
    };

    const url = contactId
      ? `/api/admin/address-books/${encodeURIComponent(activeAddressBookId)}/contacts/${encodeURIComponent(contactId)}`
      : `/api/admin/address-books/${encodeURIComponent(activeAddressBookId)}/contacts`;
    const method = contactId ? 'PUT' : 'POST';

    const res = await fetchJson(url, {
      method,
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });

    if (res && res.ok) {
      window.showToast(res.message || 'Contact saved.', 'success');
      closeModal('modalAddressBookContact');
      await loadAddressBooks();
    } else {
      window.showToast(res?.error || 'Failed to save contact.', 'error');
    }
  });

  window.deleteAbContact = async (contactId) => {
    if (!activeAddressBookId) return;
    if (!confirm('Remove this contact from the shared address book?')) return;

    const res = await fetchJson(`/api/admin/address-books/${encodeURIComponent(activeAddressBookId)}/contacts/${encodeURIComponent(contactId)}`, {
      method: 'DELETE'
    });
    if (res && res.ok) {
      window.showToast('Contact removed.', 'success');
      await loadAddressBooks();
    } else {
      window.showToast(res?.error || 'Failed to remove contact.', 'error');
    }
  };

  // CSV Upload / Import Modal & Sample CSV Generator
  function downloadSampleAddressBookCsv() {
    const sample = [
      'Name,Number,Extension,Mobile,Email,Company,Department,Notes',
      '"Smith, John",02036567447,501,07700900111,john.smith@example.co.uk,Company 1 Ltd,Sales,Account Director',
      '"Reception Desk",500,500,,reception@example.co.uk,Company 1 Ltd,Front Desk,Main Switchboard',
      '"Sarah Taylor",07700900222,,07700900222,sarah@supplier.co.uk,External Supplier,Support,24/7 Escalation'
    ].join('\r\n');

    const blob = new Blob([sample], { type: 'text/csv;charset=utf-8;' });
    const url = URL.createObjectURL(blob);
    const a = document.createElement('a');
    a.href = url;
    a.download = 'sample_shared_address_book.csv';
    document.body.appendChild(a);
    a.click();
    a.remove();
    URL.revokeObjectURL(url);
  }

  document.getElementById('btnDownloadSampleAbCsv')?.addEventListener('click', downloadSampleAddressBookCsv);
  document.getElementById('linkModalDownloadSampleCsv')?.addEventListener('click', (e) => {
    e.preventDefault();
    downloadSampleAddressBookCsv();
  });

  document.getElementById('btnOpenImportAbCsvModal')?.addEventListener('click', () => {
    if (!activeAddressBookId || !activeAddressBookData) {
      window.showToast('Please select an address book first.', 'warning');
      return;
    }
    document.getElementById('formImportAddressBookCsv')?.reset();
    document.getElementById('modalImportAbCsvTitle').textContent = `Upload / Import CSV — ${activeAddressBookData.name}`;
    openModal('modalImportAddressBookCsv');
  });

  document.getElementById('abCsvFileInput')?.addEventListener('change', (e) => {
    const file = e.target.files && e.target.files[0];
    if (!file) return;
    const reader = new FileReader();
    reader.onload = () => {
      const txtEl = document.getElementById('abCsvTextInput');
      if (txtEl && typeof reader.result === 'string') {
        txtEl.value = reader.result;
      }
    };
    reader.readAsText(file);
  });

  document.getElementById('formImportAddressBookCsv')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    if (!activeAddressBookId) return;

    const csvText = document.getElementById('abCsvTextInput')?.value || '';
    const mode = document.getElementById('abCsvImportMode')?.value || 'append';
    if (!csvText.trim()) {
      window.showToast('Please select a CSV file or paste CSV rows first.', 'warning');
      return;
    }

    const btn = document.getElementById('btnSubmitAbCsvImport');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Importing...';
    }

    try {
      const res = await fetchJson(`/api/admin/address-books/${encodeURIComponent(activeAddressBookId)}/import-csv`, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ csvText, mode })
      });

      if (res && res.ok) {
        window.showToast(res.message || `Imported ${res.importedCount} contacts!`, 'success');
        closeModal('modalImportAddressBookCsv');
        await loadAddressBooks();
      } else {
        window.showToast(res?.error || 'CSV import failed.', 'error');
      }
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = 'Import Contacts';
      }
    }
  });

  document.getElementById('btnExportAbCsv')?.addEventListener('click', async () => {
    if (!activeAddressBookId) return;
    try {
      const token = getAuthToken();
      const resp = await fetch(`/api/admin/address-books/${encodeURIComponent(activeAddressBookId)}/export-csv`, {
        headers: token ? { Authorization: `Bearer ${token}` } : {}
      });
      if (!resp.ok) {
        window.showToast('Failed to export address book CSV.', 'error');
        return;
      }
      const blob = await resp.blob();
      const dlUrl = URL.createObjectURL(blob);
      const a = document.createElement('a');
      a.href = dlUrl;
      a.download = `address-book-${activeAddressBookId}.csv`;
      document.body.appendChild(a);
      a.click();
      a.remove();
      URL.revokeObjectURL(dlUrl);
    } catch {
      window.showToast('Failed to export address book CSV.', 'error');
    }
  });

  // Danger Zone: System Configuration Purge Engine
  window.purgeSystemConfig = async () => {
    const confirmation = await window.openPromptModal({
      title: 'Confirm System Purge',
      label: "Type 'PURGE' in all capitals to confirm",
      placeholder: 'PURGE',
      hint: 'DANGER: This purges ALL extensions, PBX trunks, handsets, routers, address books, and provisioning PINs from the operational database.',
      confirmText: 'Purge System'
    });
    if (confirmation !== 'PURGE') {
      window.showToast('System purge cancelled. No changes were made.', 'info');
      return;
    }

    const btn = document.getElementById('btnPurgeSystemConfig');
    if (btn) {
      btn.disabled = true;
      btn.textContent = 'Purging system...';
    }

    try {
      const res = await fetchJson('/api/admin/system/purge', {
        method: 'POST',
        headers: { 'Content-Type': 'application/json' },
        body: JSON.stringify({ confirmation: 'PURGE' })
      });

      if (res && res.ok) {
        window.showToast(res.message || 'System configurations purged successfully.', 'success');
        setTimeout(() => window.location.reload(), 1200);
      } else {
        window.showToast(res?.error || 'Purge failed.', 'error');
      }
    } finally {
      if (btn) {
        btn.disabled = false;
        btn.textContent = '⚠️ Purge All System Configurations';
      }
    }
  };

  document.getElementById('btnPurgeSystemConfig')?.addEventListener('click', window.purgeSystemConfig);

  // Reusable Styled Prompt Modal (replaces native browser prompt())
  window.openPromptModal = ({ title = 'Enter Value', label = 'Value', value = '', placeholder = '', type = 'text', hint = '', confirmText = 'Save' } = {}) => {
    return new Promise((resolve) => {
      const modal = document.getElementById('modalPromptInput');
      const titleEl = document.getElementById('modalPromptTitle');
      const labelEl = document.getElementById('modalPromptLabel');
      const fieldEl = document.getElementById('modalPromptField');
      const hintEl = document.getElementById('modalPromptHint');
      const submitBtn = document.getElementById('btnSubmitPromptModal');
      const formEl = document.getElementById('formPromptInput');
      const cancelBtn = document.getElementById('btnCancelPromptModal');
      const closeBtn = document.getElementById('btnClosePromptModal');

      if (!modal || !fieldEl || !formEl) {
        resolve(null);
        return;
      }

      if (titleEl) titleEl.textContent = title;
      if (labelEl) labelEl.textContent = label;
      fieldEl.type = type;
      fieldEl.value = value;
      fieldEl.placeholder = placeholder;
      if (hintEl) {
        hintEl.textContent = hint;
        hintEl.style.display = hint ? 'block' : 'none';
      }
      if (submitBtn) submitBtn.textContent = confirmText;

      let settled = false;
      const cleanup = (result) => {
        if (settled) return;
        settled = true;
        formEl.removeEventListener('submit', onSubmit);
        cancelBtn?.removeEventListener('click', onCancel);
        closeBtn?.removeEventListener('click', onCancel);
        modal.removeEventListener('click', onBackdrop);
        closeModal('modalPromptInput');
        resolve(result);
      };

      const onSubmit = (e) => {
        e.preventDefault();
        cleanup(fieldEl.value);
      };
      const onCancel = () => cleanup(null);
      const onBackdrop = (e) => {
        if (e.target === modal) cleanup(null);
      };

      formEl.addEventListener('submit', onSubmit);
      cancelBtn?.addEventListener('click', onCancel);
      closeBtn?.addEventListener('click', onCancel);
      modal.addEventListener('click', onBackdrop);

      openModal('modalPromptInput');
      setTimeout(() => {
        fieldEl.focus();
        fieldEl.select();
      }, 20);
    });
  };

  // ============================================================================
  // v2.3.0: Master API Key Mask Toggle + Scoped API Keys + Signed Webhooks UI
  // ============================================================================
  document.getElementById('btnToggleApiKey')?.addEventListener('click', () => {
    const input = document.getElementById('cfgApiKey');
    const btn = document.getElementById('btnToggleApiKey');
    if (!input || !btn) return;
    const showing = input.type === 'text';
    input.type = showing ? 'password' : 'text';
    btn.textContent = showing ? 'Show' : 'Hide';
  });

  async function loadScopedApiKeys() {
    const tbody = document.getElementById('scopedApiKeysTableBody');
    if (!tbody) return;
    const data = await fetchJson('/api/admin/api-keys');
    if (!data || !data.ok) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center muted">Unable to load scoped API keys.</td></tr>';
      return;
    }
    const keys = data.keys || [];
    if (!keys.length) {
      tbody.innerHTML = '<tr><td colspan="6" class="text-center muted">No scoped API keys issued yet. Create one above to connect external tools or internal services.</td></tr>';
      return;
    }
    tbody.innerHTML = keys.map(k => {
      const scopes = Array.isArray(k.scopes) ? k.scopes : [];
      const scopeHtml = scopes.map(s => `<span class="tag" style="margin: 2px 3px 2px 0;">${escapeHtml(s)}</span>`).join('');
      const lastUsed = k.last_used_at ? new Date(k.last_used_at).toLocaleString() : '<span class="muted">Never</span>';
      return `
        <tr>
          <td style="font-weight: 500;">${escapeHtml(k.name)}</td>
          <td><code>${escapeHtml(k.key_prefix)}...</code></td>
          <td style="max-width: 320px;">${scopeHtml}</td>
          <td style="white-space: nowrap;">${escapeHtml(k.rate_limit_rpm || 120)} req/min</td>
          <td style="white-space: nowrap;">${lastUsed}</td>
          <td style="text-align: right; white-space: nowrap;">
            <button type="button" class="btn btn-xs btn-ghost-danger" onclick="window.revokeScopedApiKey('${jsAttr(k.id)}', '${jsAttr(k.name)}')">Revoke</button>
          </td>
        </tr>
      `;
    }).join('');
  }

  window.revokeScopedApiKey = async (id, name) => {
    if (!confirm(`Revoke scoped API key "${name}"? Any integration using it will immediately lose access.`)) return;
    const res = await fetchJson(`/api/admin/api-keys/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res && res.ok) {
      window.showToast(`Revoked API key "${name}".`, 'success');
      loadScopedApiKeys();
    } else {
      window.showToast(res?.error || 'Failed to revoke API key.', 'error');
    }
  };

  document.getElementById('formCreateScopedApiKey')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('newApiKeyName')?.value.trim();
    const rateLimitRpm = parseInt(document.getElementById('newApiKeyRateLimit')?.value || '120', 10) || 120;
    const scopes = Array.from(document.querySelectorAll('#apiKeyScopesGrid input[type="checkbox"]:checked')).map(cb => cb.value);
    if (!name || !scopes.length) {
      window.showToast('Provide a key label and select at least one scope.', 'warning');
      return;
    }
    const res = await fetchJson('/api/admin/api-keys', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, scopes, rateLimitRpm })
    });
    if (res && res.ok && res.apiKey) {
      const reveal = document.getElementById('newApiKeyReveal');
      const valEl = document.getElementById('newApiKeySecretValue');
      if (valEl) valEl.textContent = res.apiKey;
      if (reveal) reveal.classList.remove('hidden');
      document.getElementById('newApiKeyName').value = '';
      window.showToast(`Issued scoped API key "${name}".`, 'success');
      loadScopedApiKeys();
    } else {
      window.showToast(res?.error || 'Failed to issue scoped API key.', 'error');
    }
  });

  document.getElementById('btnCopyNewScopedKey')?.addEventListener('click', () => {
    const k = document.getElementById('newApiKeySecretValue')?.textContent;
    if (k) window.copyToClipboard(k, 'Scoped API key copied!');
  });

  async function loadWebhooksList() {
    const tbody = document.getElementById('webhooksTableBody');
    if (!tbody) return;
    const data = await fetchJson('/api/admin/webhooks');
    if (!data || !data.ok) {
      tbody.innerHTML = '<tr><td colspan="5" class="text-center muted">Unable to load webhook subscriptions.</td></tr>';
      return;
    }
    const hooks = data.webhooks || [];
    if (!hooks.length) {
      tbody.innerHTML = '<tr><td colspan="5" class="text-center muted">No outbound webhooks registered yet.</td></tr>';
      return;
    }
    tbody.innerHTML = hooks.map(w => {
      const events = Array.isArray(w.events) ? w.events : ['*'];
      const eventsHtml = events.map(ev => `<span class="tag" style="margin: 2px 3px 2px 0;">${escapeHtml(ev)}</span>`).join('');
      return `
        <tr>
          <td style="font-weight: 500;">${escapeHtml(w.name)}</td>
          <td><code class="text-xs">${escapeHtml(w.url)}</code></td>
          <td>${eventsHtml}</td>
          <td><span class="badge ${w.enabled ? 'badge-success' : 'badge-secondary'}">${w.enabled ? 'Active' : 'Disabled'}</span></td>
          <td style="text-align: right; white-space: nowrap;">
            <div class="table-actions-group" style="justify-content: flex-end;">
              <button type="button" class="btn btn-xs btn-secondary" onclick="window.testWebhookSubscription('${jsAttr(w.id)}', '${jsAttr(w.name)}')">Test Ping</button>
              <button type="button" class="btn btn-xs btn-ghost-danger" onclick="window.deleteWebhookSubscription('${jsAttr(w.id)}', '${jsAttr(w.name)}')">Delete</button>
            </div>
          </td>
        </tr>
      `;
    }).join('');
  }

  window.testWebhookSubscription = async (id, name) => {
    const res = await fetchJson(`/api/admin/webhooks/${encodeURIComponent(id)}/test`, { method: 'POST' });
    if (res && res.ok) {
      window.showToast(`Test event dispatched to "${name}".`, 'success');
    } else {
      window.showToast(res?.error || `Test delivery failed for "${name}".`, 'error');
    }
  };

  window.deleteWebhookSubscription = async (id, name) => {
    if (!confirm(`Delete webhook subscription "${name}"?`)) return;
    const res = await fetchJson(`/api/admin/webhooks/${encodeURIComponent(id)}`, { method: 'DELETE' });
    if (res && res.ok) {
      window.showToast(`Deleted webhook "${name}".`, 'success');
      loadWebhooksList();
    } else {
      window.showToast(res?.error || 'Failed to delete webhook.', 'error');
    }
  };

  document.getElementById('formCreateWebhook')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    const name = document.getElementById('newWebhookName')?.value.trim();
    const url = document.getElementById('newWebhookUrl')?.value.trim();
    const rawEvents = document.getElementById('newWebhookEvents')?.value || '*';
    const events = rawEvents.split(',').map(s => s.trim()).filter(Boolean);
    if (!name || !url) return;
    const res = await fetchJson('/api/admin/webhooks', {
      method: 'POST',
      headers: { 'Content-Type': 'application/json' },
      body: JSON.stringify({ name, url, events: events.length ? events : ['*'] })
    });
    if (res && res.ok) {
      document.getElementById('newWebhookName').value = '';
      document.getElementById('newWebhookUrl').value = '';
      window.showToast(`Registered webhook "${name}". Signing secret: ${res.webhook?.secret || 'generated'}`, 'success');
      loadWebhooksList();
    } else {
      window.showToast(res?.error || 'Failed to register webhook.', 'error');
    }
  });

  // Auto-load API v2 keys & webhooks when opening Access Control & Webhooks subtab
  document.querySelector('[data-subtab="settings-security"]')?.addEventListener('click', () => {
    loadScopedApiKeys();
    loadWebhooksList();
  });

  // ============================================================================
  // v2.4.0: Midnight NOC Theme Toggle + Live Fleet Analytics & RTT Sparkline
  // ============================================================================
  function syncThemeToggleIcon() {
    const iconWrap = document.getElementById('themeToggleIcon');
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    if (!iconWrap) return;
    iconWrap.innerHTML = isDark
      ? '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><circle cx="12" cy="12" r="5"></circle><line x1="12" y1="1" x2="12" y2="3"></line><line x1="12" y1="21" x2="12" y2="23"></line><line x1="4.22" y1="4.22" x2="5.64" y2="5.64"></line><line x1="18.36" y1="18.36" x2="19.78" y2="19.78"></line><line x1="1" y1="12" x2="3" y2="12"></line><line x1="21" y1="12" x2="23" y2="12"></line><line x1="4.22" y1="19.78" x2="5.64" y2="18.36"></line><line x1="18.36" y1="5.64" x2="19.78" y2="4.22"></line></svg>'
      : '<svg width="13" height="13" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round"><path d="M21 12.79A9 9 0 1 1 11.21 3 7 7 0 0 0 21 12.79z"></path></svg>';
  }
  syncThemeToggleIcon();

  document.getElementById('btnThemeToggle')?.addEventListener('click', () => {
    const isDark = document.documentElement.getAttribute('data-theme') === 'dark';
    if (isDark) {
      document.documentElement.removeAttribute('data-theme');
      try { localStorage.setItem('msuite_theme', 'light'); } catch (_) {}
    } else {
      document.documentElement.setAttribute('data-theme', 'dark');
      try { localStorage.setItem('msuite_theme', 'dark'); } catch (_) {}
    }
    syncThemeToggleIcon();
  });

  // Real-time PBX RTT Sparkline
  const pbxLatencyHistory = [];
  window.recordPbxLatencySample = function(msVal) {
    const v = Number(msVal);
    if (!Number.isFinite(v) || v < 0) return;
    pbxLatencyHistory.push(v);
    if (pbxLatencyHistory.length > 20) pbxLatencyHistory.shift();
    renderPbxLatencySparkline();
  };

  function renderPbxLatencySparkline() {
    const svg = document.getElementById('pbxLatencySparkline');
    const meta = document.getElementById('pbxSparklineMeta');
    if (!svg) return;
    const samples = pbxLatencyHistory.length >= 2
      ? pbxLatencyHistory
      : (pbxLatencyHistory.length === 1 ? [pbxLatencyHistory[0], pbxLatencyHistory[0]] : []);
    if (!samples.length) return;

    const min = Math.min(...samples);
    const max = Math.max(...samples);
    const avg = samples.reduce((a, b) => a + b, 0) / samples.length;
    const latest = samples[samples.length - 1];
    if (meta) {
      meta.textContent = `Latest: ${latest.toFixed(1)} ms · Avg: ${avg.toFixed(1)} ms · Peak: ${max.toFixed(1)} ms`;
    }

    const W = 360, H = 54, padY = 8;
    const range = Math.max(max - min, 1);
    const pts = samples.map((val, idx) => {
      const x = (idx / Math.max(samples.length - 1, 1)) * (W - 8) + 4;
      const norm = (val - min) / range;
      const y = H - padY - norm * (H - padY * 2);
      return [x, y];
    });
    const linePath = pts.map((p, i) => `${i === 0 ? 'M' : 'L'}${p[0].toFixed(1)},${p[1].toFixed(1)}`).join(' ');
    const areaPath = `${linePath} L${pts[pts.length - 1][0].toFixed(1)},${H} L${pts[0][0].toFixed(1)},${H} Z`;
    const lastPt = pts[pts.length - 1];

    svg.innerHTML = `
      <defs>
        <linearGradient id="sparkGrad" x1="0" y1="0" x2="0" y2="1">
          <stop offset="0%" stop-color="#3b82f6" stop-opacity="0.32"></stop>
          <stop offset="100%" stop-color="#3b82f6" stop-opacity="0.0"></stop>
        </linearGradient>
      </defs>
      <path d="${areaPath}" fill="url(#sparkGrad)"></path>
      <path d="${linePath}" fill="none" stroke="#3b82f6" stroke-width="2.2" stroke-linecap="round" stroke-linejoin="round"></path>
      <circle cx="${lastPt[0].toFixed(1)}" cy="${lastPt[1].toFixed(1)}" r="3.6" fill="#2563eb" stroke="#ffffff" stroke-width="1.5"></circle>
    `;
  }

  // Real-time Fleet Health & API v2 Intelligence Widget
  window.refreshOverviewIntelligence = async function() {
    try {
      const [extRes, keysRes, hooksRes] = await Promise.all([
        fetchJson('/api/admin/extensions'),
        fetchJson('/api/admin/api-keys'),
        fetchJson('/api/admin/webhooks')
      ]);

      const exts = (extRes && extRes.ok && Array.isArray(extRes.extensions)) ? extRes.extensions : [];
      const total = exts.length;
      const online = exts.filter(e => {
        const s = String(e.pbx_status || '').trim().toLowerCase();
        return s === 'registered' || s === 'idle';
      }).length;
      const offline = Math.max(total - online, 0);
      const licensed = exts.filter(e => e.license_key && e.license_status === 'active').length;
      const secretsReady = exts.filter(e => e.sip_password && !e.has_web_hash && !e.password_missing).length;

      const pctOnline = total > 0 ? Math.round((online / total) * 100) : 0;
      const pctLicensed = total > 0 ? Math.round((licensed / total) * 100) : 0;
      const pctSecrets = total > 0 ? Math.round((secretsReady / total) * 100) : 0;

      const C = 289.03; // 2 * pi * 46
      const arcOnline = document.getElementById('fleetDonutOnline');
      const arcLicensed = document.getElementById('fleetDonutLicensed');
      if (arcOnline) arcOnline.setAttribute('stroke-dasharray', `${((pctOnline / 100) * C).toFixed(1)} ${C}`);
      if (arcLicensed) arcLicensed.setAttribute('stroke-dasharray', `${((pctLicensed / 100) * C).toFixed(1)} ${C}`);

      const elPct = document.getElementById('fleetOnlinePct');
      if (elPct) elPct.textContent = `${pctOnline}%`;

      const setBar = (textId, fillId, num, pct) => {
        const t = document.getElementById(textId);
        const f = document.getElementById(fillId);
        if (t) t.textContent = `${num} / ${total}`;
        if (f) f.style.width = `${pct}%`;
      };
      setBar('fleetBarOnlineText', 'fleetBarOnlineFill', online, pctOnline);
      setBar('fleetBarLicensedText', 'fleetBarLicensedFill', licensed, pctLicensed);
      setBar('fleetBarSecretsText', 'fleetBarSecretsFill', secretsReady, pctSecrets);

      const extSub = document.getElementById('statExtSub');
      if (extSub && total > 0) extSub.textContent = `${online} Registered · ${licensed} Licensed`;

      const miniOnline = document.getElementById('miniStatOnline');
      const miniOffline = document.getElementById('miniStatOffline');
      if (miniOnline) miniOnline.textContent = String(online);
      if (miniOffline) miniOffline.textContent = String(offline);

      const keyCount = (keysRes && keysRes.ok && Array.isArray(keysRes.keys)) ? keysRes.keys.length : 0;
      const hookCount = (hooksRes && hooksRes.ok && Array.isArray(hooksRes.webhooks)) ? hooksRes.webhooks.length : 0;
      const miniKeys = document.getElementById('miniStatApiKeys');
      const miniHooks = document.getElementById('miniStatWebhooks');
      const apiChip = document.getElementById('chipApiV2Summary');
      if (miniKeys) miniKeys.textContent = String(keyCount);
      if (miniHooks) miniHooks.textContent = String(hookCount);
      if (apiChip) apiChip.textContent = `API v2: ${keyCount} Key${keyCount === 1 ? '' : 's'} · ${hookCount} Webhook${hookCount === 1 ? '' : 's'}`;
    } catch (_) {
      // Non-fatal overview enrichment
    }
  };

  // Footer version: always the running server's version, never a static value.
  (async () => {
    try {
      const health = await (await fetch('/api/health')).json();
      const label = document.getElementById('appVersionLabel');
      if (label && health && health.version) label.textContent = `v${health.version}`;
    } catch {}
  })();

  // Close topmost open modal on Escape key
  document.addEventListener('keydown', (e) => {
    if (e.key !== 'Escape') return;
    const openModals = Array.from(document.querySelectorAll('.modal-backdrop:not(.hidden)'));
    const top = openModals[openModals.length - 1];
    if (top && top.id) {
      if (top.id === 'modalPromptInput') {
        document.getElementById('btnCancelPromptModal')?.click();
      } else {
        closeModal(top.id);
      }
    }
  });

}

if (document.readyState === 'loading') {
  document.addEventListener('DOMContentLoaded', initApp);
} else {
  initApp();
}
