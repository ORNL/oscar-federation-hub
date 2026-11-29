'use strict';

/* ============================================================================
 * OSCAR Federation Hub Control Center — Client Application
 * Strict CSP & Trusted Types compliant: zero innerHTML / outerHTML / eval.
 * All dynamic UI nodes are constructed strictly with createElement/textContent.
 * ============================================================================ */

const state = {
  overview: null,
  adminStatus: null,
  users: [],
  updates: null,
  activeTab: 'sites',
  usersLoaded: false,
  updatesLoaded: false,
  activeJobId: null,
  activeJobTimer: null,
  activeJobHasSecret: false,
  pendingConfirm: null,
  editingRoleUser: null,
};

const el = (id) => document.getElementById(id);

function node(tag, opts = {}, children = []) {
  const element = document.createElement(tag);
  if (opts.className) element.className = opts.className;
  if (opts.text !== undefined) element.textContent = String(opts.text);
  if (opts.attrs) {
    for (const [k, v] of Object.entries(opts.attrs)) {
      if (v !== undefined && v !== null) element.setAttribute(k, String(v));
    }
  }
  if (opts.dataset) {
    for (const [k, v] of Object.entries(opts.dataset)) {
      element.dataset[k] = String(v);
    }
  }
  for (const child of children) {
    if (typeof child === 'string') {
      element.appendChild(document.createTextNode(child));
    } else if (child) {
      element.appendChild(child);
    }
  }
  return element;
}

function clear(container) {
  while (container.firstChild) {
    container.removeChild(container.firstChild);
  }
}

function announce(message) {
  if (typeof document.ariaNotify === 'function') {
    try {
      document.ariaNotify(message);
      return;
    } catch {
      // Fall back to ARIA live region
    }
  }
  const live = el('sr-live-region');
  if (live) {
    live.textContent = '';
    window.setTimeout(() => {
      live.textContent = message;
    }, 30);
  }
}

function showBanner(message, tone = 'info') {
  const bar = el('status-banner-region');
  const txt = el('status-banner-text');
  bar.className = `status-banner tone-${tone}`;
  txt.textContent = message;
  bar.hidden = false;
  announce(message);
}

function hideBanner() {
  el('status-banner-region').hidden = true;
}

async function copyText(text, label) {
  try {
    await navigator.clipboard.writeText(text);
    showBanner(`Copied ${label} to clipboard.`, 'ok');
  } catch {
    showBanner(`Unable to access clipboard automatically. Copy ${label} manually.`, 'warn');
  }
}

function formatBytes(bytes) {
  if (!Number.isFinite(bytes) || bytes < 0) return '—';
  if (bytes < 1024) return `${bytes} B`;
  if (bytes < 1024 * 1024) return `${(bytes / 1024).toFixed(1)} KiB`;
  if (bytes < 1024 * 1024 * 1024) return `${(bytes / (1024 * 1024)).toFixed(1)} MiB`;
  return `${(bytes / (1024 * 1024 * 1024)).toFixed(2)} GiB`;
}

async function api(method, path, payload) {
  const headers = {
    Accept: 'application/json',
    'X-Requested-With': 'oscar-hub-ui',
  };
  const init = {
    method,
    credentials: 'same-origin',
    headers,
  };
  if (payload !== undefined) {
    headers['Content-Type'] = 'application/json';
    init.body = JSON.stringify(payload);
  }
  const resp = await fetch(path, init);
  const ctype = resp.headers.get('Content-Type') || '';
  const data = ctype.includes('application/json') ? await resp.json() : {};
  if (!resp.ok) {
    throw new Error(data.error || `Request failed (HTTP ${resp.status})`);
  }
  return data;
}

/* ============================================================================
 * Dialog helpers & Safari/older browser light-dismiss fallback for closedby="any"
 * ============================================================================ */
function initDialogFallbacks() {
  for (const closeBtn of document.querySelectorAll('[data-close-dialog]')) {
    closeBtn.addEventListener('click', () => {
      const target = el(closeBtn.dataset.closeDialog);
      if (target && target.open) target.close('cancel');
    });
  }

  for (const dialog of document.querySelectorAll('dialog')) {
    dialog.addEventListener('close', () => {
      dialog.returnValue = '';
    });
  }

  if (!('closedBy' in HTMLDialogElement.prototype)) {
    const isOutside = (ev, dlg) => {
      const r = dlg.getBoundingClientRect();
      return ev.clientX < r.left || ev.clientX > r.right || ev.clientY < r.top || ev.clientY > r.bottom;
    };
    for (const dlg of document.querySelectorAll('dialog[closedby="any"]')) {
      let pressedOutside = false;
      dlg.addEventListener('pointerdown', (ev) => {
        pressedOutside = isOutside(ev, dlg);
      });
      dlg.addEventListener('pointerup', (ev) => {
        if (pressedOutside && isOutside(ev, dlg)) dlg.close('backdrop');
      });
    }
  }
}

/* ============================================================================
 * Accessible Tabs (roving tabindex + arrow keys + hash deep-linking)
 * ============================================================================ */
const TAB_MAP = {
  sites: { tab: 'tab-sites', panel: 'panel-sites' },
  users: { tab: 'tab-users', panel: 'panel-users' },
  updates: { tab: 'tab-updates', panel: 'panel-updates' },
};

function selectTab(key, { updateHash = true, focusTab = false } = {}) {
  const isAdmin = Boolean(state.overview?.me?.isAdmin);
  const resolved = isAdmin && TAB_MAP[key] ? key : 'sites';
  state.activeTab = resolved;

  for (const [k, ids] of Object.entries(TAB_MAP)) {
    const tabBtn = el(ids.tab);
    const panel = el(ids.panel);
    const active = k === resolved;
    tabBtn.setAttribute('aria-selected', active ? 'true' : 'false');
    tabBtn.tabIndex = active ? 0 : -1;
    panel.hidden = !active;
    if (active && focusTab) tabBtn.focus();
  }

  if (updateHash && isAdmin) {
    const targetHash = `#${resolved}`;
    if (window.location.hash !== targetHash) {
      history.replaceState(null, '', targetHash);
    }
  }

  if (isAdmin && resolved === 'users' && !state.usersLoaded) {
    loadUsers();
  }
  if (isAdmin && resolved === 'updates') {
    loadAdminStatus();
    if (!state.updatesLoaded) {
      loadUpdates(false);
    }
  }
}

function initTabs() {
  const tablist = el('admin-tablist');
  const buttons = Array.from(tablist.querySelectorAll('[role="tab"]'));

  buttons.forEach((btn, idx) => {
    btn.addEventListener('click', () => {
      const key = btn.id.replace('tab-', '');
      selectTab(key);
    });
    btn.addEventListener('keydown', (ev) => {
      let nextIdx = null;
      if (ev.key === 'ArrowRight') nextIdx = (idx + 1) % buttons.length;
      else if (ev.key === 'ArrowLeft') nextIdx = (idx - 1 + buttons.length) % buttons.length;
      else if (ev.key === 'Home') nextIdx = 0;
      else if (ev.key === 'End') nextIdx = buttons.length - 1;
      if (nextIdx !== null) {
        ev.preventDefault();
        const key = buttons[nextIdx].id.replace('tab-', '');
        selectTab(key, { focusTab: true });
      }
    });
  });

  window.addEventListener('hashchange', () => {
    const hashKey = window.location.hash.replace(/^#/, '').toLowerCase();
    if (TAB_MAP[hashKey]) selectTab(hashKey, { updateHash: false });
  });
}

/* ============================================================================
 * Renderers — Sites & Overview
 * ============================================================================ */
function renderHeader() {
  const { me, hub } = state.overview;
  document.title = `OSCAR Federation Hub — ${hub.domain}`;
  el('hub-domain-label').textContent = hub.domain;
  el('user-display-name').textContent = me.name || me.username;

  const roleBadge = el('user-role-badge');
  const roleLabel =
    me.role === 'admin' ? 'Administrator' : me.role === 'operator' ? 'Operator' : 'Viewer';
  roleBadge.textContent = roleLabel;
  roleBadge.className = `badge ${
    me.role === 'admin' ? 'badge-info' : me.role === 'operator' ? 'badge-ok' : 'badge-neutral'
  }`;

  el('link-my-account').href = hub.authUrl;
  el('link-authentik-admin').href = hub.authentikAdminUrl;
  el('link-authentik-admin').hidden = !me.isAdmin;
  el('link-authentik-users').href = `${hub.authentikAdminUrl}#/identity/users`;

  el('admin-tablist').hidden = !me.isAdmin;
  el('sites-admin-actions').hidden = !me.isAdmin;
  el('sso-reference-details').hidden = !me.isAdmin;
  el('viewer-stack-summary').hidden = me.isAdmin;
}

function renderSites() {
  const grid = el('sites-grid');
  clear(grid);
  const sites = state.overview?.sites || [];
  const isAdmin = Boolean(state.overview?.me?.isAdmin);

  if (!sites.length) {
    grid.appendChild(
      node('div', {
        className: 'empty-card',
        text: isAdmin
          ? 'No OSCAR sites registered yet. Click “+ Add OSCAR Site” above to create a site route and single-use WireGuard setup key.'
          : 'No OSCAR sites are currently registered on this Federation Hub.',
      })
    );
    return;
  }

  for (const site of sites) {
    const statusBadge = node('span', {
      className: `badge ${site.online ? 'badge-ok' : 'badge-warn'}`,
      text: site.online
        ? `Online${site.wireguardIp ? ` · ${site.wireguardIp}` : ''}`
        : 'Tunnel Offline',
    });

    const actions = node('div', { className: 'site-actions' }, [
      node('a', {
        className: 'btn btn-primary btn-sm',
        text: 'Open Live Console',
        attrs: { href: site.consoleUrl },
      }),
      node('a', {
        className: 'btn btn-sandbox btn-sm',
        text: 'Practice Sandbox',
        attrs: { href: site.sandboxUrl },
      }),
      node('a', {
        className: 'btn btn-secondary btn-sm',
        text: 'Sandbox Video #34',
        attrs: { href: site.video34Url },
      }),
    ]);

    const cardChildren = [
      node('div', { className: 'site-card-top' }, [
        node('h3', { text: site.displayName }),
        statusBadge,
      ]),
      node('div', { className: 'site-meta-row' }, [
        node('div', { className: 'site-meta', text: site.hostname }),
        ...(site.withTrustedHeaders
          ? [node('span', { className: 'badge badge-info', text: 'Zero-Click SSO' })]
          : []),
      ]),
      actions,
    ];

    if (isAdmin) {
      const rotateBtn = node('button', {
        className: 'btn btn-secondary btn-xs',
        text: 'Rotate Setup Key',
        attrs: { type: 'button' },
      });
      rotateBtn.addEventListener('click', () => confirmRotateSiteKey(site));

      const removeBtn = node('button', {
        className: 'btn btn-danger-outline btn-xs',
        text: 'Remove Site',
        attrs: { type: 'button' },
      });
      removeBtn.addEventListener('click', () => confirmRemoveSite(site));

      cardChildren.push(node('div', { className: 'site-admin-row' }, [rotateBtn, removeBtn]));
    }

    grid.appendChild(node('article', { className: 'site-card' }, cardChildren));
  }

  // Keep Invite modal default site dropdown synchronized
  const siteSelect = el('invite-site');
  clear(siteSelect);
  for (const site of sites) {
    siteSelect.appendChild(
      node('option', {
        text: `${site.displayName} (${site.slug})`,
        attrs: { value: site.slug },
      })
    );
  }
  if (!sites.length) {
    siteSelect.appendChild(node('option', { text: 'Hub Portal (no site yet)', attrs: { value: '' } }));
  }
}

function renderViewerVersions() {
  const strip = el('viewer-versions-grid');
  clear(strip);
  const v = state.overview?.versions || {};
  const entries = [
    ['Headscale', v.HEADSCALE_VERSION],
    ['Tailscale', v.TAILSCALE_VERSION],
    ['Caddy', v.CADDY_VERSION],
    ['Authentik', v.AUTHENTIK_VERSION],
    ['PostgreSQL', v.POSTGRES_VERSION],
  ];
  for (const [label, val] of entries) {
    strip.appendChild(
      node('div', { className: 'metric-tile' }, [
        node('span', { className: 'metric-label', text: label }),
        node('span', { className: 'metric-value', text: val || '—' }),
      ])
    );
  }
}

function renderSsoReference() {
  const ref = state.adminStatus?.ssoReference;
  const list = el('sso-reference-list');
  if (!ref || !list) return;
  clear(list);
  const rows = [
    ['Verified User Header', ref.verifiedUserHeader],
    ['Verified Groups Header', ref.verifiedGroupsHeader],
    ['External SSO Console URL', ref.externalConsoleUrl],
    ['OIDC Issuer URL', ref.oidcIssuerUrl],
    ['OIDC Client ID', ref.oidcClientId],
    ['Authentik Admin Console', ref.authentikAdminUrl],
  ];
  for (const [k, v] of rows) {
    list.appendChild(
      node('div', { className: 'kv-item' }, [
        node('dt', { text: k }),
        node('dd', { text: v || '—' }),
      ])
    );
  }
}

/* ============================================================================
 * Renderers — Users & Invites
 * ============================================================================ */
function renderUsers() {
  const tbody = el('users-tbody');
  clear(tbody);
  const q = (el('user-search-input').value || '').trim().toLowerCase();
  const filtered = state.users.filter((u) => {
    if (!q) return true;
    return (
      u.username.toLowerCase().includes(q) ||
      u.name.toLowerCase().includes(q) ||
      u.email.toLowerCase().includes(q) ||
      u.role.toLowerCase().includes(q)
    );
  });

  if (!filtered.length) {
    tbody.appendChild(
      node('tr', {}, [
        node('td', {
          className: 'muted',
          text: state.users.length ? 'No users match your filter.' : 'No users found.',
          attrs: { colspan: '5' },
        }),
      ])
    );
    return;
  }

  for (const user of filtered) {
    const nameCell = node('th', { attrs: { scope: 'row' } }, [
      node('div', { className: 'cell-stack' }, [
        node('span', { text: user.name || user.username }),
        node('span', {
          className: 'muted small',
          text: `${user.username}${user.email ? ` · ${user.email}` : ''}`,
        }),
      ]),
    ]);

    const roleLabel =
      user.role === 'admin'
        ? 'Administrator'
        : user.role === 'operator'
          ? 'Operator'
          : user.role === 'viewer'
            ? 'Viewer'
            : 'No OSCAR Group';
    const roleTone =
      user.role === 'admin'
        ? 'badge-info'
        : user.role === 'operator'
          ? 'badge-ok'
          : user.role === 'viewer'
            ? 'badge-neutral'
            : 'badge-warn';

    const passkeyNames = Array.isArray(user.passkeyNames) ? user.passkeyNames.filter(Boolean) : [];
    const passkeyBadge = node('span', {
      className: `badge ${user.passkeyCount > 0 ? 'badge-ok' : 'badge-warn'}`,
      text: user.passkeyCount > 0 ? `Enrolled (${user.passkeyCount})` : 'Not set up yet',
      attrs: passkeyNames.length > 0 ? { title: passkeyNames.join(', ') } : {},
    });

    const activeBadge = node('span', {
      className: `badge ${user.isActive ? 'badge-ok' : 'badge-danger'}`,
      text: user.isActive ? 'Active' : 'Suspended',
    });

    const linkBtn = node('button', {
      className: 'btn btn-secondary btn-xs',
      text: 'Passkey Link',
      attrs: { type: 'button' },
    });
    linkBtn.addEventListener('click', () => mintRecoveryLinkForUser(user));

    const roleBtn = node('button', {
      className: 'btn btn-secondary btn-xs',
      text: 'Role',
      attrs: { type: 'button', ...(user.isProtected ? { disabled: '' } : {}) },
    });
    roleBtn.addEventListener('click', () => openChangeRoleDialog(user));

    const toggleBtn = node('button', {
      className: user.isActive ? 'btn btn-danger-outline btn-xs' : 'btn btn-primary btn-xs',
      text: user.isActive ? 'Suspend' : 'Restore',
      attrs: { type: 'button', ...(user.isProtected ? { disabled: '' } : {}) },
    });
    toggleBtn.addEventListener('click', () => confirmToggleUserStatus(user));

    const delBtn = node('button', {
      className: 'btn btn-danger-outline btn-xs',
      text: 'Delete',
      attrs: { type: 'button', ...(user.isProtected ? { disabled: '' } : {}) },
    });
    delBtn.addEventListener('click', () => confirmDeleteUser(user));

    tbody.appendChild(
      node('tr', {}, [
        nameCell,
        node('td', { attrs: { 'data-label': 'OSCAR Role' } }, [
          node('span', { className: `badge ${roleTone}`, text: roleLabel }),
        ]),
        node('td', { attrs: { 'data-label': 'Passkey' } }, [passkeyBadge]),
        node('td', { attrs: { 'data-label': 'Status' } }, [activeBadge]),
        node('td', { attrs: { 'data-label': 'Actions' } }, [
          node('div', { className: 'row-actions' }, [linkBtn, roleBtn, toggleBtn, delBtn]),
        ]),
      ])
    );
  }
}

/* ============================================================================
 * Renderers — Health, Updates & Backups
 * ============================================================================ */
function renderAdminStatus() {
  const st = state.adminStatus;
  if (!st) return;

  const badge = el('agent-status-badge');
  badge.className = `badge ${st.agentActive ? 'badge-ok' : 'badge-warn'}`;
  badge.textContent = st.agentActive
    ? `Host Agent Active${st.updatedAt ? ` · ${st.updatedAt.replace('T', ' ').replace('Z', ' UTC')}` : ''}`
    : 'Host Agent Offline';
  el('agent-offline-alert').hidden = Boolean(st.agentActive);

  // Resources strip
  const rstrip = el('resources-strip');
  clear(rstrip);
  const res = st.resources || {};
  const git = st.git || {};
  const tiles = [
    [
      'Memory Used',
      res.ramUsedMiB && res.ramTotalMiB ? `${res.ramUsedMiB} / ${res.ramTotalMiB} MiB` : '—',
    ],
    [
      'Disk Free',
      res.diskAvailGiB !== undefined ? `${res.diskAvailGiB} GiB (${res.diskUsedPct || 0}% used)` : '—',
    ],
    ['Installed Hub Commit', git.commit ? `${git.commit} (${git.branch || 'main'})` : '—'],
    ['PostgreSQL Major', st.livePostgresMajor ? `v${st.livePostgresMajor}` : '—'],
  ];
  for (const [k, v] of tiles) {
    rstrip.appendChild(
      node('div', { className: 'metric-tile' }, [
        node('span', { className: 'metric-label', text: k }),
        node('span', { className: 'metric-value', text: v }),
      ])
    );
  }

  // Containers grid
  const cgrid = el('containers-grid');
  clear(cgrid);
  const containers = st.containers || [];
  if (!containers.length) {
    cgrid.appendChild(node('div', { className: 'muted small', text: 'No container telemetry available yet.' }));
  } else {
    for (const c of containers) {
      const ok = c.health === 'healthy' || (c.state === 'running' && !c.health);
      cgrid.appendChild(
        node('div', { className: 'container-pill' }, [
          node('strong', { text: c.service || c.name }),
          node('span', {
            className: `badge ${ok ? 'badge-ok' : 'badge-warn'}`,
            text: c.health || c.state || 'unknown',
          }),
        ])
      );
    }
  }

  // Backups table
  const btbody = el('backups-tbody');
  clear(btbody);
  const backups = st.backups || [];
  if (!backups.length) {
    btbody.appendChild(
      node('tr', {}, [
        node('td', {
          className: 'muted',
          text: 'No Hub backups created yet. Click “Create Backup Now” to capture an atomic snapshot.',
          attrs: { colspan: '4' },
        }),
      ])
    );
  } else {
    for (const b of backups) {
      const dlLink = node('a', {
        className: 'btn btn-secondary btn-xs',
        text: 'Download',
        attrs: { href: `/api/hub/admin/backups/${encodeURIComponent(b.filename)}/download` },
      });
      const restoreBtn = node('button', {
        className: 'btn btn-danger-outline btn-xs',
        text: 'Restore',
        attrs: { type: 'button' },
      });
      restoreBtn.addEventListener('click', () => confirmRestoreBackup(b));

      btbody.appendChild(
        node('tr', {}, [
          node('th', { attrs: { scope: 'row' }, text: b.filename }),
          node('td', { attrs: { 'data-label': 'Created' }, text: b.createdAt }),
          node('td', { attrs: { 'data-label': 'Size' }, text: formatBytes(b.sizeBytes) }),
          node('td', { attrs: { 'data-label': 'Actions' } }, [
            node('div', { className: 'row-actions' }, [dlLink, restoreBtn]),
          ]),
        ])
      );
    }
  }

  // Recent jobs
  const jobs = st.recentJobs || [];
  el('recent-jobs-count').textContent = String(jobs.length);
  const jlist = el('recent-jobs-list');
  clear(jlist);
  if (!jobs.length) {
    jlist.appendChild(node('p', { className: 'muted small', text: 'No host operations recorded yet.' }));
  } else {
    for (const j of jobs) {
      const tone =
        j.state === 'completed'
          ? 'badge-ok'
          : j.state === 'failed' || j.state === 'rolled-back'
            ? 'badge-danger'
            : 'badge-info';
      const viewBtn = node('button', {
        className: 'btn btn-ghost btn-xs',
        text: 'Inspect',
        attrs: { type: 'button' },
      });
      viewBtn.addEventListener('click', () => openJobDialog(j.jobId, j.action));
      jlist.appendChild(
        node('div', { className: 'job-item' }, [
          node('div', {}, [
            node('strong', { text: j.action }),
            node('span', { className: 'muted small', text: ` · ${j.createdAt} · by ${j.requestedBy || 'admin'}` }),
          ]),
          node('div', { className: 'row-actions' }, [
            node('span', { className: `badge ${tone}`, text: j.state }),
            viewBtn,
          ]),
        ])
      );
    }
  }

  renderSsoReference();
}

function renderUpdates() {
  const upd = state.updates;
  if (!upd) return;

  const summary = el('update-commit-summary');
  if (upd.repoError) {
    summary.textContent = `${upd.repoError} (checked ${upd.checkedAt}). Installed Hub commit: ${upd.localCommit || 'unknown'}.`;
  } else if (upd.testedUpdateAvailable) {
    summary.textContent = `Tested ORNL Hub update available (${upd.localCommit || 'local'} -> ${upd.remoteCommit}: “${upd.remoteCommitMessage}”).`;
  } else {
    summary.textContent = `This Hub is running the latest tested ORNL release (${upd.localCommit || upd.remoteCommit || 'current'}, checked ${upd.checkedAt}).`;
  }

  const blockersBox = el('update-blockers-box');
  clear(blockersBox);
  if (upd.blockers?.length) {
    blockersBox.appendChild(node('strong', { text: 'Automatic upgrade blocked by Breaking-Change Safety Guard:' }));
    for (const b of upd.blockers) {
      blockersBox.appendChild(node('span', { text: `• ${b}` }));
    }
    blockersBox.hidden = false;
  } else {
    blockersBox.hidden = true;
  }

  const warnBox = el('update-warnings-box');
  clear(warnBox);
  if (upd.warnings?.length) {
    warnBox.appendChild(node('strong', { text: 'Migration Notes (automatic pre-upgrade backup & rollback enabled):' }));
    for (const w of upd.warnings) {
      warnBox.appendChild(node('span', { text: `• ${w}` }));
    }
    warnBox.hidden = false;
  } else {
    warnBox.hidden = true;
  }

  const applyBtn = el('btn-apply-upgrade');
  applyBtn.disabled = Boolean(upd.blocked);
  applyBtn.textContent = upd.testedUpdateAvailable
    ? 'Apply Tested Hub Update'
    : 'Re-Sync & Repair Stack';

  const tbody = el('updates-tbody');
  clear(tbody);
  for (const c of upd.components || []) {
    const upAdv = c.upstreamAdvisory || { level: 'unknown', label: '—' };
    const upTone =
      upAdv.level === 'up-to-date'
        ? 'badge-ok'
        : upAdv.level === 'patch'
          ? 'badge-info'
          : upAdv.level === 'minor'
            ? 'badge-warn'
            : upAdv.level === 'major'
              ? 'badge-danger'
              : 'badge-neutral';

    const safetyMap = {
      'up-to-date': ['badge-ok', 'Up to date'],
      'safe-patch': ['badge-ok', 'Safe patch'],
      'tested-minor': ['badge-info', 'Tested minor (backup protected)'],
      caution: ['badge-warn', 'Caution (backup protected)'],
      'breaking-blocked': ['badge-danger', 'Blocked — breaking change'],
    };
    const [safetyTone, safetyLabel] = safetyMap[c.status] || ['badge-neutral', c.status];

    tbody.appendChild(
      node('tr', {}, [
        node('th', { attrs: { scope: 'row' }, text: c.component }),
        node('td', { attrs: { 'data-label': 'Installed Pin' } }, [node('code', { text: c.current || '—' })]),
        node('td', { attrs: { 'data-label': 'Tested ORNL Pin' } }, [node('code', { text: c.target || '—' })]),
        node('td', { attrs: { 'data-label': 'Upstream Advisory' } }, [
          node('div', { className: 'cell-stack' }, [
            node('span', { text: c.upstreamLatest || '—' }),
            node('span', { className: `badge ${upTone}`, text: upAdv.label }),
          ]),
        ]),
        node('td', { attrs: { 'data-label': 'Upgrade Safety' } }, [
          node('div', { className: 'cell-stack' }, [
            node('span', { className: `badge ${safetyTone}`, text: safetyLabel }),
            node('span', { className: 'muted small', text: c.reason || '' }),
          ]),
        ]),
      ])
    );
  }
}

/* ============================================================================
 * Data Loaders
 * ============================================================================ */
async function loadOverview() {
  try {
    state.overview = await api('GET', '/api/hub/overview');
    renderHeader();
    renderSites();
    renderViewerVersions();
    const initialHash = window.location.hash.replace(/^#/, '').toLowerCase();
    selectTab(TAB_MAP[initialHash] ? initialHash : 'sites', { updateHash: false });
    if (state.overview.me.isAdmin) {
      loadAdminStatus();
    }
  } catch (err) {
    showBanner(`Failed to load Hub overview: ${err.message}`, 'danger');
  }
}

async function loadAdminStatus() {
  try {
    state.adminStatus = await api('GET', '/api/hub/admin/status');
    renderAdminStatus();
  } catch (err) {
    showBanner(`Failed to load Hub status: ${err.message}`, 'danger');
  }
}

async function loadUsers() {
  try {
    const data = await api('GET', '/api/hub/admin/users');
    state.users = data.users || [];
    state.usersLoaded = true;
    renderUsers();
  } catch (err) {
    showBanner(`Failed to load Authentik users: ${err.message}`, 'danger');
  }
}

async function loadUpdates(forceRefresh = false) {
  const btn = el('btn-check-updates');
  btn.disabled = true;
  btn.textContent = 'Checking…';
  try {
    const suffix = forceRefresh ? '?refresh=1' : '';
    state.updates = await api('GET', `/api/hub/admin/updates${suffix}`);
    state.updatesLoaded = true;
    renderUpdates();
    if (forceRefresh) {
      showBanner('Update check completed.', 'ok');
    }
  } catch (err) {
    showBanner(`Update check failed: ${err.message}`, 'danger');
  } finally {
    btn.disabled = false;
    btn.textContent = 'Check for Updates';
  }
}

/* ============================================================================
 * User Actions — Invite, Passkey Link, Role, Suspend/Restore, Delete
 * ============================================================================ */
function openOnboardingDialog(pkg) {
  const dlg = el('dialog-onboarding');
  el('onboarding-summary').textContent = `${pkg.user.name} (${pkg.user.username}) is assigned to ${pkg.user.role}. Share this single-use 1-tap Passkey link or copy the full 2-step email below.`;
  el('onboarding-passkey-link').value = pkg.recoveryUrl;
  el('onboarding-email-body').value = pkg.emailBody;
  el('btn-mailto-onboarding').href = pkg.mailtoUrl;
  dlg.showModal();
}

async function mintRecoveryLinkForUser(user) {
  try {
    const firstSite = state.overview?.sites?.[0]?.slug || '';
    const pkg = await api('POST', `/api/hub/admin/users/${user.pk}/recovery-link`, {
      siteSlug: firstSite,
    });
    openOnboardingDialog(pkg);
  } catch (err) {
    showBanner(`Could not create Passkey link: ${err.message}`, 'danger');
  }
}

function openChangeRoleDialog(user) {
  state.editingRoleUser = user;
  el('change-role-subtitle').textContent = `Update OSCAR permissions for ${user.name} (${user.username}).`;
  const form = el('form-change-role');
  for (const radio of form.querySelectorAll('input[name="newRole"]')) {
    radio.checked = radio.value === (user.role === 'none' ? 'operator' : user.role);
  }
  el('role-form-error').hidden = true;
  el('dialog-change-role').showModal();
}

function openConfirmDialog({ title, description, confirmLabel, expectedType = '', onConfirm }) {
  state.pendingConfirm = { expectedType, onConfirm };
  el('dialog-confirm-title').textContent = title;
  el('confirm-description').textContent = description;
  el('btn-confirm-submit').textContent = confirmLabel;
  el('confirm-error').hidden = true;

  const typeWrap = el('confirm-type-wrap');
  const typeInput = el('confirm-type-input');
  typeInput.value = '';
  if (expectedType) {
    el('confirm-type-label').textContent = `Type "${expectedType}" to confirm`;
    typeWrap.hidden = false;
  } else {
    typeWrap.hidden = true;
  }
  el('dialog-confirm').showModal();
}

function confirmToggleUserStatus(user) {
  const suspending = user.isActive;
  openConfirmDialog({
    title: suspending ? `Suspend ${user.username}?` : `Restore ${user.username}?`,
    description: suspending
      ? `Suspending ${user.name} (${user.username}) immediately terminates their active Authentik sessions and blocks access at Caddy across all connected OSCAR sites.`
      : `Restoring ${user.name} (${user.username}) re-enables their Authentik login and Passkeys.`,
    confirmLabel: suspending ? 'Suspend Immediately' : 'Restore Access',
    onConfirm: async () => {
      const res = await api('POST', `/api/hub/admin/users/${user.pk}/status`, {
        isActive: !suspending,
      });
      await loadUsers();
      showBanner(
        suspending
          ? `Suspended ${user.username} and revoked ${res.revokedSessions || 0} active session(s).`
          : `Restored access for ${user.username}.`,
        'ok'
      );
    },
  });
}

function confirmDeleteUser(user) {
  openConfirmDialog({
    title: `Delete ${user.username}?`,
    description: `This permanently deletes ${user.name} (${user.username}) from Authentik and revokes all access.`,
    confirmLabel: 'Delete Permanently',
    expectedType: user.username,
    onConfirm: async () => {
      await api('DELETE', `/api/hub/admin/users/${user.pk}`);
      await loadUsers();
      showBanner(`Deleted user ${user.username}.`, 'ok');
    },
  });
}

/* ============================================================================
 * Host Job Runner & Progress Dialog
 * ============================================================================ */
function stopJobPolling() {
  if (state.activeJobTimer) {
    window.clearTimeout(state.activeJobTimer);
    state.activeJobTimer = null;
  }
}

function openJobDialog(jobId, actionTitle) {
  stopJobPolling();
  state.activeJobId = jobId;
  state.activeJobHasSecret = false;
  el('dialog-job-title').textContent = `Hub Operation: ${actionTitle}`;
  el('job-stage-text').textContent = 'Queued…';
  el('job-state-badge').className = 'badge badge-info';
  el('job-state-badge').textContent = 'Queued';
  el('job-progress').value = 5;
  el('job-message').textContent = 'Waiting for oscar-hub-agent…';
  el('job-site-key-box').hidden = true;
  el('job-log-output').textContent = '';
  el('job-log-details').open = false;

  const dlg = el('dialog-job');
  if (!dlg.open) dlg.showModal();
  pollJob(jobId);
}

async function pollJob(jobId) {
  if (state.activeJobId !== jobId) return;
  try {
    const job = await api('GET', `/api/hub/admin/jobs/${jobId}`);
    el('job-stage-text').textContent = job.stage || job.state;
    el('job-progress').value = Number(job.progress || 0);
    el('job-message').textContent = job.message || '';
    el('job-log-output').textContent = job.log || '(No command output yet)';

    const badge = el('job-state-badge');
    const st = job.state || 'running';
    badge.textContent = st;
    badge.className = `badge ${
      st === 'completed'
        ? 'badge-ok'
        : st === 'failed' || st === 'rolled-back'
          ? 'badge-danger'
          : 'badge-info'
    }`;

    const res = job.result || {};
    if (res.enrollmentKey) {
      state.activeJobHasSecret = true;
      el('job-enrollment-key').value = res.enrollmentKey;
      el('job-linux-cmd').textContent = res.linuxCommand || '';
      el('job-windows-cmd').textContent = res.windowsCommand || '';
      el('job-site-key-box').dataset.slug = res.slug || 'site';
      el('job-site-key-box').hidden = false;
    }

    if (st === 'queued' || st === 'running') {
      state.activeJobTimer = window.setTimeout(() => pollJob(jobId), 1200);
    } else {
      stopJobPolling();
      if (st === 'failed' || st === 'rolled-back') {
        el('job-log-details').open = true;
      }
      await loadOverview();
      await loadAdminStatus();
      if (state.updatesLoaded && job.action === 'upgrade') {
        await loadUpdates(true);
      }
    }
  } catch (err) {
    el('job-message').textContent = `Polling error: ${err.message}`;
    state.activeJobTimer = window.setTimeout(() => pollJob(jobId), 2500);
  }
}

async function startHostJob(method, path, payload, title) {
  try {
    const job = await api(method, path, payload);
    openJobDialog(job.jobId, title);
  } catch (err) {
    showBanner(`Could not start ${title}: ${err.message}`, 'danger');
  }
}

function confirmRotateSiteKey(site) {
  openConfirmDialog({
    title: `Rotate WireGuard key for ${site.displayName}?`,
    description: `This removes the existing WireGuard registration for ${site.slug} and mints a fresh 24-hour single-use setup key. Run the new command on the OSCAR server immediately afterward.`,
    confirmLabel: 'Rotate Setup Key',
    onConfirm: async () => {
      await startHostJob(
        'POST',
        `/api/hub/admin/sites/${encodeURIComponent(site.slug)}/rotate-key`,
        { expireIn: '24h' },
        `Rotate Key (${site.slug})`
      );
    },
  });
}

function confirmRemoveSite(site) {
  openConfirmDialog({
    title: `Remove ${site.displayName}?`,
    description: `This revokes ${site.slug}'s WireGuard peer in Headscale and removes https://${site.hostname} and its Practice Sandbox tunnel from Caddy immediately.`,
    confirmLabel: 'Remove Site',
    expectedType: site.slug,
    onConfirm: async () => {
      await startHostJob(
        'DELETE',
        `/api/hub/admin/sites/${encodeURIComponent(site.slug)}`,
        undefined,
        `Remove Site (${site.slug})`
      );
    },
  });
}

function confirmRestoreBackup(backup) {
  openConfirmDialog({
    title: `Restore Hub from ${backup.filename}?`,
    description: `An automatic pre-restore emergency snapshot will be saved first, then Authentik PostgreSQL, Headscale WireGuard state, and Hub configs will be restored from ${backup.filename}. The Hub will briefly reconnect during container restart.`,
    confirmLabel: 'Restore Backup',
    expectedType: backup.filename,
    onConfirm: async () => {
      await startHostJob(
        'POST',
        `/api/hub/admin/backups/${encodeURIComponent(backup.filename)}/restore`,
        { confirmFilename: backup.filename },
        `Restore ${backup.filename}`
      );
    },
  });
}

function confirmUpgradeHub() {
  const pullRepo = Boolean(state.updates?.testedUpdateAvailable);
  openConfirmDialog({
    title: pullRepo ? 'Apply Tested ORNL Hub Update?' : 'Re-Sync & Repair Hub Stack?',
    description:
      'Pre-flight compatibility guards will verify PostgreSQL major-version safety, Authentik sequential-minor safety, and Caddy/Compose syntax, then take an atomic backup before updating containers. If any healthcheck fails, the Hub automatically rolls back.',
    confirmLabel: pullRepo ? 'Back Up & Update Hub' : 'Back Up & Re-Sync Hub',
    onConfirm: async () => {
      await startHostJob(
        'POST',
        '/api/hub/admin/upgrade',
        { pullRepo },
        pullRepo ? 'Apply Tested Hub Update' : 'Re-Sync Hub Stack'
      );
    },
  });
}

/* ============================================================================
 * Wire Event Listeners
 * ============================================================================ */
function wireEvents() {
  el('status-banner-dismiss').addEventListener('click', hideBanner);

  el('btn-refresh-sites').addEventListener('click', async () => {
    await startHostJob('POST', '/api/hub/admin/refresh-status', {}, 'Refresh Hub Status');
  });
  el('btn-refresh-health').addEventListener('click', async () => {
    await startHostJob('POST', '/api/hub/admin/refresh-status', {}, 'Refresh Hub Health');
  });
  el('btn-apply-acl').addEventListener('click', async () => {
    await startHostJob('POST', '/api/hub/admin/apply-acl', {}, 'Re-Apply WireGuard ACL');
  });
  el('btn-create-backup').addEventListener('click', async () => {
    await startHostJob('POST', '/api/hub/admin/backups', {}, 'Create Atomic Backup');
  });
  el('btn-check-updates').addEventListener('click', () => loadUpdates(true));
  el('btn-apply-upgrade').addEventListener('click', confirmUpgradeHub);

  // Reveal SSO Secrets (admin-only explicit action)
  el('btn-reveal-sso-secrets').addEventListener('click', async () => {
    const box = el('sso-secrets-box');
    const btn = el('btn-reveal-sso-secrets');
    if (!box.hidden) {
      box.hidden = true;
      clear(box);
      btn.setAttribute('aria-expanded', 'false');
      btn.textContent = 'Reveal Shared Secrets';
      return;
    }
    btn.disabled = true;
    try {
      const secrets = await api('POST', '/api/hub/admin/sso-secrets', {});
      clear(box);
      const entries = [
        ['Tunnel Shared Secret (X-Oscar-Tunnel-Secret)', secrets.tunnelSharedSecret],
        ['OIDC Client Secret', secrets.oidcClientSecret],
      ];
      for (const [label, value] of entries) {
        const inp = node('input', { attrs: { type: 'text', readonly: '', value: value || '' } });
        const copyBtn = node('button', {
          className: 'btn btn-secondary btn-sm',
          text: 'Copy',
          attrs: { type: 'button' },
        });
        copyBtn.addEventListener('click', () => copyText(value || '', label));
        box.appendChild(
          node('div', { className: 'field' }, [
            node('label', { text: label }),
            node('div', { className: 'copy-row' }, [inp, copyBtn]),
          ])
        );
      }
      box.hidden = false;
      btn.setAttribute('aria-expanded', 'true');
      btn.textContent = 'Hide Shared Secrets';
    } catch (err) {
      showBanner(`Unable to load shared secrets: ${err.message}`, 'danger');
    } finally {
      btn.disabled = false;
    }
  });

  // Users search & reload
  el('user-search-form').addEventListener('submit', (ev) => {
    ev.preventDefault();
    renderUsers();
  });
  el('user-search-input').addEventListener('input', renderUsers);
  el('btn-reload-users').addEventListener('click', loadUsers);

  // Validate on blur (if edited) and clear error state immediately on input
  for (const field of document.querySelectorAll('dialog input[required], dialog input[pattern]')) {
    field.addEventListener('blur', () => {
      if (field.value.trim()) {
        field.setAttribute('aria-invalid', field.checkValidity() ? 'false' : 'true');
      }
    });
    field.addEventListener('input', () => {
      if (field.getAttribute('aria-invalid') === 'true' && field.checkValidity()) {
        field.setAttribute('aria-invalid', 'false');
      }
      const dlg = field.closest('dialog');
      const alertBox = dlg?.querySelector('[role="alert"]');
      if (alertBox) alertBox.hidden = true;
    });
  }

  // Invite User Modal
  el('btn-open-invite-user').addEventListener('click', () => {
    const form = el('form-invite-user');
    form.reset();
    for (const f of form.querySelectorAll('[aria-invalid]')) f.removeAttribute('aria-invalid');
    el('invite-form-error').hidden = true;
    el('dialog-invite-user').showModal();
  });

  el('form-invite-user').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const errBox = el('invite-form-error');
    errBox.hidden = true;

    const usernameEl = el('invite-username');
    usernameEl.value = usernameEl.value.trim().toLowerCase();
    if (!form.reportValidity()) return;

    const fd = new FormData(form);
    const submitBtn = el('btn-submit-invite');
    submitBtn.disabled = true;
    submitBtn.textContent = 'Creating…';
    try {
      const pkg = await api('POST', '/api/hub/admin/users/invite', {
        name: String(fd.get('name') || '').trim(),
        username: String(fd.get('username') || '').trim().toLowerCase(),
        email: String(fd.get('email') || '').trim(),
        role: String(fd.get('role') || 'operator'),
        siteSlug: String(fd.get('siteSlug') || ''),
      });
      el('dialog-invite-user').close('submitted');
      await loadUsers();
      openOnboardingDialog(pkg);
      showBanner(`Prepared onboarding Passkey link for ${pkg.user.username}.`, 'ok');
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    } finally {
      submitBtn.disabled = false;
      submitBtn.textContent = 'Create Account & Generate Passkey Link';
    }
  });

  // Onboarding copy buttons
  el('btn-copy-passkey-link').addEventListener('click', () =>
    copyText(el('onboarding-passkey-link').value, 'Passkey setup link')
  );
  el('btn-copy-email-body').addEventListener('click', () =>
    copyText(el('onboarding-email-body').value, 'onboarding email')
  );

  // Change Role Modal
  el('form-change-role').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    if (!state.editingRoleUser) return;
    const fd = new FormData(ev.currentTarget);
    const newRole = String(fd.get('newRole') || 'operator');
    const errBox = el('role-form-error');
    errBox.hidden = true;
    try {
      await api('POST', `/api/hub/admin/users/${state.editingRoleUser.pk}/role`, { role: newRole });
      el('dialog-change-role').close('submitted');
      await loadUsers();
      showBanner(`Updated ${state.editingRoleUser.username} to ${newRole}.`, 'ok');
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    }
  });

  // Add Site Modal
  el('btn-open-add-site').addEventListener('click', () => {
    const form = el('form-add-site');
    form.reset();
    el('add-site-error').hidden = true;
    el('dialog-add-site').showModal();
  });

  el('form-add-site').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const form = ev.currentTarget;
    const errBox = el('add-site-error');
    errBox.hidden = true;
    const slugEl = el('site-slug');
    slugEl.value = slugEl.value.trim().toLowerCase();
    if (!form.reportValidity()) return;

    const fd = new FormData(form);
    const submitBtn = el('btn-submit-add-site');
    submitBtn.disabled = true;
    try {
      const slug = String(fd.get('slug') || '').trim().toLowerCase();
      const job = await api('POST', '/api/hub/admin/sites', {
        slug,
        displayName: String(fd.get('displayName') || '').trim(),
        expireIn: String(fd.get('expireIn') || '24h'),
        withTrustedHeaders: el('site-trusted-headers').checked,
      });
      el('dialog-add-site').close('submitted');
      openJobDialog(job.jobId, `Register Site (${slug})`);
    } catch (err) {
      errBox.textContent = err.message;
      errBox.hidden = false;
    } finally {
      submitBtn.disabled = false;
    }
  });

  // Job dialog copy/download & secret hygiene on close
  el('btn-copy-site-key').addEventListener('click', () =>
    copyText(el('job-enrollment-key').value, 'site enrollment key')
  );
  el('btn-copy-linux-cmd').addEventListener('click', () =>
    copyText(el('job-linux-cmd').textContent, 'Linux setup command')
  );
  el('btn-copy-windows-cmd').addEventListener('click', () =>
    copyText(el('job-windows-cmd').textContent, 'Windows setup command')
  );
  el('btn-download-site-key').addEventListener('click', () => {
    const keyVal = el('job-enrollment-key').value;
    const slug = el('job-site-key-box').dataset.slug || 'site';
    const blob = new Blob([`${keyVal}\n`], { type: 'text/plain;charset=utf-8' });
    const url = URL.createObjectURL(blob);
    const a = node('a', { attrs: { href: url, download: `${slug}.key` } });
    document.body.appendChild(a);
    a.click();
    document.body.removeChild(a);
    window.setTimeout(() => URL.revokeObjectURL(url), 1000);
    showBanner(`Downloaded ${slug}.key. Delete it after enrolling the OSCAR server.`, 'ok');
  });

  el('dialog-job').addEventListener('close', () => {
    stopJobPolling();
    if (state.activeJobId && state.activeJobHasSecret) {
      const clearId = state.activeJobId;
      state.activeJobHasSecret = false;
      api('POST', `/api/hub/admin/jobs/${clearId}/clear-secret`, {}).catch(() => {});
    }
    state.activeJobId = null;
  });

  // Destructive Confirmation Modal
  el('form-confirm').addEventListener('submit', async (ev) => {
    ev.preventDefault();
    const pending = state.pendingConfirm;
    if (!pending) return;
    const errBox = el('confirm-error');
    errBox.hidden = true;
    if (pending.expectedType && el('confirm-type-input').value.trim() !== pending.expectedType) {
      errBox.textContent = `Please type "${pending.expectedType}" exactly to confirm.`;
      errBox.hidden = false;
      el('confirm-type-input').focus();
      return;
    }
    const submitBtn = el('btn-confirm-submit');
    submitBtn.disabled = true;
    try {
      el('dialog-confirm').close('confirmed');
      await pending.onConfirm();
    } catch (err) {
      showBanner(err.message, 'danger');
    } finally {
      submitBtn.disabled = false;
      state.pendingConfirm = null;
    }
  });
}

document.addEventListener('DOMContentLoaded', () => {
  initDialogFallbacks();
  initTabs();
  wireEvents();
  loadOverview();
});
