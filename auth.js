let mode = 'login';
let csrfToken = '';

async function ensureSession() {
  const res = await fetch('/api/session', {
    method: 'POST',
    headers: { 'Content-Type': 'application/json' },
    body: '{}'
  });
  const data = await res.json().catch(() => ({}));
  if (data.csrfToken) csrfToken = data.csrfToken;
  return data;
}

async function api(url, opts = {}) {
  const method = (opts.method || 'GET').toUpperCase();
  const headers = { 'Content-Type': 'application/json', ...(opts.headers || {}) };
  if (method !== 'GET' && method !== 'HEAD') {
    if (!csrfToken) await ensureSession();
    if (csrfToken) headers['X-CSRF-Token'] = csrfToken;
  }
  const res = await fetch(url, {
    cache: 'no-store',
    ...opts,
    headers
  });
  const data = await res.json().catch(() => ({}));
  if (data.csrfToken) csrfToken = data.csrfToken;
  if (!res.ok) throw new Error(data.error || `Request failed (${res.status})`);
  return data;
}

function showError(id, msg) {
  const box = document.getElementById(id);
  if (!box) return;
  box.textContent = msg;
  box.style.display = msg ? 'block' : 'none';
}

function setMode(nextMode) {
  mode = nextMode;
  document.getElementById('auth-mode-login').classList.toggle('active', mode === 'login');
  document.getElementById('auth-mode-register').classList.toggle('active', mode === 'register');
  document.getElementById('auth-display-wrap').style.display = mode === 'register' ? 'block' : 'none';
  document.getElementById('auth-submit-btn').textContent =
    mode === 'register' ? 'Create Account & Start Session' : 'Sign In to KAVACH';
  document.getElementById('auth-password').setAttribute('autocomplete', mode === 'register' ? 'new-password' : 'current-password');
  showError('auth-error-box', '');
}

async function renderActiveSessions() {
  const container = document.getElementById('active-sessions-list');
  if (!container) return;
  try {
    const data = await api('/api/auth/sessions');
    const sessions = Array.isArray(data.sessions) ? data.sessions : [];
    container.replaceChildren();
    if (sessions.length === 0) {
      const empty = document.createElement('div');
      empty.style.cssText = 'font-size:0.78rem; color:var(--muted-light);';
      empty.textContent = 'No active sessions found.';
      container.appendChild(empty);
      return;
    }
    for (const s of sessions) {
      const row = document.createElement('div');
      row.style.cssText =
        'display:flex; justify-content:space-between; align-items:center; gap:8px; padding:8px 10px; border-radius:10px; background:var(--paper); border:1px solid rgba(10,10,11,0.1); font-size:0.76rem;';

      const info = document.createElement('div');
      const title = document.createElement('div');
      title.style.fontWeight = '700';
      title.textContent = s.current ? 'Current Session' : 'Active Device Session';
      const meta = document.createElement('div');
      meta.style.color = 'var(--muted-light)';
      meta.textContent = `Last seen ${new Date(s.lastSeenAt).toLocaleTimeString()}`;
      info.append(title, meta);
      row.appendChild(info);

      if (!s.current) {
        const revBtn = document.createElement('button');
        revBtn.type = 'button';
        revBtn.className = 'pill-btn pill-btn-outline pill-btn-sm';
        revBtn.textContent = 'Revoke';
        revBtn.addEventListener('click', async () => {
          await api('/api/auth/sessions/revoke', {
            method: 'POST',
            body: JSON.stringify({ sessionId: s.id })
          });
          await renderActiveSessions();
        });
        row.appendChild(revBtn);
      }
      container.appendChild(row);
    }
  } catch {
    container.replaceChildren();
  }
}

function renderRecoveryCodes(codes = []) {
  const box = document.getElementById('mfa-recovery-box');
  if (!box) return;
  if (!Array.isArray(codes) || codes.length === 0) {
    box.style.display = 'none';
    box.replaceChildren();
    return;
  }
  box.style.display = 'block';
  const title = document.createElement('strong');
  title.textContent = 'Save these single-use recovery codes offline (shown once):';
  const list = document.createElement('div');
  list.style.cssText = 'display:grid; grid-template-columns:1fr 1fr; gap:6px; margin-top:8px; font-family:var(--font-mono);';
  for (const c of codes) {
    const item = document.createElement('code');
    item.textContent = c;
    list.appendChild(item);
  }
  box.replaceChildren(title, list);
}

async function renderMfaPanel() {
  const statusEl = document.getElementById('mfa-status-label');
  const disabledWrap = document.getElementById('mfa-disabled-actions');
  const enrollPanel = document.getElementById('mfa-enroll-panel');
  const enabledWrap = document.getElementById('mfa-enabled-actions');
  const pwMfa = document.getElementById('pw-mfa');
  if (!statusEl) return;

  try {
    const mfa = await api('/api/auth/mfa/status');
    if (mfa.enabled) {
      statusEl.textContent = `MFA Enabled (${mfa.recoveryCodesRemaining} backup codes)`;
      statusEl.style.color = '#15803D';
      if (disabledWrap) disabledWrap.style.display = 'none';
      if (enrollPanel) enrollPanel.style.display = 'none';
      if (enabledWrap) enabledWrap.style.display = 'block';
      if (pwMfa) pwMfa.style.display = 'block';
    } else {
      statusEl.textContent = 'MFA Disabled (Recommended)';
      statusEl.style.color = '#B45309';
      if (disabledWrap) disabledWrap.style.display = 'block';
      if (enabledWrap) enabledWrap.style.display = 'none';
      if (pwMfa) pwMfa.style.display = 'none';
    }
  } catch {
    statusEl.textContent = 'Unavailable';
  }
}

async function refreshMe() {
  const me = await api('/api/auth/me');
  const formsView = document.getElementById('auth-forms-view');
  const mfaView = document.getElementById('auth-mfa-view');
  const profileView = document.getElementById('auth-profile-view');
  if (me.authenticated && me.user) {
    formsView.style.display = 'none';
    if (mfaView) mfaView.style.display = 'none';
    profileView.style.display = 'block';
    document.getElementById('profile-display').textContent = me.user.displayName;
    document.getElementById('profile-username').textContent = `@${me.user.username}`;
    await Promise.all([renderActiveSessions(), renderMfaPanel()]);
  } else if (me.mfaPending && mfaView) {
    formsView.style.display = 'none';
    profileView.style.display = 'none';
    mfaView.style.display = 'block';
  } else {
    formsView.style.display = 'block';
    if (mfaView) mfaView.style.display = 'none';
    profileView.style.display = 'none';
  }
}

document.addEventListener('DOMContentLoaded', async () => {
  await ensureSession();
  document.getElementById('auth-mode-login').addEventListener('click', () => setMode('login'));
  document.getElementById('auth-mode-register').addEventListener('click', () => setMode('register'));

  document.getElementById('auth-form').addEventListener('submit', async (e) => {
    e.preventDefault();
    showError('auth-error-box', '');
    const username = document.getElementById('auth-username').value.trim();
    const displayName = document.getElementById('auth-displayname').value.trim();
    const password = document.getElementById('auth-password').value;

    try {
      if (mode === 'register') {
        await api('/api/auth/register', {
          method: 'POST',
          body: JSON.stringify({ username, displayName, password })
        });
        window.location.href = '/';
      } else {
        const res = await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ username, password })
        });
        if (res.mfaRequired) {
          document.getElementById('auth-forms-view').style.display = 'none';
          document.getElementById('auth-mfa-view').style.display = 'block';
          document.getElementById('auth-mfa-code').focus();
          return;
        }
        window.location.href = '/';
      }
    } catch (err) {
      showError('auth-error-box', err.message);
    }
  });

  document.getElementById('auth-mfa-form')?.addEventListener('submit', async (e) => {
    e.preventDefault();
    showError('mfa-error-box', '');
    const code = document.getElementById('auth-mfa-code').value.trim();
    if (!code) return showError('mfa-error-box', 'Enter your TOTP or recovery code.');
    try {
      await api('/api/auth/mfa/verify', {
        method: 'POST',
        body: JSON.stringify({ code })
      });
      window.location.href = '/';
    } catch (err) {
      showError('mfa-error-box', err.message);
    }
  });

  document.getElementById('btn-mfa-cancel')?.addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST', body: '{}' });
    document.getElementById('auth-mfa-code').value = '';
    await refreshMe();
  });

  document.getElementById('btn-mfa-start')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const password = document.getElementById('mfa-enroll-password').value;
    if (!password) return showError('profile-error-box', 'Enter your current password to begin MFA enrollment.');
    try {
      const started = await api('/api/auth/mfa/enroll/start', {
        method: 'POST',
        body: JSON.stringify({ password })
      });
      document.getElementById('mfa-secret-display').textContent = `Secret: ${started.secret}`;
      document.getElementById('mfa-uri-display').textContent = started.otpauthUri;
      document.getElementById('mfa-enroll-panel').style.display = 'block';
      document.getElementById('mfa-enroll-password').value = '';
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  document.getElementById('btn-mfa-replace-start')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const password = document.getElementById('mfa-manage-password').value;
    const currentCode = document.getElementById('mfa-manage-code').value.trim();
    if (!password || !currentCode) {
      return showError('profile-error-box', 'Enter current password AND existing TOTP/recovery code to replace authenticator.');
    }
    try {
      const started = await api('/api/auth/mfa/enroll/start', {
        method: 'POST',
        body: JSON.stringify({ password, currentCode })
      });
      document.getElementById('mfa-secret-display').textContent = `New Secret: ${started.secret}`;
      document.getElementById('mfa-uri-display').textContent = started.otpauthUri;
      document.getElementById('mfa-enroll-panel').style.display = 'block';
      document.getElementById('mfa-manage-password').value = '';
      document.getElementById('mfa-manage-code').value = '';
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  document.getElementById('btn-mfa-confirm')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const code = document.getElementById('mfa-enroll-code').value.trim();
    if (!code) return showError('profile-error-box', 'Enter the 6-digit code from your authenticator app.');
    try {
      const enabled = await api('/api/auth/mfa/enroll/verify', {
        method: 'POST',
        body: JSON.stringify({ code })
      });
      document.getElementById('mfa-enroll-code').value = '';
      renderRecoveryCodes(enabled.recoveryCodes || []);
      await Promise.all([renderMfaPanel(), renderActiveSessions()]);
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  document.getElementById('btn-mfa-regen')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const password = document.getElementById('mfa-manage-password').value;
    const code = document.getElementById('mfa-manage-code').value.trim();
    if (!password || !code) return showError('profile-error-box', 'Enter password and authenticator code.');
    try {
      const res = await api('/api/auth/mfa/recovery/regenerate', {
        method: 'POST',
        body: JSON.stringify({ password, code })
      });
      document.getElementById('mfa-manage-password').value = '';
      document.getElementById('mfa-manage-code').value = '';
      renderRecoveryCodes(res.recoveryCodes || []);
      await renderMfaPanel();
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  document.getElementById('btn-mfa-disable')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const password = document.getElementById('mfa-manage-password').value;
    const code = document.getElementById('mfa-manage-code').value.trim();
    if (!password || !code) return showError('profile-error-box', 'Enter password and authenticator/recovery code.');
    try {
      await api('/api/auth/mfa/disable', {
        method: 'POST',
        body: JSON.stringify({ password, code })
      });
      document.getElementById('mfa-manage-password').value = '';
      document.getElementById('mfa-manage-code').value = '';
      renderRecoveryCodes([]);
      await Promise.all([renderMfaPanel(), renderActiveSessions()]);
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  document.getElementById('btn-change-password')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const currentPassword = document.getElementById('pw-current').value;
    const newPassword = document.getElementById('pw-new').value;
    const mfaCode = document.getElementById('pw-mfa')?.value.trim() || undefined;
    if (!currentPassword || !newPassword) return showError('profile-error-box', 'Enter current and new password.');
    try {
      await api('/api/auth/password/change', {
        method: 'POST',
        body: JSON.stringify({ currentPassword, newPassword, ...(mfaCode ? { mfaCode } : {}) })
      });
      document.getElementById('pw-current').value = '';
      document.getElementById('pw-new').value = '';
      if (document.getElementById('pw-mfa')) document.getElementById('pw-mfa').value = '';
      await renderActiveSessions();
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  document.getElementById('btn-auth-logout')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    try {
      await api('/api/auth/logout', { method: 'POST', body: '{}' });
      renderRecoveryCodes([]);
      const enrollPanel = document.getElementById('mfa-enroll-panel');
      if (enrollPanel) enrollPanel.style.display = 'none';
      const formsView = document.getElementById('auth-forms-view');
      const mfaView = document.getElementById('auth-mfa-view');
      const profileView = document.getElementById('auth-profile-view');
      if (profileView) profileView.style.display = 'none';
      if (mfaView) mfaView.style.display = 'none';
      if (formsView) formsView.style.display = 'block';
      document.getElementById('auth-password').value = '';
      setMode('login');
      await refreshMe();
    } catch (err) {
      showError('profile-error-box', err.message || 'Could not sign out cleanly.');
    }
  });

  document.getElementById('btn-revoke-other-sessions')?.addEventListener('click', async () => {
    await api('/api/auth/sessions/revoke', {
      method: 'POST',
      body: JSON.stringify({ allOthers: true })
    });
    await renderActiveSessions();
  });

  document.getElementById('btn-auth-delete')?.addEventListener('click', async () => {
    showError('profile-error-box', '');
    const password = document.getElementById('delete-password').value;
    if (!password) return showError('profile-error-box', 'Enter your password to confirm account deletion.');
    try {
      await api('/api/auth/delete', {
        method: 'POST',
        body: JSON.stringify({ password })
      });
      document.getElementById('delete-password').value = '';
      await refreshMe();
    } catch (err) {
      showError('profile-error-box', err.message);
    }
  });

  await refreshMe();
  document.getElementById('auth-form').dataset.ready = '1';
});
