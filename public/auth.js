let mode = 'login';

async function api(url, opts = {}) {
  const res = await fetch(url, {
    headers: { 'Content-Type': 'application/json', ...(opts.headers || {}) },
    ...opts
  });
  const data = await res.json().catch(() => ({}));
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

async function refreshMe() {
  const me = await api('/api/auth/me');
  const formsView = document.getElementById('auth-forms-view');
  const profileView = document.getElementById('auth-profile-view');
  if (me.authenticated && me.user) {
    formsView.style.display = 'none';
    profileView.style.display = 'block';
    document.getElementById('profile-display').textContent = me.user.displayName;
    document.getElementById('profile-username').textContent = `@${me.user.username}`;
  } else {
    formsView.style.display = 'block';
    profileView.style.display = 'none';
  }
}

document.addEventListener('DOMContentLoaded', async () => {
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
      } else {
        await api('/api/auth/login', {
          method: 'POST',
          body: JSON.stringify({ username, password })
        });
      }
      window.location.href = '/';
    } catch (err) {
      showError('auth-error-box', err.message);
    }
  });

  document.getElementById('btn-auth-logout')?.addEventListener('click', async () => {
    await api('/api/auth/logout', { method: 'POST', body: '{}' });
    await refreshMe();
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
