// SampleBank front end: vanilla JS, talks to the Express API in server.js
(function () {
  const $ = (id) => document.getElementById(id);
  const state = { token: null, username: null, pendingToken: null, pollTimer: null, transfer: null };

  // ----- View switching -----
  function show(view) {
    document.querySelectorAll('.view').forEach((s) => (s.hidden = true));
    $('view-' + view).hidden = false;
    $('nav').hidden = !state.token;
  }

  function setActive(view) {
    document.querySelectorAll('nav [data-view]').forEach((b) =>
      b.classList.toggle('active', b.dataset.view === view));
  }

  function goTo(view) {
    if (!state.token) return showLogin();
    setActive(view);
    show(view);
    if (view === 'summary') loadAccounts();
    if (view === 'transfer') { loadAccounts(true); resetTransferForm(); }
    if (view === 'history') loadHistory();
  }

  function showLogin(message) {
    stopPolling();
    state.token = null;
    state.pendingToken = null;
    $('password').value = '';
    $('loginError').textContent = message || '';
    show('login');
  }

  // ----- API helper -----
  async function api(path, options = {}) {
    const headers = { 'Content-Type': 'application/json', ...(options.headers || {}) };
    if (state.token) headers.Authorization = 'Bearer ' + state.token;
    const res = await fetch(path, { ...options, headers, body: options.body ? JSON.stringify(options.body) : undefined });
    let data = {};
    try { data = await res.json(); } catch (_) { /* empty body */ }
    if (res.status === 401 && state.token && /expired|Not authenticated/i.test(data.error || '')) {
      showLogin('Session expired. Please log in again.');
      throw Object.assign(new Error('expired'), { handled: true });
    }
    if (!res.ok) throw Object.assign(new Error(data.error || 'Request failed'), { status: res.status });
    return data;
  }

  // ----- Login & OTP -----
  $('loginForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('loginError').textContent = '';
    state.username = $('username').value.trim();
    try {
      const data = await api('/api/login', {
        method: 'POST',
        body: { username: state.username, password: $('password').value },
      });
      state.pendingToken = data.pendingToken;
      $('otp').value = '';
      $('otpError').textContent = '';
      show('otp');
    } catch (err) {
      $('loginError').textContent = err.message;
    }
  });

  $('otpForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('otpError').textContent = '';
    try {
      const data = await api('/api/verify-otp', {
        method: 'POST',
        body: { pendingToken: state.pendingToken, otp: $('otp').value.trim() },
      });
      state.token = data.token;
      state.username = data.username;
      $('welcome').textContent = 'Welcome, ' + data.username;
      goTo('summary');
      startPolling();
    } catch (err) {
      if (!err.handled) $('otpError').textContent = err.message;
    }
  });

  $('resendBtn').addEventListener('click', async () => {
    try {
      const data = await api('/api/resend-otp', { method: 'POST', body: { pendingToken: state.pendingToken } });
      $('otpError').textContent = data.message;
    } catch (err) {
      $('otpError').textContent = err.message;
    }
  });

  $('logoutBtn').addEventListener('click', async () => {
    try { await api('/api/logout', { method: 'POST' }); } catch (_) { /* already gone */ }
    showLogin('You have been logged out.');
  });

  // ----- Navigation -----
  document.querySelectorAll('nav [data-view]').forEach((b) =>
    b.addEventListener('click', () => goTo(b.dataset.view)));

  // ----- Account summary (polls in background; x-background header does not extend the session) -----
  async function loadAccounts(silent) {
    try {
      const { accounts } = await api('/api/accounts', { headers: silent ? { 'X-Background': '1' } : {} });
      renderAccounts(accounts);
      $('lastUpdated').textContent = new Date().toLocaleTimeString('en-IN');
      fillAccountSelects(accounts);
      loadCards(silent);
    } catch (_) { /* handled by api() */ }
  }

  // ----- Add card -----
  // Same rules as the server; the server re-checks everything.
  function luhnOk(digits) {
    let sum = 0;
    let double = false;
    for (let i = digits.length - 1; i >= 0; i--) {
      let d = Number(digits[i]);
      if (double) { d *= 2; if (d > 9) d -= 9; }
      sum += d;
      double = !double;
    }
    return sum % 10 === 0;
  }

  // Returns an error message for the first invalid field, or null if all fields are valid
  function validateCardForm() {
    const digits = $('cardNumber').value.replace(/\s+/g, '');
    const expiry = $('cardExpiry').value.trim();
    const cvv = $('cardCvv').value.trim();

    if (!/^\d{16}$/.test(digits)) return 'Card number must be 16 digits';
    if (!luhnOk(digits)) return 'Card number is invalid. Please check and try again.';

    const m = /^(\d{2})\/(\d{2})$/.exec(expiry);
    if (!m || Number(m[1]) < 1 || Number(m[1]) > 12) return 'Expiry must be a valid month in MM/YY format';
    const expiresAt = Date.UTC(2000 + Number(m[2]), Number(m[1]), 1) - 1;
    if (expiresAt <= Date.now()) return 'This card has already expired';

    if (!/^\d{3,4}$/.test(cvv)) return 'CVV must be 3 digits (4 for Amex)';
    return null;
  }
  $('addCardIcon').addEventListener('click', () => {
    const form = $('addCardForm');
    form.hidden = !form.hidden;
    if (!form.hidden) {
      form.reset();
      $('addCardResult').textContent = '';
      $('cardNumber').focus();
    }
  });

  $('addCardCancel').addEventListener('click', () => {
    $('addCardForm').hidden = true;
  });

  $('addCardForm').addEventListener('submit', async (e) => {
    e.preventDefault();
    $('addCardResult').textContent = '';
    const problem = validateCardForm();
    if (problem) {
      $('addCardResult').textContent = problem;
      return;
    }
    try {
      const data = await api('/api/cards', {
        method: 'POST',
        body: {
          type: $('cardType').value,
          cardNumber: $('cardNumber').value,
          expiry: $('cardExpiry').value,
          cvv: $('cardCvv').value.trim(),
          otp: $('cardOtp').value.trim(),
        },
      });
      $('addCardForm').hidden = true;
      $('cardNotice').textContent = data.message;
      $('cardNotice').hidden = false;
      loadCards();
    } catch (err) {
      if (err.handled) return;
      $('addCardResult').textContent = err.message;
    }
  });

  // ----- Cards & expiry warning -----
  async function loadCards(silent) {
    try {
      const { cards } = await api('/api/cards', { headers: silent ? { 'X-Background': '1' } : {} });
      renderCards(cards);
    } catch (_) { /* handled by api() */ }
  }

  function renderCards(cards) {
    const warnings = cards.filter((c) => c.warning).map((c) => c.warning);
    $('cardWarning').textContent = warnings.join(' ');
    $('cardWarning').hidden = warnings.length === 0;

    const wrap = $('cards');
    wrap.innerHTML = '';
    if (!cards.length) {
      wrap.innerHTML = '<p class="muted" data-testid="no-cards">No cards added yet.</p>';
      return;
    }
    cards.forEach((c) => {
      const card = document.createElement('div');
      card.className = 'card';
      card.dataset.testid = 'card-item';
      card.innerHTML = `
        <div class="card-type">${c.type} card</div>
        <div class="card-number" data-testid="card-number">${c.maskedNumber}</div>
        <div class="muted" data-testid="card-expiry">Expires ${c.expiry}</div>`;
      wrap.appendChild(card);
    });
  }

  function renderAccounts(accounts) {
    const wrap = $('accounts');
    wrap.innerHTML = '';
    accounts.forEach((a) => {
      const card = document.createElement('div');
      card.className = 'card';
      card.dataset.testid = 'account-card';
      card.innerHTML = `
        <div class="card-type">${a.type}</div>
        <div class="card-number" data-testid="account-number">${a.maskedNumber}</div>
        <div class="card-balance" data-testid="account-balance">${formatINR(a.balance)}</div>`;
      wrap.appendChild(card);
    });
  }

  function startPolling() {
    stopPolling();
    state.pollTimer = setInterval(() => {
      if (state.token && !$('view-summary').hidden) loadAccounts(true);
    }, 10000);
  }

  function stopPolling() {
    if (state.pollTimer) clearInterval(state.pollTimer);
    state.pollTimer = null;
  }

  // ----- Fund transfer -----
  let knownAccounts = [];

  function fillAccountSelects(accounts) {
    knownAccounts = accounts;
    const from = $('fromAccount');
    const to = $('toAccount');
    const prevFrom = from.value;
    const prevTo = to.value;
    [from, to].forEach((sel) => {
      sel.innerHTML = '';
      accounts.forEach((a) => {
        const opt = document.createElement('option');
        opt.value = a.id;
        opt.textContent = `${a.type} (${a.maskedNumber}) - ${formatINR(a.balance)}`;
        sel.appendChild(opt);
      });
    });
    if (prevFrom) from.value = prevFrom;
    if (prevTo) to.value = prevTo;
    if (from.value === to.value && accounts.length > 1) to.selectedIndex = 1;
  }

  function resetTransferForm() {
    $('amount').value = '';
    $('transferResult').textContent = '';
    $('review').hidden = true;
    $('otpStep').hidden = true;
    $('transferOtp').value = '';
    $('confirmBtn').disabled = false;
    $('transferForm').hidden = false;
    state.transfer = null;
  }

  $('transferForm').addEventListener('submit', (e) => {
    e.preventDefault();
    $('transferResult').textContent = '';
    const fromId = $('fromAccount').value;
    const toId = $('toAccount').value;
    const amount = Number($('amount').value);

    if (fromId === toId) {
      $('transferResult').textContent = 'Source and destination must differ';
      return;
    }
    if (!Number.isInteger(amount) || amount <= 0) {
      $('transferResult').textContent = 'Amount must be a positive whole number';
      return;
    }

    const from = knownAccounts.find((a) => a.id === fromId);
    const to = knownAccounts.find((a) => a.id === toId);
    state.transfer = {
      fromId, toId, amount,
      idempotencyKey: crypto.randomUUID ? crypto.randomUUID() : String(Date.now() + Math.random()),
    };
    $('reviewText').textContent =
      `Transfer ${formatINR(amount)} from ${from.type} (${from.maskedNumber}) to ${to.type} (${to.maskedNumber}).`;
    $('review').hidden = false;
    $('otpStep').hidden = true;
  });

  $('cancelBtn').addEventListener('click', () => resetTransferForm());

  $('confirmBtn').addEventListener('click', () => {
    $('otpStep').hidden = false;
    $('transferOtp').focus();
  });

  $('transferSubmitBtn').addEventListener('click', submitTransfer);

  async function submitTransfer() {
    if (!state.transfer) return;
    const btn = $('confirmBtn');
    const submitBtn = $('transferSubmitBtn');
    btn.disabled = true;      // prevents double submission from double-click
    submitBtn.disabled = true;
    try {
      const { fromId, toId, amount, idempotencyKey } = state.transfer;
      const data = await api('/api/transfers', {
        method: 'POST',
        body: { fromId, toId, amount, otp: $('transferOtp').value.trim(), idempotencyKey },
      });
      $('transferResult').textContent =
        `Transfer successful. Reference: ${data.reference}`;
      $('transferResult').dataset.testid = 'transfer-success';
      $('review').hidden = true;
      $('transferForm').hidden = true;
      state.transfer = null;
      loadAccounts();
    } catch (err) {
      if (err.handled) return;
      $('transferResult').textContent = err.message;
      $('transferResult').dataset.testid = 'transfer-error';
      btn.disabled = false;
      submitBtn.disabled = false;
    }
  }

  // ----- History -----
  async function loadHistory() {
    try {
      const { transactions } = await api('/api/transactions');
      const body = $('historyBody');
      body.innerHTML = '';
      if (!transactions.length) {
        body.innerHTML = '<tr><td colspan="5" class="muted">No transactions yet</td></tr>';
        return;
      }
      transactions.forEach((t) => {
        const row = document.createElement('tr');
        row.dataset.testid = 'history-row';
        row.innerHTML = `
          <td>${new Date(t.date).toLocaleString('en-IN')}</td>
          <td>${t.reference}</td>
          <td>${t.fromMasked} → ${t.toMasked}</td>
          <td>${formatINR(t.amount)}</td>
          <td>${t.status}</td>`;
        body.appendChild(row);
      });
    } catch (_) { /* handled by api() */ }
  }

  // ----- Helpers -----
  function formatINR(n) {
    return '₹' + Number(n).toLocaleString('en-IN');
  }

  // ----- Start -----
  show('login');
})();
