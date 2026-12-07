const express = require('express');
const path = require('path');
const crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const OTP_CODE = '123456'; // fixed OTP for SIT / test use only
const OTP_TTL_MS = Number(process.env.OTP_TTL_MS) || 120000; // 2 minutes
const SESSION_IDLE_MS = Number(process.env.SESSION_IDLE_MS) || 300000; // 5 minutes
const MAX_FAILED_ATTEMPTS = 3;
const DAILY_TRANSFER_LIMIT = 200000;
const TEST_PASSWORD = 'Valid@2026';
const DAY_MS = 24 * 60 * 60 * 1000;
const CARD_WARNING_DAYS = 30; // show a renewal warning when a card expires within this many days

const app = express();
app.use(express.json());
app.use(express.static(path.join(__dirname, 'public')));

// ---------- In-memory state (resets on restart or via /api/test/reset) ----------
let state;

function seedUsers() {
  // Test card for TU_RETAIL_01 expires 30 days after the seed/reset time, so the expiry warning shows
  const cardExpiresAt = Date.now() + CARD_WARNING_DAYS * DAY_MS;
  return {
    TU_RETAIL_01: {
      password: TEST_PASSWORD,
      locked: false,
      failedAttempts: 0,
      accounts: [
        { id: 'acc_1', type: 'Savings', number: '1234567890', balance: 150000 },
        { id: 'acc_2', type: 'Current', number: '1000005678', balance: 0 },
      ],
      cards: [
        { id: 'card_1', type: 'Debit', last4: '4242', expiresAt: cardExpiresAt },
      ],
    },
    TU_RETAIL_02: {
      password: TEST_PASSWORD,
      locked: false,
      failedAttempts: 0,
      accounts: [
        { id: 'acc_3', type: 'Savings', number: '2000001234', balance: 200 },
        { id: 'acc_4', type: 'Current', number: '2000005678', balance: 0 },
      ],
    },
    TU_LOCKED_01: {
      password: TEST_PASSWORD,
      locked: true,
      failedAttempts: 3,
      accounts: [
        { id: 'acc_5', type: 'Savings', number: '3000001111', balance: 10000 },
      ],
    },
  };
}

function resetState() {
  state = {
    users: seedUsers(),
    transactions: [],
    idempotency: new Map(), // "username:key" -> successful response
    pendingLogins: new Map(), // pendingToken -> { username, otpIssuedAt }
    sessions: new Map(), // token -> { username, lastActivity }
  };
}
resetState();

// ---------- Helpers ----------
const newToken = () => crypto.randomBytes(24).toString('hex');
const maskNumber = (n) => 'XXXXXX' + n.slice(-4);
// Luhn checksum: catches most mistyped card numbers
const isValidLuhn = (digits) => {
  let sum = 0;
  let double = false;
  for (let i = digits.length - 1; i >= 0; i--) {
    let d = Number(digits[i]);
    if (double) {
      d *= 2;
      if (d > 9) d -= 9;
    }
    sum += d;
    double = !double;
  }
  return sum % 10 === 0;
};
const inr = (n) => '₹' + Number(n).toLocaleString('en-IN');
// Daily limit resets at midnight IST
const istDay = (d = new Date()) =>
  new Date(d.getTime() + 5.5 * 60 * 60 * 1000).toISOString().slice(0, 10);

function publicAccounts(user) {
  return user.accounts.map((a) => ({
    id: a.id,
    type: a.type,
    maskedNumber: maskNumber(a.number), // full account number is never sent to the browser
    balance: a.balance,
  }));
}

function requireSession(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : '';
  const session = state.sessions.get(token);

  if (!session) {
    return res.status(401).json({ error: 'Not authenticated. Please log in.' });
  }
  if (Date.now() - session.lastActivity > SESSION_IDLE_MS) {
    state.sessions.delete(token);
    return res.status(401).json({ error: 'Session expired. Please log in again.' });
  }
  // Background polling must not keep an idle session alive
  if (req.headers['x-background'] !== '1') {
    session.lastActivity = Date.now();
  }
  req.token = token;
  req.username = session.username;
  next();
}

// ---------- Auth ----------
app.post('/api/login', (req, res) => {
  const { username, password } = req.body || {};
  const invalid = () => res.status(401).json({ error: 'Invalid credentials' });
  const locked = () => res.status(423).json({ error: 'Account locked; contact support' });

  if (typeof username !== 'string' || typeof password !== 'string') return invalid();
  const user = Object.prototype.hasOwnProperty.call(state.users, username)
    ? state.users[username]
    : null;
  if (!user) return invalid(); // same message for unknown user: no account hints

  if (user.locked) return locked();

  if (user.password !== password) {
    user.failedAttempts += 1;
    if (user.failedAttempts >= MAX_FAILED_ATTEMPTS) {
      user.locked = true;
      return locked();
    }
    return invalid();
  }

  user.failedAttempts = 0;
  const pendingToken = newToken();
  state.pendingLogins.set(pendingToken, { username, otpIssuedAt: Date.now() });
  res.json({ pendingToken, message: 'OTP sent' });
});

app.post('/api/resend-otp', (req, res) => {
  const pending = state.pendingLogins.get((req.body || {}).pendingToken);
  if (!pending) {
    return res.status(401).json({ error: 'Login request not found. Please log in again.' });
  }
  pending.otpIssuedAt = Date.now();
  res.json({ message: 'A new OTP has been sent.' });
});

app.post('/api/verify-otp', (req, res) => {
  const { pendingToken, otp } = req.body || {};
  const pending = state.pendingLogins.get(pendingToken);
  if (!pending) {
    return res.status(401).json({ error: 'Login request not found. Please log in again.' });
  }
  if (Date.now() - pending.otpIssuedAt > OTP_TTL_MS) {
    return res.status(401).json({ error: 'OTP expired. Request a new one.' });
  }
  if (otp !== OTP_CODE) {
    return res.status(401).json({ error: 'Invalid OTP' });
  }

  state.pendingLogins.delete(pendingToken);
  const token = newToken();
  state.sessions.set(token, { username: pending.username, lastActivity: Date.now() });
  res.json({ token, username: pending.username });
});

app.post('/api/logout', requireSession, (req, res) => {
  state.sessions.delete(req.token);
  res.json({ message: 'Logged out' });
});

// ---------- Accounts & history ----------
app.get('/api/accounts', requireSession, (req, res) => {
  res.json({ accounts: publicAccounts(state.users[req.username]) });
});

// ---------- Cards ----------
app.get('/api/cards', requireSession, (req, res) => {
  const now = Date.now();
  const cards = (state.users[req.username].cards || []).map((c) => {
    const d = new Date(c.expiresAt);
    const expiry = String(d.getUTCMonth() + 1).padStart(2, '0') + '/' + String(d.getUTCFullYear()).slice(-2);
    const daysLeft = Math.ceil((c.expiresAt - now) / DAY_MS);
    const expired = daysLeft <= 0;
    const expiringSoon = !expired && daysLeft <= CARD_WARNING_DAYS;
    let warning = null;
    if (expired) {
      warning = `Your ${c.type} card ending ${c.last4} has expired. Please contact the bank to get a new card.`;
    } else if (expiringSoon) {
      warning = `Your ${c.type} card ending ${c.last4} expires in ${daysLeft} day${daysLeft === 1 ? '' : 's'} (${expiry}). Please renew it soon.`;
    }
    return {
      id: c.id,
      type: c.type,
      maskedNumber: 'XXXX XXXX XXXX ' + c.last4, // full card number is never sent to the browser
      expiry,
      daysLeft,
      expired,
      expiringSoon,
      warning,
    };
  });
  res.json({ cards });
});

// Add a debit or credit card. Only the last 4 digits and expiry are kept; the full number is discarded.
app.post('/api/cards', requireSession, (req, res) => {
  const { type, cardNumber, expiry, cvv, otp } = req.body || {};

  if (!['Debit', 'Credit'].includes(type)) {
    return res.status(400).json({ error: 'Select a card type (Debit or Credit)' });
  }
  const digits = typeof cardNumber === 'string' ? cardNumber.replace(/\s+/g, '') : '';
  if (!/^\d{16}$/.test(digits)) {
    return res.status(400).json({ error: 'Card number must be 16 digits' });
  }
  if (!isValidLuhn(digits)) {
    return res.status(400).json({ error: 'Card number is invalid. Please check and try again.' });
  }
  const m = /^(\d{2})\/(\d{2})$/.exec(typeof expiry === 'string' ? expiry.trim() : '');
  if (!m || Number(m[1]) < 1 || Number(m[1]) > 12) {
    return res.status(400).json({ error: 'Expiry must be a valid month in MM/YY format' });
  }
  // A card is valid through the last moment of its expiry month
  const expiresAt = Date.UTC(2000 + Number(m[2]), Number(m[1]), 1) - 1;
  if (expiresAt <= Date.now()) {
    return res.status(400).json({ error: 'This card has already expired' });
  }
  if (!/^\d{3,4}$/.test(typeof cvv === 'string' ? cvv.trim() : '')) {
    return res.status(400).json({ error: 'CVV must be 3 digits (4 for Amex)' });
  }
  if (otp !== OTP_CODE) {
    return res.status(401).json({ error: 'Invalid OTP' });
  }

  const user = state.users[req.username];
  user.cards = user.cards || [];
  const card = {
    id: 'card_' + crypto.randomBytes(4).toString('hex'),
    type,
    last4: digits.slice(-4),
    expiresAt,
  };
  user.cards.push(card);
  res.status(201).json({ message: `${type} card ending ${card.last4} added.`, card: { id: card.id } });
});

app.get('/api/transactions', requireSession, (req, res) => {
  const list = state.transactions
    .filter((t) => t.username === req.username)
    .slice()
    .reverse()
    .map(({ username, day, ...rest }) => rest);
  res.json({ transactions: list });
});

// ---------- Transfers ----------
app.post('/api/transfers', requireSession, (req, res) => {
  const { fromId, toId, amount, otp, idempotencyKey } = req.body || {};

  if (!idempotencyKey) {
    return res.status(400).json({ error: 'Missing idempotency key' });
  }

  // Duplicate submission (e.g. double-click): return the original result, do not transfer again
  const idemKey = `${req.username}:${idempotencyKey}`;
  if (state.idempotency.has(idemKey)) {
    return res.status(200).json(state.idempotency.get(idemKey));
  }

  if (otp !== OTP_CODE) {
    return res.status(401).json({ error: 'Invalid OTP' });
  }

  const amt = Number(amount);
  if (!Number.isInteger(amt) || amt <= 0) {
    return res.status(400).json({ error: 'Amount must be a positive whole number' });
  }

  const user = state.users[req.username];
  const from = user.accounts.find((a) => a.id === fromId);
  const to = user.accounts.find((a) => a.id === toId);
  if (!from || !to) {
    return res.status(400).json({ error: 'Invalid account selected' });
  }
  if (from.id === to.id) {
    return res.status(400).json({ error: 'Source and destination must differ' });
  }
  if (amt > from.balance) {
    return res.status(400).json({ error: `Insufficient balance. Available: ${inr(from.balance)}.` });
  }

  const today = istDay();
  const usedToday = state.transactions
    .filter((t) => t.username === req.username && t.day === today)
    .reduce((sum, t) => sum + t.amount, 0);
  if (usedToday + amt > DAILY_TRANSFER_LIMIT) {
    return res.status(400).json({ error: `Daily limit of ${inr(DAILY_TRANSFER_LIMIT)} reached.` });
  }

  from.balance -= amt;
  to.balance += amt;

  const now = new Date();
  const reference = crypto.randomBytes(6).toString('hex').toUpperCase(); // 12 characters
  state.transactions.push({
    reference,
    username: req.username,
    day: istDay(now),
    date: now.toISOString(),
    fromMasked: maskNumber(from.number),
    toMasked: maskNumber(to.number),
    amount: amt,
    status: 'Completed',
  });

  const response = { reference, message: 'Transfer successful', amount: amt };
  state.idempotency.set(idemKey, response);
  res.status(201).json(response);
});

// ---------- Test support ----------
app.get('/api/health', (req, res) => res.json({ status: 'ok' }));

if (process.env.NODE_ENV !== 'production') {
  // Resets balances, locks, transactions and sessions to seed data (use in test setup)
  app.post('/api/test/reset', (req, res) => {
    resetState();
    res.json({ message: 'Test data reset' });
  });
}

app.use('/api', (req, res) => res.status(404).json({ error: 'Not found' }));

app.listen(PORT, () => {
  console.log(`SampleBank running at http://localhost:${PORT}`);
});
