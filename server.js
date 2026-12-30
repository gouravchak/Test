import express from 'express';
import path from 'node:path';
import { fileURLToPath } from 'node:url';
import { readFileSync, mkdirSync, writeFileSync } from 'node:fs';
import bcrypt from 'bcryptjs';
import jwt from 'jsonwebtoken';
import { randomInt, randomBytes } from 'node:crypto';
import db from './db.js';

const __dirname = path.dirname(fileURLToPath(import.meta.url));

// Tiny .env loader (no extra dependency): existing process env always wins.
try {
  for (const line of readFileSync(path.join(__dirname, '.env'), 'utf8').split(/\r?\n/)) {
    if (line.trim().startsWith('#')) continue;
    const m = line.match(/^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=\s*(.*)\s*$/);
    if (m && !(m[1] in process.env)) process.env[m[1]] = m[2].replace(/^(['"])(.*)\1$/, '$2');
  }
} catch { /* no .env file — rely on real env vars */ }

const app = express();
const PORT = process.env.PORT || 3000;

const JWT_SECRET = process.env.JWT_SECRET || 'garment-dev-secret-change-in-production';
const WHATSAPP_NUMBER = process.env.WHATSAPP_NUMBER || '917044302820'; // store owner's number (international format, no +)
const IS_PROD = process.env.NODE_ENV === 'production';

// Refuse to start live with weak or missing configuration.
if (IS_PROD) {
  const missing = [];
  if (!process.env.JWT_SECRET || process.env.JWT_SECRET.length < 32) missing.push('JWT_SECRET (at least 32 characters)');
  const provider = process.env.OTP_PROVIDER;
  if (provider === 'twilio') missing.push(...['TWILIO_ACCOUNT_SID', 'TWILIO_AUTH_TOKEN', 'TWILIO_FROM'].filter(v => !process.env[v]));
  else if (provider === 'webhook') missing.push('OTP_WEBHOOK_URL');
  else missing.push('OTP_PROVIDER (twilio or webhook)');
  if (missing.length) {
    console.error(`Refusing to start in production — missing env vars: ${missing.join(', ')}.`);
    console.error('Copy .env.example to .env, fill it in, and restart.');
    process.exit(1);
  }
  if (!process.env.WHATSAPP_NUMBER) {
    console.warn(`[config] using default WHATSAPP_NUMBER ${WHATSAPP_NUMBER} — set it in .env to the real store number.`);
  }
}

// Business settings the customer pages need (order form + WhatsApp support link)
app.use(express.json({ limit: '1mb' }));

// Security headers
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'no-referrer');
  res.setHeader('Cross-Origin-Opener-Policy', 'same-origin');
  res.setHeader('Content-Security-Policy',
    "default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline' https://fonts.googleapis.com; font-src https://fonts.gstatic.com; img-src 'self' data: https:; frame-ancestors 'none'; base-uri 'self'");
  next();
});

// Simple in-memory rate limiters (per IP + endpoint) to stop brute-force logins and OTP floods.
function makeRateLimiter(windowMs, max) {
  const hits = new Map();
  setInterval(() => {
    const cutoff = Date.now() - windowMs;
    for (const [key, times] of hits) if (!times.length || times[times.length - 1] < cutoff) hits.delete(key);
  }, windowMs).unref();
  return function limit(req, res, next) {
    const key = `${req.ip} ${req.path}`;
    const now = Date.now();
    const times = (hits.get(key) || []).filter((t) => now - t < windowMs);
    if (times.length >= max) return res.status(429).json({ error: 'Too many requests — please try again in a few minutes.' });
    times.push(now);
    hits.set(key, times);
    next();
  };
}
app.use('/api/auth', makeRateLimiter(15 * 60 * 1000, 40));
app.use('/api/orders', makeRateLimiter(60 * 60 * 1000, 20));
app.get('/api/config', (req, res) => {
  res.json({ whatsappNumber: WHATSAPP_NUMBER, currency: 'INR' });
});

// ---------- Auth helpers ----------
function auth(req, res, next) {
  const header = req.headers.authorization || '';
  const token = header.startsWith('Bearer ') ? header.slice(7) : null;
  if (!token) return res.status(401).json({ error: 'Not authenticated' });
  try {
    req.user = jwt.verify(token, JWT_SECRET, { algorithms: ['HS256'] });
    next();
  } catch {
    res.status(401).json({ error: 'Invalid or expired token' });
  }
}

function adminOnly(req, res, next) {
  const u = db.prepare('SELECT id, name, email, is_admin FROM users WHERE id = ?').get(req.user.id);
  if (!u || !u.is_admin) return res.status(403).json({ error: 'Admin access required' });
  req.user = u;
  next();
}

// ---------- Auth routes ----------
app.post('/api/auth/signup', async (req, res) => {
  const { name, email, password, phone } = req.body || {};
  if (!name || !email || !password) return res.status(400).json({ error: 'Name, email and password are required' });
  if (password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
  const exists = db.prepare('SELECT id FROM users WHERE lower(email) = lower(?)').get(email);
  if (exists) return res.status(409).json({ error: 'An account with this email already exists' });
  const hash = await bcrypt.hash(password, 10);
  const r = db.prepare('INSERT INTO users (name, email, password, phone) VALUES (?, ?, ?, ?)').run(name.trim(), email.trim().toLowerCase(), hash, normPhone(phone));
  const user = db.prepare('SELECT id, name, email, phone, is_admin FROM users WHERE id = ?').get(r.lastInsertRowid);
  res.json({ token: jwt.sign({ id: user.id, name: user.name }, JWT_SECRET, { expiresIn: '7d' }), user });
});

app.post('/api/auth/login', async (req, res) => {
  const { email, password } = req.body || {};
  if (!email || !password) return res.status(400).json({ error: 'Email and password are required' });
  const user = db.prepare('SELECT * FROM users WHERE lower(email) = lower(?)').get(email.trim());
  if (!user || !(await bcrypt.compare(password, user.password))) return res.status(401).json({ error: 'Invalid email or password' });
  const pub = { id: user.id, name: user.name, email: user.email, phone: user.phone, is_admin: !!user.is_admin };
  res.json({ token: jwt.sign({ id: user.id, name: user.name }, JWT_SECRET, { expiresIn: '7d' }), user: pub });
});

app.post('/api/auth/password', auth, async (req, res) => {
  const { current_password, new_password } = req.body || {};
  if (!current_password || !new_password) return res.status(400).json({ error: 'Current and new password are required' });
  if (String(new_password).length < 6) return res.status(400).json({ error: 'New password must be at least 6 characters' });
  const user = db.prepare('SELECT * FROM users WHERE id = ?').get(req.user.id);
  if (!user || !(await bcrypt.compare(current_password, user.password))) return res.status(401).json({ error: 'Current password is incorrect' });
  db.prepare('UPDATE users SET password = ? WHERE id = ?').run(await bcrypt.hash(new_password, 10), user.id);
  res.json({ ok: true });
});

// ---------- OTP routes (phone verification) ----------
// Limits per phone: 60s between requests, max 5 OTPs in any 24h window,
// max 5 wrong attempts per code, codes expire after 5 minutes.
const OTP_TTL_MS = 5 * 60 * 1000;
const OTP_COOLDOWN_MS = 60 * 1000;
const OTP_DAILY_CAP = 5;
const OTP_MAX_ATTEMPTS = 5;
const OTP_DEV_MODE = !process.env.NODE_ENV || process.env.NODE_ENV !== 'production';

function normPhone(input) {
  const d = String(input || '').replace(/\D/g, '');
  if (d.length > 10 && d.startsWith('91')) return d.slice(-10);
  return d.length === 10 ? d : '';
}

function pubUser(user) {
  return { id: user.id, name: user.name, email: user.email, phone: user.phone, is_admin: !!user.is_admin };
}

// Deliver an OTP via the configured provider. Returns true on success.
//   OTP_PROVIDER=dev     (default outside production) — code is returned to the caller as dev_code
//   OTP_PROVIDER=twilio  — Twilio SMS (TWILIO_ACCOUNT_SID / TWILIO_AUTH_TOKEN / TWILIO_FROM)
//   OTP_PROVIDER=webhook — POST the code to OTP_WEBHOOK_URL (for an in-house / MSG91-style sender)
function otpProvider() {
  return process.env.OTP_PROVIDER || (OTP_DEV_MODE ? 'dev' : 'none');
}

async function sendOtp(phone10, code, purpose) {
  const provider = otpProvider();
  if (provider === 'dev') return true; // caller receives dev_code
  const to = '+91' + phone10; // store's phones are Indian; extend to per-user country code if needed
  try {
    if (provider === 'twilio') {
      const sid = process.env.TWILIO_ACCOUNT_SID, tok = process.env.TWILIO_AUTH_TOKEN, from = process.env.TWILIO_FROM;
      const body = new URLSearchParams({ To: to, From: from, Body: `Koyel's Collection ${purpose} OTP: ${code}. Valid 5 min. If you did not request this, ignore it.` });
      const r = await fetch(`https://api.twilio.com/2010-04-01/Accounts/${sid}/Messages.json`, {
        method: 'POST',
        headers: { Authorization: 'Basic ' + Buffer.from(`${sid}:${tok}`).toString('base64'), 'Content-Type': 'application/x-www-form-urlencoded' },
        body,
      });
      if (!r.ok) { console.error(`[OTP] Twilio failed: ${r.status} ${await r.text()}`); return false; }
      return true;
    }
    if (provider === 'webhook') {
      const url = process.env.OTP_WEBHOOK_URL;
      const r = await fetch(url, {
        method: 'POST',
        headers: { 'Content-Type': 'application/json', ...(process.env.OTP_WEBHOOK_TOKEN ? { 'X-OTP-Token': process.env.OTP_WEBHOOK_TOKEN } : {}) },
        body: JSON.stringify({ to, phone: phone10, code, purpose, ttl_seconds: OTP_TTL_MS / 1000 }),
      });
      if (!r.ok) { console.error(`[OTP] Webhook failed: ${r.status}`); return false; }
      return true;
    }
  } catch (e) {
    console.error('[OTP] delivery error:', e.message);
    return false;
  }
  return false; // unknown provider
}

app.post('/api/auth/otp/request', async (req, res) => {
  const { phone, purpose, payload } = req.body || {};
  if (!['signup', 'login'].includes(purpose)) return res.status(400).json({ error: "purpose must be 'signup' or 'login'" });
  const p = normPhone(phone);
  if (!p) return res.status(400).json({ error: 'Enter a valid 10-digit mobile number' });

  const last = db.prepare('SELECT created_at FROM otp_codes WHERE phone = ? ORDER BY id DESC LIMIT 1').get(p);
  if (last && Date.now() - new Date(last.created_at).getTime() < OTP_COOLDOWN_MS) {
    const wait = Math.ceil((OTP_COOLDOWN_MS - (Date.now() - new Date(last.created_at).getTime())) / 1000);
    return res.status(429).json({ error: `You requested an OTP recently — try again in ${wait}s` });
  }
  const dayStart = new Date(Date.now() - 24 * 60 * 60 * 1000).toISOString();
  const used = db.prepare('SELECT COUNT(*) c FROM otp_codes WHERE phone = ? AND created_at >= ?').get(p, dayStart).c;
  if (used >= OTP_DAILY_CAP) return res.status(429).json({ error: 'Daily OTP limit reached for this number. Try again tomorrow.' });

  if (purpose === 'login') {
    const user = db.prepare('SELECT id, name, email, phone, is_admin FROM users WHERE phone = ?').get(p);
    if (!user) return res.status(404).json({ error: 'No account found for this mobile number' });
  }

  let payloadJson = null;
  let userId = null;
  if (purpose === 'signup') {
    if (!payload?.name || !payload?.email || !payload?.password) return res.status(400).json({ error: 'Name, email and password are required' });
    if (payload.password.length < 6) return res.status(400).json({ error: 'Password must be at least 6 characters' });
    const email = payload.email.trim().toLowerCase();
    if (db.prepare('SELECT id FROM users WHERE lower(email) = lower(?)').get(email)) {
      return res.status(409).json({ error: 'An account with this email already exists' });
    }
    payloadJson = JSON.stringify({ name: payload.name.trim(), email, hash: await bcrypt.hash(payload.password, 10) });
  } else {
    const user = db.prepare('SELECT id FROM users WHERE phone = ?').get(p);
    userId = user.id;
  }

  const code = String(randomInt(0, 1000000)).padStart(6, '0');
  const now = new Date().toISOString();
  db.prepare('DELETE FROM otp_codes WHERE phone = ? AND purpose = ?').run(p, purpose);
  const ins = db.prepare('INSERT INTO otp_codes (phone, code, purpose, payload, user_id, expires_at, created_at) VALUES (?, ?, ?, ?, ?, ?, ?)');
  const insResult = ins.run(p, code, purpose, payloadJson, userId, new Date(Date.now() + OTP_TTL_MS).toISOString(), now);

  // Deliver the OTP. In production the code is only delivered — never returned to the caller.
  const delivered = await sendOtp(p, code, purpose);
  if (!delivered) {
    db.prepare('DELETE FROM otp_codes WHERE id = ?').run(insResult.lastInsertRowid);
    return res.status(503).json({ error: 'Could not send the OTP right now. Please try again in a minute.' });
  }
  const body = { ok: true, expires_in: OTP_TTL_MS / 1000, resend_after: OTP_COOLDOWN_MS / 1000, phone: p };
  if (otpProvider() === 'dev') body.dev_code = code; // convenience only — dev provider; production sends by SMS
  res.json(body);
});

app.post('/api/auth/otp/verify', (req, res) => {
  const { phone, code, purpose } = req.body || {};
  const p = normPhone(phone);
  if (!p || !['signup', 'login'].includes(purpose)) return res.status(400).json({ error: 'Phone, code and purpose are required' });

  const row = db.prepare('SELECT * FROM otp_codes WHERE phone = ? AND purpose = ? ORDER BY id DESC LIMIT 1').get(p, purpose);
  if (!row) return res.status(400).json({ error: 'No OTP requested for this mobile number' });
  if (new Date(row.expires_at).getTime() < Date.now()) {
    db.prepare('DELETE FROM otp_codes WHERE id = ?').run(row.id);
    return res.status(400).json({ error: 'That OTP has expired — request a new one' });
  }
  if (row.attempts >= OTP_MAX_ATTEMPTS) {
    db.prepare('DELETE FROM otp_codes WHERE id = ?').run(row.id);
    return res.status(429).json({ error: 'Too many wrong attempts — request a new OTP' });
  }
  if (String(code || '').trim() !== row.code) {
    db.prepare('UPDATE otp_codes SET attempts = attempts + 1 WHERE id = ?').run(row.id);
    return res.status(401).json({ error: 'Incorrect OTP code' });
  }

  db.prepare('DELETE FROM otp_codes WHERE id = ?').run(row.id);
  let user;
  if (purpose === 'signup') {
    const data = JSON.parse(row.payload);
    const dup = db.prepare('SELECT id FROM users WHERE lower(email) = lower(?)').get(data.email);
    if (dup) return res.status(409).json({ error: 'An account with this email already exists' });
    const r = db.prepare('INSERT INTO users (name, email, password, phone) VALUES (?, ?, ?, ?)').run(data.name, data.email, data.hash, p);
    user = db.prepare('SELECT id, name, email, phone, is_admin FROM users WHERE id = ?').get(r.lastInsertRowid);
  } else {
    user = db.prepare('SELECT id, name, email, phone, is_admin FROM users WHERE id = ?').get(row.user_id);
  }
  if (!user) return res.status(404).json({ error: 'Account not found' });
  res.json({ token: jwt.sign({ id: user.id, name: user.name }, JWT_SECRET, { expiresIn: '7d' }), user: pubUser(user) });
});

// ---------- Product routes ----------
app.get('/api/products', (req, res) => {
  const { category, search } = req.query;
  let sql = 'SELECT * FROM products WHERE is_active = 1';
  const params = [];
  if (category && category !== 'all') { sql += ' AND category = ?'; params.push(category); }
  if (search) { sql += ' AND name LIKE ?'; params.push(`%${search}%`); }
  sql += ' ORDER BY created_at DESC';
  res.json(db.prepare(sql).all(...params));
});

app.get('/api/products/categories', (req, res) => {
  res.json(db.prepare("SELECT name FROM categories ORDER BY name").all().map(r => r.name));
});

app.get('/api/products/:id', (req, res) => {
  const p = db.prepare('SELECT * FROM products WHERE id = ? AND is_active = 1').get(req.params.id);
  if (!p) return res.status(404).json({ error: 'Product not found' });
  res.json(p);
});

// ---------- Order routes ----------
// Customers check out by placing an order; payment is confirmed by the admin
// over WhatsApp (no online payment gateway on this site).
app.post('/api/orders', auth, (req, res) => {
  const { items, customer_name, customer_phone, customer_email, customer_address, notes } = req.body || {};
  if (!Array.isArray(items) || items.length === 0) return res.status(400).json({ error: 'Cart is empty' });
  if (!customer_name || !customer_phone || !customer_address) return res.status(400).json({ error: 'Name, phone and address are required' });

  const total = items.reduce((sum, it) => {
    const p = db.prepare('SELECT price FROM products WHERE id = ? AND is_active = 1').get(it.product_id);
    if (!p) throw Object.assign(new Error(`Product ${it.product_id} no longer available`), { status: 400 });
    return sum + p.price * Number(it.quantity || 1);
  }, 0);

  const r = db.prepare(`INSERT INTO orders (user_id, customer_name, customer_phone, customer_email, customer_address, notes, total, status, payment_method)
    VALUES (?, ?, ?, ?, ?, ?, ?, 'pending', 'whatsapp')`).run(req.user.id, customer_name, customer_phone, customer_email || '', customer_address, notes || '', total);
  const orderId = r.lastInsertRowid;
  const insertItem = db.prepare('INSERT INTO order_items (order_id, product_id, product_name, size, quantity, unit_price) VALUES (?, ?, ?, ?, ?, ?)');
  for (const it of items) {
    const p = db.prepare('SELECT name, price FROM products WHERE id = ? AND is_active = 1').get(it.product_id);
    if (!p) throw Object.assign(new Error(`Product ${it.product_id} no longer available`), { status: 400 });
    insertItem.run(orderId, it.product_id, p.name, it.size || '', Number(it.quantity || 1), p.price);
  }
  const stock = db.prepare('UPDATE products SET stock = MAX(stock - ?, 0) WHERE id = ? AND is_active = 1');
  for (const it of items) if (it.product_id) stock.run(Number(it.quantity || 1), it.product_id);

  res.json({
    order_id: orderId,
    total,
    status: 'pending',
    payment: {
      method: 'whatsapp',
      message: 'Your order is placed! Payment is confirmed by our team via WhatsApp. Send this message to complete payment:',
      wa_link: `https://wa.me/${WHATSAPP_NUMBER}?text=${encodeURIComponent(`Hello! I just placed order #${orderId} on Koyel's Collection. Amount: ₹${total.toFixed(2)}. Please confirm payment.`)}`,
    },
  });
});

app.get('/api/orders/mine', auth, (req, res) => {
  const rows = db.prepare(`SELECT o.*, (SELECT json_group_array(json_object('product_name', oi.product_name, 'size', COALESCE(oi.size, ''), 'quantity', oi.quantity, 'unit_price', oi.unit_price)) FROM order_items oi WHERE oi.order_id = o.id) AS items
    FROM orders o WHERE o.user_id = ? ORDER BY o.created_at DESC`).all(req.user.id);
  res.json(rows.map(o => ({ ...o, items: JSON.parse(o.items || '[]') })));
});

// ---------- Admin routes ----------
app.get('/api/admin/orders', auth, adminOnly, (req, res) => {
  const { status } = req.query;
  let sql = `SELECT o.*, (SELECT json_group_array(json_object('product_name', oi.product_name, 'size', COALESCE(oi.size,''), 'quantity', oi.quantity, 'unit_price', oi.unit_price)) FROM order_items oi WHERE oi.order_id = o.id) AS items FROM orders o`;
  const params = [];
  if (status && status !== 'all') { sql += ' WHERE o.status = ?'; params.push(status); }
  sql += ' ORDER BY o.created_at DESC';
  res.json(db.prepare(sql).all(...params).map(o => ({ ...o, items: JSON.parse(o.items || '[]') })));
});

app.get('/api/admin/stats', auth, adminOnly, (req, res) => {
  res.json({
    pending: db.prepare("SELECT COUNT(*) c FROM orders WHERE status = 'pending'").get().c,
    confirmed: db.prepare("SELECT COUNT(*) c FROM orders WHERE status = 'confirmed'").get().c,
    cancelled: db.prepare("SELECT COUNT(*) c FROM orders WHERE status = 'cancelled'").get().c,
    revenue: db.prepare("SELECT COALESCE(SUM(total),0) s FROM orders WHERE status = 'confirmed'").get().s,
    customers: db.prepare('SELECT COUNT(DISTINCT user_id) c FROM orders').get().c,
  });
});

// Sales report: 30-day confirmed-revenue series, status breakdown, top products.
app.get('/api/admin/sales', auth, adminOnly, (req, res) => {
  const by_status = db.prepare('SELECT status, COUNT(*) c, COALESCE(SUM(total),0) revenue FROM orders GROUP BY status').all();
  const rows = db.prepare(`SELECT date(created_at) d, COUNT(*) orders, COALESCE(SUM(total),0) revenue
    FROM orders WHERE status = 'confirmed' AND date(created_at) >= date('now', '-29 days')
    GROUP BY date(created_at)`).all();
  const dailyMap = Object.fromEntries(rows.map((r) => [r.d, r]));
  const daily = [];
  for (let i = 29; i >= 0; i--) {
    const d = new Date(Date.now() - i * 864e5).toISOString().slice(0, 10);
    const r = dailyMap[d] || { orders: 0, revenue: 0 };
    daily.push({ date: d, orders: r.orders, revenue: r.revenue });
  }
  const top_products = db.prepare(`
    SELECT oi.product_name, SUM(oi.quantity) units, SUM(oi.unit_price * oi.quantity) revenue
    FROM order_items oi JOIN orders o ON o.id = oi.order_id
    WHERE o.status = 'confirmed'
    GROUP BY oi.product_name ORDER BY revenue DESC LIMIT 10`).all();
  res.json({ daily, by_status, top_products });
});

// Customer interaction: registered customers with spend summary + WhatsApp contact link.
app.get('/api/admin/customers', auth, adminOnly, (req, res) => {
  const rows = db.prepare(`
    SELECT u.id, u.name, u.email, u.phone, u.created_at AS joined_at,
      COUNT(o.id) AS orders,
      SUM(CASE WHEN o.status = 'confirmed' THEN 1 ELSE 0 END) AS confirmed,
      COALESCE(SUM(CASE WHEN o.status = 'confirmed' THEN o.total END), 0) AS spent,
      COALESCE(SUM(CASE WHEN o.status = 'pending' THEN o.total END), 0) AS pending_amount,
      MAX(o.created_at) AS last_order_at
    FROM users u LEFT JOIN orders o ON o.user_id = u.id
    WHERE u.is_admin = 0
    GROUP BY u.id
    ORDER BY COALESCE(MAX(o.created_at), u.created_at) DESC`).all();
  res.json(rows.map((u) => {
    const phone = String(u.phone || '').replace(/[^0-9]/g, '');
    return { ...u, confirmed: u.confirmed || 0, wa_link: phone
      ? `https://wa.me/${phone}?text=${encodeURIComponent(`Hi ${u.name}, this is Koyel's Collection, Kolkata. `)}`
      : null };
  }));
});

// Full order history for a single customer.
app.get('/api/admin/customers/:id/orders', auth, adminOnly, (req, res) => {
  const u = db.prepare('SELECT id, name FROM users WHERE id = ? AND is_admin = 0').get(req.params.id);
  if (!u) return res.status(404).json({ error: 'Customer not found' });
  const rows = db.prepare(`SELECT o.*, (SELECT json_group_array(json_object('product_name', oi.product_name, 'size', COALESCE(oi.size,''), 'quantity', oi.quantity, 'unit_price', oi.unit_price)) FROM order_items oi WHERE oi.order_id = o.id) AS items
    FROM orders o WHERE o.user_id = ? ORDER BY o.created_at DESC`).all(u.id);
  res.json(rows.map((o) => ({ ...o, items: JSON.parse(o.items || '[]') })));
});

// Admin confirms (or cancels) an order after verifying payment on WhatsApp.
app.post('/api/admin/orders/:id/status', auth, adminOnly, (req, res) => {
  const { status } = req.body || {};
  if (!['pending', 'confirmed', 'cancelled'].includes(status)) return res.status(400).json({ error: 'Invalid status' });
  const o = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!o) return res.status(404).json({ error: 'Order not found' });
  const now = new Date().toISOString();
  db.prepare('UPDATE orders SET status = ?, whatsapp_confirmed_at = ? WHERE id = ?').run(status, status === 'confirmed' ? now : null, o.id);
  res.json({ ok: true, order: { ...o, status, whatsapp_confirmed_at: status === 'confirmed' ? now : null } });
});

// WhatsApp deep link so the admin can open the chat and confirm payment with the customer.
app.get('/api/admin/orders/:id/whatsapp', auth, adminOnly, (req, res) => {
  const o = db.prepare('SELECT * FROM orders WHERE id = ?').get(req.params.id);
  if (!o) return res.status(404).json({ error: 'Order not found' });
  const phone = o.customer_phone.replace(/[^0-9]/g, '');
  res.json({ wa_link: `https://wa.me/${phone}?text=${encodeURIComponent(`Order #${o.id} confirmation: ₹${o.total.toFixed(2)} — status: ${o.status}. Please confirm payment to complete your order.`)}` });
});

// ---------- Admin category management ----------
app.get('/api/admin/categories', auth, adminOnly, (req, res) => {
  const rows = db.prepare(`
    SELECT name, (SELECT COUNT(*) FROM products WHERE category = c.name) AS product_count
    FROM categories c
    ORDER BY name`).all();
  res.json(rows);
});

app.post('/api/admin/categories', auth, adminOnly, (req, res) => {
  const { name } = req.body || {};
  if (!name || !name.trim()) return res.status(400).json({ error: 'Category name is required' });
  try {
    db.prepare('INSERT INTO categories (name) VALUES (?)').run(name.trim());
    res.json({ ok: true });
  } catch (e) {
    if (e.message.includes('UNIQUE')) return res.status(409).json({ error: 'Category already exists' });
    throw e;
  }
});

app.delete('/api/admin/categories/:name', auth, adminOnly, (req, res) => {
  const name = decodeURIComponent(req.params.name);
  db.prepare('UPDATE products SET category = ? WHERE category = ?').run('Uncategorized', name);
  db.prepare('DELETE FROM categories WHERE name = ?').run(name);
  res.json({ ok: true });
});

// ---------- Admin product management ----------
const UPLOAD_DIR = path.join(__dirname, 'public', 'uploads');
const ALLOWED_IMAGE = {
  'image/png': '.png',
  'image/jpeg': '.jpg',
  'image/webp': '.webp',
  'image/gif': '.gif',
  'image/svg+xml': '.svg',
};
const MAX_UPLOAD = 5 * 1024 * 1024; // 5MB raw (base64 inflates ~33%)

// Upload an image from the admin's PC. Accepts { data } = a data URL (base64).
// Writes a copy under public/uploads/ and returns its web-served path.
app.post('/api/admin/upload', auth, adminOnly, express.json({ limit: '8mb' }), (req, res) => {
  const dataUrl = String((req.body && req.body.data) || '');
  const m = dataUrl.match(/^data:(image\/[a-z0-9.+-]+);base64,(.*)$/s);
  if (!m) return res.status(400).json({ error: 'Send a base64 image data URL.' });
  const ext = ALLOWED_IMAGE[m[1]] || null;
  if (!ext) return res.status(400).json({ error: 'Only PNG, JPG, WEBP, GIF or SVG images are allowed.' });
  const buf = Buffer.from(m[2], 'base64');
  if (!buf.length) return res.status(400).json({ error: 'The image file is empty.' });
  if (buf.length > MAX_UPLOAD) return res.status(400).json({ error: 'Image too large — keep it under 5MB.' });
  mkdirSync(UPLOAD_DIR, { recursive: true });
  const fname = `img-${randomBytes(8).toString('hex')}${ext}`;
  const target = path.join(UPLOAD_DIR, fname);
  // Guard: the resolved path must stay inside UPLOAD_DIR.
  if (!path.resolve(target).startsWith(path.resolve(UPLOAD_DIR) + path.sep)) return res.status(500).json({ error: 'Could not save the image.' });
  writeFileSync(target, buf);
  res.json({ path: `uploads/${fname}` });
});

app.post('/api/admin/products', auth, adminOnly, (req, res) => {
  const { name, category, price, currency = 'INR', description = '', image = '', sizes = 'S,M,L,XL', stock = 0 } = req.body || {};
  if (!name || !category || price == null) return res.status(400).json({ error: 'Name, category and price are required' });
  const r = db.prepare('INSERT INTO products (name, category, price, currency, description, image, sizes, stock) VALUES (?, ?, ?, ?, ?, ?, ?, ?)')
    .run(name, category, Number(price), currency, description, image, sizes, Number(stock));
  res.json(db.prepare('SELECT * FROM products WHERE id = ?').get(r.lastInsertRowid));
});

app.put('/api/admin/products/:id', auth, adminOnly, (req, res) => {
  const p = db.prepare('SELECT * FROM products WHERE id = ?').get(req.params.id);
  if (!p) return res.status(404).json({ error: 'Product not found' });
  const f = (k, d) => req.body && req.body[k] !== undefined ? req.body[k] : d;
  db.prepare('UPDATE products SET name=?, category=?, price=?, currency=?, description=?, image=?, sizes=?, stock=?, is_active=? WHERE id=?')
    .run(f('name', p.name), f('category', p.category), Number(f('price', p.price)), f('currency', p.currency), f('description', p.description),
      f('image', p.image), f('sizes', p.sizes), Number(f('stock', p.stock)), f('is_active', p.is_active) ? 1 : 0, p.id);
  res.json(db.prepare('SELECT * FROM products WHERE id = ?').get(p.id));
});

app.delete('/api/admin/products/:id', auth, adminOnly, (req, res) => {
  db.prepare('DELETE FROM products WHERE id = ?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/admin/products', auth, adminOnly, (req, res) => {
  res.json(db.prepare('SELECT * FROM products ORDER BY created_at DESC').all());
});

// ---------- Static frontend ----------
app.use(express.static(path.join(__dirname, 'public')));
app.use((err, req, res, next) => {
  if (!err) return next(err);
  const status = err.status || 500;
  console.error(err);
  // Internal 5xx details are logged only; client-facing 4xx messages are safe to show.
  res.status(status).json({ error: status < 500 || !IS_PROD ? err.message || 'Error' : 'Server error' });
});

// ---------- Seed demo data on first run ----------
function seed() {
  const count = db.prepare('SELECT COUNT(*) c FROM products').get().c;
  if (count > 0) {
    // Ensure categories table is populated from existing products if empty
    db.exec(`INSERT OR IGNORE INTO categories (name) SELECT DISTINCT category FROM products WHERE category IS NOT NULL AND category != ''`);
    return;
  }
  const seedProduct = db.prepare(`INSERT INTO products (name, category, price, description, image, sizes, stock) VALUES (?, ?, ?, ?, ?, ?, ?)`);
  const S = 'S,M,L,XL';
  seedProduct.run('Banarasi Silk Saree', 'Sarees', 4999, 'Pure Banarasi silk saree with handwoven zari body and rich pallu. Wedding and festive favourite.', 'images/banarasi-silk-saree.svg', 'Free Size', 15);
  seedProduct.run('Chikankari Cotton Kurti', 'Kurtis', 1499, 'Hand-chikankari cotton kurti, breathable, with side slits and contrast piping. Everyday and office wear.', 'images/chikankari-kurti.svg', S, 25);
  seedProduct.run('Anarkali Flared Suit', 'Suits', 3499, 'Georgette Anarkali suit with flowing A-line flared skirt, slim churidar and net dupatta. Occasion wear.', 'images/anarkali-suit.svg', S, 20);
  seedProduct.run('Lehenga Choli Set', 'Lehengas', 8999, 'Embroidered lehenga choli set with heavily worked bodice, full skirt and matching dupatta. Bridal and party wear.', 'images/lehenga-choli.svg', S, 10);
  seedProduct.run('Georgette Printed Dupatta', 'Dupattas', 899, 'Lightweight georgette dupatta with delicate print, soft drape. A finishing touch to any outfit.', 'images/georgette-dupatta.svg', 'Free Size', 40);
  seedProduct.run('Palm-Leaf Blouse', 'Blouses', 699, 'Comfortable woven-fabric blouse, adjustable back, available in six shades. The everyday essential.', 'images/palm-leaf-blouse.svg', S, 50);
  seedProduct.run('Kathbeli Tunic Kurta', 'Kurtis', 1799, 'Cropped tunic kurta in soft katbeli weave, with side slits and a relaxed fit. Pair with leggings or churidar.', 'images/kathbeli-tunic-kurta.svg', S, 30);
  seedProduct.run('Zari-Work Festive Suit', 'Suits', 5499, 'Zari-wrought festive suit with structured kameez and straight palazzo, ready for celebrations.', 'images/zari-festive-suit.svg', S, 18);
  db.exec(`INSERT OR IGNORE INTO categories (name) SELECT DISTINCT category FROM products`);
  const adminHash = bcrypt.hashSync('admin123', 10);
  db.prepare('INSERT INTO users (name, email, password, phone, is_admin) VALUES (?, ?, ?, ?, 1)')
    .run('Koyels Collection Admin', 'admin@koyelcollection.in', adminHash, '9800000000');
  console.log('Seeded demo products and admin account (admin@koyelcollection.in / admin123)');
}
seed();

app.listen(PORT, () => console.log(`Koyel's Collection running at http://localhost:${PORT}`));
