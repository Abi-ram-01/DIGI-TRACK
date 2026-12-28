'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const PORT = Number(process.env.PORT || 4000);
const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, 'data');
const STORE_FILE = path.join(DATA_DIR, 'store.json');
const ADMIN_PASSWORD = process.env.STORE_ADMIN_PASSWORD || 'admin2027';
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

// Load .env from storefront/.env or parent d:\2027-base\.env
(function loadEnv() {
  for (const envPath of [path.join(ROOT_DIR, '.env'), path.join(ROOT_DIR, '..', '.env')]) {
    if (!fs.existsSync(envPath)) continue;
    try {
      for (const raw of fs.readFileSync(envPath, 'utf8').split(/\r?\n/)) {
        const line = raw.trim();
        if (!line || line.startsWith('#')) continue;
        const eq = line.indexOf('=');
        if (eq === -1) continue;
        const key = line.slice(0, eq).trim();
        let val = line.slice(eq + 1).trim();
        if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
          val = val.slice(1, -1);
        }
        if (key && process.env[key] === undefined) process.env[key] = val;
      }
    } catch {}
  }
})();

const MONGODB_URI = process.env.MONGODB_URI || '';
const MONGODB_DB = process.env.MONGODB_DB || 'aurelia2027';

// Register issued license key in DigiTrack's MongoDB Atlas & local db.json
async function registerLicenseInDigiTrack({ licenseKey, customerEmail, customerName, productName }) {
  const entry = {
    code: licenseKey,
    plan: 'lifetime',
    maxDevices: 3,
    boundEmail: null,
    allowedEmail: customerEmail.toLowerCase(),
    devices: [],
    revoked: false,
    expiresAt: null,
    note: `Storefront order for ${customerName} (${productName})`,
    createdAt: new Date().toISOString(),
    activatedAt: null,
    userId: null
  };

  // 1. Sync to MongoDB Atlas (so Render DigiTrack accepts it immediately)
  if (MONGODB_URI) {
    try {
      let MongoClient;
      try {
        ({ MongoClient } = require('mongodb'));
      } catch {
        ({ MongoClient } = require(path.join(ROOT_DIR, '..', 'node_modules', 'mongodb')));
      }
      const client = new MongoClient(MONGODB_URI);
      await client.connect();
      const col = client.db(MONGODB_DB).collection('state');
      await col.updateOne(
        { _id: 'main' },
        { $set: { [`licenses.${licenseKey}`]: entry, updatedAt: new Date() } },
        { upsert: true }
      );
      await client.close();
      console.log(`[DIGITRACK SYNC] Registered ${licenseKey} in MongoDB Atlas.`);
    } catch (err) {
      console.error('[DIGITRACK SYNC] MongoDB error:', err.message);
    }
  }

  // 2. Also update parent local data/db.json if it exists
  const localDbPath = path.join(ROOT_DIR, '..', 'data', 'db.json');
  if (fs.existsSync(localDbPath)) {
    try {
      const db = JSON.parse(fs.readFileSync(localDbPath, 'utf8'));
      db.licenses = db.licenses || {};
      db.licenses[licenseKey] = entry;
      fs.writeFileSync(localDbPath, JSON.stringify(db, null, 2));
      console.log(`[DIGITRACK SYNC] Registered ${licenseKey} in local db.json.`);
    } catch (err) {
      console.error('[DIGITRACK SYNC] Local db.json error:', err.message);
    }
  }
}

if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function generateLicenseKey(prefix = 'AUR') {
  const seg = () => Array.from({ length: 4 }, () => KEY_ALPHABET[crypto.randomInt(0, KEY_ALPHABET.length)]).join('');
  return `${prefix}-${seg()}-${seg()}-${seg()}-${seg()}`;
}

function loadStore() {
  if (fs.existsSync(STORE_FILE)) {
    try {
      return JSON.parse(fs.readFileSync(STORE_FILE, 'utf8'));
    } catch {}
  }
  const initial = {
    products: [
      {
        id: 'digitrack-2027',
        name: 'DigiTrack 2027',
        category: 'Productivity App',
        tagline: '365-Day Integrity Canvas, Daily Checkpoints & Verified Habits',
        description: 'Ship daily, verify every checkpoint with proof, track streaks, and paint all 365 days of 2027 green. Works on desktop & mobile as an installable PWA with cloud sync.',
        price: 499,
        currency: 'INR',
        prefix: 'AUR',
        status: 'live',
        featured: true,
        appUrl: 'https://digi-track-sj6l.onrender.com/',
        features: [
          '365-Dot Integrity Canvas (Spiral, Rings, Diamond, Heatmap)',
          '2-Step Verified Daily Checkpoints & Recurring Habits',
          'Auto-synced Analytics, Streaks & Milestones',
          'Cloud Sync + Mobile PWA + Lifetime Access'
        ]
      },
      {
        id: 'edu-masterclass',
        name: 'Focused Study Blueprint',
        category: 'Education Course',
        tagline: 'Structured exam & skill-building system for students',
        description: 'A practical course on deep work blocks, spaced repetition, and weekly progress reviews paired with DigiTrack templates.',
        price: 799,
        currency: 'INR',
        prefix: 'EDU',
        status: 'coming_soon',
        featured: false,
        appUrl: '#',
        features: [
          '6 Structured Video Modules',
          'Downloadable Study Schedules',
          'Active Recall Checklists',
          'Lifetime Updates'
        ]
      },
      {
        id: 'creator-kit',
        name: 'Creator Launch Kit',
        category: 'Digital Toolkit',
        tagline: 'Launch & monetize your own digital products fast',
        description: 'Templates, pricing calculators, landing page blueprints, and launch checklists to ship your next digital product.',
        price: 999,
        currency: 'INR',
        prefix: 'KIT',
        status: 'coming_soon',
        featured: false,
        appUrl: '#',
        features: [
          'High-Converting Landing Page Templates',
          'Launch Day Checklist',
          'Email Delivery Flow Guide',
          'Commercial License'
        ]
      }
    ],
    orders: []
  };
  fs.writeFileSync(STORE_FILE, JSON.stringify(initial, null, 2));
  return initial;
}

let store = loadStore();

function saveStore() {
  fs.writeFileSync(STORE_FILE, JSON.stringify(store, null, 2));
}

function sendJson(res, status, data) {
  res.writeHead(status, { 'Content-Type': 'application/json; charset=utf-8' });
  res.end(JSON.stringify(data));
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let body = '';
    req.on('data', (chunk) => {
      body += chunk;
      if (body.length > 1e6) req.destroy();
    });
    req.on('end', () => {
      try {
        resolve(body ? JSON.parse(body) : {});
      } catch (err) {
        reject(err);
      }
    });
    req.on('error', reject);
  });
}

function isAdmin(req) {
  const token = req.headers['x-admin-password'] || '';
  return token === ADMIN_PASSWORD;
}

// Optional: send real email if RESEND_API_KEY is configured
async function sendLicenseEmail({ to, name, productName, licenseKey, appUrl }) {
  const apiKey = process.env.RESEND_API_KEY;
  const from = process.env.EMAIL_FROM || 'DigiHub <onboarding@resend.dev>';
  if (!apiKey) {
    console.log(`[EMAIL MOCK] To: ${to} | Product: ${productName} | License Key: ${licenseKey}`);
    return { sent: false, mode: 'mock' };
  }
  try {
    const html = `
      <div style="font-family:Inter,Arial,sans-serif;max-width:520px;margin:auto;padding:24px;background:#0b0f17;color:#f8fafc;border-radius:16px;">
        <h2 style="margin:0 0 8px;">Thank you, ${name}!</h2>
        <p style="color:#94a3b8;font-size:14px;">Your payment for <strong>${productName}</strong> is confirmed. Here is your personal license key:</p>
        <div style="background:#111827;border:1px solid #10b981;border-radius:12px;padding:16px;text-align:center;margin:20px 0;">
          <div style="font-size:11px;color:#94a3b8;letter-spacing:1px;text-transform:uppercase;">License Key</div>
          <div style="font-family:monospace;font-size:20px;font-weight:700;color:#34d399;margin-top:6px;">${licenseKey}</div>
        </div>
        <p style="color:#94a3b8;font-size:13px;">Open the app, choose <strong>Activate License</strong>, enter your email and this key, and create your own password.</p>
        <a href="${appUrl}" style="display:inline-block;margin-top:12px;padding:12px 20px;background:#10b981;color:#020617;font-weight:700;text-decoration:none;border-radius:10px;">Open ${productName} →</a>
      </div>
    `;
    const resp = await fetch('https://api.resend.com/emails', {
      method: 'POST',
      headers: {
        Authorization: `Bearer ${apiKey}`,
        'Content-Type': 'application/json'
      },
      body: JSON.stringify({ from, to: [to], subject: `Your ${productName} License Key`, html })
    });
    if (!resp.ok) {
      const text = await resp.text();
      console.error('[EMAIL ERROR]', text);
      return { sent: false, mode: 'error', error: text };
    }
    return { sent: true, mode: 'resend' };
  } catch (err) {
    console.error('[EMAIL ERROR]', err.message);
    return { sent: false, mode: 'error', error: err.message };
  }
}

const server = http.createServer(async (req, res) => {
  const url = new URL(req.url, `http://${req.headers.host}`);
  const pathname = url.pathname;
  const method = req.method;

  try {
    // Public: list products
    if (pathname === '/api/products' && method === 'GET') {
      return sendJson(res, 200, { products: store.products });
    }

    // Public: checkout / complete order & issue license key
    if (pathname === '/api/orders/checkout' && method === 'POST') {
      const body = await readBody(req);
      const { productId, name, email } = body;
      const product = store.products.find((p) => p.id === productId);
      if (!product) return sendJson(res, 404, { error: 'Product not found.' });
      if (product.status !== 'live') return sendJson(res, 400, { error: 'This product is coming soon.' });
      if (!name || !email || !email.includes('@')) {
        return sendJson(res, 400, { error: 'Please enter a valid name and email address.' });
      }

      const licenseKey = generateLicenseKey(product.prefix || 'AUR');
      const order = {
        id: 'ORD-' + Date.now().toString(36).toUpperCase(),
        productId: product.id,
        productName: product.name,
        customerName: name.trim(),
        customerEmail: email.trim().toLowerCase(),
        amount: product.price,
        currency: product.currency || 'INR',
        licenseKey,
        status: 'paid',
        createdAt: new Date().toISOString()
      };

      store.orders.unshift(order);
      saveStore();

      // Sync the new license key into DigiTrack (MongoDB Atlas + local db.json)
      if (product.prefix === 'AUR' || product.id === 'digitrack-2027') {
        await registerLicenseInDigiTrack({
          licenseKey,
          customerEmail: order.customerEmail,
          customerName: order.customerName,
          productName: product.name
        });
      }

      const emailResult = await sendLicenseEmail({
        to: order.customerEmail,
        name: order.customerName,
        productName: product.name,
        licenseKey,
        appUrl: product.appUrl
      });

      return sendJson(res, 201, {
        order,
        appUrl: product.appUrl,
        emailStatus: emailResult
      });
    }

    // Admin: list orders
    if (pathname === '/api/admin/orders' && method === 'GET') {
      if (!isAdmin(req)) return sendJson(res, 401, { error: 'Unauthorized' });
      return sendJson(res, 200, { orders: store.orders });
    }

    // Admin: add new product
    if (pathname === '/api/admin/products' && method === 'POST') {
      if (!isAdmin(req)) return sendJson(res, 401, { error: 'Unauthorized' });
      const body = await readBody(req);
      const { name, category, tagline, description, price, currency, prefix, status, appUrl, features } = body;
      if (!name || !price) return sendJson(res, 400, { error: 'Product name and price are required.' });
      const product = {
        id: name.toLowerCase().replace(/[^a-z0-9]+/g, '-') + '-' + Date.now().toString(36).slice(-4),
        name: String(name).trim(),
        category: String(category || 'Digital Product').trim(),
        tagline: String(tagline || '').trim(),
        description: String(description || '').trim(),
        price: Number(price),
        currency: String(currency || 'INR').trim(),
        prefix: String(prefix || 'DIG').toUpperCase().replace(/[^A-Z0-9]/g, '').slice(0, 4) || 'DIG',
        status: status === 'live' ? 'live' : 'coming_soon',
        featured: false,
        appUrl: String(appUrl || '#').trim(),
        features: Array.isArray(features)
          ? features
          : String(features || '').split('\n').map((s) => s.trim()).filter(Boolean)
      };
      store.products.push(product);
      saveStore();
      return sendJson(res, 201, { product });
    }

    // Admin: delete product
    if (pathname.startsWith('/api/admin/products/') && method === 'DELETE') {
      if (!isAdmin(req)) return sendJson(res, 401, { error: 'Unauthorized' });
      const id = pathname.split('/').pop();
      store.products = store.products.filter((p) => p.id !== id);
      saveStore();
      return sendJson(res, 200, { ok: true });
    }

    // Static pages
    if (pathname === '/' || pathname === '/index.html') {
      const html = fs.readFileSync(path.join(ROOT_DIR, 'index.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }
    if (pathname === '/admin' || pathname === '/admin.html') {
      const html = fs.readFileSync(path.join(ROOT_DIR, 'admin.html'));
      res.writeHead(200, { 'Content-Type': 'text/html; charset=utf-8' });
      return res.end(html);
    }

    res.writeHead(404);
    res.end('Not found');
  } catch (err) {
    console.error('[ERROR]', err);
    sendJson(res, 500, { error: 'Internal server error' });
  }
});

server.listen(PORT, () => {
  console.log(`DigiHub Storefront running at http://localhost:${PORT}`);
  console.log(`Storefront Admin Panel at   http://localhost:${PORT}/admin`);
  console.log(`Default Admin Password:     ${ADMIN_PASSWORD}`);
});
