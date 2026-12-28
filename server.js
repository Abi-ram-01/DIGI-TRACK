'use strict';

const http = require('node:http');
const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

// Load .env file if present (without overriding existing environment variables)
(function loadEnvFile() {
  const envPath = path.join(__dirname, '.env');
  if (!fs.existsSync(envPath)) return;
  try {
    const lines = fs.readFileSync(envPath, 'utf8').split(/\r?\n/);
    for (const raw of lines) {
      const line = raw.trim();
      if (!line || line.startsWith('#')) continue;
      const eq = line.indexOf('=');
      if (eq === -1) continue;
      const key = line.slice(0, eq).trim();
      let val = line.slice(eq + 1).trim();
      if ((val.startsWith('"') && val.endsWith('"')) || (val.startsWith("'") && val.endsWith("'"))) {
        val = val.slice(1, -1);
      }
      if (key && process.env[key] === undefined) {
        process.env[key] = val;
      }
    }
  } catch (err) {
    console.warn('Warning: could not read .env file:', err.message);
  }
})();

const MONGODB_URI = process.env.MONGODB_URI || '';
const MONGODB_DB = process.env.MONGODB_DB || 'aurelia2027';
let mongoStateCol = null;
let mongoSaveTimer = null;

const PORT = Number(process.env.PORT || 3000);
const ROOT_DIR = __dirname;
const DATA_DIR = path.join(ROOT_DIR, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const CONFIG_FILE = path.join(DATA_DIR, 'config.json');

const SESSION_COOKIE = 'aurelia_session';
const ADMIN_COOKIE = 'aurelia_admin';
const SESSION_TTL_MS = 1000 * 60 * 60 * 24 * 30; // 30 days
const ADMIN_TTL_MS = 1000 * 60 * 60 * 12; // 12 hours
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

// Ensure data directory exists
if (!fs.existsSync(DATA_DIR)) {
  fs.mkdirSync(DATA_DIR, { recursive: true });
}

function loadOrCreateConfig() {
  let cfg = {};
  if (fs.existsSync(CONFIG_FILE)) {
    try { cfg = JSON.parse(fs.readFileSync(CONFIG_FILE, 'utf8')); } catch {}
  }
  let changed = false;
  if (!cfg.sessionSecret) {
    cfg.sessionSecret = crypto.randomBytes(32).toString('hex');
    changed = true;
  }
  if (!cfg.adminPasswordHash) {
    const initialPw = process.env.ADMIN_PASSWORD || crypto.randomBytes(6).toString('base64url');
    cfg.adminPasswordHash = hashPassword(initialPw);
    cfg._generatedAdminPw = process.env.ADMIN_PASSWORD ? undefined : initialPw;
    changed = true;
  }
  if (changed) {
    const toSave = { sessionSecret: cfg.sessionSecret, adminPasswordHash: cfg.adminPasswordHash };
    atomicWriteJson(CONFIG_FILE, toSave);
  }
  return {
    sessionSecret: process.env.SESSION_SECRET || cfg.sessionSecret,
    adminPasswordHash: process.env.ADMIN_PASSWORD ? hashPassword(process.env.ADMIN_PASSWORD) : cfg.adminPasswordHash,
    generatedAdminPw: cfg._generatedAdminPw
  };
}

function atomicWriteJson(filePath, obj) {
  const tmp = `${filePath}.${process.pid}.${Date.now()}.tmp`;
  fs.writeFileSync(tmp, JSON.stringify(obj, null, 2), 'utf8');
  fs.renameSync(tmp, filePath);
}

function hashPassword(password) {
  const salt = crypto.randomBytes(16).toString('hex');
  const derived = crypto.scryptSync(String(password), salt, 64).toString('hex');
  return `${salt}:${derived}`;
}

function verifyPassword(password, storedHash) {
  if (!storedHash || typeof storedHash !== 'string' || !storedHash.includes(':')) return false;
  const [salt, keyHex] = storedHash.split(':');
  const derived = crypto.scryptSync(String(password), salt, 64);
  const storedBuf = Buffer.from(keyHex, 'hex');
  if (derived.length !== storedBuf.length) return false;
  return crypto.timingSafeEqual(derived, storedBuf);
}

function sha256(str) {
  return crypto.createHash('sha256').update(String(str)).digest('hex');
}

function generateLicenseCode(prefix = 'AUR') {
  const bytes = crypto.randomBytes(16);
  const groups = [];
  for (let g = 0; g < 4; g++) {
    let seg = '';
    for (let i = 0; i < 4; i++) {
      seg += KEY_ALPHABET[bytes[g * 4 + i] % KEY_ALPHABET.length];
    }
    groups.push(seg);
  }
  return `${prefix}-${groups.join('-')}`;
}

function signToken(payload, secret) {
  const body = Buffer.from(JSON.stringify(payload), 'utf8').toString('base64url');
  const sig = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  return `${body}.${sig}`;
}

function verifyToken(token, secret) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const parts = token.split('.');
  if (parts.length !== 2) return null;
  const [body, sig] = parts;
  const expected = crypto.createHmac('sha256', secret).update(body).digest('base64url');
  const sigBuf = Buffer.from(sig);
  const expBuf = Buffer.from(expected);
  if (sigBuf.length !== expBuf.length || !crypto.timingSafeEqual(sigBuf, expBuf)) return null;
  try {
    const payload = JSON.parse(Buffer.from(body, 'base64url').toString('utf8'));
    if (!payload.exp || Date.now() > payload.exp) return null;
    return payload;
  } catch {
    return null;
  }
}

const config = loadOrCreateConfig();

// Database load / initialization
function loadDb() {
  if (fs.existsSync(DB_FILE)) {
    try {
      const parsed = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
      return {
        licenses: parsed.licenses || {},
        users: parsed.users || {},
        userData: parsed.userData || {},
        audit: Array.isArray(parsed.audit) ? parsed.audit : []
      };
    } catch (e) {
      console.error('[DB] Failed to parse db.json, backing up and reinitializing:', e.message);
      try { fs.copyFileSync(DB_FILE, `${DB_FILE}.corrupt.${Date.now()}`); } catch {}
    }
  }
  const fresh = { licenses: {}, users: {}, userData: {}, audit: [] };
  // Seed one owner starter key for immediate first-run verification
  const ownerKey = generateLicenseCode('AUR');
  fresh.licenses[ownerKey] = {
    code: ownerKey,
    plan: 'lifetime',
    maxDevices: 3,
    boundEmail: null,
    allowedEmail: null,
    devices: [],
    revoked: false,
    expiresAt: null,
    note: 'Owner Starter Key (auto-generated on first boot)',
    createdAt: new Date().toISOString(),
    activatedAt: null,
    userId: null
  };
  fresh.audit.push({
    at: new Date().toISOString(),
    event: 'system_init',
    detail: `Initialized database and created starter key ${maskKey(ownerKey)}`
  });
  atomicWriteJson(DB_FILE, fresh);
  console.log('\n============================================================');
  console.log('  AURELIA 2027 — FIRST-TIME SETUP CREDENTIALS');
  console.log('============================================================');
  console.log(`  Starter License Key : ${ownerKey}`);
  if (config.generatedAdminPw) {
    console.log(`  Admin Panel Password: ${config.generatedAdminPw}`);
  } else {
    console.log('  Admin Panel Password: (set via ADMIN_PASSWORD env var)');
  }
  console.log('  Keep these safe! You can generate more keys in /admin');
  console.log('============================================================\n');
  return fresh;
}

const db = loadDb();

function saveDb() {
  if (db.audit.length > 500) {
    db.audit = db.audit.slice(-500);
  }
  atomicWriteJson(DB_FILE, db);
  if (mongoStateCol) {
    clearTimeout(mongoSaveTimer);
    mongoSaveTimer = setTimeout(() => {
      mongoStateCol.updateOne(
        { _id: 'main' },
        {
          $set: {
            licenses: db.licenses,
            users: db.users,
            userData: db.userData,
            audit: db.audit,
            updatedAt: new Date()
          }
        },
        { upsert: true }
      ).catch((err) => {
        console.error('[MONGODB] Failed to sync state:', err.message);
      });
    }, 150);
  }
}

function logAudit(event, detail, meta = {}) {
  db.audit.push({ at: new Date().toISOString(), event, detail, ...meta });
}

function maskKey(code) {
  if (!code || code.length < 10) return '****';
  return `${code.slice(0, 8)}-••••-${code.slice(-4)}`;
}

function normalizeEmail(email) {
  return String(email || '').trim().toLowerCase();
}

function normalizeKey(code) {
  return String(code || '').trim().toUpperCase().replace(/[^A-Z0-9-]/g, '');
}

function isValidEmail(email) {
  return /^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email);
}

// Simple sliding-window rate limiter
const rateBuckets = new Map();
function checkRateLimit(bucketKey, maxRequests, windowMs) {
  const now = Date.now();
  const list = (rateBuckets.get(bucketKey) || []).filter((t) => now - t < windowMs);
  if (list.length >= maxRequests) {
    rateBuckets.set(bucketKey, list);
    return false;
  }
  list.push(now);
  rateBuckets.set(bucketKey, list);
  return true;
}

setInterval(() => {
  const now = Date.now();
  for (const [k, list] of rateBuckets.entries()) {
    const alive = list.filter((t) => now - t < 15 * 60 * 1000);
    if (alive.length === 0) rateBuckets.delete(k);
    else rateBuckets.set(k, alive);
  }
}, 5 * 60 * 1000).unref();

// Helpers
function getClientIp(req) {
  const fwd = req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.length > 0) return fwd.split(',')[0].trim();
  return req.socket?.remoteAddress || 'unknown';
}

function isHttps(req) {
  return req.headers['x-forwarded-proto'] === 'https' || req.socket?.encrypted;
}

function parseCookies(req) {
  const header = req.headers.cookie;
  const out = {};
  if (!header) return out;
  for (const part of header.split(';')) {
    const idx = part.indexOf('=');
    if (idx === -1) continue;
    const k = part.slice(0, idx).trim();
    const v = decodeURIComponent(part.slice(idx + 1).trim());
    out[k] = v;
  }
  return out;
}

function setCookie(res, req, name, value, maxAgeMs) {
  const flags = [
    `${name}=${encodeURIComponent(value)}`,
    'Path=/',
    'HttpOnly',
    'SameSite=Lax',
    `Max-Age=${Math.floor(maxAgeMs / 1000)}`
  ];
  if (isHttps(req)) flags.push('Secure');
  const existing = res.getHeader('Set-Cookie');
  const next = Array.isArray(existing) ? [...existing, flags.join('; ')] : (existing ? [existing, flags.join('; ')] : [flags.join('; ')]);
  res.setHeader('Set-Cookie', next);
}

function clearCookie(res, req, name) {
  setCookie(res, req, name, '', 0);
}

function applySecurityHeaders(res, req) {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  res.setHeader('Referrer-Policy', 'strict-origin-when-cross-origin');
  res.setHeader('Permissions-Policy', 'camera=(), microphone=(), geolocation=()');
  if (isHttps(req)) {
    res.setHeader('Strict-Transport-Security', 'max-age=31536000; includeSubDomains');
  }
}

function sendJson(res, req, status, data) {
  applySecurityHeaders(res, req);
  res.setHeader('Content-Type', 'application/json; charset=utf-8');
  res.setHeader('Cache-Control', 'no-store');
  res.statusCode = status;
  res.end(JSON.stringify(data));
}

function readJsonBody(req, maxBytes = 65536) {
  return new Promise((resolve, reject) => {
    let size = 0;
    const chunks = [];
    req.on('data', (chunk) => {
      size += chunk.length;
      if (size > maxBytes) {
        reject(Object.assign(new Error('Payload too large'), { status: 413 }));
        req.destroy();
        return;
      }
      chunks.push(chunk);
    });
    req.on('end', () => {
      if (chunks.length === 0) return resolve({});
      try {
        resolve(JSON.parse(Buffer.concat(chunks).toString('utf8')));
      } catch {
        reject(Object.assign(new Error('Invalid JSON payload'), { status: 400 }));
      }
    });
    req.on('error', reject);
  });
}

function isLicenseExpired(lic) {
  if (!lic.expiresAt) return false;
  return Date.now() > new Date(lic.expiresAt).getTime();
}

function getAuthenticatedSession(req) {
  const cookies = parseCookies(req);
  const token = cookies[SESSION_COOKIE];
  const payload = verifyToken(token, config.sessionSecret);
  if (!payload) return { ok: false, reason: 'NO_SESSION' };

  const user = db.users[payload.uid];
  if (!user) return { ok: false, reason: 'USER_NOT_FOUND' };
  if ((user.tokenVersion || 1) !== payload.ver) return { ok: false, reason: 'SESSION_REVOKED' };

  const lic = db.licenses[user.licenseCode];
  if (!lic) return { ok: false, reason: 'LICENSE_NOT_FOUND' };
  if (lic.revoked) return { ok: false, reason: 'LICENSE_REVOKED' };
  if (isLicenseExpired(lic)) return { ok: false, reason: 'LICENSE_EXPIRED' };

  // Ensure the device binding is still valid (not released/reset by admin)
  const devStillBound = lic.devices.some((d) => d.hash === payload.devHash);
  if (!devStillBound) return { ok: false, reason: 'DEVICE_UNBOUND' };

  return { ok: true, user, lic, devHash: payload.devHash };
}

function requireAdmin(req) {
  const auth = req.headers.authorization;
  if (typeof auth === 'string' && auth.startsWith('Bearer ')) {
    const candidate = auth.slice(7).trim();
    if (verifyPassword(candidate, config.adminPasswordHash)) return true;
  }
  const cookies = parseCookies(req);
  const payload = verifyToken(cookies[ADMIN_COOKIE], config.sessionSecret);
  return Boolean(payload && payload.role === 'admin');
}

function serializeUserResponse(user, lic, devHash) {
  return {
    id: user.id,
    name: user.name,
    email: user.email,
    license: {
      codeMasked: maskKey(lic.code),
      plan: lic.plan,
      maxDevices: lic.maxDevices,
      devicesUsed: lic.devices.length,
      expiresAt: lic.expiresAt,
      activatedAt: lic.activatedAt,
      currentDeviceLabel: (lic.devices.find((d) => d.hash === devHash) || {}).label || 'This device',
      devices: lic.devices.map((d) => ({
        id: d.hash.slice(0, 10),
        label: d.label,
        addedAt: d.addedAt,
        lastSeenAt: d.lastSeenAt,
        isCurrent: d.hash === devHash
      }))
    }
  };
}

// Explicit static file allowlist (never serve db.json, server.js, etc.)
const STATIC_ALLOWLIST = {
  '/': { file: 'index.html', mime: 'text/html; charset=utf-8', cache: 'no-cache' },
  '/index.html': { file: 'index.html', mime: 'text/html; charset=utf-8', cache: 'no-cache' },
  '/admin': { file: 'admin.html', mime: 'text/html; charset=utf-8', cache: 'no-cache' },
  '/admin.html': { file: 'admin.html', mime: 'text/html; charset=utf-8', cache: 'no-cache' },
  '/manifest.json': { file: 'manifest.json', mime: 'application/manifest+json; charset=utf-8', cache: 'public, max-age=3600' },
  '/sw.js': { file: 'sw.js', mime: 'application/javascript; charset=utf-8', cache: 'no-cache' },
  '/icon.svg': { file: 'icon.svg', mime: 'image/svg+xml', cache: 'public, max-age=86400' }
};

function serveStatic(res, req, entry) {
  const fullPath = path.join(ROOT_DIR, entry.file);
  if (!fs.existsSync(fullPath)) {
    applySecurityHeaders(res, req);
    res.statusCode = 404;
    res.end('Not found');
    return;
  }
  applySecurityHeaders(res, req);
  res.setHeader('Content-Type', entry.mime);
  res.setHeader('Cache-Control', entry.cache);
  res.statusCode = 200;
  fs.createReadStream(fullPath).pipe(res);
}

// HTTP Server
const server = http.createServer(async (req, res) => {
  const url = new URL(req.url || '/', `http://${req.headers.host || 'localhost'}`);
  const pathname = url.pathname;
  const method = req.method || 'GET';
  const ip = getClientIp(req);

  try {
    // Health check
    if (pathname === '/api/health' && method === 'GET') {
      return sendJson(res, req, 200, { ok: true, service: 'aurelia-2027', time: new Date().toISOString() });
    }

    // ---------- PUBLIC USER LICENSE ACTIVATION ----------
    if (pathname === '/api/license/activate' && method === 'POST') {
      if (!checkRateLimit(`act:${ip}`, 15, 10 * 60 * 1000)) {
        return sendJson(res, req, 429, { error: 'Too many activation attempts. Please wait a few minutes.' });
      }
      const body = await readJsonBody(req);
      const email = normalizeEmail(body.email);
      const code = normalizeKey(body.licenseKey);
      const password = String(body.password || '');
      const name = String(body.name || '').trim().slice(0, 60) || email.split('@')[0];
      const deviceId = String(body.deviceId || '').trim().slice(0, 128);
      const deviceLabel = String(body.deviceLabel || 'Web Browser').trim().slice(0, 80);

      if (!isValidEmail(email)) return sendJson(res, req, 400, { error: 'Please enter a valid email address.' });
      if (!code || code.length < 10) return sendJson(res, req, 400, { error: 'Please enter a valid license key.' });
      if (password.length < 6) return sendJson(res, req, 400, { error: 'Password must be at least 6 characters.' });
      if (!deviceId) return sendJson(res, req, 400, { error: 'Missing device fingerprint. Please reload the page.' });

      let lic = db.licenses[code];
      if (!lic && mongoStateCol) {
        try {
          const remote = await mongoStateCol.findOne({ _id: 'main' }, { projection: { licenses: 1 } });
          if (remote && remote.licenses && remote.licenses[code]) {
            db.licenses[code] = remote.licenses[code];
            lic = db.licenses[code];
          }
        } catch (err) {
          console.error('[MONGODB] Failed to refresh license lookup:', err.message);
        }
      }
      if (!lic) {
        logAudit('activate_failed', `Invalid key attempt (${maskKey(code)}) for ${email}`, { ip });
        saveDb();
        return sendJson(res, req, 403, { error: 'Invalid license key. Double-check your purchase email.' });
      }
      if (lic.revoked) {
        logAudit('activate_blocked', `Revoked key attempt (${maskKey(code)})`, { ip });
        saveDb();
        return sendJson(res, req, 403, { error: 'This license key has been revoked by the seller.' });
      }
      if (isLicenseExpired(lic)) {
        return sendJson(res, req, 403, { error: 'This license key has expired. Contact support to renew.' });
      }
      if (lic.allowedEmail && normalizeEmail(lic.allowedEmail) !== email) {
        return sendJson(res, req, 403, { error: 'This license key is reserved for a different buyer email.' });
      }
      if (lic.boundEmail && lic.boundEmail !== email) {
        logAudit('activate_email_mismatch', `Key ${maskKey(code)} already bound; attempted by ${email}`, { ip });
        saveDb();
        return sendJson(res, req, 403, { error: 'This license key is already registered to another email. Use Sign In instead.' });
      }

      const devHash = sha256(`${deviceId}:${config.sessionSecret}`);
      const existingDev = lic.devices.find((d) => d.hash === devHash);

      // If key already bound to this email, require password check (prevent hijacking)
      if (lic.userId && db.users[lic.userId]) {
        const existingUser = db.users[lic.userId];
        if (!verifyPassword(password, existingUser.passwordHash)) {
          return sendJson(res, req, 403, { error: 'This license is already activated. Please use the Sign In tab with your password.' });
        }
        if (!existingDev) {
          if (lic.devices.length >= lic.maxDevices) {
            logAudit('device_limit_hit', `Device limit reached for ${email} (${maskKey(code)})`, { ip });
            saveDb();
            return sendJson(res, req, 403, {
              error: `Device limit reached (${lic.devices.length}/${lic.maxDevices}). Release an old device from Settings or ask support to reset.`
            });
          }
          lic.devices.push({ hash: devHash, label: deviceLabel, addedAt: new Date().toISOString(), lastSeenAt: new Date().toISOString() });
        } else {
          existingDev.lastSeenAt = new Date().toISOString();
        }
        saveDb();
        const token = signToken({ uid: existingUser.id, lic: lic.code, devHash, ver: existingUser.tokenVersion || 1, exp: Date.now() + SESSION_TTL_MS }, config.sessionSecret);
        setCookie(res, req, SESSION_COOKIE, token, SESSION_TTL_MS);
        return sendJson(res, req, 200, {
          user: serializeUserResponse(existingUser, lic, devHash),
          state: db.userData[existingUser.id] || null
        });
      }

      // Fresh activation!
      const emailTaken = Object.values(db.users).some((u) => u.email === email);
      if (emailTaken) {
        return sendJson(res, req, 409, { error: 'An account already exists with this email. Sign in with your existing account.' });
      }

      const userId = 'u_' + crypto.randomUUID();
      const user = {
        id: userId,
        email,
        name,
        passwordHash: hashPassword(password),
        licenseCode: lic.code,
        tokenVersion: 1,
        createdAt: new Date().toISOString()
      };
      db.users[userId] = user;
      lic.boundEmail = email;
      lic.userId = userId;
      lic.activatedAt = new Date().toISOString();
      lic.devices.push({ hash: devHash, label: deviceLabel, addedAt: new Date().toISOString(), lastSeenAt: new Date().toISOString() });

      logAudit('license_activated', `Key ${maskKey(lic.code)} activated by ${email} (${deviceLabel})`, { ip });
      saveDb();

      const token = signToken({ uid: userId, lic: lic.code, devHash, ver: 1, exp: Date.now() + SESSION_TTL_MS }, config.sessionSecret);
      setCookie(res, req, SESSION_COOKIE, token, SESSION_TTL_MS);
      return sendJson(res, req, 201, {
        user: serializeUserResponse(user, lic, devHash),
        state: null
      });
    }

    // ---------- USER SIGN IN ----------
    if (pathname === '/api/auth/login' && method === 'POST') {
      if (!checkRateLimit(`login:${ip}`, 20, 10 * 60 * 1000)) {
        return sendJson(res, req, 429, { error: 'Too many login attempts. Please wait a few minutes.' });
      }
      const body = await readJsonBody(req);
      const email = normalizeEmail(body.email);
      const password = String(body.password || '');
      const deviceId = String(body.deviceId || '').trim().slice(0, 128);
      const deviceLabel = String(body.deviceLabel || 'Web Browser').trim().slice(0, 80);

      const user = Object.values(db.users).find((u) => u.email === email);
      if (!user || !verifyPassword(password, user.passwordHash)) {
        return sendJson(res, req, 401, { error: 'Invalid email or password.' });
      }

      const lic = db.licenses[user.licenseCode];
      if (!lic || lic.revoked) {
        return sendJson(res, req, 403, { error: 'Your license has been revoked. Contact support.' });
      }
      if (isLicenseExpired(lic)) {
        return sendJson(res, req, 403, { error: 'Your license has expired. Contact support to renew.' });
      }
      if (!deviceId) return sendJson(res, req, 400, { error: 'Missing device fingerprint.' });

      const devHash = sha256(`${deviceId}:${config.sessionSecret}`);
      const existingDev = lic.devices.find((d) => d.hash === devHash);
      if (!existingDev) {
        if (lic.devices.length >= lic.maxDevices) {
          logAudit('device_limit_hit', `Login blocked (device limit ${lic.devices.length}/${lic.maxDevices}) for ${email}`, { ip });
          saveDb();
          return sendJson(res, req, 403, {
            error: `Device limit reached (${lic.devices.length}/${lic.maxDevices} devices bound). Release an old device on that device or ask support to reset.`
          });
        }
        lic.devices.push({ hash: devHash, label: deviceLabel, addedAt: new Date().toISOString(), lastSeenAt: new Date().toISOString() });
      } else {
        existingDev.lastSeenAt = new Date().toISOString();
      }
      logAudit('user_login', `${email} signed in (${deviceLabel})`, { ip });
      saveDb();

      const token = signToken({ uid: user.id, lic: lic.code, devHash, ver: user.tokenVersion || 1, exp: Date.now() + SESSION_TTL_MS }, config.sessionSecret);
      setCookie(res, req, SESSION_COOKIE, token, SESSION_TTL_MS);
      return sendJson(res, req, 200, {
        user: serializeUserResponse(user, lic, devHash),
        state: db.userData[user.id] || null
      });
    }

    // ---------- USER LOGOUT ----------
    if (pathname === '/api/auth/logout' && method === 'POST') {
      clearCookie(res, req, SESSION_COOKIE);
      return sendJson(res, req, 200, { ok: true });
    }

    // ---------- SESSION CHECK & BOOTSTRAP ----------
    if (pathname === '/api/auth/me' && method === 'GET') {
      const auth = getAuthenticatedSession(req);
      if (!auth.ok) {
        clearCookie(res, req, SESSION_COOKIE);
        return sendJson(res, req, 401, { error: 'Not authenticated', reason: auth.reason });
      }
      const dev = auth.lic.devices.find((d) => d.hash === auth.devHash);
      if (dev) dev.lastSeenAt = new Date().toISOString();
      return sendJson(res, req, 200, {
        user: serializeUserResponse(auth.user, auth.lic, auth.devHash),
        state: db.userData[auth.user.id] || null
      });
    }

    // ---------- CLOUD STATE SYNC ----------
    if (pathname === '/api/state' && method === 'PUT') {
      const auth = getAuthenticatedSession(req);
      if (!auth.ok) {
        clearCookie(res, req, SESSION_COOKIE);
        return sendJson(res, req, 401, { error: 'Session invalid or license revoked', reason: auth.reason });
      }
      const body = await readJsonBody(req, 2 * 1024 * 1024); // 2 MB max
      if (!body || typeof body !== 'object' || !body.state || typeof body.state !== 'object') {
        return sendJson(res, req, 400, { error: 'Invalid state payload' });
      }
      const payload = {
        ...body.state,
        _syncedAt: new Date().toISOString()
      };
      db.userData[auth.user.id] = payload;
      // Optionally keep display name synced
      const ownerName = payload?.settings?.owner;
      if (typeof ownerName === 'string' && ownerName.trim()) {
        auth.user.name = ownerName.trim().slice(0, 60);
      }
      saveDb();
      return sendJson(res, req, 200, { ok: true, syncedAt: payload._syncedAt });
    }

    // ---------- USER SELF-RELEASE DEVICE ----------
    if (pathname === '/api/devices/release' && method === 'POST') {
      const auth = getAuthenticatedSession(req);
      if (!auth.ok) return sendJson(res, req, 401, { error: 'Not authenticated' });
      const body = await readJsonBody(req);
      const targetId = String(body.deviceIdPrefix || '');
      const idx = auth.lic.devices.findIndex((d) => d.hash.slice(0, 10) === targetId || (!targetId && d.hash === auth.devHash));
      if (idx === -1) return sendJson(res, req, 404, { error: 'Device not found' });
      const removed = auth.lic.devices.splice(idx, 1)[0];
      logAudit('device_released', `${auth.user.email} released device "${removed.label}"`, { ip });
      saveDb();
      if (removed.hash === auth.devHash) {
        clearCookie(res, req, SESSION_COOKIE);
      }
      return sendJson(res, req, 200, { ok: true, releasedCurrent: removed.hash === auth.devHash });
    }

    // ---------- ADMIN AUTH ----------
    if (pathname === '/api/admin/login' && method === 'POST') {
      if (!checkRateLimit(`admin:${ip}`, 10, 15 * 60 * 1000)) {
        return sendJson(res, req, 429, { error: 'Too many admin login attempts. Wait 15 minutes.' });
      }
      const body = await readJsonBody(req);
      if (!verifyPassword(body.password || '', config.adminPasswordHash)) {
        logAudit('admin_login_failed', `Failed admin login from ${ip}`, { ip });
        saveDb();
        return sendJson(res, req, 401, { error: 'Invalid admin password.' });
      }
      const token = signToken({ role: 'admin', exp: Date.now() + ADMIN_TTL_MS }, config.sessionSecret);
      setCookie(res, req, ADMIN_COOKIE, token, ADMIN_TTL_MS);
      return sendJson(res, req, 200, { ok: true });
    }

    if (pathname === '/api/admin/logout' && method === 'POST') {
      clearCookie(res, req, ADMIN_COOKIE);
      return sendJson(res, req, 200, { ok: true });
    }

    // ---------- ADMIN PROTECTED ROUTES ----------
    if (pathname.startsWith('/api/admin/')) {
      if (!requireAdmin(req)) {
        return sendJson(res, req, 401, { error: 'Admin authentication required' });
      }

      if (pathname === '/api/admin/overview' && method === 'GET') {
        const licenses = Object.values(db.licenses).sort((a, b) => (b.createdAt || '').localeCompare(a.createdAt || ''));
        const activeCount = licenses.filter((l) => l.activatedAt && !l.revoked && !isLicenseExpired(l)).length;
        const unusedCount = licenses.filter((l) => !l.activatedAt && !l.revoked).length;
        const revokedCount = licenses.filter((l) => l.revoked).length;
        return sendJson(res, req, 200, {
          stats: {
            totalKeys: licenses.length,
            activeLicenses: activeCount,
            unusedKeys: unusedCount,
            revokedKeys: revokedCount,
            totalUsers: Object.keys(db.users).length
          },
          licenses: licenses.map((l) => ({
            ...l,
            expired: isLicenseExpired(l),
            devicesUsed: l.devices.length,
            devices: l.devices.map((d) => ({ id: d.hash.slice(0, 10), label: d.label, addedAt: d.addedAt, lastSeenAt: d.lastSeenAt }))
          })),
          audit: db.audit.slice(-60).reverse()
        });
      }

      if (pathname === '/api/admin/keys' && method === 'POST') {
        const body = await readJsonBody(req);
        const count = Math.min(100, Math.max(1, Number(body.count || 1)));
        const plan = ['pro', 'team', 'lifetime', 'annual'].includes(body.plan) ? body.plan : 'pro';
        const maxDevices = Math.min(10, Math.max(1, Number(body.maxDevices || 2)));
        const expiresDays = Number(body.expiresDays || 0);
        const allowedEmail = body.allowedEmail ? normalizeEmail(body.allowedEmail) : null;
        const note = String(body.note || '').trim().slice(0, 120);

        if (allowedEmail && !isValidEmail(allowedEmail)) {
          return sendJson(res, req, 400, { error: 'Allowed email is not valid.' });
        }

        const created = [];
        for (let i = 0; i < count; i++) {
          let code;
          do { code = generateLicenseCode('AUR'); } while (db.licenses[code]);
          const entry = {
            code,
            plan,
            maxDevices,
            boundEmail: null,
            allowedEmail: count === 1 ? allowedEmail : null,
            devices: [],
            revoked: false,
            expiresAt: expiresDays > 0 ? new Date(Date.now() + expiresDays * 86400 * 1000).toISOString() : null,
            note,
            createdAt: new Date().toISOString(),
            activatedAt: null,
            userId: null
          };
          db.licenses[code] = entry;
          created.push(entry);
        }
        logAudit('keys_generated', `Generated ${count} ${plan} key(s) (maxDevices=${maxDevices})`, { ip });
        saveDb();
        return sendJson(res, req, 201, { created });
      }

      const revokeMatch = pathname.match(/^\/api\/admin\/keys\/([A-Z0-9-]+)\/revoke$/i);
      if (revokeMatch && method === 'POST') {
        const code = normalizeKey(revokeMatch[1]);
        const lic = db.licenses[code];
        if (!lic) return sendJson(res, req, 404, { error: 'Key not found' });
        const body = await readJsonBody(req);
        lic.revoked = typeof body.revoked === 'boolean' ? body.revoked : !lic.revoked;
        if (lic.revoked && lic.userId && db.users[lic.userId]) {
          db.users[lic.userId].tokenVersion = (db.users[lic.userId].tokenVersion || 1) + 1;
        }
        logAudit(lic.revoked ? 'key_revoked' : 'key_restored', `${maskKey(code)} ${lic.revoked ? 'revoked' : 'restored'}`, { ip });
        saveDb();
        return sendJson(res, req, 200, { ok: true, revoked: lic.revoked });
      }

      const resetMatch = pathname.match(/^\/api\/admin\/keys\/([A-Z0-9-]+)\/reset-devices$/i);
      if (resetMatch && method === 'POST') {
        const code = normalizeKey(resetMatch[1]);
        const lic = db.licenses[code];
        if (!lic) return sendJson(res, req, 404, { error: 'Key not found' });
        lic.devices = [];
        if (lic.userId && db.users[lic.userId]) {
          db.users[lic.userId].tokenVersion = (db.users[lic.userId].tokenVersion || 1) + 1;
        }
        logAudit('devices_reset', `Reset all bound devices for ${maskKey(code)}`, { ip });
        saveDb();
        return sendJson(res, req, 200, { ok: true });
      }

      const deleteMatch = pathname.match(/^\/api\/admin\/keys\/([A-Z0-9-]+)$/i);
      if (deleteMatch && method === 'DELETE') {
        const code = normalizeKey(deleteMatch[1]);
        const lic = db.licenses[code];
        if (!lic) return sendJson(res, req, 404, { error: 'Key not found' });
        if (lic.userId && db.users[lic.userId]) {
          return sendJson(res, req, 400, { error: 'Cannot delete an activated key. Revoke it instead.' });
        }
        delete db.licenses[code];
        logAudit('key_deleted', `Deleted unused key ${maskKey(code)}`, { ip });
        saveDb();
        return sendJson(res, req, 200, { ok: true });
      }

      return sendJson(res, req, 404, { error: 'Admin endpoint not found' });
    }

    // ---------- STATIC ALLOWLIST ----------
    const staticEntry = STATIC_ALLOWLIST[pathname];
    if (staticEntry && method === 'GET') {
      return serveStatic(res, req, staticEntry);
    }

    applySecurityHeaders(res, req);
    res.statusCode = 404;
    res.end('Not found');
  } catch (err) {
    const status = err.status || 500;
    console.error(`[ERROR] ${method} ${pathname}:`, err.message);
    if (!res.headersSent) {
      sendJson(res, req, status, { error: status === 500 ? 'Internal server error' : err.message });
    }
  }
});

async function startServer() {
  if (MONGODB_URI) {
    try {
      const { MongoClient } = require('mongodb');
      const client = new MongoClient(MONGODB_URI);
      await client.connect();
      const mdb = client.db(MONGODB_DB);
      mongoStateCol = mdb.collection('state');
      const remote = await mongoStateCol.findOne({ _id: 'main' });
      if (remote) {
        db.licenses = remote.licenses || {};
        db.users = remote.users || {};
        db.userData = remote.userData || {};
        db.audit = Array.isArray(remote.audit) ? remote.audit : [];
        console.log(`[MONGODB] Connected to Atlas (${MONGODB_DB}) and loaded existing state.`);
      } else {
        await mongoStateCol.updateOne(
          { _id: 'main' },
          {
            $set: {
              licenses: db.licenses,
              users: db.users,
              userData: db.userData,
              audit: db.audit,
              updatedAt: new Date()
            }
          },
          { upsert: true }
        );
        console.log(`[MONGODB] Connected to Atlas (${MONGODB_DB}) and seeded initial data from db.json.`);
      }
    } catch (err) {
      mongoStateCol = null;
      console.error('[MONGODB] Connection failed, falling back to local data/db.json:', err.message);
    }
  } else {
    console.log('[DB] MONGODB_URI not set — using local data/db.json.');
  }

  server.listen(PORT, () => {
    console.log(`AURELIA 2027 server running at http://localhost:${PORT}`);
    console.log(`Seller Admin Panel available at http://localhost:${PORT}/admin`);
  });
}

startServer();
