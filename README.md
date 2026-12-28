# DIGI-TRACK — Commercial Digital Product Suite

End-to-end **Daily Checkpoint & 365-Dot Integrity Tracker** with **real server-side license verification, device-limit locking, cloud sync, seller admin console, and installable PWA support**.

> **Why this prevents free copying:** A plain HTML file on its own can always be inspected or copied by anyone. By hosting `server.js` on your own domain and selling **license keys**, every user must verify a valid key against your server, bind their account to their email, and stay within your device limit (default `2` devices per buyer). Revoked or leaked keys lose access immediately.

---

## Quick Start (Local)

Requires Node.js 18+ (zero external npm packages needed!).

```bash
node server.js
```

On first launch, the terminal prints:
- Your **Starter License Key** (`AUR-XXXX-XXXX-XXXX-XXXX`)
- Your **Admin Panel Password**

Open:
- **User App:** `http://localhost:3000`
- **Seller Admin Console:** `http://localhost:3000/admin`

---

## Selling This as a Digital Product

1. **Deploy the server** to any Node.js host (Render, Railway, Fly.io, DigitalOcean, VPS):
   - Start command: `node server.js`
   - Environment variables:
     - `PORT` (provided automatically by most hosts)
     - `ADMIN_PASSWORD` — strong password for `/admin`
     - `SESSION_SECRET` — long random string for signed session cookies
   - Attach a persistent disk/volume to the `data/` folder so `db.json` and `config.json` persist across restarts.
2. **Generate license keys** using either:
   - The web Seller Console at `https://your-domain.com/admin` → **Generate Keys** → **Export Unused CSV**, or
   - CLI: `node generate-keys.js 25 pro 2 0` (25 Pro keys, max 2 devices, never expire).
3. **Upload your key pool** to Gumroad, Lemon Squeezy, Razorpay, or Payhip.
4. **Deliver to buyers:** Give them your hosted app URL (`https://your-domain.com`) + their unique license key. They activate once, set their password, and can install the app to Windows/Mac/Android/iOS as a PWA.

---

## Security & Anti-Piracy Features

- **Server-side license validation** (`data/db.json` atomic writes)
- **Email binding + password hashing** (`crypto.scryptSync` + constant-time verification)
- **Device-limit enforcement** (blocks key sharing beyond `maxDevices`)
- **Self-service device release** (buyers can move to a new laptop/phone cleanly in Settings)
- **Instant remote revocation** & session invalidation via `/admin`
- **Buyer watermarking** (`Licensed to buyer@email.com · AUR-XXXX-••••-XXXX`) in footer and print reports
- **Brute-force rate limiting** on activation, login, and admin endpoints
- **Strict static allowlist** (never exposes `data/`, `server.js`, or configs over HTTP)
- **Security headers** (`X-Frame-Options: DENY`, `X-Content-Type-Options`, `Referrer-Policy`, HSTS on HTTPS)

---

## Files Included

| File | Purpose |
| :--- | :--- |
| `index.html` | Full end-to-end user app (License Gate, Onboarding, 365-Dot Canvas, Checkpoints, Habits, Analytics, Badges, Workspaces, PWA) |
| `admin.html` | Seller Admin Dashboard (generate/revoke/reset keys, buyer search, audit log, CSV export) |
| `server.js` | Zero-dependency Node.js backend (auth, license enforcement, cloud sync, admin API) |
| `generate-keys.js` | CLI batch license key generator |
| `manifest.json`, `sw.js`, `icon.svg` | Installable PWA support with offline app shell |
| `package.json` | Standard `npm start` / `npm run gen-keys` scripts |
