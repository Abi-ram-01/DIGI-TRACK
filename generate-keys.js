'use strict';

const fs = require('node:fs');
const path = require('node:path');
const crypto = require('node:crypto');

const DATA_DIR = path.join(__dirname, 'data');
const DB_FILE = path.join(DATA_DIR, 'db.json');
const KEY_ALPHABET = 'ABCDEFGHJKLMNPQRSTUVWXYZ23456789';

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

const args = process.argv.slice(2);
const count = Math.min(200, Math.max(1, Number(args[0] || 5)));
const plan = ['pro', 'team', 'lifetime', 'annual'].includes(args[1]) ? args[1] : 'pro';
const maxDevices = Math.min(10, Math.max(1, Number(args[2] || 2)));
const expiresDays = Number(args[3] || 0);

if (!fs.existsSync(DATA_DIR)) fs.mkdirSync(DATA_DIR, { recursive: true });

let db = { licenses: {}, users: {}, userData: {}, audit: [] };
if (fs.existsSync(DB_FILE)) {
  db = JSON.parse(fs.readFileSync(DB_FILE, 'utf8'));
  db.licenses = db.licenses || {};
  db.audit = Array.isArray(db.audit) ? db.audit : [];
}

const keys = [];
for (let i = 0; i < count; i++) {
  let code;
  do { code = generateLicenseCode('AUR'); } while (db.licenses[code]);
  db.licenses[code] = {
    code,
    plan,
    maxDevices,
    boundEmail: null,
    allowedEmail: null,
    devices: [],
    revoked: false,
    expiresAt: expiresDays > 0 ? new Date(Date.now() + expiresDays * 86400 * 1000).toISOString() : null,
    note: 'Generated via CLI',
    createdAt: new Date().toISOString(),
    activatedAt: null,
    userId: null
  };
  keys.push(code);
}

db.audit.push({
  at: new Date().toISOString(),
  event: 'keys_generated_cli',
  detail: `Generated ${count} ${plan} key(s) via CLI`
});

const tmp = `${DB_FILE}.${process.pid}.tmp`;
fs.writeFileSync(tmp, JSON.stringify(db, null, 2), 'utf8');
fs.renameSync(tmp, DB_FILE);

console.log(`\nGenerated ${keys.length} ${plan.toUpperCase()} license key(s) (maxDevices=${maxDevices}${expiresDays ? `, expires=${expiresDays}d` : ', never expires'}):\n`);
keys.forEach((k) => console.log('  ' + k));
console.log('\nPaste these into your Gumroad / Razorpay / Lemon Squeezy digital product key pool.\n');
