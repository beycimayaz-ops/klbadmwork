const express = require('express');
const path = require('path');
const fs = require('fs');
const crypto = require('crypto');

const app = express();
app.use(express.json({ limit: '5mb' }));

// Güvenlik başlıkları
app.use((req, res, next) => {
  res.setHeader('X-Content-Type-Options', 'nosniff');
  res.setHeader('X-Frame-Options', 'DENY');
  next();
});

app.use(express.static(__dirname, {
  setHeaders: (res, filePath) => {
    if (filePath.endsWith('.html')) {
      res.setHeader('Cache-Control', 'no-store');
    }
  }
}));

const ADMINS_DB = path.join(__dirname, 'admins-db.json');
const activeSessions = new Map(); // token -> { adminId, expiresAt }

function hashVal(v) {
  return crypto.createHash('sha256').update(String(v)).digest('hex');
}

function getDefaultAdmins() {
  return [{
    id: 'adm_tl',
    user: (process.env.ADMIN_USER || 'ayaz@kilab.tl').trim().toLowerCase(),
    displayName: 'Ayaz (Team Leader)',
    passHash: hashVal(process.env.ADMIN_PASS || 'kilabtladminjaga-53'),
    pinHash: hashVal(process.env.ADMIN_PIN || '7851'),
    isTeamLeader: true,
    unlimited: true,
    perms: {
      canBan: true, canVerify: true, canVipCoins: true, canGifts: true,
      canExplore: true, canSpyRooms: true, canReports: true,
      canAnnouncement: true, canManageAdmins: true
    }
  }];
}

function loadAdmins() {
  try {
    if (fs.existsSync(ADMINS_DB)) {
      const parsed = JSON.parse(fs.readFileSync(ADMINS_DB, 'utf8'));
      if (Array.isArray(parsed) && parsed.length) return parsed;
    }
  } catch (e) {}
  const def = getDefaultAdmins();
  saveAdmins(def);
  return def;
}

function saveAdmins(list) {
  try { fs.writeFileSync(ADMINS_DB, JSON.stringify(list), 'utf8'); } catch (e) {}
}

function sanitizeAdmin(a) {
  return {
    id: a.id, user: a.user, displayName: a.displayName,
    isTeamLeader: !!a.isTeamLeader, unlimited: !!a.unlimited, perms: a.perms || {}
  };
}

function requireAdminAuth(req, res, next) {
  const auth = String(req.headers.authorization || '');
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const sess = activeSessions.get(token);
  if (!sess || sess.expiresAt < Date.now()) {
    return res.status(401).json({ ok: false, error: 'Yetkisiz veya süresi dolmuş oturum. Tekrar giriş yapın.' });
  }
  req.adminSessionId = sess.adminId;
  next();
}

app.get('/api/admin/health', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ ok: true, service: 'klbadmnwork' });
});

app.post('/api/admin/login', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  const u = String((req.body && req.body.user) || '').trim().toLocaleLowerCase('en-US');
  const p = String((req.body && req.body.pass) || '').trim();
  const pin = String((req.body && req.body.pin) || '').trim();
  const admins = loadAdmins();
  const found = admins.find(a =>
    a.user.toLocaleLowerCase('en-US') === u &&
    a.passHash === hashVal(p) &&
    a.pinHash === hashVal(pin)
  );
  if (!found) return res.status(401).json({ ok: false, error: 'Admin bilgileri hatalı!' });
  const token = crypto.randomBytes(32).toString('hex');
  activeSessions.set(token, { adminId: found.id, expiresAt: Date.now() + 12 * 3600 * 1000 });
  res.json({ ok: true, token, admin: sanitizeAdmin(found), admins: admins.map(sanitizeAdmin) });
});

app.post('/api/admin/change-creds', requireAdminAuth, (req, res) => {
  const { id, currentPass, newPass, newPin } = req.body || {};
  const admins = loadAdmins();
  const idx = admins.findIndex(a => a.id === id);
  if (idx === -1) return res.status(404).json({ ok: false, error: 'Admin bulunamadı.' });
  if (admins[idx].passHash !== hashVal(String(currentPass || '').trim())) {
    return res.status(403).json({ ok: false, error: 'Mevcut şifre hatalı!' });
  }
  if (newPass && String(newPass).trim()) admins[idx].passHash = hashVal(String(newPass).trim());
  if (newPin && String(newPin).trim()) admins[idx].pinHash = hashVal(String(newPin).trim());
  saveAdmins(admins);
  res.json({ ok: true });
});

app.post('/api/admin/create', requireAdminAuth, (req, res) => {
  const { user, displayName, pass, pin, unlimited, perms } = req.body || {};
  const u = String(user || '').trim().toLocaleLowerCase('en-US');
  if (!u || !pass || !pin) return res.status(400).json({ ok: false, error: 'Kullanıcı adı, şifre ve PIN zorunlu!' });
  const admins = loadAdmins();
  if (admins.some(a => a.user.toLocaleLowerCase('en-US') === u)) {
    return res.status(409).json({ ok: false, error: 'Bu admin kullanıcı adı zaten var!' });
  }
  admins.push({
    id: 'adm' + Date.now(),
    user: u,
    displayName: String(displayName || u).trim(),
    passHash: hashVal(String(pass).trim()),
    pinHash: hashVal(String(pin).trim()),
    isTeamLeader: false,
    unlimited: !!unlimited,
    perms: perms || {}
  });
  saveAdmins(admins);
  res.json({ ok: true, admins: admins.map(sanitizeAdmin) });
});

app.post('/api/admin/delete', requireAdminAuth, (req, res) => {
  const { id } = req.body || {};
  let admins = loadAdmins();
  admins = admins.filter(a => a.id !== id || a.isTeamLeader);
  saveAdmins(admins);
  res.json({ ok: true, admins: admins.map(sanitizeAdmin) });
});

app.get('*', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.sendFile(path.join(__dirname, 'index.html'));
});

const PORT = process.env.PORT || 4000;
app.listen(PORT, () => {
  console.log(`KILAB ADMİN (klbadmnwork) güvenli sunucuda yayında: http://localhost:${PORT}`);
});
