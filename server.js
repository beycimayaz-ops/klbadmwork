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
const SUPABASE_URL = (process.env.SUPABASE_URL || '').trim().replace(/\/+$/, '');
const SUPABASE_KEY = (process.env.SUPABASE_KEY || '').trim();
const SESSION_SECRET = crypto.createHash('sha256').update((process.env.ADMIN_PASS || 'kilabtladminjaga-53') + '|kilab_adm_sess_v1').digest('hex');

function supabaseHeaders(extra = {}) {
  const h = { 'apikey': SUPABASE_KEY, ...extra };
  if (SUPABASE_KEY && SUPABASE_KEY.startsWith('eyJ')) h['Authorization'] = 'Bearer ' + SUPABASE_KEY;
  return h;
}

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
      canAnnouncement: true, canManageAdmins: true, canViewAuditLogs: true
    }
  }];
}

let cachedAdmins = null;
function loadAdminsLocal() {
  if (cachedAdmins && cachedAdmins.length) return cachedAdmins;
  try {
    if (fs.existsSync(ADMINS_DB)) {
      const parsed = JSON.parse(fs.readFileSync(ADMINS_DB, 'utf8'));
      if (Array.isArray(parsed) && parsed.length) {
        cachedAdmins = parsed;
        return cachedAdmins;
      }
    }
  } catch (e) {}
  cachedAdmins = getDefaultAdmins();
  try { fs.writeFileSync(ADMINS_DB, JSON.stringify(cachedAdmins), 'utf8'); } catch (e) {}
  return cachedAdmins;
}

async function loadAdminsFromCloud() {
  if (!SUPABASE_URL || !SUPABASE_KEY) return;
  try {
    const r = await fetch(`${SUPABASE_URL}/rest/v1/kilab_state?id=eq.admins&select=data`, {
      headers: supabaseHeaders()
    });
    if (r.ok) {
      const rows = await r.json();
      const list = rows && rows[0] && rows[0].data && rows[0].data.admins;
      if (Array.isArray(list) && list.length) {
        cachedAdmins = list;
        try { fs.writeFileSync(ADMINS_DB, JSON.stringify(cachedAdmins), 'utf8'); } catch (e) {}
      }
    }
  } catch (e) {}
}
const adminsCloudPromise = loadAdminsFromCloud();

async function saveAdmins(list) {
  cachedAdmins = list;
  try { fs.writeFileSync(ADMINS_DB, JSON.stringify(list), 'utf8'); } catch (e) {}
  if (SUPABASE_URL && SUPABASE_KEY) {
    try {
      await fetch(`${SUPABASE_URL}/rest/v1/kilab_state`, {
        method: 'POST',
        headers: supabaseHeaders({ 'Content-Type': 'application/json', 'Prefer': 'resolution=merge-duplicates' }),
        body: JSON.stringify({ id: 'admins', data: { admins: list }, updated_at: new Date().toISOString() })
      });
    } catch (e) {}
  }
}

function signToken(adminId) {
  const payload = Buffer.from(JSON.stringify({ adminId, exp: Date.now() + 12 * 3600 * 1000 })).toString('base64url');
  const sig = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  return payload + '.' + sig;
}

function verifyToken(token) {
  if (!token || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expected = crypto.createHmac('sha256', SESSION_SECRET).update(payload).digest('base64url');
  if (sig !== expected) return null;
  try {
    const obj = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!obj || !obj.adminId || obj.exp < Date.now()) return null;
    return obj;
  } catch (e) { return null; }
}

function sanitizeAdmin(a) {
  return {
    id: a.id, user: a.user, displayName: a.displayName,
    isTeamLeader: !!a.isTeamLeader, unlimited: !!a.unlimited, perms: a.perms || {},
    linkedSiteUserIds: Array.isArray(a.linkedSiteUserIds) ? a.linkedSiteUserIds : []
  };
}

async function requireAdminAuth(req, res, next) {
  await adminsCloudPromise;
  const auth = String(req.headers.authorization || '');
  const token = auth.startsWith('Bearer ') ? auth.slice(7).trim() : '';
  const sess = verifyToken(token);
  if (!sess) {
    return res.status(401).json({ ok: false, error: 'Oturum süresi dolmuş. Lütfen çıkış yapıp tekrar giriş yapın.' });
  }
  const admins = loadAdminsLocal();
  const adm = admins.find(a => a.id === sess.adminId);
  if (!adm) {
    return res.status(401).json({ ok: false, error: 'Admin hesabı bulunamadı. Lütfen tekrar giriş yapın.' });
  }
  req.adminSessionId = adm.id;
  req.currentAdmin = adm;
  next();
}

app.get('/api/admin/health', (req, res) => {
  res.setHeader('Cache-Control', 'no-store');
  res.json({ ok: true, service: 'klbadmnwork', supabaseConfigured: !!(SUPABASE_URL && SUPABASE_KEY) });
});

app.post('/api/admin/login', async (req, res) => {
  await adminsCloudPromise;
  res.setHeader('Cache-Control', 'no-store');
  const u = String((req.body && req.body.user) || '').trim().toLocaleLowerCase('en-US');
  const p = String((req.body && req.body.pass) || '').trim();
  const pin = String((req.body && req.body.pin) || '').trim();
  const admins = loadAdminsLocal();
  const found = admins.find(a =>
    a.user.toLocaleLowerCase('en-US') === u &&
    a.passHash === hashVal(p) &&
    a.pinHash === hashVal(pin)
  );
  if (!found) return res.status(401).json({ ok: false, error: 'Admin bilgileri hatalı!' });
  const token = signToken(found.id);
  res.json({ ok: true, token, admin: sanitizeAdmin(found), admins: admins.map(sanitizeAdmin) });
});

app.post('/api/admin/change-creds', requireAdminAuth, async (req, res) => {
  const { id, currentPass, newPass, newPin } = req.body || {};
  const admins = loadAdminsLocal();
  const idx = admins.findIndex(a => a.id === id);
  if (idx === -1) return res.status(404).json({ ok: false, error: 'Admin bulunamadı.' });
  if (req.currentAdmin.id !== id && !req.currentAdmin.isTeamLeader) {
    return res.status(403).json({ ok: false, error: 'Sadece kendi şifrenizi değiştirebilirsiniz.' });
  }
  if (admins[idx].passHash !== hashVal(String(currentPass || '').trim())) {
    return res.status(403).json({ ok: false, error: 'Mevcut şifre hatalı!' });
  }
  if (newPass && String(newPass).trim()) admins[idx].passHash = hashVal(String(newPass).trim());
  if (newPin && String(newPin).trim()) admins[idx].pinHash = hashVal(String(newPin).trim());
  await saveAdmins(admins);
  res.json({ ok: true });
});

app.post('/api/admin/create', requireAdminAuth, async (req, res) => {
  if (!req.currentAdmin.isTeamLeader && !(req.currentAdmin.perms && req.currentAdmin.perms.canManageAdmins)) {
    return res.status(403).json({ ok: false, error: 'Admin ekleme yetkiniz yok!' });
  }
  const { user, displayName, pass, pin, unlimited, perms } = req.body || {};
  const u = String(user || '').trim().toLocaleLowerCase('en-US');
  if (!u || !pass || !pin) return res.status(400).json({ ok: false, error: 'Kullanıcı adı, şifre ve PIN zorunlu!' });
  const admins = loadAdminsLocal();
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
  await saveAdmins(admins);
  res.json({ ok: true, admins: admins.map(sanitizeAdmin) });
});

app.post('/api/admin/update-perms', requireAdminAuth, async (req, res) => {
  if (!req.currentAdmin.isTeamLeader && !(req.currentAdmin.perms && req.currentAdmin.perms.canManageAdmins)) {
    return res.status(403).json({ ok: false, error: 'Admin yetkisi düzenleme yetkiniz yok!' });
  }
  const { id, perms } = req.body || {};
  const admins = loadAdminsLocal();
  const idx = admins.findIndex(a => a.id === id);
  if (idx === -1) return res.status(404).json({ ok: false, error: 'Admin bulunamadı.' });
  if (admins[idx].isTeamLeader) return res.status(403).json({ ok: false, error: 'Team Leader yetkileri değiştirilemez.' });
  admins[idx].perms = perms || {};
  await saveAdmins(admins);
  res.json({ ok: true, admins: admins.map(sanitizeAdmin) });
});

app.post('/api/admin/delete', requireAdminAuth, async (req, res) => {
  if (!req.currentAdmin.isTeamLeader && !(req.currentAdmin.perms && req.currentAdmin.perms.canManageAdmins)) {
    return res.status(403).json({ ok: false, error: 'Admin silme yetkiniz yok!' });
  }
  const { id } = req.body || {};
  let admins = loadAdminsLocal();
  admins = admins.filter(a => a.id !== id || a.isTeamLeader);
  await saveAdmins(admins);
  res.json({ ok: true, admins: admins.map(sanitizeAdmin) });
});

app.post('/api/admin/update-linked-users', requireAdminAuth, async (req, res) => {
  if (!req.currentAdmin.isTeamLeader && !(req.currentAdmin.perms && req.currentAdmin.perms.canManageAdmins)) {
    return res.status(403).json({ ok: false, error: 'Bu işlem için yetkiniz yok!' });
  }
  const { id, linkedSiteUserIds } = req.body || {};
  const admins = loadAdminsLocal();
  const idx = admins.findIndex(a => a.id === id);
  if (idx === -1) return res.status(404).json({ ok: false, error: 'Admin bulunamadı.' });
  admins[idx].linkedSiteUserIds = Array.isArray(linkedSiteUserIds) ? linkedSiteUserIds : [];
  await saveAdmins(admins);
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
