const express = require('express');
const helmet = require('helmet');
const rateLimit = require('express-rate-limit');
const fs = require('fs');
const path = require('path');
const crypto = require('crypto');

const app = express();
const PORT = process.env.PORT || 3000;
const ROOT = __dirname;
const PUBLIC_DIR = path.join(ROOT, 'public');
const CONTENT_FILE = path.join(ROOT, 'data', 'site-content.json');

app.set('trust proxy', 1);
app.disable('x-powered-by');
app.use(helmet({ contentSecurityPolicy: false }));
app.use(express.json({ limit: '1mb' }));

// مفتاح تشفير ثابت مستمد من كلمة مرور الإدارة لكي لا تنتهي الجلسة عند إعادة تشغيل Render
function getSigningKey() {
  const baseSecret = process.env.SESSION_SECRET || process.env.ADMIN_PASSWORD || 'MIHRA_FALLBACK_SECRET_2026';
  return crypto.createHash('sha256').update(`mihra_jwt_${baseSecret}`).digest('hex');
}

function createSignedToken(username) {
  const exp = Date.now() + 7 * 24 * 60 * 60 * 1000; // صالحة لمدة 7 أيام متواصلة
  const payload = Buffer.from(JSON.stringify({ user: username, exp })).toString('base64url');
  const sig = crypto.createHmac('sha256', getSigningKey()).update(payload).digest('base64url');
  return `${payload}.${sig}`;
}

function verifySignedToken(token) {
  if (!token || typeof token !== 'string' || !token.includes('.')) return null;
  const [payload, sig] = token.split('.');
  const expectedSig = crypto.createHmac('sha256', getSigningKey()).update(payload).digest('base64url');
  if (!safeEqual(sig, expectedSig)) return null;
  try {
    const data = JSON.parse(Buffer.from(payload, 'base64url').toString('utf8'));
    if (!data.exp || Date.now() > data.exp) return null;
    return data;
  } catch {
    return null;
  }
}

function parseCookies(req) {
  const list = {};
  const header = req.headers && req.headers.cookie;
  if (!header) return list;
  header.split(';').forEach(cookie => {
    const parts = cookie.split('=');
    const key = parts.shift().trim();
    if (key) list[key] = decodeURIComponent(parts.join('='));
  });
  return list;
}

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 12, standardHeaders: 'draft-7', legacyHeaders: false });
const publishLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 15, standardHeaders: 'draft-7', legacyHeaders: false });

function readContent() {
  return JSON.parse(fs.readFileSync(CONTENT_FILE, 'utf8'));
}

function writeContent(data) {
  fs.writeFileSync(CONTENT_FILE, JSON.stringify(data, null, 2) + '\n', 'utf8');
}

function isAdmin(req, res, next) {
  const cookies = parseCookies(req);
  const sessionData = verifySignedToken(cookies.mihra_admin_token);
  if (sessionData && sessionData.user) {
    req.adminUser = sessionData.user;
    return next();
  }
  return res.status(401).json({ error: 'انتهت الجلسة أو لم يتم تسجيل الدخول.' });
}

function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

app.get('/api/content', (req, res) => {
  try {
    res.set('Cache-Control', 'no-store, no-cache, must-revalidate');
    res.json(readContent());
  } catch {
    res.status(500).json({ error: 'تعذر تحميل محتوى الموقع.' });
  }
});

app.post('/api/admin/login', loginLimiter, (req, res) => {
  const user = process.env.ADMIN_USER;
  const pass = process.env.ADMIN_PASSWORD;
  if (!user || !pass) return res.status(503).json({ error: 'لم يتم إعداد بيانات دخول الإدارة في إعدادات الاستضافة.' });
  if (!safeEqual(req.body.username, user) || !safeEqual(req.body.password, pass)) {
    return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
  }
  const token = createSignedToken(user);
  res.cookie('mihra_admin_token', token, {
    httpOnly: true,
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 7 * 24 * 60 * 60 * 1000 // 7 أيام
  });
  res.json({ ok: true });
});

app.get('/api/admin/me', isAdmin, (req, res) => {
  res.json({ ok: true, user: req.adminUser });
});

app.post('/api/admin/logout', (req, res) => {
  res.clearCookie('mihra_admin_token', {
    sameSite: 'lax',
    secure: process.env.NODE_ENV === 'production'
  });
  res.json({ ok: true });
});

app.get('/api/admin/content', isAdmin, (req, res) => {
  try {
    res.set('Cache-Control', 'no-store');
    res.json(readContent());
  } catch {
    res.status(500).json({ error: 'تعذر قراءة ملف المحتوى.' });
  }
});

app.put('/api/admin/content', isAdmin, (req, res) => {
  try {
    const data = req.body;
    if (!data || typeof data !== 'object' || !Array.isArray(data.categories) || !Array.isArray(data.jobs)) {
      return res.status(400).json({ error: 'صيغة بيانات الموقع غير صحيحة.' });
    }
    if (JSON.stringify(data).length > 900000) return res.status(413).json({ error: 'حجم المحتوى كبير جداً.' });
    writeContent(data);
    res.json({ ok: true, message: 'تم حفظ المسودة على الخادم بنجاح.' });
  } catch {
    res.status(500).json({ error: 'تعذر حفظ التعديلات.' });
  }
});

app.post('/api/admin/publish', isAdmin, publishLimiter, async (req, res) => {
  const { GITHUB_TOKEN, GITHUB_OWNER, GITHUB_REPO } = process.env;
  const branch = process.env.GITHUB_BRANCH || 'main';
  const filePath = process.env.GITHUB_CONTENT_PATH || 'data/site-content.json';

  if (!GITHUB_TOKEN || !GITHUB_OWNER || !GITHUB_REPO) {
    return res.status(503).json({ error: 'إعدادات GitHub غير مكتملة. أضف GITHUB_TOKEN وGITHUB_OWNER وGITHUB_REPO في Render.' });
  }

  // إذا أرسلت الواجهة البيانات مباشرة مع طلب النشر، نحفظها أولاً قبل الرفع
  if (req.body && typeof req.body === 'object' && Array.isArray(req.body.categories) && Array.isArray(req.body.jobs)) {
    writeContent(req.body);
  }

  try {
    const apiBase = `https://api.github.com/repos/${encodeURIComponent(GITHUB_OWNER)}/${encodeURIComponent(GITHUB_REPO)}/contents/${filePath.split('/').map(encodeURIComponent).join('/')}`;
    const headers = {
      'Authorization': `Bearer ${GITHUB_TOKEN}`,
      'Accept': 'application/vnd.github+json',
      'X-GitHub-Api-Version': '2022-11-28',
      'User-Agent': 'Mihra-Admin-Panel'
    };

    let sha;
    const current = await fetch(`${apiBase}?ref=${encodeURIComponent(branch)}`, { headers });
    if (current.ok) {
      const currentJson = await current.json();
      sha = currentJson.sha;
    } else if (current.status !== 404) {
      const detail = await current.text();
      throw new Error(`GitHub read failed (${current.status}): ${detail.slice(0, 250)}`);
    }

    const content = Buffer.from(fs.readFileSync(CONTENT_FILE, 'utf8'), 'utf8').toString('base64');
    const payload = {
      message: `Update Mihra website content (${new Date().toISOString()})`,
      content,
      branch,
      ...(sha ? { sha } : {})
    };

    const pushed = await fetch(apiBase, {
      method: 'PUT',
      headers: { ...headers, 'Content-Type': 'application/json' },
      body: JSON.stringify(payload)
    });
    const result = await pushed.json().catch(() => ({}));
    if (!pushed.ok) throw new Error(result.message || `GitHub push failed (${pushed.status})`);

    res.json({
      ok: true,
      message: 'تم رفع التعديلات إلى GitHub بنجاح. انتظر حوالي 40 ثانية ليحدّث Render الموقع تلقائياً.',
      commit: result.commit && result.commit.sha ? result.commit.sha.slice(0, 7) : null
    });
  } catch (err) {
    console.error('Publish error:', err.message);
    res.status(502).json({ error: 'تعذر رفع التعديلات إلى GitHub. تحقق من صلاحيات الرمز واسم المستودع والفرع.' });
  }
});

app.use(express.static(PUBLIC_DIR, { extensions: ['html'] }));
app.get('/admin', (req, res) => res.sendFile(path.join(PUBLIC_DIR, 'admin.html')));
app.get('/health', (req, res) => res.json({ ok: true, service: 'mihra-admin' }));

app.listen(PORT, () => console.log(`Mihra server listening on ${PORT}`));
