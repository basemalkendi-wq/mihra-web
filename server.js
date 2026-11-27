const express = require('express');
const session = require('express-session');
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
app.use(session({
  name: 'mihra_admin_session',
  secret: process.env.SESSION_SECRET || 'CHANGE_THIS_SESSION_SECRET_BEFORE_DEPLOYMENT',
  resave: false,
  saveUninitialized: false,
  cookie: {
    httpOnly: true,
    sameSite: 'strict',
    secure: process.env.NODE_ENV === 'production',
    maxAge: 8 * 60 * 60 * 1000
  }
}));

const loginLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 8, standardHeaders: 'draft-7', legacyHeaders: false });
const publishLimiter = rateLimit({ windowMs: 10 * 60 * 1000, limit: 5, standardHeaders: 'draft-7', legacyHeaders: false });

function readContent() {
  return JSON.parse(fs.readFileSync(CONTENT_FILE, 'utf8'));
}
function writeContent(data) {
  fs.writeFileSync(CONTENT_FILE, JSON.stringify(data, null, 2) + '\n', 'utf8');
}
function isAdmin(req, res, next) {
  if (req.session && req.session.isAdmin === true) return next();
  return res.status(401).json({ error: 'انتهت الجلسة أو لم يتم تسجيل الدخول.' });
}
function safeEqual(a, b) {
  const aa = Buffer.from(String(a || ''));
  const bb = Buffer.from(String(b || ''));
  return aa.length === bb.length && crypto.timingSafeEqual(aa, bb);
}

app.get('/api/content', (req, res) => {
  try { res.set('Cache-Control', 'no-store'); res.json(readContent()); }
  catch { res.status(500).json({ error: 'تعذر تحميل محتوى الموقع.' }); }
});

app.post('/api/admin/login', loginLimiter, (req, res, next) => {
  const user = process.env.ADMIN_USER;
  const pass = process.env.ADMIN_PASSWORD;
  if (!user || !pass) return res.status(503).json({ error: 'لم يتم إعداد بيانات دخول الإدارة في إعدادات الاستضافة.' });
  if (!safeEqual(req.body.username, user) || !safeEqual(req.body.password, pass)) {
    return res.status(401).json({ error: 'اسم المستخدم أو كلمة المرور غير صحيحة.' });
  }
  req.session.regenerate(err => {
    if (err) return next(err);
    req.session.isAdmin = true;
    req.session.adminUser = user;
    res.json({ ok: true });
  });
});
app.get('/api/admin/me', isAdmin, (req, res) => res.json({ ok: true, user: req.session.adminUser }));
app.post('/api/admin/logout', isAdmin, (req, res) => req.session.destroy(() => {
  res.clearCookie('mihra_admin_session', { sameSite: 'strict', secure: process.env.NODE_ENV === 'production' });
  res.json({ ok: true });
}));
app.get('/api/admin/content', isAdmin, (req, res) => {
  try { res.json(readContent()); }
  catch { res.status(500).json({ error: 'تعذر قراءة ملف المحتوى.' }); }
});
app.put('/api/admin/content', isAdmin, (req, res) => {
  try {
    const data = req.body;
    if (!data || typeof data !== 'object' || !Array.isArray(data.categories) || !Array.isArray(data.jobs)) {
      return res.status(400).json({ error: 'صيغة بيانات الموقع غير صحيحة.' });
    }
    if (JSON.stringify(data).length > 900000) return res.status(413).json({ error: 'حجم المحتوى كبير جداً.' });
    writeContent(data);
    res.json({ ok: true, message: 'تم حفظ المسودة على الخادم.' });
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
      message: 'تم رفع التعديلات إلى GitHub بنجاح. إذا كان Render مربوطاً بالمستودع ومفعّلاً للنشر التلقائي فسيبدأ نشر النسخة الجديدة الآن.',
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
