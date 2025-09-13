// server.js
const express = require('express');
const sqlite3 = require('sqlite3').verbose();
const bcrypt = require('bcrypt');
const bodyParser = require('body-parser');
const session = require('express-session');
const helmet = require('helmet');
const basicAuth = require('express-basic-auth');
const cookieParser = require('cookie-parser');
const { v4: uuidv4 } = require('uuid');
const path = require('path');

const app = express();
const db = new sqlite3.Database('./data.sqlite');

const PORT = process.env.PORT || 3000;
const SESSION_SECRET = process.env.SESSION_SECRET || 'change_this_secret';
const ADMIN_USER = process.env.ADMIN_USER || 'admin';
const ADMIN_PASS = process.env.ADMIN_PASS || 'adminpass'; // 上線時請改為 env

app.use(helmet());
app.use(bodyParser.json());
app.use(bodyParser.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static(path.join(__dirname, 'public')));

// session (memory store for demo — production please use redis/memcached store)
app.use(session({
  genid: () => uuidv4(),
  secret: SESSION_SECRET,
  resave: false,
  saveUninitialized: true,
  cookie: { maxAge: 1000 * 60 * 60 * 24 } // 1 day
}));

// --------- API ---------

// helper: run SQL as promise
function runSql(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.run(sql, params, function(err) {
      if (err) reject(err);
      else resolve(this);
    });
  });
}
function allSql(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.all(sql, params, (err, rows) => {
      if (err) reject(err);
      else resolve(rows);
    });
  });
}
function getSql(sql, params = []) {
  return new Promise((resolve, reject) => {
    db.get(sql, params, (err, row) => {
      if (err) reject(err);
      else resolve(row);
    });
  });
}

// register
app.post('/api/register', async (req, res) => {
  const { name, email, password } = req.body;
  if (!name || !email || !password) return res.status(400).json({ error: '請填寫所有欄位' });
  if (password.length < 6) return res.status(400).json({ error: '密碼至少6位' });
  try {
    const exists = await getSql('SELECT * FROM users WHERE email = ?', [email]);
    if (exists) return res.status(400).json({ error: '該電子郵件已被註冊' });
    const hashed = await bcrypt.hash(password, 10);
    const id = uuidv4();
    await runSql('INSERT INTO users (id, name, email, password_hash) VALUES (?, ?, ?, ?)', [id, name, email, hashed]);
    // set session
    req.session.user = { id, name, email };
    return res.json({ id, name, email });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器錯誤' });
  }
});

// login
app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  if (!email || !password) return res.status(400).json({ error: '請填寫所有欄位' });
  try {
    const user = await getSql('SELECT * FROM users WHERE email = ?', [email]);
    if (!user) return res.status(400).json({ error: '電子郵件或密碼錯誤' });
    const ok = await bcrypt.compare(password, user.password_hash);
    if (!ok) return res.status(400).json({ error: '電子郵件或密碼錯誤' });
    req.session.user = { id: user.id, name: user.name, email: user.email };
    return res.json({ id: user.id, name: user.name, email: user.email });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器錯誤' });
  }
});

// logout
app.post('/api/logout', (req, res) => {
  req.session.destroy(() => {
    res.json({ ok: true });
  });
});

// get current user
app.get('/api/user', (req, res) => {
  if (req.session.user) return res.json({ user: req.session.user });
  return res.json({ user: null });
});

// draw
// rule: if not logged in => max 2 draws per session (server side)
// logged-in users: no limit (或改為其他限制)
const fortunes = [
  "大吉：萬事如意，心想事成",
  "中吉：穩步前進，成功在望",
  "小吉：平平穩穩，小有收穫",
  "吉：稍有波折，終歸順利",
  "末吉：堅持努力，終見曙光",
  "凶：謹慎行事，避免損失",
  "大凶：暫避鋒芒，以待時機"
];

app.post('/api/draw', async (req, res) => {
  try {
    const category = req.body.category || '綜合';
    const sessionId = req.sessionID;
    const user = req.session.user || null;

    // count draws for this session if guest
    if (!user) {
      const rows = await allSql('SELECT COUNT(*) AS cnt FROM draws WHERE session_id = ? AND user_id IS NULL', [sessionId]);
      const cnt = rows[0] ? rows[0].cnt : 0;
      if (cnt >= 2) {
        return res.status(403).json({ error: '訪客免費抽籤已達 2 次，請登入/註冊以繼續抽籤' });
      }
    }

    // choose fortune (可擴充依類別不同籤文)
    const idx = Math.floor(Math.random() * fortunes.length);
    const result = `${category}：${fortunes[idx]}`;
    const ip = req.headers['x-forwarded-for'] || req.connection.remoteAddress || '';

    await runSql(
      'INSERT INTO draws (user_id, session_id, category, result, ip) VALUES (?, ?, ?, ?, ?)',
      [user ? user.id : null, sessionId, category, result, ip]
    );

    return res.json({ result });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器錯誤' });
  }
});

// get history (user: only own records; guest: session-specific)
app.get('/api/history', async (req, res) => {
  try {
    const user = req.session.user || null;
    if (user) {
      const rows = await allSql('SELECT * FROM draws WHERE user_id = ? ORDER BY created_at DESC LIMIT 50', [user.id]);
      return res.json({ records: rows });
    } else {
      const sessionId = req.sessionID;
      const rows = await allSql('SELECT * FROM draws WHERE session_id = ? AND user_id IS NULL ORDER BY created_at DESC LIMIT 50', [sessionId]);
      return res.json({ records: rows });
    }
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器錯誤' });
  }
});

// purchase (from ad click -> /purchase.html)
app.post('/api/purchase', async (req, res) => {
  try {
    const { product, buyer_name, buyer_email, phone, address } = req.body;
    const user = req.session.user || null;
    if (!product || !buyer_name || !buyer_email) return res.status(400).json({ error: '必要欄位缺少' });
    await runSql('INSERT INTO purchases (user_id, product, buyer_name, buyer_email, phone, address) VALUES (?, ?, ?, ?, ?, ?)', [
      user ? user.id : null, product, buyer_name, buyer_email, phone || '', address || ''
    ]);
    return res.json({ ok: true, message: '購買成功' });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器錯誤' });
  }
});

// ADMIN: basic auth
app.use('/admin', basicAuth({
  users: { [ADMIN_USER]: ADMIN_PASS },
  challenge: true,
  realm: 'Admin Area'
}));

// admin API to get data (for viewing users, draws, purchases)
app.get('/admin/data', async (req, res) => {
  try {
    const users = await allSql('SELECT id, name, email, created_at FROM users ORDER BY created_at DESC LIMIT 200');
    const draws = await allSql('SELECT * FROM draws ORDER BY created_at DESC LIMIT 500');
    const purchases = await allSql('SELECT * FROM purchases ORDER BY created_at DESC LIMIT 500');
    return res.json({ users, draws, purchases });
  } catch (err) {
    console.error(err);
    return res.status(500).json({ error: '伺服器錯誤' });
  }
});

// serve admin HTML (簡單頁面在 public/admin.html 若需要可建立)
app.get('/admin', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'admin.html'));
});

// fallback
app.get('*', (req, res) => {
  res.sendFile(path.join(__dirname, 'public', 'index.html'));
});

app.listen(PORT, () => {
  console.log(`Server running on http://localhost:${PORT}`);
});
