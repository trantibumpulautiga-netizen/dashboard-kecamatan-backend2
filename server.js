require('dotenv').config();
const express = require('express');
const cors = require('cors');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const db = require('./db');
const multer = require('multer');
const fs = require('fs');
const path = require('path');
const { createObjectCsvWriter } = require('csv-writer');
const nodemailer = require('nodemailer');

const app = express();
app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));

if (!fs.existsSync('./uploads')) fs.mkdirSync('./uploads');

const upload = multer({ dest: './uploads/' });
const PORT = process.env.PORT || 4000;
const JWT_SECRET = process.env.JWT_SECRET || 'dev-secret';

function run(sql, params = []) {
  return new Promise((res, rej) => db.run(sql, params, function (err) {
    if (err) return rej(err);
    res(this);
  }));
}
function all(sql, params = []) {
  return new Promise((res, rej) => {
    db.all(sql, params, (err, rows) => err ? rej(err) : res(rows));
  });
}
function get(sql, params = []) {
  return new Promise((res, rej) => {
    db.get(sql, params, (err, row) => err ? rej(err) : res(row));
  });
}

(async () => {
  const admin = await get('SELECT * FROM users WHERE email = ?', ['admin@admin.test']);
  if (!admin) {
    const pw = await bcrypt.hash('admin123', 10);
    await run('INSERT INTO users (id,name,email,password,role) VALUES (?,?,?,?,?)', [
      'u-1','Administrator','admin@admin.test', pw, 'admin'
    ]);
    await run('INSERT INTO users (id,name,email,password,role) VALUES (?,?,?,?,?)', [
      'u-2','Demo User','user@demo.test', await bcrypt.hash('user123',10), 'user'
    ]);
    console.log('Seeded default users');
  }
})();

function authMiddleware(req, res, next) {
  const auth = req.headers.authorization;
  if (!auth) return res.status(401).json({ error: 'No token' });
  const token = auth.split(' ')[1];
  try {
    const payload = jwt.verify(token, JWT_SECRET);
    req.user = payload;
    next();
  } catch (e) { return res.status(401).json({ error: 'Invalid token' }); }
}

app.post('/api/login', async (req, res) => {
  const { email, password } = req.body;
  const user = await get('SELECT * FROM users WHERE email = ?', [email]);
  if (!user) return res.status(401).json({ error: 'Invalid credentials' });
  const ok = await bcrypt.compare(password, user.password);
  if (!ok) return res.status(401).json({ error: 'Invalid credentials' });
  const token = jwt.sign({ id: user.id, name: user.name, role: user.role, email: user.email }, JWT_SECRET, { expiresIn: '8h' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role, avatar: user.avatar } });
});

app.get('/api/me', authMiddleware, async (req, res) => {
  const user = await get('SELECT id,name,email,role,avatar FROM users WHERE id = ?', [req.user.id]);
  res.json({ user });
});

app.get('/api/users', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  const rows = await all('SELECT id,name,email,role,avatar FROM users');
  res.json(rows);
});

app.post('/api/users', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  const { name, email, password, role } = req.body;
  const exists = await get('SELECT id FROM users WHERE email = ?', [email]);
  if (exists) return res.status(400).json({ error: 'Email exists' });
  const hashed = await bcrypt.hash(password, 10);
  const id = 'u-' + Date.now();
  await run('INSERT INTO users (id,name,email,password,role) VALUES (?,?,?,?,?)', [id, name, email, hashed, role || 'user']);
  res.json({ ok: true });
});

app.put('/api/users/:id', authMiddleware, async (req, res) => {
  const { id } = req.params;
  const { name, role } = req.body;
  if (req.user.role !== 'admin' && req.user.id !== id) return res.status(403).json({ error: 'Forbidden' });
  await run('UPDATE users SET name = ?, role = ? WHERE id = ?', [name, role, id]);
  res.json({ ok: true });
});

app.delete('/api/users/:id', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  const { id } = req.params;
  await run('DELETE FROM users WHERE id = ?', [id]);
  res.json({ ok: true });
});

app.post('/api/users/:id/avatar', authMiddleware, upload.single('avatar'), async (req, res) => {
  const { id } = req.params;
  if (req.user.role !== 'admin' && req.user.id !== id) return res.status(403).json({ error: 'Forbidden' });
  const file = req.file;
  const url = `/uploads/${path.basename(file.path)}`;
  await run('UPDATE users SET avatar = ? WHERE id = ?', [url, id]);
  res.json({ ok: true, avatar: url });
});

app.get('/api/export/users.csv', authMiddleware, async (req, res) => {
  if (req.user.role !== 'admin') return res.status(403).json({ error: 'Forbidden' });
  const rows = await all('SELECT id,name,email,role,avatar FROM users');
  const csvPath = './tmp_users.csv';
  const writer = createObjectCsvWriter({ path: csvPath, header: [
    {id: 'id', title: 'id'}, {id: 'name', title: 'name'}, {id: 'email', title: 'email'}, {id: 'role', title: 'role'}, {id: 'avatar', title: 'avatar'}
  ]});
  await writer.writeRecords(rows);
  res.download(csvPath, 'users.csv', (err) => { if (!err) fs.unlinkSync(csvPath); });
});

app.post('/api/reset/request', async (req, res) => {
  const { email } = req.body;
  const user = await get('SELECT id,email FROM users WHERE email = ?', [email]);
  if (!user) return res.json({ ok: true });
  const token = require('crypto').randomBytes(24).toString('hex');
  const expires = Date.now() + 1000 * 60 * 60;
  await run('UPDATE users SET reset_token = ?, reset_expires = ? WHERE id = ?', [token, expires, user.id]);
  try {
    const transporter = nodemailer.createTransport({
      host: process.env.SMTP_HOST,
      port: process.env.SMTP_PORT || 587,
      secure: false,
      auth: { user: process.env.SMTP_USER, pass: process.env.SMTP_PASS }
    });
    const resetLink = `${process.env.FRONTEND_URL || 'http://localhost:3000'}/reset?token=${token}`;
    await transporter.sendMail({ from: process.env.SMTP_FROM || 'no-reply@example.com', to: email, subject: 'Reset password', text: `Gunakan link berikut untuk reset password: ${resetLink}` });
  } catch (e) {
    console.warn('Mail send failed', e.message);
  }
  res.json({ ok: true });
});

app.post('/api/reset/perform', async (req, res) => {
  const { token, password } = req.body;
  const user = await get('SELECT id,reset_expires FROM users WHERE reset_token = ?', [token]);
  if (!user || user.reset_expires < Date.now()) return res.status(400).json({ error: 'Invalid or expired token' });
  const hashed = await bcrypt.hash(password, 10);
  await run('UPDATE users SET password = ?, reset_token = NULL, reset_expires = NULL WHERE id = ?', [hashed, user.id]);
  res.json({ ok: true });
});

app.listen(PORT, () => console.log('Server ready on', PORT));
