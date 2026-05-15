const express = require('express');
const path = require('path');
const fs = require('fs');
const cors = require('cors');
const multer = require('multer');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const Database = require('better-sqlite3');

const app = express();
const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET || 'change-this-secret-key';
const db = new Database(path.join(__dirname, 'database.sqlite'));

app.use(cors());
app.use(express.json());
app.use('/uploads', express.static(path.join(__dirname, 'uploads')));
app.use(express.static(path.join(__dirname, 'public')));

if (!fs.existsSync(path.join(__dirname, 'uploads'))) fs.mkdirSync(path.join(__dirname, 'uploads'));

const storage = multer.diskStorage({
  destination: (_, __, cb) => cb(null, path.join(__dirname, 'uploads')),
  filename: (_, file, cb) => {
    const safe = file.originalname.replace(/[^a-zA-Z0-9.\-_]/g, '_');
    cb(null, Date.now() + '-' + safe);
  }
});
const upload = multer({ storage });

function initDb() {
  db.exec(`
    CREATE TABLE IF NOT EXISTS users (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      name TEXT NOT NULL,
      email TEXT UNIQUE NOT NULL,
      password TEXT NOT NULL,
      role TEXT NOT NULL DEFAULT 'agent',
      phone TEXT,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP
    );
    CREATE TABLE IF NOT EXISTS properties (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      title TEXT NOT NULL,
      type TEXT NOT NULL,
      purpose TEXT NOT NULL,
      city TEXT NOT NULL,
      area TEXT NOT NULL,
      address TEXT,
      price INTEGER NOT NULL,
      currency TEXT DEFAULT 'USD',
      space INTEGER,
      rooms INTEGER,
      baths INTEGER,
      description TEXT,
      status TEXT DEFAULT 'pending',
      views INTEGER DEFAULT 0,
      owner_id INTEGER,
      created_at TEXT DEFAULT CURRENT_TIMESTAMP,
      FOREIGN KEY(owner_id) REFERENCES users(id)
    );
    CREATE TABLE IF NOT EXISTS images (
      id INTEGER PRIMARY KEY AUTOINCREMENT,
      property_id INTEGER NOT NULL,
      path TEXT NOT NULL,
      FOREIGN KEY(property_id) REFERENCES properties(id) ON DELETE CASCADE
    );
  `);

  const admin = db.prepare('SELECT * FROM users WHERE email=?').get('admin@homle.local');
  if (!admin) {
    const hash = bcrypt.hashSync('123456', 10);
    db.prepare('INSERT INTO users (name,email,password,role,phone) VALUES (?,?,?,?,?)')
      .run('Admin', 'admin@homle.local', hash, 'admin', '07500000000');
  }

  const count = db.prepare('SELECT COUNT(*) as c FROM properties').get().c;
  if (count === 0) {
    const adminId = db.prepare('SELECT id FROM users WHERE email=?').get('admin@homle.local').id;
    const samples = [
      ['بيت حديث في أربيل', 'house', 'sale', 'أربيل', 'عنكاوة', 'شارع 100', 185000, 'USD', 240, 5, 3, 'بيت حديث قريب من الخدمات، مناسب للعائلة.', 'approved'],
      ['شقة للإيجار في السليمانية', 'apartment', 'rent', 'السليمانية', 'شارع سالم', 'قرب السوق', 650, 'USD', 120, 3, 2, 'شقة نظيفة ومفروشة جزئياً.', 'approved'],
      ['أرض تجارية في دهوك', 'land', 'sale', 'دهوك', 'زاخو', 'طريق رئيسي', 95000, 'USD', 500, 0, 0, 'أرض تجارية بموقع ممتاز.', 'pending']
    ];
    const stmt = db.prepare(`INSERT INTO properties (title,type,purpose,city,area,address,price,currency,space,rooms,baths,description,status,owner_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`);
    for (const s of samples) stmt.run(...s, adminId);
  }
}
initDb();

function auth(requiredRole) {
  return (req, res, next) => {
    const token = (req.headers.authorization || '').replace('Bearer ', '');
    if (!token) return res.status(401).json({ error: 'Unauthorized' });
    try {
      req.user = jwt.verify(token, JWT_SECRET);
      if (requiredRole && req.user.role !== requiredRole) return res.status(403).json({ error: 'Forbidden' });
      next();
    } catch { res.status(401).json({ error: 'Invalid token' }); }
  };
}

app.post('/api/login', (req, res) => {
  const { email, password } = req.body;
  const user = db.prepare('SELECT * FROM users WHERE email=?').get(email);
  if (!user || !bcrypt.compareSync(password, user.password)) return res.status(401).json({ error: 'بيانات الدخول غير صحيحة' });
  const token = jwt.sign({ id: user.id, name: user.name, email: user.email, role: user.role }, JWT_SECRET, { expiresIn: '7d' });
  res.json({ token, user: { id: user.id, name: user.name, email: user.email, role: user.role } });
});

app.post('/api/register', (req, res) => {
  const { name, email, password, phone } = req.body;
  try {
    const hash = bcrypt.hashSync(password, 10);
    const info = db.prepare('INSERT INTO users (name,email,password,role,phone) VALUES (?,?,?,?,?)').run(name, email, hash, 'agent', phone || '');
    res.json({ id: info.lastInsertRowid });
  } catch { res.status(400).json({ error: 'الإيميل مستخدم مسبقاً' }); }
});

app.get('/api/properties', (req, res) => {
  const { q='', city='', area='', type='', purpose='', status='approved', min='', max='' } = req.query;
  let sql = `SELECT p.*, u.name owner_name, u.phone owner_phone, GROUP_CONCAT(i.path) images FROM properties p LEFT JOIN users u ON u.id=p.owner_id LEFT JOIN images i ON i.property_id=p.id WHERE 1=1`;
  const params = [];
  if (status !== 'all') { sql += ' AND p.status=?'; params.push(status); }
  if (q) { sql += ' AND (p.title LIKE ? OR p.description LIKE ? OR p.address LIKE ?)'; params.push(`%${q}%`,`%${q}%`,`%${q}%`); }
  if (city) { sql += ' AND p.city LIKE ?'; params.push(`%${city}%`); }
  if (area) { sql += ' AND p.area LIKE ?'; params.push(`%${area}%`); }
  if (type) { sql += ' AND p.type=?'; params.push(type); }
  if (purpose) { sql += ' AND p.purpose=?'; params.push(purpose); }
  if (min) { sql += ' AND p.price>=?'; params.push(Number(min)); }
  if (max) { sql += ' AND p.price<=?'; params.push(Number(max)); }
  sql += ' GROUP BY p.id ORDER BY p.created_at DESC';
  const rows = db.prepare(sql).all(...params).map(r => ({ ...r, images: r.images ? r.images.split(',') : [] }));
  res.json(rows);
});

app.get('/api/properties/:id', (req, res) => {
  db.prepare('UPDATE properties SET views=views+1 WHERE id=?').run(req.params.id);
  const row = db.prepare(`SELECT p.*, u.name owner_name, u.phone owner_phone, GROUP_CONCAT(i.path) images FROM properties p LEFT JOIN users u ON u.id=p.owner_id LEFT JOIN images i ON i.property_id=p.id WHERE p.id=? GROUP BY p.id`).get(req.params.id);
  if (!row) return res.status(404).json({ error: 'Not found' });
  row.images = row.images ? row.images.split(',') : [];
  res.json(row);
});

app.post('/api/properties', auth(), upload.array('images', 8), (req, res) => {
  const b = req.body;
  const status = req.user.role === 'admin' ? (b.status || 'approved') : 'pending';
  const info = db.prepare(`INSERT INTO properties (title,type,purpose,city,area,address,price,currency,space,rooms,baths,description,status,owner_id) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)`)
    .run(b.title,b.type,b.purpose,b.city,b.area,b.address || '',Number(b.price||0),b.currency || 'USD',Number(b.space||0),Number(b.rooms||0),Number(b.baths||0),b.description || '',status,req.user.id);
  const imgStmt = db.prepare('INSERT INTO images (property_id,path) VALUES (?,?)');
  (req.files || []).forEach(f => imgStmt.run(info.lastInsertRowid, '/uploads/' + f.filename));
  res.json({ id: info.lastInsertRowid });
});

app.put('/api/properties/:id', auth('admin'), (req, res) => {
  const b = req.body;
  db.prepare(`UPDATE properties SET title=?, type=?, purpose=?, city=?, area=?, address=?, price=?, currency=?, space=?, rooms=?, baths=?, description=?, status=? WHERE id=?`)
    .run(b.title,b.type,b.purpose,b.city,b.area,b.address || '',Number(b.price||0),b.currency || 'USD',Number(b.space||0),Number(b.rooms||0),Number(b.baths||0),b.description || '',b.status || 'pending',req.params.id);
  res.json({ ok: true });
});

app.delete('/api/properties/:id', auth('admin'), (req, res) => {
  db.prepare('DELETE FROM images WHERE property_id=?').run(req.params.id);
  db.prepare('DELETE FROM properties WHERE id=?').run(req.params.id);
  res.json({ ok: true });
});

app.get('/api/admin/stats', auth('admin'), (_, res) => {
  res.json({
    properties: db.prepare('SELECT COUNT(*) c FROM properties').get().c,
    approved: db.prepare("SELECT COUNT(*) c FROM properties WHERE status='approved'").get().c,
    pending: db.prepare("SELECT COUNT(*) c FROM properties WHERE status='pending'").get().c,
    users: db.prepare('SELECT COUNT(*) c FROM users').get().c,
    views: db.prepare('SELECT COALESCE(SUM(views),0) c FROM properties').get().c,
  });
});

app.get('*', (_, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));
app.listen(PORT, () => console.log(`Homle-like system running: http://localhost:${PORT}`));
