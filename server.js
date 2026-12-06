require('dotenv').config();
const express = require('express');
const path = require('path');
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');
const jwt = require('jsonwebtoken');
const http = require('http');
const { Server } = require('socket.io');

const SECRET = process.env.JWT_SECRET;
if (!SECRET || !process.env.DATABASE_URL) {
  console.error('Isi DATABASE_URL dan JWT_SECRET di file .env');
  process.exit(1);
}

const app = express();
const server = http.createServer(app);
const io = new Server(server, {
  pingInterval: 15000,            // deteksi koneksi mati lebih cepat (presence lebih akurat)
  pingTimeout: 15000,
  transports: ['websocket', 'polling'],
  perMessageDeflate: false,       // tanpa kompresi: latensi lebih rendah, CPU lebih hemat
  maxHttpBufferSize: 1e4,         // event klien hanya kecil (typing), batasi 10KB
  connectionStateRecovery: { maxDisconnectionDuration: 2 * 60 * 1000 } // event yang terlewat dikirim ulang saat reconnect singkat
});
const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
pool.on('error', e => console.error('pg pool error:', e.message)); // koneksi idle putus (Neon) tidak boleh menjatuhkan server
app.use(express.json({ limit: '100kb' }));
app.use(express.static(path.join(__dirname, 'public')));

/* ---------- helpers ---------- */
const h = fn => (req, res) => fn(req, res).catch(e => { console.error(e); if (!res.headersSent) res.status(500).json({ error: 'Terjadi kesalahan server' }); });

const auth = (req, res, next) => {
  const t = (req.headers.authorization || '').slice(7) || req.query.token;
  try { req.user = jwt.verify(t, SECRET); next(); }
  catch { res.status(401).json({ error: 'Sesi berakhir, silakan login lagi' }); }
};

const COLS = `m.*, r.sender_id AS r_sender, r.content AS r_content, r.deleted_at AS r_deleted,
  COALESCE((SELECT json_agg(json_build_object('user_id', x.user_id, 'emoji', x.emoji) ORDER BY x.created_at)
            FROM reactions x WHERE x.message_id = m.id), '[]'::json) AS reactions`;
const FROM = 'FROM messages m LEFT JOIN messages r ON r.id = m.reply_to';

const pub = m => ({
  id: m.id, sender_id: m.sender_id, receiver_id: m.receiver_id,
  content: m.deleted_at ? '' : m.content, status: m.status,
  read_at: m.read_at, edited_at: m.edited_at, deleted_at: m.deleted_at, created_at: m.created_at,
  reply: m.reply_to ? {
    id: m.reply_to, sender_id: m.r_sender,
    content: m.r_deleted ? '' : String(m.r_content || '').slice(0, 140),
    deleted: !!m.r_deleted || !m.r_sender
  } : null,
  reactions: m.deleted_at ? [] : (m.reactions || [])
});
const getMsg = async id => pub((await pool.query(`SELECT ${COLS} ${FROM} WHERE m.id = $1`, [id])).rows[0]);

const getPeer = async uid => (await pool.query(
  'SELECT id, username, display_name, role, last_seen FROM users WHERE id <> $1 ORDER BY id LIMIT 1', [uid])).rows[0];

/* cache id lawan chat (hanya 2 user, jarang berubah) -> hemat 1 query tiap pesan/typing/koneksi */
const peerCache = new Map();
const PEER_TTL = 60 * 1000;
const getPeerId = async uid => {
  const c = peerCache.get(uid);
  if (c && c.exp > Date.now()) return c.id;
  const r = (await pool.query('SELECT id FROM users WHERE id <> $1 ORDER BY id LIMIT 1', [uid])).rows[0];
  if (!r) return null; // jangan cache "belum ada lawan"
  peerCache.set(uid, { id: r.id, exp: Date.now() + PEER_TTL });
  return r.id;
};

/* ---------- Socket.IO: 1 room per user ---------- */
const room = uid => 'u' + uid;
const push = (uid, event, data) => io.to(room(uid)).emit(event, data);
const pushVolatile = (uid, event, data) => io.to(room(uid)).volatile.emit(event, data); // boleh hilang (typing)
const isOnline = uid => (io.sockets.adapter.rooms.get(room(uid))?.size || 0) > 0;

/* ---------- login (anti brute-force sederhana) ---------- */
const fails = new Map();
app.post('/api/login', h(async (req, res) => {
  const username = String(req.body.username || '').toLowerCase().trim();
  const pin = String(req.body.pin || '');
  const key = req.ip + '|' + username;
  let f = fails.get(key);
  if (f && Date.now() > f.until) { fails.delete(key); f = null; }
  if (f && f.n >= 5) return res.status(429).json({ error: 'Terlalu banyak percobaan. Coba lagi 5 menit lagi.' });

  const u = (await pool.query('SELECT * FROM users WHERE username = $1', [username])).rows[0];
  if (!u || !/^\d{6}$/.test(pin) || !(await bcrypt.compare(pin, u.pin_hash))) {
    fails.set(key, { n: (f?.n || 0) + 1, until: Date.now() + 5 * 60 * 1000 });
    return res.status(401).json({ error: 'Username atau PIN salah' });
  }
  fails.delete(key);
  res.json({
    token: jwt.sign({ id: u.id, username: u.username }, SECRET, { expiresIn: '30d' }),
    user: { id: u.id, username: u.username, display_name: u.display_name, role: u.role }
  });
}));

/* ---------- data awal ---------- */
const fetchMessages = async (me, peer, before) => {
  const { rows } = await pool.query(
    `SELECT * FROM (
       SELECT ${COLS} ${FROM}
       WHERE ((m.sender_id=$1 AND m.receiver_id=$2) OR (m.sender_id=$2 AND m.receiver_id=$1)) AND m.id < $3
       ORDER BY m.id DESC LIMIT 50) t ORDER BY id`, [me, peer, before]);
  return { messages: rows.map(pub), hasMore: rows.length === 50 };
};

app.get('/api/bootstrap', auth, h(async (req, res) => {
  const me = (await pool.query('SELECT id, username, display_name, role FROM users WHERE id=$1', [req.user.id])).rows[0];
  if (!me) return res.status(401).json({ error: 'Akun tidak ditemukan' });
  const peer = await getPeer(me.id);
  const data = peer ? await fetchMessages(me.id, peer.id, 2147483647) : { messages: [], hasMore: false };
  res.json({ me, peer: peer && { ...peer, online: isOnline(peer.id) }, ...data });
}));

app.get('/api/messages', auth, h(async (req, res) => {
  const peer = await getPeer(req.user.id);
  if (!peer) return res.json({ messages: [], hasMore: false });
  res.json(await fetchMessages(req.user.id, peer.id, +req.query.before || 2147483647));
}));

/* ---------- CRUD pesan ---------- */
const clean = v => String(v || '').trim();

app.post('/api/messages', auth, h(async (req, res) => {
  const content = clean(req.body.content);
  if (!content || content.length > 20000) return res.status(400).json({ error: 'Pesan kosong atau terlalu panjang (maks 20000)' });
  const peerId = await getPeerId(req.user.id);
  if (!peerId) return res.status(400).json({ error: 'Lawan chat belum dibuat. Jalankan create-user.js' });
  const status = isOnline(peerId) ? 'delivered' : 'sent';
  const rid = Number.isInteger(+req.body.reply_to) && +req.body.reply_to > 0 ? +req.body.reply_to : null;
  // validasi reply_to digabung ke dalam INSERT (1 query, bukan 2)
  const { rows } = await pool.query(
    `INSERT INTO messages (sender_id, receiver_id, content, status, reply_to)
     VALUES ($1,$2,$3,$4,(SELECT id FROM messages WHERE id=$5 AND ((sender_id=$1 AND receiver_id=$2) OR (sender_id=$2 AND receiver_id=$1))))
     RETURNING id`,
    [req.user.id, peerId, content, status, rid]);
  const m = await getMsg(rows[0].id);
  push(peerId, 'msg', m);
  res.json(m);
}));

app.put('/api/messages/:id', auth, h(async (req, res) => {
  const content = clean(req.body.content);
  if (!content || content.length > 20000) return res.status(400).json({ error: 'Pesan kosong atau terlalu panjang (maks 20000)' });
  const { rows } = await pool.query(
    'UPDATE messages SET content=$1, edited_at=now() WHERE id=$2 AND sender_id=$3 AND deleted_at IS NULL RETURNING *',
    [content, +req.params.id, req.user.id]);
  if (!rows[0]) return res.status(404).json({ error: 'Pesan tidak ditemukan' });
  const m = await getMsg(rows[0].id);
  push(m.receiver_id, 'update', m);
  res.json(m);
}));

app.delete('/api/messages/:id', auth, h(async (req, res) => {
  const { rows } = await pool.query(
    "UPDATE messages SET deleted_at=now(), content='' WHERE id=$1 AND sender_id=$2 AND deleted_at IS NULL RETURNING *",
    [+req.params.id, req.user.id]);
  if (!rows[0]) return res.status(404).json({ error: 'Pesan tidak ditemukan' });
  const m = await getMsg(rows[0].id);
  push(m.receiver_id, 'update', m);
  res.json(m);
}));

/* ---------- reaksi emoji (klik emoji yang sama = batal) ---------- */
const EMOJIS = ['👍', '❤️', '😂', '😮', '😢', '🙏'];
app.post('/api/messages/:id/react', auth, h(async (req, res) => {
  const emoji = String(req.body.emoji || '');
  if (!EMOJIS.includes(emoji)) return res.status(400).json({ error: 'Emoji tidak didukung' });
  const id = +req.params.id, me = req.user.id;
  const msg = (await pool.query(
    'SELECT sender_id, receiver_id FROM messages WHERE id=$1 AND (sender_id=$2 OR receiver_id=$2) AND deleted_at IS NULL', [id, me])).rows[0];
  if (!msg) return res.status(404).json({ error: 'Pesan tidak ditemukan' });
  const cur = (await pool.query('SELECT emoji FROM reactions WHERE message_id=$1 AND user_id=$2', [id, me])).rows[0];
  if (cur && cur.emoji === emoji) await pool.query('DELETE FROM reactions WHERE message_id=$1 AND user_id=$2', [id, me]);
  else await pool.query(
    'INSERT INTO reactions (message_id, user_id, emoji) VALUES ($1,$2,$3) ON CONFLICT (message_id, user_id) DO UPDATE SET emoji = EXCLUDED.emoji', [id, me, emoji]);
  const m = await getMsg(id);
  push(msg.sender_id === me ? msg.receiver_id : msg.sender_id, 'update', m);
  res.json(m);
}));

/* ---------- cari pesan ---------- */
app.get('/api/search', auth, h(async (req, res) => {
  const q = clean(req.query.q).slice(0, 100);
  if (q.length < 2) return res.json({ messages: [] });
  const like = '%' + q.replace(/[\\%_]/g, '\\$&') + '%';
  const { rows } = await pool.query(
    `SELECT ${COLS} ${FROM} WHERE (m.sender_id=$1 OR m.receiver_id=$1) AND m.deleted_at IS NULL AND m.content ILIKE $2 ORDER BY m.id DESC LIMIT 40`,
    [req.user.id, like]);
  res.json({ messages: rows.map(pub) });
}));

/* ---------- status dibaca & mengetik ---------- */
app.post('/api/read', auth, h(async (req, res) => {
  const { rows } = await pool.query(
    "UPDATE messages SET status='read', read_at=now() WHERE receiver_id=$1 AND status <> 'read' RETURNING id, sender_id", [req.user.id]);
  if (rows.length) push(rows[0].sender_id, 'status', { ids: rows.map(r => r.id), status: 'read' });
  res.json({ ok: true });
}));



/* ---------- koneksi realtime (Socket.IO) ---------- */
io.use((socket, next) => {
  try { socket.user = jwt.verify(String(socket.handshake.auth?.token || ''), SECRET); next(); }
  catch { next(new Error('unauthorized')); }
});

/* presence: jeda singkat sebelum "offline" supaya refresh/ganti jaringan tidak bikin online-offline berkedip */
const offlineTimers = new Map();
const OFFLINE_GRACE = 4000;

io.on('connection', socket => {
  const id = socket.user.id;

  socket.on('typing', async typing => {
    try {
      const pid = await getPeerId(id);
      if (pid) pushVolatile(pid, 'typing', { typing: !!typing });
    } catch {}
  });

  socket.on('disconnect', () => {
    if (isOnline(id)) return; // masih ada tab/perangkat lain yang terhubung
    clearTimeout(offlineTimers.get(id));
    offlineTimers.set(id, setTimeout(async () => {
      offlineTimers.delete(id);
      if (isOnline(id)) return;
      const seen = new Date();
      pool.query('UPDATE users SET last_seen=$2 WHERE id=$1', [id, seen]).catch(() => {});
      try {
        const pid = await getPeerId(id);
        if (pid) push(pid, 'presence', { online: false, last_seen: seen.toISOString() });
      } catch {}
    }, OFFLINE_GRACE));
  });

  // join & cek presence dilakukan sinkron (sebelum await) agar tidak ada race antar koneksi
  socket.join(room(id));
  const pending = offlineTimers.get(id);
  const firstConn = io.sockets.adapter.rooms.get(room(id))?.size === 1;
  if (pending) { clearTimeout(pending); offlineTimers.delete(id); } // belum sempat diumumkan offline
  const announceOnline = firstConn && !pending;

  (async () => {
    try {
      const pid = await getPeerId(id);
      if (!pid) return;
      if (announceOnline) push(pid, 'presence', { online: true });
      // pesan yang tertunda otomatis jadi "diterima"
      const { rows } = await pool.query(
        "UPDATE messages SET status='delivered' WHERE receiver_id=$1 AND status='sent' RETURNING id", [id]);
      if (rows.length) push(pid, 'status', { ids: rows.map(r => r.id), status: 'delivered' });
    } catch (e) { console.error(e); }
  })();
});

app.get('*', (req, res) => res.sendFile(path.join(__dirname, 'public', 'index.html')));

const PORT = process.env.PORT || 3000;
server.keepAliveTimeout = 65000; // di atas idle timeout proxy/load balancer -> hindari 502 & putus koneksi acak
server.headersTimeout = 66000;
server.listen(PORT, () => console.log(`Sumi Chat jalan di http://localhost:${PORT}`));

process.on('unhandledRejection', e => console.error('unhandledRejection:', e));
const shutdown = () => { io.close(() => pool.end().finally(() => process.exit(0))); setTimeout(() => process.exit(0), 5000).unref(); };
process.on('SIGTERM', shutdown);
process.on('SIGINT', shutdown);