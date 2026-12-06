// Pakai: node create-user.js <username> <pin6digit> "<Nama Tampilan>" <owner|assistant>
// Contoh:
//   node create-user.js hiro 123456 "Hiro" owner
//   node create-user.js sumi 654321 "Sumi" assistant
// Menjalankan ulang dengan username yang sama = reset PIN / nama.
require('dotenv').config();
const { Pool } = require('pg');
const bcrypt = require('bcryptjs');

const [, , username, pin, display, role = 'owner'] = process.argv;

if (!username || !/^\d{6}$/.test(pin || '')) {
  console.log('Pakai: node create-user.js <username> <pin 6 digit> "<Nama>" <owner|assistant>');
  process.exit(1);
}

(async () => {
  const pool = new Pool({ connectionString: process.env.DATABASE_URL, ssl: { rejectUnauthorized: false } });
  try {
    const hash = await bcrypt.hash(pin, 10);
    await pool.query(
      `INSERT INTO users (username, pin_hash, display_name, role)
       VALUES ($1, $2, $3, $4)
       ON CONFLICT (username) DO UPDATE
       SET pin_hash = EXCLUDED.pin_hash, display_name = EXCLUDED.display_name, role = EXCLUDED.role`,
      [username.toLowerCase().trim(), hash, display || username, role]
    );
    console.log(`✔ Akun "${username}" siap dipakai.`);
  } catch (e) {
    console.error('Gagal:', e.message);
  } finally {
    await pool.end();
  }
})();