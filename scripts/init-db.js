require('dotenv').config();
const mysql = require('mysql2/promise');
const bcrypt = require('bcryptjs');
const { DB_NAME, ensureSchema } = require('../src/db');

(async () => {
  const conn = await mysql.createConnection({
    host: process.env.DB_HOST || 'localhost',
    port: Number(process.env.DB_PORT || 3306),
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    charset: 'utf8mb4',
  });

  await conn.query(`CREATE DATABASE IF NOT EXISTS \`${DB_NAME}\` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci`);
  await conn.query(`USE \`${DB_NAME}\``);
  await ensureSchema(conn);

  const adminUser = (process.env.ADMIN_USER || 'admin').trim();
  const adminPass = process.env.ADMIN_PASSWORD || 'admin12345';
  const hash = await bcrypt.hash(adminPass, 10);

  const [existing] = await conn.query('SELECT id, role FROM admins WHERE username = ?', [adminUser]);
  if (existing.length === 0) {
    await conn.query(
      'INSERT INTO admins (username, password_hash, role, is_active) VALUES (?, ?, ?, 1)',
      [adminUser, hash, 'superadmin']
    );
    console.log(`Admin inicial creado: ${adminUser} (rol: superadmin)`);
  } else {
    if (existing[0].role !== 'superadmin') {
      await conn.query("UPDATE admins SET role = 'superadmin', is_active = 1 WHERE id = ?", [existing[0].id]);
    }
    console.log(`Admin existente conservado: ${adminUser}`);
  }

  console.log(`Base de datos '${DB_NAME}' lista.`);
  await conn.end();
})().catch((err) => {
  console.error('Error inicializando base de datos:', err);
  process.exit(1);
});
