const crypto = require('crypto');
const mysql = require('mysql2/promise');

const DB_NAME = process.env.DB_NAME || 'iptv_panel';

const pool = mysql.createPool({
  host: process.env.DB_HOST || 'localhost',
  port: Number(process.env.DB_PORT || 3306),
  user: process.env.DB_USER || 'root',
  password: process.env.DB_PASSWORD || '',
  database: DB_NAME,
  waitForConnections: true,
  connectionLimit: 10,
  charset: 'utf8mb4',
});

const q = async (sql, params = []) => (await pool.query(sql, params))[0];

function buildDefaultSettings() {
  return {
    // App
    app_name: 'Nova IPTV Player',
    app_version: '1.0.0',
    support_contact_url: '',
    purchase_url: '',
    privacy_policy_mode: 'url',
    privacy_policy_url: '',
    privacy_policy_html: '',
    about_us_html: '',
    hero_banner_count: '5',
    hero_content_mode: 'auto',
    hero_promo_enabled: '0',
    hero_promo_image: '',
    hero_promo_link: '',
    hero_promo_title: '',
    hero_promo_text: '',
    // Access
    activation_enforced: '1',
    default_expiry_days: '30',
    max_devices_per_user: '5',
    auto_block_expired: '1',
    app_activation_url: '',
    sync_activation_with_server: '1',
    login_servers: '[]',
    // Protection
    block_screenshots: '0',
    block_vpn_global: '0',
    piracy_detection_enabled: '0',
    piracy_packages: '',
    piracy_message: '',
    // Ads
    ads_enabled: '0',
    admob_app_id_android: '',
    admob_app_id_ios: '',
    banner_ad_unit_android: '',
    banner_ad_unit_ios: '',
    interstitial_ad_unit_android: '',
    interstitial_ad_unit_ios: '',
    interstitial_every_n: '3',
    interstitial_min_interval_sec: '60',
    tv_banner_image_url: '',
    tv_banner_click_url: '',
    tv_banner_html_url: '',
    // Local channels
    local_live_channels: '[]',
    // Integrations
    tmdb_api_key: '',
    opensubtitles_api_key: '',
    opensubtitles_username: '',
    opensubtitles_password: '',
    onesignal_enabled: '0',
    onesignal_app_id: '',
    onesignal_rest_api_key: '',
    // Security
    app_api_secret: crypto.randomBytes(32).toString('hex'),
    credential_enc_key: crypto.randomBytes(32).toString('hex'),
    // Downloads & legacy compatibility
    download_play_url: '',
    download_drive_url: '',
    download_direct_url: '',
    downloader_code: '',
    maintenance_mode: '0',
    min_app_version: '1.0.0',
    latest_app_version: '1.0.0',
    update_url: '',
  };
}

async function columnExists(conn, dbName, table, column) {
  const [rows] = await conn.query(
    `SELECT 1 FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1`,
    [dbName, table, column]
  );
  return rows.length > 0;
}

async function getColumnType(conn, dbName, table, column) {
  const [rows] = await conn.query(
    `SELECT COLUMN_TYPE, DATA_TYPE, CHARACTER_MAXIMUM_LENGTH
     FROM INFORMATION_SCHEMA.COLUMNS
     WHERE TABLE_SCHEMA = ? AND TABLE_NAME = ? AND COLUMN_NAME = ? LIMIT 1`,
    [dbName, table, column]
  );
  return rows[0] || null;
}

async function ensureColumn(conn, dbName, table, column, definitionSql) {
  if (!(await columnExists(conn, dbName, table, column))) {
    await conn.query(`ALTER TABLE \`${table}\` ADD COLUMN ${definitionSql}`);
  }
}

async function ensureSchema(conn) {
  const dbName = DB_NAME;

  const tables = [
    `CREATE TABLE IF NOT EXISTS admins (
      id INT AUTO_INCREMENT PRIMARY KEY,
      username VARCHAR(60) UNIQUE NOT NULL,
      email VARCHAR(150) NULL,
      password_hash VARCHAR(255) NOT NULL,
      role ENUM('superadmin','admin','moderator','viewer') NOT NULL DEFAULT 'admin',
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      last_login TIMESTAMP NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS devices (
      id INT AUTO_INCREMENT PRIMARY KEY,
      device_id VARCHAR(120) UNIQUE NOT NULL,
      device_name VARCHAR(150) NULL,
      bound_account VARCHAR(120) NULL,
      playlist_code_id INT NULL,
      platform VARCHAR(30) NOT NULL DEFAULT 'android',
      model VARCHAR(120) NULL,
      app_version VARCHAR(30) NULL,
      custom_domain VARCHAR(500) NULL,
      status ENUM('active','expired','blocked') NOT NULL DEFAULT 'active',
      block_vpn TINYINT(1) NOT NULL DEFAULT 0,
      activated_at TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP,
      expires_at TIMESTAMP NULL,
      last_seen TIMESTAMP NULL,
      notes TEXT NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS playlist_codes (
      id INT AUTO_INCREMENT PRIMARY KEY,
      label VARCHAR(150) NULL,
      code VARCHAR(16) UNIQUE NOT NULL,
      bind_mode ENUM('general','device') NOT NULL DEFAULT 'general',
      max_devices INT NOT NULL DEFAULT 999,
      bound_device_id VARCHAR(120) NULL,
      server_id VARCHAR(64) NULL,
      xtream_username VARCHAR(150) NULL,
      xtream_password VARCHAR(150) NULL,
      m3u_params VARCHAR(255) NULL DEFAULT 'type=m3u_plus&output=mpegts',
      m3u_url VARCHAR(1000) NOT NULL DEFAULT '',
      expires_at TIMESTAMP NULL,
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      updated_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS playlist_code_devices (
      id INT AUTO_INCREMENT PRIMARY KEY,
      code_id INT NOT NULL,
      device_id VARCHAR(120) NOT NULL,
      redeemed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
      UNIQUE KEY uq_code_device (code_id, device_id),
      CONSTRAINT fk_pcd_code FOREIGN KEY (code_id) REFERENCES playlist_codes(id) ON DELETE CASCADE
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS settings (
      k VARCHAR(80) PRIMARY KEY,
      v LONGTEXT NULL
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS feedbacks (
      id INT AUTO_INCREMENT PRIMARY KEY,
      device_id VARCHAR(120) NULL,
      sender_name VARCHAR(120) NULL,
      contact VARCHAR(150) NULL,
      subject VARCHAR(200) NULL,
      message TEXT NOT NULL,
      is_read TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS crash_reports (
      id INT AUTO_INCREMENT PRIMARY KEY,
      device_id VARCHAR(120) NULL,
      platform VARCHAR(30) NULL,
      app_version VARCHAR(30) NULL,
      error_title VARCHAR(255) NOT NULL,
      stack_trace LONGTEXT NULL,
      is_resolved TINYINT(1) NOT NULL DEFAULT 0,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS activity_logs (
      id INT AUTO_INCREMENT PRIMARY KEY,
      admin_id INT NULL,
      admin_username VARCHAR(60) NULL,
      action VARCHAR(80) NOT NULL,
      target_type VARCHAR(50) NULL,
      target_id VARCHAR(80) NULL,
      details TEXT NULL,
      ip_address VARCHAR(64) NULL,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,

    `CREATE TABLE IF NOT EXISTS announcements (
      id INT AUTO_INCREMENT PRIMARY KEY,
      title VARCHAR(150) NOT NULL,
      message TEXT NULL,
      is_active TINYINT(1) NOT NULL DEFAULT 1,
      created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
    ) ENGINE=InnoDB DEFAULT CHARSET=utf8mb4`,
  ];

  for (const sql of tables) {
    await conn.query(sql);
  }

  // Safe idempotent migrations for pre-existing starter schema
  await ensureColumn(conn, dbName, 'admins', 'email', '`email` VARCHAR(150) NULL AFTER `username`');
  await ensureColumn(conn, dbName, 'admins', 'role', "`role` ENUM('superadmin','admin','moderator','viewer') NOT NULL DEFAULT 'admin' AFTER `password_hash`");
  await ensureColumn(conn, dbName, 'admins', 'is_active', '`is_active` TINYINT(1) NOT NULL DEFAULT 1 AFTER `role`');
  await ensureColumn(conn, dbName, 'admins', 'last_login', '`last_login` TIMESTAMP NULL AFTER `is_active`');

  const pwCol = await getColumnType(conn, dbName, 'admins', 'password_hash');
  if (pwCol && pwCol.CHARACTER_MAXIMUM_LENGTH && pwCol.CHARACTER_MAXIMUM_LENGTH < 255) {
    await conn.query('ALTER TABLE `admins` MODIFY COLUMN `password_hash` VARCHAR(255) NOT NULL');
  }

  await ensureColumn(conn, dbName, 'devices', 'device_name', '`device_name` VARCHAR(150) NULL AFTER `device_id`');
  await ensureColumn(conn, dbName, 'devices', 'bound_account', '`bound_account` VARCHAR(120) NULL AFTER `device_name`');
  await ensureColumn(conn, dbName, 'devices', 'playlist_code_id', '`playlist_code_id` INT NULL AFTER `bound_account`');
  await ensureColumn(conn, dbName, 'devices', 'custom_domain', '`custom_domain` VARCHAR(500) NULL AFTER `app_version`');
  await ensureColumn(conn, dbName, 'devices', 'block_vpn', '`block_vpn` TINYINT(1) NOT NULL DEFAULT 0 AFTER `status`');
  await ensureColumn(conn, dbName, 'devices', 'activated_at', '`activated_at` TIMESTAMP NULL DEFAULT CURRENT_TIMESTAMP AFTER `block_vpn`');
  await ensureColumn(conn, dbName, 'devices', 'expires_at', '`expires_at` TIMESTAMP NULL AFTER `activated_at`');
  await ensureColumn(conn, dbName, 'devices', 'notes', '`notes` TEXT NULL AFTER `last_seen`');
  await ensureColumn(conn, dbName, 'devices', 'updated_at', '`updated_at` TIMESTAMP DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP AFTER `created_at`');

  await ensureColumn(conn, dbName, 'playlist_codes', 'server_id', '`server_id` VARCHAR(64) NULL AFTER `bound_device_id`');
  await ensureColumn(conn, dbName, 'playlist_codes', 'xtream_username', '`xtream_username` VARCHAR(150) NULL AFTER `server_id`');
  await ensureColumn(conn, dbName, 'playlist_codes', 'xtream_password', '`xtream_password` VARCHAR(150) NULL AFTER `xtream_username`');
  await ensureColumn(conn, dbName, 'playlist_codes', 'm3u_params', "`m3u_params` VARCHAR(255) NULL DEFAULT 'type=m3u_plus&output=mpegts' AFTER `xtream_password`");
  await ensureColumn(conn, dbName, 'playlist_codes', 'expires_at', '`expires_at` TIMESTAMP NULL AFTER `m3u_url`');

  const statusCol = await getColumnType(conn, dbName, 'devices', 'status');
  if (statusCol && statusCol.COLUMN_TYPE && !statusCol.COLUMN_TYPE.includes('expired')) {
    await conn.query("ALTER TABLE `devices` MODIFY COLUMN `status` ENUM('active','expired','blocked') NOT NULL DEFAULT 'active'");
  }

  const settingsKeyCol = await getColumnType(conn, dbName, 'settings', 'k');
  if (settingsKeyCol && settingsKeyCol.CHARACTER_MAXIMUM_LENGTH && settingsKeyCol.CHARACTER_MAXIMUM_LENGTH < 80) {
    await conn.query('ALTER TABLE `settings` MODIFY COLUMN `k` VARCHAR(80) NOT NULL');
  }
  const settingsValCol = await getColumnType(conn, dbName, 'settings', 'v');
  if (settingsValCol && String(settingsValCol.DATA_TYPE).toLowerCase() !== 'longtext') {
    await conn.query('ALTER TABLE `settings` MODIFY COLUMN `v` LONGTEXT NULL');
  }

  // Seed default settings (INSERT IGNORE never overwrites existing values)
  const defaults = buildDefaultSettings();
  for (const [k, v] of Object.entries(defaults)) {
    await conn.query('INSERT IGNORE INTO settings (k, v) VALUES (?, ?)', [k, v]);
  }
}

async function getSettings() {
  const rows = await q('SELECT k, v FROM settings');
  const map = {};
  for (const r of rows) {
    map[r.k] = r.v == null ? '' : String(r.v);
  }
  return map;
}

async function setSetting(k, v) {
  await q(
    'INSERT INTO settings (k, v) VALUES (?, ?) ON DUPLICATE KEY UPDATE v = VALUES(v)',
    [String(k), v == null ? '' : String(v)]
  );
}

async function setSettingsBulk(entries) {
  for (const [k, v] of Object.entries(entries)) {
    await setSetting(k, v);
  }
}

function getClientIp(req) {
  if (!req) return null;
  const fwd = req.headers && req.headers['x-forwarded-for'];
  if (typeof fwd === 'string' && fwd.trim()) {
    return fwd.split(',')[0].trim().slice(0, 64);
  }
  return (req.ip || (req.socket && req.socket.remoteAddress) || '').slice(0, 64) || null;
}

async function logActivity(req, action, targetType = null, targetId = null, details = null) {
  try {
    const admin = req && req.session && req.session.admin;
    const ip = getClientIp(req);
    await q(
      `INSERT INTO activity_logs (admin_id, admin_username, action, target_type, target_id, details, ip_address)
       VALUES (?, ?, ?, ?, ?, ?, ?)`,
      [
        admin ? admin.id : null,
        admin ? admin.username : 'system',
        String(action || 'unknown').slice(0, 80),
        targetType ? String(targetType).slice(0, 50) : null,
        targetId != null ? String(targetId).slice(0, 80) : null,
        details != null ? (typeof details === 'string' ? details : JSON.stringify(details)) : null,
        ip,
      ]
    );
  } catch (err) {
    console.error('Activity log error:', err.message);
  }
}

async function assignDevicePlaylistCode(deviceId, codeId, oldDeviceId = null) {
  if (oldDeviceId && oldDeviceId !== deviceId) {
    await q('DELETE FROM playlist_code_devices WHERE device_id = ?', [oldDeviceId]);
  }
  const cleanDeviceId = String(deviceId || '').trim();
  if (!cleanDeviceId) return;

  const cleanCodeId = parseInt(codeId || '0', 10) || 0;
  if (!cleanCodeId) {
    await q('DELETE FROM playlist_code_devices WHERE device_id = ?', [cleanDeviceId]);
    return;
  }

  // Enforce a single active playlist code per device: remove previous assignments first
  await q('DELETE FROM playlist_code_devices WHERE device_id = ? AND code_id <> ?', [cleanDeviceId, cleanCodeId]);
  await q('INSERT IGNORE INTO playlist_code_devices (code_id, device_id) VALUES (?, ?)', [cleanCodeId, cleanDeviceId]);
}

let _pcColsEnsured = false;
async function ensurePlaylistCodeColumns() {
  if (_pcColsEnsured) return;
  try {
    await ensureColumn(pool, DB_NAME, 'playlist_codes', 'server_id', '`server_id` VARCHAR(64) NULL AFTER `bound_device_id`');
    await ensureColumn(pool, DB_NAME, 'playlist_codes', 'xtream_username', '`xtream_username` VARCHAR(150) NULL AFTER `server_id`');
    await ensureColumn(pool, DB_NAME, 'playlist_codes', 'xtream_password', '`xtream_password` VARCHAR(150) NULL AFTER `xtream_username`');
    await ensureColumn(pool, DB_NAME, 'playlist_codes', 'm3u_params', "`m3u_params` VARCHAR(255) NULL DEFAULT 'type=m3u_plus&output=mpegts' AFTER `xtream_password`");
    await ensureColumn(pool, DB_NAME, 'playlist_codes', 'expires_at', '`expires_at` TIMESTAMP NULL AFTER `m3u_url`');
    await ensureColumn(pool, DB_NAME, 'devices', 'playlist_code_id', '`playlist_code_id` INT NULL AFTER `bound_account`');

    // Clean up any stale duplicate rows in playlist_code_devices safely
    await q(
      `DELETE pcd FROM playlist_code_devices pcd
       INNER JOIN devices d ON d.device_id = pcd.device_id
       WHERE d.playlist_code_id IS NOT NULL AND pcd.code_id <> d.playlist_code_id`
    );
    await q(
      `DELETE p1 FROM playlist_code_devices p1
       INNER JOIN playlist_code_devices p2
         ON p1.device_id = p2.device_id AND p1.id < p2.id`
    );

    _pcColsEnsured = true;
  } catch (err) {
    console.error('ensurePlaylistCodeColumns skipped:', err.message);
  }
}

module.exports = {
  DB_NAME,
  pool,
  q,
  ensureSchema,
  ensurePlaylistCodeColumns,
  assignDevicePlaylistCode,
  getSettings,
  setSetting,
  setSettingsBulk,
  logActivity,
  buildDefaultSettings,
};
