const crypto = require('crypto');
const express = require('express');
const bcrypt = require('bcryptjs');
const { q, getSettings, setSetting, setSettingsBulk, logActivity, ensurePlaylistCodeColumns, assignDevicePlaylistCode } = require('../db');
const {
  DEFAULT_M3U_PARAMS,
  parseLoginServers,
  mergeUpdatedLoginServers,
  parseM3uCredentials,
  buildM3uUrl,
  replaceUrlHost,
  resolvePlaylistCode,
} = require('../helpers/servers');
const {
  computeExpiryFromDuration,
  extendExpiryDate,
  effectiveStatus,
  isOnline,
  syncSig,
  formatDateTime,
  toDateTimeLocalValue,
  platformIconMeta,
  safeJsonParse,
  normalizeArray,
  isValidPlaylistCode,
  daysUntil,
  isCodeExpired,
  codeAccountTag,
} = require('../helpers/devices');
const { setFlash, requireAuth, requirePerm, getPermsForRole } = require('../middleware');

const router = express.Router();

const CHECKBOX_SETTING_KEYS = [
  'hero_promo_enabled',
  'activation_enforced',
  'auto_block_expired',
  'sync_activation_with_server',
  'block_screenshots',
  'block_vpn_global',
  'piracy_detection_enabled',
  'ads_enabled',
  'onesignal_enabled',
  'maintenance_mode',
];

const TEXT_SETTING_KEYS = [
  'app_name',
  'app_version',
  'support_contact_url',
  'purchase_url',
  'privacy_policy_mode',
  'privacy_policy_url',
  'privacy_policy_html',
  'about_us_html',
  'hero_banner_count',
  'hero_content_mode',
  'hero_promo_image',
  'hero_promo_link',
  'hero_promo_title',
  'hero_promo_text',
  'default_expiry_days',
  'max_devices_per_user',
  'app_activation_url',
  'piracy_packages',
  'piracy_message',
  'admob_app_id_android',
  'admob_app_id_ios',
  'banner_ad_unit_android',
  'banner_ad_unit_ios',
  'interstitial_ad_unit_android',
  'interstitial_ad_unit_ios',
  'interstitial_every_n',
  'interstitial_min_interval_sec',
  'tv_banner_image_url',
  'tv_banner_click_url',
  'tv_banner_html_url',
  'tmdb_api_key',
  'opensubtitles_api_key',
  'opensubtitles_username',
  'opensubtitles_password',
  'onesignal_app_id',
  'onesignal_rest_api_key',
  'download_play_url',
  'download_drive_url',
  'download_direct_url',
  'downloader_code',
  'min_app_version',
  'latest_app_version',
  'update_url',
];

const ALLOWED_PLATFORMS = ['android', 'ios', 'tv', 'web', 'windows', 'macos', 'other'];
const ALLOWED_STATUSES = ['active', 'expired', 'blocked'];
const ALLOWED_ROLES = ['superadmin', 'admin', 'moderator', 'viewer'];

function safeRedirectBack(req, fallback = '/') {
  const ref = req.get('referer');
  if (ref) {
    try {
      const u = new URL(ref);
      const pathAndQuery = u.pathname + u.search;
      if (pathAndQuery.startsWith('/') && !pathAndQuery.startsWith('//')) {
        return pathAndQuery;
      }
    } catch {
      if (ref.startsWith('/') && !ref.startsWith('//')) return ref;
    }
  }
  return fallback;
}

function decorateDevice(d, lifetimeLabel) {
  const effStatus = effectiveStatus(d);
  const online = isOnline(d);
  const meta = platformIconMeta(d.platform);
  return {
    ...d,
    effStatus,
    online,
    syncSig: syncSig(d),
    activatedFmt: formatDateTime(d.activated_at, lifetimeLabel),
    expiresFmt: formatDateTime(d.expires_at, lifetimeLabel),
    expiresLocal: toDateTimeLocalValue(d.expires_at),
    platformMeta: meta,
    daysLeft: daysUntil(d.expires_at),
  };
}

function computeDeviceStats(rawDevices) {
  const now = Date.now();
  const sevenDaysMs = 7 * 24 * 3600 * 1000;
  let active = 0;
  let expiredBlocked = 0;
  let expiringSoon = 0;
  let online = 0;
  let offline = 0;

  for (const d of rawDevices) {
    const st = effectiveStatus(d);
    if (st === 'active') {
      active++;
      if (d.expires_at) {
        const exp = new Date(d.expires_at).getTime();
        if (Number.isFinite(exp) && exp >= now && exp - now <= sevenDaysMs) {
          expiringSoon++;
        }
      }
    } else {
      expiredBlocked++;
    }
    if (isOnline(d)) online++;
    else offline++;
  }

  return {
    total: rawDevices.length,
    active,
    expiredBlocked,
    expired: expiredBlocked,
    expiringSoon,
    online,
    offline,
  };
}

async function generateUniquePlaylistCode() {
  for (let attempt = 0; attempt < 30; attempt++) {
    const num = String(Math.floor(100000 + Math.random() * 900000));
    const existing = await q('SELECT id FROM playlist_codes WHERE code = ? LIMIT 1', [num]);
    if (existing.length === 0) return num;
  }
  return String(Date.now()).slice(-6);
}

/* ==================== Legacy .php redirect aliases ==================== */
const PHP_ALIASES = {
  '/index.php': '/',
  '/login.php': '/login',
  '/logout.php': '/logout',
  '/add_device.php': '/devices/add',
  '/manage_activations.php': '/activations',
  '/playlist_codes.php': '/playlist-codes',
  '/admin_users.php': '/staff',
  '/admin_profile.php': '/profile',
  '/settings.php': '/settings',
  '/expiring-devices.php': '/expiring',
  '/feedbacks.php': '/feedbacks',
  '/crash_reports.php': '/crash-reports',
  '/activity_log.php': '/activity-log',
};
for (const [oldPath, newPath] of Object.entries(PHP_ALIASES)) {
  router.get(oldPath, (req, res) => {
    const qs = req.url.includes('?') ? req.url.slice(req.url.indexOf('?')) : '';
    return res.redirect(newPath + qs);
  });
}

/* ==================== Auth ==================== */
router.get('/login', async (req, res) => {
  if (req.session && req.session.admin) return res.redirect('/');
  let settings = {};
  try {
    settings = await getSettings();
  } catch {
    settings = {};
  }
  res.render('login', { error: null, settings });
});

router.post('/login', async (req, res) => {
  const username = String(req.body.username || '').trim();
  const password = String(req.body.password || '');
  let settings = {};
  try {
    settings = await getSettings();
    const rows = await q('SELECT * FROM admins WHERE username = ? LIMIT 1', [username]);
    const a = rows[0];
    if (a && a.is_active && (await bcrypt.compare(password, a.password_hash))) {
      await q('UPDATE admins SET last_login = NOW() WHERE id = ?', [a.id]);
      req.session.admin = {
        id: a.id,
        username: a.username,
        email: a.email || '',
        role: a.role || 'admin',
      };
      await logActivity(req, 'login', 'admin', a.id, `User ${a.username} logged in`);
      return res.redirect('/');
    }
  } catch (err) {
    console.error('Login error:', err.message);
  }
  return res.status(401).render('login', {
    error: res.locals.t('login.err_invalid'),
    settings,
  });
});

router.get('/logout', (req, res) => {
  const done = () => res.redirect('/login');
  if (req.session) {
    req.session.destroy(done);
  } else {
    done();
  }
});

/* ==================== Dashboard ==================== */
router.get('/', requireAuth, async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const rawDevices = await q(
      `SELECT d.*, pc.code AS linked_code, pc.xtream_username AS linked_xtream
       FROM devices d
       LEFT JOIN playlist_codes pc ON pc.id = d.playlist_code_id
       ORDER BY d.id DESC`
    );
    const stats = computeDeviceStats(rawDevices);
    const lifetimeLabel = res.locals.t('common.lifetime');
    const devices = rawDevices.map((d) => decorateDevice(d, lifetimeLabel));
    res.render('dashboard', { active: 'dashboard', stats, devices });
  } catch (err) {
    next(err);
  }
});

/* ==================== Dashboard Live Panel APIs ==================== */
router.get('/panel-api/device-status', requireAuth, async (req, res, next) => {
  try {
    const rawDevices = await q('SELECT * FROM devices ORDER BY id DESC');
    const stats = computeDeviceStats(rawDevices);
    const devices = rawDevices.map((d) => ({
      id: d.id,
      device_id: d.device_id,
      online: isOnline(d),
      sync_sig: syncSig(d),
    }));
    res.json({ success: true, stats, devices });
  } catch (err) {
    next(err);
  }
});

router.get('/panel-api/device-rows', requireAuth, async (req, res, next) => {
  try {
    const ids = String(req.query.ids || '')
      .split(',')
      .map((x) => parseInt(x.trim(), 10))
      .filter((n) => Number.isInteger(n) && n > 0)
      .slice(0, 100);
    if (ids.length === 0) return res.json({ success: true, rows: [] });

    await ensurePlaylistCodeColumns();
    const placeholders = ids.map(() => '?').join(',');
    const found = await q(
      `SELECT d.*, pc.code AS linked_code, pc.xtream_username AS linked_xtream
       FROM devices d
       LEFT JOIN playlist_codes pc ON pc.id = d.playlist_code_id
       WHERE d.id IN (${placeholders})
       ORDER BY d.id DESC`,
      ids
    );
    const lifetimeLabel = res.locals.t('common.lifetime');
    const rows = [];

    for (const raw of found) {
      const device = decorateDevice(raw, lifetimeLabel);
      const html = await new Promise((resolve, reject) => {
        res.render('partials/device_row', { device }, (err, out) => (err ? reject(err) : resolve(out)));
      });
      rows.push({ id: raw.id, html });
    }
    res.json({ success: true, rows });
  } catch (err) {
    next(err);
  }
});

router.post('/panel-api/bulk-delete-devices', requireAuth, requirePerm('devices_delete'), async (req, res, next) => {
  try {
    const rawIds = Array.isArray(req.body.ids) ? req.body.ids : [];
    const ids = Array.from(
      new Set(rawIds.map((x) => parseInt(x, 10)).filter((n) => Number.isInteger(n) && n > 0))
    );
    if (ids.length === 0) {
      return res.status(400).json({ success: false, message: 'No valid IDs provided' });
    }
    const placeholders = ids.map(() => '?').join(',');
    const devRows = await q(`SELECT device_id FROM devices WHERE id IN (${placeholders})`, ids);
    const result = await q(`DELETE FROM devices WHERE id IN (${placeholders})`, ids);
    if (devRows.length > 0) {
      const dIds = devRows.map((d) => d.device_id).filter(Boolean);
      if (dIds.length > 0) {
        const dPh = dIds.map(() => '?').join(',');
        await q(`DELETE FROM playlist_code_devices WHERE device_id IN (${dPh})`, dIds);
      }
    }
    await logActivity(req, 'devices_bulk_delete', 'device', ids.join(','), `Deleted ${result.affectedRows} device(s)`);
    res.json({ success: true, deleted: result.affectedRows || 0 });
  } catch (err) {
    next(err);
  }
});

async function syncLinkedDevicesExpiry(codeId, nextExpiresAt, reactivate = true) {
  if (!codeId) return;
  if (reactivate) {
    await q(
      `UPDATE devices
       SET expires_at = ?, status = IF(status = 'blocked', 'blocked', 'active')
       WHERE playlist_code_id = ?
          OR device_id IN (SELECT device_id FROM playlist_code_devices WHERE code_id = ?)`,
      [nextExpiresAt, codeId, codeId]
    );
  } else {
    await q(
      `UPDATE devices
       SET expires_at = ?
       WHERE playlist_code_id = ?
          OR device_id IN (SELECT device_id FROM playlist_code_devices WHERE code_id = ?)`,
      [nextExpiresAt, codeId, codeId]
    );
  }
}

async function loadPlaylistCodeOptions(lifetimeLabel) {
  await ensurePlaylistCodeColumns();
  const rows = await q('SELECT id, code, label, xtream_username, expires_at, is_active FROM playlist_codes ORDER BY id DESC LIMIT 500');
  return rows.map((c) => ({
    ...c,
    accountTag: codeAccountTag(c),
    expired: isCodeExpired(c),
    expiresFmt: formatDateTime(c.expires_at, lifetimeLabel),
    expiresLocal: toDateTimeLocalValue(c.expires_at),
  }));
}

/* ==================== Devices Add / Edit / Delete ==================== */
router.get('/devices/add', requireAuth, async (req, res, next) => {
  try {
    const [settings, playlistCodes] = await Promise.all([
      getSettings(),
      loadPlaylistCodeOptions(res.locals.t('common.lifetime')),
    ]);
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    res.render('device_form', {
      active: 'add_device',
      mode: 'add',
      device: {
        device_name: '',
        device_id: '',
        bound_account: '',
        playlist_code_id: null,
        platform: 'android',
        custom_domain: '',
        status: 'active',
        block_vpn: 0,
        notes: '',
      },
      playlistCodes,
      defaultExpiryDays,
      error: null,
    });
  } catch (err) {
    next(err);
  }
});

router.post('/devices/add', requireAuth, requirePerm('devices_add'), async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const [settings, playlistCodes] = await Promise.all([
      getSettings(),
      loadPlaylistCodeOptions(res.locals.t('common.lifetime')),
    ]);
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    const deviceId = String(req.body.device_id || '').trim();
    const deviceName = String(req.body.device_name || '').trim() || null;
    let boundAccount = String(req.body.bound_account || '').trim() || null;
    const playlistCodeId = parseInt(req.body.playlist_code_id || '0', 10) || null;
    const inheritCodeExpiry = req.body.inherit_code_expiry === '1' || req.body.inherit_code_expiry === 'on';
    const platformRaw = String(req.body.platform || 'android').trim().toLowerCase();
    const platform = ALLOWED_PLATFORMS.includes(platformRaw) ? platformRaw : 'android';
    const customDomain = String(req.body.custom_domain || '').trim() || null;
    const statusRaw = String(req.body.status || 'active').trim().toLowerCase();
    const status = ALLOWED_STATUSES.includes(statusRaw) ? statusRaw : 'active';
    const blockVpn = req.body.block_vpn ? 1 : 0;
    const notes = String(req.body.notes || '').trim() || null;
    const duration = String(req.body.duration ?? '1').trim();

    if (!deviceId) {
      return res.status(400).render('device_form', {
        active: 'add_device',
        mode: 'add',
        device: { device_name: deviceName || '', device_id: '', bound_account: boundAccount || '', playlist_code_id: playlistCodeId, platform, custom_domain: customDomain || '', status, block_vpn: blockVpn, notes: notes || '' },
        playlistCodes,
        defaultExpiryDays,
        error: res.locals.t('dev.err_id_req'),
      });
    }

    const dup = await q('SELECT id FROM devices WHERE device_id = ? LIMIT 1', [deviceId]);
    if (dup.length > 0) {
      return res.status(400).render('device_form', {
        active: 'add_device',
        mode: 'add',
        device: { device_name: deviceName || '', device_id: deviceId, bound_account: boundAccount || '', playlist_code_id: playlistCodeId, platform, custom_domain: customDomain || '', status, block_vpn: blockVpn, notes: notes || '' },
        playlistCodes,
        defaultExpiryDays,
        error: res.locals.t('dev.err_duplicate'),
      });
    }

    let expiresAt = computeExpiryFromDuration(duration, defaultExpiryDays);
    let linkedCode = null;
    if (playlistCodeId) {
      const pcRows = await q('SELECT * FROM playlist_codes WHERE id = ? LIMIT 1', [playlistCodeId]);
      if (pcRows.length > 0) {
        linkedCode = pcRows[0];
        if (!boundAccount) boundAccount = codeAccountTag(linkedCode);
        if (inheritCodeExpiry) expiresAt = linkedCode.expires_at;
      }
    }

    const result = await q(
      `INSERT INTO devices (device_id, device_name, bound_account, playlist_code_id, platform, custom_domain, status, block_vpn, activated_at, expires_at, notes)
       VALUES (?, ?, ?, ?, ?, ?, ?, ?, NOW(), ?, ?)`,
      [deviceId, deviceName, boundAccount, linkedCode ? linkedCode.id : null, platform, customDomain, status, blockVpn, expiresAt, notes]
    );
    if (linkedCode) {
      await assignDevicePlaylistCode(deviceId, linkedCode.id);
    }
    await logActivity(req, 'device_add', 'device', result.insertId, { device_id: deviceId, duration, status, playlist_code_id: linkedCode ? linkedCode.id : null });
    setFlash(req, 'success', res.locals.t('dev.added'));
    return res.redirect('/');
  } catch (err) {
    next(err);
  }
});

router.get('/devices/:id/edit', requireAuth, async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const id = parseInt(req.params.id, 10);
    if (!Number.isInteger(id) || id <= 0) return res.redirect('/');
    const [rows, settings, playlistCodes] = await Promise.all([
      q('SELECT * FROM devices WHERE id = ? LIMIT 1', [id]),
      getSettings(),
      loadPlaylistCodeOptions(res.locals.t('common.lifetime')),
    ]);
    if (rows.length === 0) {
      setFlash(req, 'danger', 'Device not found.');
      return res.redirect('/');
    }
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    const device = decorateDevice(rows[0], res.locals.t('common.lifetime'));
    res.render('device_form', {
      active: 'dashboard',
      mode: 'edit',
      device,
      playlistCodes,
      defaultExpiryDays,
      error: null,
    });
  } catch (err) {
    next(err);
  }
});

router.post('/devices/:id/edit', requireAuth, requirePerm('devices_edit'), async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const id = parseInt(req.params.id, 10);
    const [rows, settings, playlistCodes] = await Promise.all([
      q('SELECT * FROM devices WHERE id = ? LIMIT 1', [id]),
      getSettings(),
      loadPlaylistCodeOptions(res.locals.t('common.lifetime')),
    ]);
    if (rows.length === 0) {
      setFlash(req, 'danger', 'Device not found.');
      return res.redirect('/');
    }
    const existing = rows[0];
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;

    const deviceId = String(req.body.device_id || existing.device_id).trim();
    const deviceName = String(req.body.device_name || '').trim() || null;
    let boundAccount = String(req.body.bound_account || '').trim() || null;
    const playlistCodeId = parseInt(req.body.playlist_code_id || '0', 10) || null;
    const inheritCodeExpiry = req.body.inherit_code_expiry === '1' || req.body.inherit_code_expiry === 'on';
    const platformRaw = String(req.body.platform || existing.platform || 'android').trim().toLowerCase();
    const platform = ALLOWED_PLATFORMS.includes(platformRaw) ? platformRaw : 'android';
    const customDomain = String(req.body.custom_domain || '').trim() || null;
    const statusRaw = String(req.body.status || existing.status || 'active').trim().toLowerCase();
    const status = ALLOWED_STATUSES.includes(statusRaw) ? statusRaw : 'active';
    const blockVpn = req.body.block_vpn ? 1 : 0;
    const notes = String(req.body.notes || '').trim() || null;

    if (!deviceId) {
      return res.status(400).render('device_form', {
        active: 'dashboard',
        mode: 'edit',
        device: decorateDevice({ ...existing, device_name: deviceName, bound_account: boundAccount, playlist_code_id: playlistCodeId, platform, custom_domain: customDomain, status, block_vpn: blockVpn, notes }, res.locals.t('common.lifetime')),
        playlistCodes,
        defaultExpiryDays,
        error: res.locals.t('dev.err_id_req'),
      });
    }

    const dup = await q('SELECT id FROM devices WHERE device_id = ? AND id <> ? LIMIT 1', [deviceId, id]);
    if (dup.length > 0) {
      return res.status(400).render('device_form', {
        active: 'dashboard',
        mode: 'edit',
        device: decorateDevice({ ...existing, device_id: deviceId, device_name: deviceName, bound_account: boundAccount, playlist_code_id: playlistCodeId, platform, custom_domain: customDomain, status, block_vpn: blockVpn, notes }, res.locals.t('common.lifetime')),
        playlistCodes,
        defaultExpiryDays,
        error: res.locals.t('dev.err_duplicate'),
      });
    }

    let nextExpires = existing.expires_at;
    const extendDuration = String(req.body.extend_duration || '').trim();
    const isLifetime = req.body.is_lifetime === '1' || req.body.is_lifetime === 'on';
    const customExpiryRaw = String(req.body.custom_expiry || '').trim();

    if (extendDuration && extendDuration !== 'keep') {
      nextExpires = extendExpiryDate(existing.expires_at, extendDuration, defaultExpiryDays);
    } else if (isLifetime) {
      nextExpires = null;
    } else if (customExpiryRaw) {
      const parsed = new Date(customExpiryRaw);
      if (Number.isFinite(parsed.getTime())) nextExpires = parsed;
    }

    let linkedCode = null;
    if (playlistCodeId) {
      const pcRows = await q('SELECT * FROM playlist_codes WHERE id = ? LIMIT 1', [playlistCodeId]);
      if (pcRows.length > 0) {
        linkedCode = pcRows[0];
        if (!boundAccount) boundAccount = codeAccountTag(linkedCode);
        if (inheritCodeExpiry) nextExpires = linkedCode.expires_at;
      }
    }

    await q(
      `UPDATE devices
       SET device_id = ?, device_name = ?, bound_account = ?, playlist_code_id = ?, platform = ?, custom_domain = ?,
           status = ?, block_vpn = ?, expires_at = ?, notes = ?
       WHERE id = ?`,
      [deviceId, deviceName, boundAccount, linkedCode ? linkedCode.id : null, platform, customDomain, status, blockVpn, nextExpires, notes, id]
    );
    await assignDevicePlaylistCode(deviceId, linkedCode ? linkedCode.id : null, existing.device_id);
    await logActivity(req, 'device_edit', 'device', id, { device_id: deviceId, status, extendDuration, playlist_code_id: linkedCode ? linkedCode.id : null });
    setFlash(req, 'success', res.locals.t('dev.saved'));
    return res.redirect('/');
  } catch (err) {
    next(err);
  }
});

router.post('/devices/:id/delete', requireAuth, requirePerm('devices_delete'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (Number.isInteger(id) && id > 0) {
      const rows = await q('SELECT device_id FROM devices WHERE id = ? LIMIT 1', [id]);
      await q('DELETE FROM devices WHERE id = ?', [id]);
      if (rows[0] && rows[0].device_id) {
        await q('DELETE FROM playlist_code_devices WHERE device_id = ?', [rows[0].device_id]);
      }
      await logActivity(req, 'device_delete', 'device', id, rows[0] ? { device_id: rows[0].device_id } : null);
      setFlash(req, 'success', res.locals.t('dev.deleted'));
    }
    return res.redirect(safeRedirectBack(req, '/'));
  } catch (err) {
    next(err);
  }
});

/* ==================== Manage Activations ==================== */
router.get('/activations', requireAuth, async (req, res, next) => {
  try {
    const filterStatus = String(req.query.status || '').trim().toLowerCase();
    const search = String(req.query.q || '').trim().toLowerCase();
    const page = Math.max(1, parseInt(req.query.page || '1', 10) || 1);
    const perPage = 20;

    await ensurePlaylistCodeColumns();
    const rawDevices = await q(
      `SELECT d.*, pc.code AS linked_code, pc.xtream_username AS linked_xtream
       FROM devices d
       LEFT JOIN playlist_codes pc ON pc.id = d.playlist_code_id
       ORDER BY d.id DESC`
    );
    const lifetimeLabel = res.locals.t('common.lifetime');
    let decorated = rawDevices.map((d) => decorateDevice(d, lifetimeLabel));

    if (ALLOWED_STATUSES.includes(filterStatus)) {
      decorated = decorated.filter((d) => d.effStatus === filterStatus);
    }
    if (search) {
      decorated = decorated.filter(
        (d) =>
          (d.device_id || '').toLowerCase().includes(search) ||
          (d.device_name || '').toLowerCase().includes(search) ||
          (d.bound_account || '').toLowerCase().includes(search) ||
          (d.linked_xtream || '').toLowerCase().includes(search) ||
          (d.linked_code || '').toLowerCase().includes(search)
      );
    }

    const total = decorated.length;
    const totalPages = Math.max(1, Math.ceil(total / perPage));
    const currentPage = Math.min(page, totalPages);
    const start = (currentPage - 1) * perPage;
    const devices = decorated.slice(start, start + perPage);

    res.render('activations', {
      active: 'activations',
      devices,
      filterStatus,
      search,
      pagination: { page: currentPage, totalPages, total, perPage },
    });
  } catch (err) {
    next(err);
  }
});

router.post('/activations/:id/quick', requireAuth, requirePerm('manage_activations'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    const rows = await q('SELECT * FROM devices WHERE id = ? LIMIT 1', [id]);
    if (rows.length === 0) {
      setFlash(req, 'danger', 'Device not found.');
      return res.redirect(safeRedirectBack(req, '/activations'));
    }
    const d = rows[0];
    const settings = await getSettings();
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    const extend = String(req.body.extend || '').trim();
    const status = String(req.body.status || '').trim().toLowerCase();

    if (extend) {
      const nextExp = extendExpiryDate(d.expires_at, extend, defaultExpiryDays);
      await q("UPDATE devices SET expires_at = ?, status = 'active' WHERE id = ?", [nextExp, id]);
      await logActivity(req, 'activation_extend', 'device', id, { device_id: d.device_id, extend });
    } else if (ALLOWED_STATUSES.includes(status)) {
      await q('UPDATE devices SET status = ? WHERE id = ?', [status, id]);
      await logActivity(req, 'activation_status', 'device', id, { device_id: d.device_id, status });
    }

    setFlash(req, 'success', res.locals.t('act.updated'));
    return res.redirect(safeRedirectBack(req, '/activations'));
  } catch (err) {
    next(err);
  }
});

/* ==================== Playlist Codes ==================== */
router.get('/playlist-codes', requireAuth, async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const [rawCodes, devices, settings] = await Promise.all([
      q(`SELECT pc.*, COUNT(pcd.id) AS used_count
         FROM playlist_codes pc
         LEFT JOIN playlist_code_devices pcd ON pcd.code_id = pc.id
         GROUP BY pc.id
         ORDER BY pc.id DESC`),
      q('SELECT id, device_id, device_name FROM devices ORDER BY id DESC LIMIT 500'),
      getSettings(),
    ]);
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    const lifetimeLabel = res.locals.t('common.lifetime');
    const loginServers = parseLoginServers(settings.login_servers);
    const codes = rawCodes.map((c) => ({
      ...c,
      resolved: resolvePlaylistCode(c, loginServers),
      expired: isCodeExpired(c),
      expiresFmt: formatDateTime(c.expires_at, lifetimeLabel),
      expiresLocal: toDateTimeLocalValue(c.expires_at),
      daysLeft: daysUntil(c.expires_at),
    }));
    let editing = null;
    if (req.query.edit) {
      const eid = parseInt(req.query.edit, 10);
      editing = codes.find((c) => c.id === eid) || null;
    }
    res.render('playlist_codes', {
      active: 'playlist_codes',
      codes,
      devices,
      loginServers,
      defaultExpiryDays,
      editing,
    });
  } catch (err) {
    next(err);
  }
});

router.post('/playlist-codes', requireAuth, requirePerm('playlist_codes_manage'), async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const editId = parseInt(req.body.edit_id || '0', 10) || 0;
    let label = String(req.body.label || '').trim() || null;
    const codeMode = String(req.body.pc_code_mode || 'random').trim().toLowerCase();
    const bindMode = req.body.bind_mode === 'device' ? 'device' : 'general';
    const maxDevices = Math.max(1, parseInt(req.body.max_devices || '999', 10) || 999);
    const boundDeviceId = bindMode === 'device' ? String(req.body.bound_device_id || '').trim() : null;
    const sourceMode = req.body.source_mode === 'provider' ? 'provider' : 'manual';

    const settings = await getSettings();
    const loginServers = parseLoginServers(settings.login_servers);

    let serverId = null;
    let xtreamUsername = null;
    let xtreamPassword = null;
    let m3uParams = DEFAULT_M3U_PARAMS;
    let m3uUrl = '';

    if (sourceMode === 'provider') {
      const reqServerId = String(req.body.server_id || '').trim();
      const srv = loginServers.find((s) => s.id === reqServerId);
      xtreamUsername = String(req.body.xtream_username || '').trim();
      xtreamPassword = String(req.body.xtream_password || '').trim();
      m3uParams = String(req.body.m3u_params || '').trim().replace(/^[?&]+/, '') || DEFAULT_M3U_PARAMS;

      if (!srv) {
        setFlash(req, 'danger', 'Selecciona un proveedor (Login Server DNS) válido.');
        return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
      }
      if (!xtreamUsername || !xtreamPassword) {
        setFlash(req, 'danger', 'Username y Password del proveedor son obligatorios.');
        return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
      }
      serverId = srv.id;
      m3uUrl = buildM3uUrl(srv.url, xtreamUsername, xtreamPassword, m3uParams);
      if (!label && xtreamUsername) label = xtreamUsername;
    } else {
      m3uUrl = String(req.body.m3u_url || '').trim();
      if (!m3uUrl) {
        setFlash(req, 'danger', res.locals.t('pc.err_url'));
        return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
      }
      if (!label) {
        const parsedM3u = parseM3uCredentials(m3uUrl);
        if (parsedM3u && parsedM3u.username) label = parsedM3u.username;
      }
    }

    if (bindMode === 'device' && !boundDeviceId) {
      setFlash(req, 'danger', res.locals.t('pc.err_device'));
      return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
    }

    let finalCode = String(req.body.code || '').trim();
    if (!editId && codeMode === 'random' && !finalCode) {
      finalCode = await generateUniquePlaylistCode();
    }

    if (!isValidPlaylistCode(finalCode)) {
      setFlash(req, 'danger', res.locals.t('pc.err_format'));
      return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
    }
    if (finalCode === '00000') {
      setFlash(req, 'danger', res.locals.t('pc.err_demo'));
      return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
    }

    const dup = editId
      ? await q('SELECT id FROM playlist_codes WHERE code = ? AND id <> ? LIMIT 1', [finalCode, editId])
      : await q('SELECT id FROM playlist_codes WHERE code = ? LIMIT 1', [finalCode]);
    if (dup.length > 0) {
      setFlash(req, 'danger', res.locals.t('pc.err_dup'));
      return res.redirect('/playlist-codes' + (editId ? `?edit=${editId}` : ''));
    }

    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    const customExpiryRaw = String(req.body.custom_expiry || '').trim();
    const isLifetime = req.body.is_lifetime === '1' || req.body.is_lifetime === 'on';
    const syncLinked = req.body.sync_linked_devices === '1' || req.body.sync_linked_devices === 'on';

    let savedCodeId = editId;
    let savedExpiresAt = null;
    let oldBoundDeviceId = null;
    if (editId) {
      const existingRows = await q('SELECT * FROM playlist_codes WHERE id = ? LIMIT 1', [editId]);
      const existingCode = existingRows[0];
      oldBoundDeviceId = existingCode ? existingCode.bound_device_id : null;
      let nextExpires = existingCode ? existingCode.expires_at : null;
      const extendDuration = String(req.body.extend_duration || '').trim();

      if (extendDuration && extendDuration !== 'keep') {
        nextExpires = extendExpiryDate(nextExpires, extendDuration, defaultExpiryDays);
      } else if (isLifetime) {
        nextExpires = null;
      } else if (customExpiryRaw) {
        const parsed = new Date(customExpiryRaw);
        if (Number.isFinite(parsed.getTime())) nextExpires = parsed;
      }
      savedExpiresAt = nextExpires;

      await q(
        `UPDATE playlist_codes
         SET label = ?, code = ?, bind_mode = ?, max_devices = ?, bound_device_id = ?,
             server_id = ?, xtream_username = ?, xtream_password = ?, m3u_params = ?, m3u_url = ?, expires_at = ?
         WHERE id = ?`,
        [label, finalCode, bindMode, bindMode === 'device' ? 1 : maxDevices, boundDeviceId, serverId, xtreamUsername, xtreamPassword, m3uParams, m3uUrl, nextExpires, editId]
      );
      if (syncLinked || (extendDuration && extendDuration !== 'keep') || isLifetime || customExpiryRaw) {
        await syncLinkedDevicesExpiry(editId, nextExpires, true);
      }
      await logActivity(req, 'playlist_code_update', 'playlist_code', editId, { code: finalCode, bindMode, serverId });
      setFlash(req, 'success', res.locals.t('pc.updated'));
    } else {
      let expiresAt = null;
      if (isLifetime) {
        expiresAt = null;
      } else if (customExpiryRaw) {
        const parsed = new Date(customExpiryRaw);
        if (Number.isFinite(parsed.getTime())) expiresAt = parsed;
      } else {
        expiresAt = computeExpiryFromDuration(req.body.duration || '1', defaultExpiryDays);
      }
      savedExpiresAt = expiresAt;
      const result = await q(
        `INSERT INTO playlist_codes (label, code, bind_mode, max_devices, bound_device_id, server_id, xtream_username, xtream_password, m3u_params, m3u_url, expires_at, is_active)
         VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, 1)`,
        [label, finalCode, bindMode, bindMode === 'device' ? 1 : maxDevices, boundDeviceId, serverId, xtreamUsername, xtreamPassword, m3uParams, m3uUrl, expiresAt]
      );
      savedCodeId = result.insertId;
      await logActivity(req, 'playlist_code_create', 'playlist_code', savedCodeId, { code: finalCode, bindMode, serverId });
      setFlash(req, 'success', res.locals.t('pc.created'));
    }

    // Remove previous specific-device link if the code was reassigned or switched away from device mode
    if (editId && oldBoundDeviceId && (bindMode !== 'device' || oldBoundDeviceId !== boundDeviceId)) {
      await q('DELETE FROM playlist_code_devices WHERE code_id = ? AND device_id = ?', [editId, oldBoundDeviceId]);
      await q('UPDATE devices SET playlist_code_id = NULL WHERE device_id = ? AND playlist_code_id = ?', [oldBoundDeviceId, editId]);
    }

    // Immediately assign & sync expiry date to bound_device_id when bind_mode === 'device'
    if (bindMode === 'device' && boundDeviceId && savedCodeId) {
      const accountTag = codeAccountTag({ xtream_username: xtreamUsername, label, code: finalCode });
      await assignDevicePlaylistCode(boundDeviceId, savedCodeId);
      const devRows = await q('SELECT id, status FROM devices WHERE device_id = ? LIMIT 1', [boundDeviceId]);
      if (devRows.length === 0) {
        await q(
          `INSERT INTO devices (device_id, bound_account, playlist_code_id, status, activated_at, expires_at)
           VALUES (?, ?, ?, 'active', NOW(), ?)`,
          [boundDeviceId, accountTag, savedCodeId, savedExpiresAt]
        );
      } else {
        const nextStatus = devRows[0].status === 'blocked' ? 'blocked' : 'active';
        await q(
          `UPDATE devices
           SET playlist_code_id = ?, bound_account = ?, expires_at = ?, status = ?
           WHERE device_id = ?`,
          [savedCodeId, accountTag, savedExpiresAt, nextStatus, boundDeviceId]
        );
      }
    }
    return res.redirect('/playlist-codes');
  } catch (err) {
    next(err);
  }
});

router.post('/playlist-codes/:id/renew', requireAuth, requirePerm('playlist_codes_manage'), async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const id = parseInt(req.params.id, 10);
    const rows = await q('SELECT * FROM playlist_codes WHERE id = ? LIMIT 1', [id]);
    if (rows.length === 0) return res.redirect('/playlist-codes');
    const pc = rows[0];
    const settings = await getSettings();
    const defaultExpiryDays = parseInt(settings.default_expiry_days || '30', 10) || 30;
    const extend = String(req.body.extend || '1').trim();
    const nextExp = extendExpiryDate(pc.expires_at, extend, defaultExpiryDays);

    await q('UPDATE playlist_codes SET expires_at = ?, is_active = 1 WHERE id = ?', [nextExp, id]);
    await syncLinkedDevicesExpiry(id, nextExp, true);
    await logActivity(req, 'playlist_code_renew', 'playlist_code', id, { code: pc.code, extend });
    setFlash(req, 'success', res.locals.t('pc.updated'));
    return res.redirect('/playlist-codes');
  } catch (err) {
    next(err);
  }
});

router.post('/playlist-codes/:id/toggle', requireAuth, requirePerm('playlist_codes_manage'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q('UPDATE playlist_codes SET is_active = IF(is_active = 1, 0, 1) WHERE id = ?', [id]);
    await logActivity(req, 'playlist_code_toggle', 'playlist_code', id);
    setFlash(req, 'success', res.locals.t('pc.updated'));
    return res.redirect('/playlist-codes');
  } catch (err) {
    next(err);
  }
});

router.post('/playlist-codes/:id/delete', requireAuth, requirePerm('playlist_codes_manage'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q('DELETE FROM playlist_codes WHERE id = ?', [id]);
    await logActivity(req, 'playlist_code_delete', 'playlist_code', id);
    setFlash(req, 'success', res.locals.t('pc.deleted'));
    return res.redirect('/playlist-codes');
  } catch (err) {
    next(err);
  }
});

/* ==================== Staff ==================== */
router.get('/staff', requireAuth, async (req, res, next) => {
  try {
    const staff = await q(
      'SELECT id, username, email, role, is_active, last_login, created_at FROM admins ORDER BY id ASC'
    );
    res.render('staff', {
      active: 'staff',
      staff: staff.map((s) => ({
        ...s,
        lastLoginFmt: s.last_login ? formatDateTime(s.last_login) : '—',
      })),
    });
  } catch (err) {
    next(err);
  }
});

router.post('/staff/create', requireAuth, requirePerm('users_create'), async (req, res, next) => {
  try {
    const username = String(req.body.username || '').trim();
    const email = String(req.body.email || '').trim() || null;
    const password = String(req.body.password || '');
    let role = String(req.body.role || 'viewer').trim().toLowerCase();

    if (!username || password.length < 8) {
      setFlash(req, 'danger', res.locals.t('staff.err_pw_len'));
      return res.redirect('/staff');
    }
    if (!ALLOWED_ROLES.includes(role)) role = 'viewer';
    if (role === 'superadmin' && req.session.admin.role !== 'superadmin') role = 'admin';

    const dup = await q('SELECT id FROM admins WHERE username = ? LIMIT 1', [username]);
    if (dup.length > 0) {
      setFlash(req, 'danger', 'Username already exists.');
      return res.redirect('/staff');
    }

    const hash = await bcrypt.hash(password, 10);
    const result = await q(
      'INSERT INTO admins (username, email, password_hash, role, is_active) VALUES (?, ?, ?, ?, 1)',
      [username, email, hash, role]
    );
    await logActivity(req, 'staff_create', 'admin', result.insertId, { username, role });
    setFlash(req, 'success', res.locals.t('staff.created'));
    return res.redirect('/staff');
  } catch (err) {
    next(err);
  }
});

router.post('/staff/:id/role', requireAuth, requirePerm('users_manage'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    const newRole = String(req.body.role || '').trim().toLowerCase();
    if (!ALLOWED_ROLES.includes(newRole)) return res.redirect('/staff');

    const rows = await q('SELECT id, username, role, is_active FROM admins WHERE id = ? LIMIT 1', [id]);
    if (rows.length === 0) return res.redirect('/staff');
    const target = rows[0];

    if (newRole === 'superadmin' && req.session.admin.role !== 'superadmin') {
      setFlash(req, 'warning', res.locals.t('common.denied_generic'));
      return res.redirect('/staff');
    }
    if (target.role === 'superadmin' && newRole !== 'superadmin') {
      const supers = await q("SELECT COUNT(*) c FROM admins WHERE role = 'superadmin' AND is_active = 1");
      if (Number(supers[0].c) <= 1 && target.is_active) {
        setFlash(req, 'danger', res.locals.t('staff.err_last_super'));
        return res.redirect('/staff');
      }
    }

    await q('UPDATE admins SET role = ? WHERE id = ?', [newRole, id]);
    if (req.session.admin.id === id) req.session.admin.role = newRole;
    await logActivity(req, 'staff_role', 'admin', id, { username: target.username, role: newRole });
    setFlash(req, 'success', res.locals.t('staff.updated'));
    return res.redirect('/staff');
  } catch (err) {
    next(err);
  }
});

router.post('/staff/:id/toggle', requireAuth, requirePerm('users_manage'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (req.session.admin.id === id) {
      setFlash(req, 'danger', res.locals.t('staff.err_self'));
      return res.redirect('/staff');
    }
    const rows = await q('SELECT id, username, role, is_active FROM admins WHERE id = ? LIMIT 1', [id]);
    if (rows.length === 0) return res.redirect('/staff');
    const target = rows[0];

    if (target.role === 'superadmin' && target.is_active) {
      const supers = await q("SELECT COUNT(*) c FROM admins WHERE role = 'superadmin' AND is_active = 1");
      if (Number(supers[0].c) <= 1) {
        setFlash(req, 'danger', res.locals.t('staff.err_last_super'));
        return res.redirect('/staff');
      }
    }
    const nextState = target.is_active ? 0 : 1;
    await q('UPDATE admins SET is_active = ? WHERE id = ?', [nextState, id]);
    await logActivity(req, 'staff_toggle', 'admin', id, { username: target.username, is_active: nextState });
    setFlash(req, 'success', res.locals.t('staff.updated'));
    return res.redirect('/staff');
  } catch (err) {
    next(err);
  }
});

router.post('/staff/:id/password', requireAuth, requirePerm('users_manage'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    const newPassword = String(req.body.new_password || '');
    if (newPassword.length < 8) {
      setFlash(req, 'danger', res.locals.t('staff.err_pw_len'));
      return res.redirect('/staff');
    }
    const hash = await bcrypt.hash(newPassword, 10);
    await q('UPDATE admins SET password_hash = ? WHERE id = ?', [hash, id]);
    await logActivity(req, 'staff_password_reset', 'admin', id);
    setFlash(req, 'success', res.locals.t('staff.updated'));
    return res.redirect('/staff');
  } catch (err) {
    next(err);
  }
});

router.post('/staff/:id/delete', requireAuth, requirePerm('users_manage'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    if (req.session.admin.id === id) {
      setFlash(req, 'danger', res.locals.t('staff.err_self'));
      return res.redirect('/staff');
    }
    const rows = await q('SELECT id, username, role, is_active FROM admins WHERE id = ? LIMIT 1', [id]);
    if (rows.length === 0) return res.redirect('/staff');
    const target = rows[0];

    if (target.role === 'superadmin' && target.is_active) {
      const supers = await q("SELECT COUNT(*) c FROM admins WHERE role = 'superadmin' AND is_active = 1");
      if (Number(supers[0].c) <= 1) {
        setFlash(req, 'danger', res.locals.t('staff.err_last_super'));
        return res.redirect('/staff');
      }
    }
    await q('DELETE FROM admins WHERE id = ?', [id]);
    await logActivity(req, 'staff_delete', 'admin', id, { username: target.username });
    setFlash(req, 'success', res.locals.t('staff.deleted'));
    return res.redirect('/staff');
  } catch (err) {
    next(err);
  }
});

/* ==================== Profile ==================== */
router.get('/profile', requireAuth, async (req, res, next) => {
  try {
    const rows = await q(
      'SELECT id, username, email, role, last_login, created_at FROM admins WHERE id = ? LIMIT 1',
      [req.session.admin.id]
    );
    const account = rows[0] || req.session.admin;
    res.render('profile', { active: 'profile', account });
  } catch (err) {
    next(err);
  }
});

router.post('/profile/username', requireAuth, async (req, res, next) => {
  try {
    const newUsername = String(req.body.username || '').trim();
    const currentPw = String(req.body.current_password_username || '');
    const rows = await q('SELECT * FROM admins WHERE id = ? LIMIT 1', [req.session.admin.id]);
    const me = rows[0];
    if (!me || !(await bcrypt.compare(currentPw, me.password_hash))) {
      setFlash(req, 'danger', res.locals.t('prof.err_pw'));
      return res.redirect('/profile');
    }
    if (!newUsername) return res.redirect('/profile');
    const dup = await q('SELECT id FROM admins WHERE username = ? AND id <> ? LIMIT 1', [newUsername, me.id]);
    if (dup.length > 0) {
      setFlash(req, 'danger', 'Username already in use.');
      return res.redirect('/profile');
    }
    await q('UPDATE admins SET username = ? WHERE id = ?', [newUsername, me.id]);
    req.session.admin.username = newUsername;
    await logActivity(req, 'profile_username', 'admin', me.id, { username: newUsername });
    setFlash(req, 'success', res.locals.t('prof.updated'));
    return res.redirect('/profile');
  } catch (err) {
    next(err);
  }
});

router.post('/profile/email', requireAuth, async (req, res, next) => {
  try {
    const email = String(req.body.email || '').trim() || null;
    const currentPw = String(req.body.current_password_email || '');
    const rows = await q('SELECT * FROM admins WHERE id = ? LIMIT 1', [req.session.admin.id]);
    const me = rows[0];
    if (!me || !(await bcrypt.compare(currentPw, me.password_hash))) {
      setFlash(req, 'danger', res.locals.t('prof.err_pw'));
      return res.redirect('/profile');
    }
    await q('UPDATE admins SET email = ? WHERE id = ?', [email, me.id]);
    req.session.admin.email = email || '';
    await logActivity(req, 'profile_email', 'admin', me.id);
    setFlash(req, 'success', res.locals.t('prof.updated'));
    return res.redirect('/profile');
  } catch (err) {
    next(err);
  }
});

router.post('/profile/password', requireAuth, async (req, res, next) => {
  try {
    const currentPw = String(req.body.current_password_pw || '');
    const newPw = String(req.body.new_password || '');
    const confirmPw = String(req.body.confirm_password || '');
    const rows = await q('SELECT * FROM admins WHERE id = ? LIMIT 1', [req.session.admin.id]);
    const me = rows[0];
    if (!me || !(await bcrypt.compare(currentPw, me.password_hash))) {
      setFlash(req, 'danger', res.locals.t('prof.err_pw'));
      return res.redirect('/profile');
    }
    if (newPw.length < 8) {
      setFlash(req, 'danger', res.locals.t('staff.err_pw_len'));
      return res.redirect('/profile');
    }
    if (newPw !== confirmPw) {
      setFlash(req, 'danger', res.locals.t('prof.err_mismatch'));
      return res.redirect('/profile');
    }
    const hash = await bcrypt.hash(newPw, 10);
    await q('UPDATE admins SET password_hash = ? WHERE id = ?', [hash, me.id]);
    await logActivity(req, 'profile_password', 'admin', me.id);
    setFlash(req, 'success', res.locals.t('prof.updated'));
    return res.redirect('/profile');
  } catch (err) {
    next(err);
  }
});

/* ==================== Settings ==================== */
router.get('/settings', requireAuth, async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const s = await getSettings();
    const loginServers = parseLoginServers(s.login_servers);
    const localChannels = safeJsonParse(s.local_live_channels, []);
    const countRows = await q(
      'SELECT server_id, COUNT(*) AS cnt FROM playlist_codes WHERE server_id IS NOT NULL GROUP BY server_id'
    ).catch(() => []);
    const serverCodeCounts = {};
    for (const r of countRows) {
      serverCodeCounts[r.server_id] = Number(r.cnt || 0);
    }
    const allowedTabs = ['app', 'access', 'protection', 'ads', 'channels', 'integrations', 'security'];
    const tab = allowedTabs.includes(String(req.query.tab || '').toLowerCase())
      ? String(req.query.tab).toLowerCase()
      : 'app';

    res.render('settings', {
      active: 'settings',
      s,
      loginServers,
      serverCodeCounts,
      localChannels: Array.isArray(localChannels) ? localChannels : [],
      tab,
    });
  } catch (err) {
    next(err);
  }
});

router.post('/settings', requireAuth, requirePerm('settings'), async (req, res, next) => {
  try {
    const allowedTabs = ['app', 'access', 'protection', 'ads', 'channels', 'integrations', 'security'];
    const tab = allowedTabs.includes(String(req.body.active_tab || '').toLowerCase())
      ? String(req.body.active_tab).toLowerCase()
      : 'app';

    const updates = {};
    for (const k of TEXT_SETTING_KEYS) {
      if (Object.prototype.hasOwnProperty.call(req.body, k)) {
        updates[k] = String(req.body[k] ?? '').trim();
      }
    }
    for (const k of CHECKBOX_SETTING_KEYS) {
      // Only overwrite checkbox keys present via form section marker
      if (Object.prototype.hasOwnProperty.call(req.body, `__has_${k}`)) {
        updates[k] = req.body[k] ? '1' : '0';
      }
    }

    // Dynamic Login Servers (preserve stable server_id + track previous_urls for auto-migration)
    let changedServers = [];
    if (req.body.__has_login_servers) {
      await ensurePlaylistCodeColumns();
      const currentSettings = await getSettings();
      const ids = normalizeArray(req.body.login_server_id);
      const names = normalizeArray(req.body.login_server_name);
      const urls = normalizeArray(req.body.login_server_url);
      const merged = mergeUpdatedLoginServers(currentSettings.login_servers, ids, names, urls);
      updates.login_servers = JSON.stringify(merged.servers);
      changedServers = merged.changedServers;
    }

    // Dynamic Local Live Channels
    if (req.body.__has_local_live_channels) {
      const ids = normalizeArray(req.body.local_live_id);
      const titles = normalizeArray(req.body.local_live_title);
      const urls = normalizeArray(req.body.local_live_url);
      const logos = normalizeArray(req.body.local_live_logo);
      const formats = normalizeArray(req.body.local_live_format);
      const channels = [];
      const len = Math.max(titles.length, urls.length);
      for (let i = 0; i < len; i++) {
        const title = String(titles[i] || '').trim();
        const url = String(urls[i] || '').trim();
        if (!url) continue;
        channels.push({
          id: String(ids[i] || '').trim() || crypto.randomUUID(),
          title: title || 'Channel',
          url,
          logo: String(logos[i] || '').trim(),
          format: String(formats[i] || 'hls').trim() || 'hls',
        });
      }
      updates.local_live_channels = JSON.stringify(channels);
    }

    await setSettingsBulk(updates);

    // Propagate changed provider hosts to stored fallback URLs in playlist_codes & devices.custom_domain
    if (changedServers.length > 0) {
      for (const ch of changedServers) {
        const linkedCodes = await q('SELECT * FROM playlist_codes WHERE server_id = ?', [ch.id]);
        for (const pc of linkedCodes) {
          const nextUrl = pc.xtream_username && pc.xtream_password
            ? buildM3uUrl(ch.newUrl, pc.xtream_username, pc.xtream_password, pc.m3u_params || DEFAULT_M3U_PARAMS)
            : replaceUrlHost(pc.m3u_url, ch.newUrl);
          await q('UPDATE playlist_codes SET m3u_url = ? WHERE id = ?', [nextUrl, pc.id]);
        }
        const devRows = await q('SELECT id, custom_domain FROM devices WHERE custom_domain LIKE ?', [`${ch.oldUrl}%`]);
        for (const dev of devRows) {
          const nextDomain = replaceUrlHost(dev.custom_domain, ch.newUrl);
          await q('UPDATE devices SET custom_domain = ? WHERE id = ?', [nextDomain, dev.id]);
        }
      }
      await logActivity(req, 'login_server_host_change', 'settings', 'login_servers', changedServers);
    }
    await logActivity(req, 'settings_update', 'settings', tab, Object.keys(updates).join(','));
    setFlash(req, 'success', res.locals.t('set.saved'));
    return res.redirect(`/settings?tab=${tab}`);
  } catch (err) {
    next(err);
  }
});

router.post('/settings/api-secret', requireAuth, requirePerm('settings'), async (req, res, next) => {
  try {
    const action = String(req.body.app_api_secret_action || '').trim();
    if (action === 'regenerate') {
      await setSetting('app_api_secret', crypto.randomBytes(32).toString('hex'));
      await logActivity(req, 'api_secret_regenerate', 'settings', 'app_api_secret');
      setFlash(req, 'success', res.locals.t('set.saved'));
    } else if (action === 'save_custom') {
      const custom = String(req.body.app_api_secret_custom || '').trim();
      if (custom.length < 32 || custom.length > 128) {
        setFlash(req, 'danger', res.locals.t('set.secret_len_err'));
        return res.redirect('/settings?tab=security');
      }
      await setSetting('app_api_secret', custom);
      await logActivity(req, 'api_secret_custom', 'settings', 'app_api_secret');
      setFlash(req, 'success', res.locals.t('set.saved'));
    }
    return res.redirect('/settings?tab=security');
  } catch (err) {
    next(err);
  }
});

router.post('/settings/enc-key', requireAuth, requirePerm('settings'), async (req, res, next) => {
  try {
    await setSetting('credential_enc_key', crypto.randomBytes(32).toString('hex'));
    await logActivity(req, 'enc_key_regenerate', 'settings', 'credential_enc_key');
    setFlash(req, 'success', res.locals.t('set.saved'));
    return res.redirect('/settings?tab=security');
  } catch (err) {
    next(err);
  }
});

/* ==================== Expiring Devices ==================== */
router.get('/expiring', requireAuth, async (req, res, next) => {
  try {
    await ensurePlaylistCodeColumns();
    const days = [3, 7, 14, 30].includes(parseInt(req.query.days, 10))
      ? parseInt(req.query.days, 10)
      : 7;
    const search = String(req.query.q || '').trim().toLowerCase();
    const rows = await q(
      `SELECT d.*, pc.code AS linked_code, pc.xtream_username AS linked_xtream
       FROM devices d
       LEFT JOIN playlist_codes pc ON pc.id = d.playlist_code_id
       WHERE d.status = 'active' AND d.expires_at IS NOT NULL
         AND d.expires_at >= NOW() AND d.expires_at <= NOW() + INTERVAL ? DAY
       ORDER BY d.expires_at ASC`,
      [days]
    );
    const lifetimeLabel = res.locals.t('common.lifetime');
    let devices = rows.map((d) => decorateDevice(d, lifetimeLabel));
    if (search) {
      devices = devices.filter(
        (d) =>
          (d.device_id || '').toLowerCase().includes(search) ||
          (d.device_name || '').toLowerCase().includes(search) ||
          (d.bound_account || '').toLowerCase().includes(search) ||
          (d.linked_xtream || '').toLowerCase().includes(search) ||
          (d.linked_code || '').toLowerCase().includes(search)
      );
    }
    res.render('expiring', { active: 'expiring', days, search, devices });
  } catch (err) {
    next(err);
  }
});

/* ==================== Feedbacks ==================== */
router.get('/feedbacks', requireAuth, async (req, res, next) => {
  try {
    const rows = await q('SELECT * FROM feedbacks ORDER BY is_read ASC, id DESC LIMIT 300');
    res.render('feedbacks', {
      active: 'feedbacks',
      feedbacks: rows.map((f) => ({ ...f, createdFmt: formatDateTime(f.created_at) })),
    });
  } catch (err) {
    next(err);
  }
});

router.post('/feedbacks/:id/read', requireAuth, requirePerm('feedbacks'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q('UPDATE feedbacks SET is_read = 1 WHERE id = ?', [id]);
    await logActivity(req, 'feedback_read', 'feedback', id);
    return res.redirect('/feedbacks');
  } catch (err) {
    next(err);
  }
});

router.post('/feedbacks/:id/delete', requireAuth, requirePerm('feedbacks_delete'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q('DELETE FROM feedbacks WHERE id = ?', [id]);
    await logActivity(req, 'feedback_delete', 'feedback', id);
    return res.redirect('/feedbacks');
  } catch (err) {
    next(err);
  }
});

/* ==================== Crash Reports ==================== */
router.get('/crash-reports', requireAuth, async (req, res, next) => {
  try {
    const rows = await q('SELECT * FROM crash_reports ORDER BY is_resolved ASC, id DESC LIMIT 300');
    res.render('crash_reports', {
      active: 'crashes',
      reports: rows.map((r) => ({ ...r, createdFmt: formatDateTime(r.created_at) })),
    });
  } catch (err) {
    next(err);
  }
});

router.post('/crash-reports/:id/resolve', requireAuth, requirePerm('crash_reports'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q('UPDATE crash_reports SET is_resolved = 1 WHERE id = ?', [id]);
    await logActivity(req, 'crash_resolve', 'crash_report', id);
    return res.redirect('/crash-reports');
  } catch (err) {
    next(err);
  }
});

router.post('/crash-reports/:id/delete', requireAuth, requirePerm('crash_reports'), async (req, res, next) => {
  try {
    const id = parseInt(req.params.id, 10);
    await q('DELETE FROM crash_reports WHERE id = ?', [id]);
    await logActivity(req, 'crash_delete', 'crash_report', id);
    return res.redirect('/crash-reports');
  } catch (err) {
    next(err);
  }
});

/* ==================== Activity Log ==================== */
router.get('/activity-log', requireAuth, async (req, res, next) => {
  try {
    const actionFilter = String(req.query.action || '').trim();
    const rows = actionFilter
      ? await q('SELECT * FROM activity_logs WHERE action LIKE ? ORDER BY id DESC LIMIT 300', [`%${actionFilter}%`])
      : await q('SELECT * FROM activity_logs ORDER BY id DESC LIMIT 300');
    res.render('activity_log', {
      active: 'activity_log',
      actionFilter,
      logs: rows.map((l) => ({ ...l, createdFmt: formatDateTime(l.created_at) })),
    });
  } catch (err) {
    next(err);
  }
});

router.post('/activity-log/clear', requireAuth, requirePerm('activity_log_clear'), async (req, res, next) => {
  try {
    await q('DELETE FROM activity_logs');
    await logActivity(req, 'activity_log_clear', 'activity_logs', 'all');
    setFlash(req, 'success', res.locals.t('log.cleared'));
    return res.redirect('/activity-log');
  } catch (err) {
    next(err);
  }
});

module.exports = router;
