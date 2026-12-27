const express = require('express');
const { q, getSettings, ensurePlaylistCodeColumns, assignDevicePlaylistCode } = require('../db');
const { effectiveStatus, safeJsonParse, isValidPlaylistCode, isCodeExpired, codeAccountTag } = require('../helpers/devices');
const { parseLoginServers, resolvePlaylistCode } = require('../helpers/servers');
const { safeEqual } = require('../middleware');

const router = express.Router();

// Authenticate app API requests with x-api-key matching env API_KEY or DB app_api_secret
router.use(async (req, res, next) => {
  try {
    const provided = String(req.get('x-api-key') || '');
    if (!provided) {
      return res.status(401).json({ success: false, error: 'missing api key' });
    }
    const envKey = process.env.API_KEY || '';
    if (envKey && safeEqual(provided, envKey)) {
      return next();
    }
    const settings = await getSettings();
    const dbSecret = settings.app_api_secret || '';
    if (dbSecret && safeEqual(provided, dbSecret)) {
      return next();
    }
    return res.status(401).json({ success: false, error: 'invalid api key' });
  } catch (err) {
    next(err);
  }
});

router.get('/config', async (req, res, next) => {
  try {
    const s = await getSettings();
    const announcements = await q(
      'SELECT id, title, message, created_at FROM announcements WHERE is_active = 1 ORDER BY id DESC LIMIT 10'
    );
    const loginServers = parseLoginServers(s.login_servers);
    const localLiveChannels = safeJsonParse(s.local_live_channels, []);

    const publicSettings = {
      app_name: s.app_name || 'Nova IPTV Player',
      app_version: s.app_version || '1.0.0',
      maintenance_mode: s.maintenance_mode || '0',
      min_app_version: s.min_app_version || '1.0.0',
      latest_app_version: s.latest_app_version || '1.0.0',
      update_url: s.update_url || '',
      support_contact_url: s.support_contact_url || '',
      purchase_url: s.purchase_url || '',
      privacy_policy_mode: s.privacy_policy_mode || 'url',
      privacy_policy_url: s.privacy_policy_url || '',
      privacy_policy_html: s.privacy_policy_html || '',
      about_us_html: s.about_us_html || '',
    };

    res.json({
      success: true,
      app: publicSettings,
      hero: {
        banner_count: parseInt(s.hero_banner_count || '5', 10) || 5,
        content_mode: s.hero_content_mode || 'auto',
        promo_enabled: s.hero_promo_enabled === '1',
        promo_image: s.hero_promo_image || '',
        promo_link: s.hero_promo_link || '',
        promo_title: s.hero_promo_title || '',
        promo_text: s.hero_promo_text || '',
      },
      access: {
        activation_enforced: s.activation_enforced === '1',
        default_expiry_days: parseInt(s.default_expiry_days || '30', 10) || 30,
        max_devices_per_user: parseInt(s.max_devices_per_user || '5', 10) || 5,
        auto_block_expired: s.auto_block_expired === '1',
        app_activation_url: s.app_activation_url || '',
        sync_activation_with_server: s.sync_activation_with_server === '1',
      },
      login_servers: Array.isArray(loginServers) ? loginServers : [],
      protection: {
        block_screenshots: s.block_screenshots === '1',
        block_vpn_global: s.block_vpn_global === '1',
        piracy_detection_enabled: s.piracy_detection_enabled === '1',
        piracy_packages: (s.piracy_packages || '')
          .split(/\r?\n/)
          .map((x) => x.trim())
          .filter(Boolean),
        piracy_message: s.piracy_message || '',
      },
      ads: {
        enabled: s.ads_enabled === '1',
        admob_app_id_android: s.admob_app_id_android || '',
        admob_app_id_ios: s.admob_app_id_ios || '',
        banner_ad_unit_android: s.banner_ad_unit_android || '',
        banner_ad_unit_ios: s.banner_ad_unit_ios || '',
        interstitial_ad_unit_android: s.interstitial_ad_unit_android || '',
        interstitial_ad_unit_ios: s.interstitial_ad_unit_ios || '',
        interstitial_every_n: parseInt(s.interstitial_every_n || '3', 10) || 3,
        interstitial_min_interval_sec: parseInt(s.interstitial_min_interval_sec || '60', 10) || 0,
        tv_banner_image_url: s.tv_banner_image_url || '',
        tv_banner_click_url: s.tv_banner_click_url || '',
        tv_banner_html_url: s.tv_banner_html_url || '',
      },
      local_live_channels: Array.isArray(localLiveChannels) ? localLiveChannels : [],
      // Only expose public client integration keys (never expose REST secrets or passwords)
      integrations: {
        tmdb_api_key: s.tmdb_api_key || '',
        opensubtitles_api_key: s.opensubtitles_api_key || '',
        onesignal_enabled: s.onesignal_enabled === '1',
        onesignal_app_id: s.onesignal_app_id || '',
      },
      announcements,
      // Backward compatibility subset
      settings: publicSettings,
    });
  } catch (err) {
    next(err);
  }
});

async function handleDeviceUpsert(req, res, next) {
  try {
    const body = req.body || {};
    const deviceId = String(body.device_id || '').trim();
    if (!deviceId) {
      return res.status(400).json({ success: false, error: 'device_id required' });
    }
    const deviceName = body.device_name ? String(body.device_name).trim().slice(0, 150) : null;
    const model = body.model ? String(body.model).trim().slice(0, 120) : null;
    const platform = body.platform ? String(body.platform).trim().toLowerCase().slice(0, 30) : 'android';
    const appVersion = body.app_version ? String(body.app_version).trim().slice(0, 30) : null;
    const boundAccount = body.bound_account ? String(body.bound_account).trim().slice(0, 120) : null;

    const settings = await getSettings();
    const trialDays = Math.max(1, parseInt(settings.default_expiry_days || '30', 10) || 30);
    const activationEnforced = settings.activation_enforced === '1';
    const autoBlockExpired = settings.auto_block_expired === '1';

    const existing = await q('SELECT * FROM devices WHERE device_id = ? LIMIT 1', [deviceId]);
    if (existing.length === 0) {
      const expiresAt = activationEnforced ? new Date(Date.now() + trialDays * 24 * 3600 * 1000) : null;
      await q(
        `INSERT INTO devices (device_id, device_name, bound_account, platform, model, app_version, status, activated_at, expires_at, last_seen)
         VALUES (?, ?, ?, ?, ?, ?, 'active', NOW(), ?, NOW())`,
        [deviceId, deviceName || model, boundAccount, platform, model, appVersion, expiresAt]
      );
    } else {
      await q(
        `UPDATE devices
         SET device_name = COALESCE(NULLIF(device_name, ''), ?),
             bound_account = COALESCE(?, bound_account),
             platform = COALESCE(?, platform),
             model = COALESCE(?, model),
             app_version = COALESCE(?, app_version),
             last_seen = NOW()
         WHERE device_id = ?`,
        [deviceName || model, boundAccount, platform, model, appVersion, deviceId]
      );
    }

    const [d] = await q('SELECT * FROM devices WHERE device_id = ? LIMIT 1', [deviceId]);
    const status = effectiveStatus(d);
    const allowed = !activationEnforced
      ? status !== 'blocked'
      : status === 'active' || (!autoBlockExpired && status === 'expired');

    res.json({
      success: true,
      allowed,
      status,
      block_vpn: Boolean(d.block_vpn || settings.block_vpn_global === '1'),
      custom_domain: d.custom_domain || null,
      expires_at: d.expires_at ? new Date(d.expires_at).toISOString() : null,
      server_time: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
}

router.post('/device/register', handleDeviceUpsert);
router.post('/device/heartbeat', handleDeviceUpsert);

router.get('/device/status', async (req, res, next) => {
  try {
    const deviceId = String(req.query.device_id || '').trim();
    if (!deviceId) {
      return res.status(400).json({ success: false, error: 'device_id required' });
    }
    const rows = await q('SELECT * FROM devices WHERE device_id = ? LIMIT 1', [deviceId]);
    if (rows.length === 0) {
      return res.status(404).json({ success: false, allowed: false, error: 'device not found' });
    }
    const d = rows[0];
    const settings = await getSettings();
    const status = effectiveStatus(d);
    const allowed = settings.activation_enforced !== '1'
      ? status !== 'blocked'
      : status === 'active' || (settings.auto_block_expired !== '1' && status === 'expired');

    res.json({
      success: true,
      allowed,
      status,
      block_vpn: Boolean(d.block_vpn || settings.block_vpn_global === '1'),
      custom_domain: d.custom_domain || null,
      expires_at: d.expires_at ? new Date(d.expires_at).toISOString() : null,
      server_time: new Date().toISOString(),
    });
  } catch (err) {
    next(err);
  }
});

async function redeemCode(codeRaw, deviceIdRaw, recordUse = true) {
  const code = String(codeRaw || '').trim();
  const deviceId = String(deviceIdRaw || '').trim();

  if (!isValidPlaylistCode(code)) {
    return { status: 400, payload: { success: false, error: 'invalid code format' } };
  }
  if (code === '00000') {
    return { status: 400, payload: { success: false, error: 'demo code reserved' } };
  }

  await ensurePlaylistCodeColumns();
  const rows = await q('SELECT * FROM playlist_codes WHERE code = ? LIMIT 1', [code]);
  if (rows.length === 0 || !rows[0].is_active) {
    return { status: 404, payload: { success: false, error: 'code not found or inactive' } };
  }
  const pc = rows[0];

  if (isCodeExpired(pc)) {
    return { status: 403, payload: { success: false, error: 'code expired' } };
  }

  if (pc.bind_mode === 'device') {
    if (!deviceId || deviceId !== pc.bound_device_id) {
      return { status: 403, payload: { success: false, error: 'code bound to another device' } };
    }
  }

  const accountTag = codeAccountTag(pc);

  if (deviceId) {
    const devRows = await q('SELECT id, status FROM devices WHERE device_id = ? LIMIT 1', [deviceId]);
    if (devRows.length > 0 && devRows[0].status === 'blocked') {
      return { status: 403, payload: { success: false, error: 'device blocked' } };
    }

    const usedByDevice = await q(
      'SELECT id FROM playlist_code_devices WHERE code_id = ? AND device_id = ? LIMIT 1',
      [pc.id, deviceId]
    );
    if (usedByDevice.length === 0) {
      const countRows = await q('SELECT COUNT(*) c FROM playlist_code_devices WHERE code_id = ?', [pc.id]);
      const usedCount = Number((countRows[0] && countRows[0].c) || 0);
      if (usedCount >= pc.max_devices) {
        return { status: 403, payload: { success: false, error: 'max devices reached for this code' } };
      }
      if (recordUse) {
        await assignDevicePlaylistCode(deviceId, pc.id);
      }
    } else if (recordUse) {
      await assignDevicePlaylistCode(deviceId, pc.id);
    }

    if (recordUse) {
      if (devRows.length === 0) {
        await q(
          `INSERT INTO devices (device_id, bound_account, playlist_code_id, status, activated_at, expires_at, last_seen)
           VALUES (?, ?, ?, 'active', NOW(), ?, NOW())`,
          [deviceId, accountTag, pc.id, pc.expires_at]
        );
      } else {
        await q(
          `UPDATE devices
           SET playlist_code_id = ?, bound_account = ?, expires_at = ?, status = 'active', last_seen = NOW()
           WHERE device_id = ?`,
          [pc.id, accountTag, pc.expires_at, deviceId]
        );
      }
    }
  }

  const settings = await getSettings();
  const loginServers = parseLoginServers(settings.login_servers);
  const resolved = resolvePlaylistCode(pc, loginServers);

  return {
    status: 200,
    payload: {
      success: true,
      code: pc.code,
      label: pc.label || '',
      m3u_url: resolved.m3u_url,
      bind_mode: pc.bind_mode,
      bound_account: accountTag,
      expires_at: pc.expires_at ? new Date(pc.expires_at).toISOString() : null,
      server_id: resolved.server_id || '',
      server_name: resolved.server_name || '',
      server_url: resolved.server_url || '',
      username: resolved.username || '',
      password: resolved.password || '',
    },
  };
}

router.post('/playlist-code/redeem', async (req, res, next) => {
  try {
    const result = await redeemCode(req.body.code, req.body.device_id, true);
    res.status(result.status).json(result.payload);
  } catch (err) {
    next(err);
  }
});

router.get('/playlist-code/:code', async (req, res, next) => {
  try {
    const result = await redeemCode(req.params.code, req.query.device_id, false);
    res.status(result.status).json(result.payload);
  } catch (err) {
    next(err);
  }
});

router.get('/playlists', async (req, res, next) => {
  try {
    const deviceId = String(req.query.device_id || '').trim();
    if (!deviceId) {
      return res.status(400).json({ success: false, error: 'device_id required' });
    }
    const rows = await q('SELECT * FROM devices WHERE device_id = ? LIMIT 1', [deviceId]);
    if (rows.length === 0 || effectiveStatus(rows[0]) !== 'active') {
      return res.status(403).json({ success: false, error: 'device not allowed' });
    }
    const d = rows[0];
    await ensurePlaylistCodeColumns();
    let redeemedCodes = [];
    if (d.playlist_code_id) {
      redeemedCodes = await q(
        `SELECT pc.id, pc.code, pc.label, pc.m3u_url, pc.server_id, pc.xtream_username, pc.xtream_password, pc.m3u_params, pc.expires_at
         FROM playlist_codes pc
         WHERE pc.id = ? AND pc.is_active = 1
           AND (pc.expires_at IS NULL OR pc.expires_at >= NOW())
         LIMIT 1`,
        [d.playlist_code_id]
      );
    } else {
      redeemedCodes = await q(
        `SELECT pc.id, pc.code, pc.label, pc.m3u_url, pc.server_id, pc.xtream_username, pc.xtream_password, pc.m3u_params, pc.expires_at
         FROM playlist_codes pc
         INNER JOIN playlist_code_devices pcd ON pcd.code_id = pc.id
         WHERE pcd.device_id = ? AND pc.is_active = 1
           AND (pc.expires_at IS NULL OR pc.expires_at >= NOW())
         ORDER BY pcd.id DESC
         LIMIT 1`,
        [deviceId]
      );
    }
    const settings = await getSettings();
    const loginServers = parseLoginServers(settings.login_servers);
    const localLiveChannels = safeJsonParse(settings.local_live_channels, []);

    const playlists = [];
    if (d.custom_domain) {
      playlists.push({
        id: 'custom',
        name: d.device_name || 'Assigned Server',
        type: 'm3u',
        url: d.custom_domain,
      });
    }
    for (const c of redeemedCodes) {
      const resolved = resolvePlaylistCode(c, loginServers);
      playlists.push({
        id: `code-${c.id}`,
        name: c.label || `Code ${c.code}`,
        type: resolved.username && resolved.password && resolved.server_url ? 'xtream' : 'm3u',
        url: resolved.m3u_url,
        server_id: resolved.server_id || '',
        server_url: resolved.server_url || '',
        username: resolved.username || '',
        password: resolved.password || '',
        expires_at: c.expires_at ? new Date(c.expires_at).toISOString() : null,
      });
    }

    res.json({
      success: true,
      playlists,
      local_live_channels: Array.isArray(localLiveChannels) ? localLiveChannels : [],
    });
  } catch (err) {
    next(err);
  }
});

router.post('/feedback', async (req, res, next) => {
  try {
    const message = String(req.body.message || '').trim();
    if (!message) {
      return res.status(400).json({ success: false, error: 'message required' });
    }
    const result = await q(
      `INSERT INTO feedbacks (device_id, sender_name, contact, subject, message)
       VALUES (?, ?, ?, ?, ?)`,
      [
        req.body.device_id ? String(req.body.device_id).trim().slice(0, 120) : null,
        req.body.sender_name ? String(req.body.sender_name).trim().slice(0, 120) : null,
        req.body.contact ? String(req.body.contact).trim().slice(0, 150) : null,
        req.body.subject ? String(req.body.subject).trim().slice(0, 200) : null,
        message.slice(0, 5000),
      ]
    );
    res.status(201).json({ success: true, id: result.insertId });
  } catch (err) {
    next(err);
  }
});

router.post('/crash-report', async (req, res, next) => {
  try {
    const errorTitle = String(req.body.error_title || '').trim();
    if (!errorTitle) {
      return res.status(400).json({ success: false, error: 'error_title required' });
    }
    const result = await q(
      `INSERT INTO crash_reports (device_id, platform, app_version, error_title, stack_trace)
       VALUES (?, ?, ?, ?, ?)`,
      [
        req.body.device_id ? String(req.body.device_id).trim().slice(0, 120) : null,
        req.body.platform ? String(req.body.platform).trim().slice(0, 30) : null,
        req.body.app_version ? String(req.body.app_version).trim().slice(0, 30) : null,
        errorTitle.slice(0, 255),
        req.body.stack_trace ? String(req.body.stack_trace).slice(0, 20000) : null,
      ]
    );
    res.status(201).json({ success: true, id: result.insertId });
  } catch (err) {
    next(err);
  }
});

module.exports = router;
