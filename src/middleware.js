const crypto = require('crypto');
const { q, getSettings } = require('./db');
const { SUPPORTED_LANGS, getLang, getDir, createTranslator } = require('./i18n');

const ROLE_PERMS = {
  superadmin: {
    profile: true,
    dashboard: true,
    devices_view: true,
    devices_add: true,
    devices_edit: true,
    devices_delete: true,
    manage_activations: true,
    playlist_codes_manage: true,
    settings: true,
    expiring: true,
    feedbacks: true,
    feedbacks_delete: true,
    crash_reports: true,
    activity_log: true,
    activity_log_clear: true,
    users_manage: true,
    users_create: true,
  },
  admin: {
    profile: true,
    dashboard: true,
    devices_view: true,
    devices_add: true,
    devices_edit: true,
    devices_delete: true,
    manage_activations: true,
    playlist_codes_manage: true,
    settings: true,
    expiring: true,
    feedbacks: true,
    feedbacks_delete: true,
    crash_reports: true,
    activity_log: true,
    activity_log_clear: false,
    users_manage: false,
    users_create: false,
  },
  moderator: {
    profile: true,
    dashboard: true,
    devices_view: true,
    devices_add: true,
    devices_edit: true,
    devices_delete: false,
    manage_activations: true,
    playlist_codes_manage: true,
    settings: false,
    expiring: true,
    feedbacks: true,
    feedbacks_delete: false,
    crash_reports: true,
    activity_log: true,
    activity_log_clear: false,
    users_manage: false,
    users_create: false,
  },
  viewer: {
    profile: true,
    dashboard: false,
    devices_view: false,
    devices_add: false,
    devices_edit: false,
    devices_delete: false,
    manage_activations: false,
    playlist_codes_manage: false,
    settings: false,
    expiring: false,
    feedbacks: false,
    feedbacks_delete: false,
    crash_reports: false,
    activity_log: false,
    activity_log_clear: false,
    users_manage: false,
    users_create: false,
  },
};

function getPermsForRole(role) {
  return { ...(ROLE_PERMS[role] || ROLE_PERMS.viewer) };
}

function setFlash(req, type, message) {
  if (req && req.session) {
    req.session.flash = { type, message };
  }
}

async function sessionLocals(req, res, next) {
  // Persist language toggle via ?lang=es|en|ar
  if (req.query && typeof req.query.lang === 'string') {
    const requested = req.query.lang.toLowerCase();
    if (SUPPORTED_LANGS.includes(requested)) {
      if (req.session) req.session.lang = requested;
      if (req.method === 'GET' && !req.path.startsWith('/panel-api/')) {
        const cleanQuery = new URLSearchParams(req.query);
        cleanQuery.delete('lang');
        const qs = cleanQuery.toString();
        const target = req.path + (qs ? `?${qs}` : '');
        return res.redirect(target.startsWith('/') && !target.startsWith('//') ? target : '/');
      }
    }
  }

  const lang = getLang(req);
  const dir = getDir(lang);
  const t = createTranslator(lang);

  if (req.session && !req.session.csrfToken) {
    req.session.csrfToken = crypto.randomBytes(32).toString('hex');
  }

  const admin = (req.session && req.session.admin) || null;
  const perms = admin ? getPermsForRole(admin.role) : getPermsForRole('viewer');
  const flash = req.session && req.session.flash ? req.session.flash : null;
  if (req.session && req.session.flash) {
    delete req.session.flash;
  }

  res.locals.lang = lang;
  res.locals.dir = dir;
  res.locals.t = t;
  res.locals.csrfToken = (req.session && req.session.csrfToken) || '';
  res.locals.admin = admin;
  res.locals.perms = perms;
  res.locals.flash = flash;
  res.locals.active = '';
  res.locals.currentPath = req.path;
  res.locals.appName = 'Nova IPTV Player';
  res.locals.navCounts = { expiringSoon: 0, unreadFeedbacks: 0, unresolvedCrashes: 0 };

  if (admin && !req.path.startsWith('/panel-api/')) {
    try {
      const [settings, expRows, fbRows, crRows] = await Promise.all([
        getSettings().catch(() => ({})),
        q("SELECT COUNT(*) c FROM devices WHERE status = 'active' AND expires_at IS NOT NULL AND expires_at >= NOW() AND expires_at <= NOW() + INTERVAL 7 DAY").catch(() => [{ c: 0 }]),
        q('SELECT COUNT(*) c FROM feedbacks WHERE is_read = 0').catch(() => [{ c: 0 }]),
        q('SELECT COUNT(*) c FROM crash_reports WHERE is_resolved = 0').catch(() => [{ c: 0 }]),
      ]);
      if (settings.app_name) res.locals.appName = settings.app_name;
      res.locals.navCounts = {
        expiringSoon: Number((expRows[0] && expRows[0].c) || 0),
        unreadFeedbacks: Number((fbRows[0] && fbRows[0].c) || 0),
        unresolvedCrashes: Number((crRows[0] && crRows[0].c) || 0),
      };
    } catch {
      // Keep zero counts on transient DB errors
    }
  }

  next();
}

function safeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string') return false;
  const bufA = Buffer.from(a);
  const bufB = Buffer.from(b);
  if (bufA.length !== bufB.length) return false;
  return crypto.timingSafeEqual(bufA, bufB);
}

function verifyCsrf(req, res, next) {
  if (['GET', 'HEAD', 'OPTIONS'].includes(req.method)) return next();
  if (req.path.startsWith('/api/')) return next();

  const expected = req.session && req.session.csrfToken;
  const provided =
    (req.body && typeof req.body.csrf_token === 'string' && req.body.csrf_token) ||
    req.get('x-csrf-token') ||
    '';

  if (!expected || !provided || !safeEqual(expected, provided)) {
    const wantsJson =
      req.path.startsWith('/panel-api/') ||
      (req.get('accept') || '').includes('application/json') ||
      req.is('application/json');
    if (wantsJson) {
      return res.status(403).json({ success: false, message: 'Invalid CSRF token' });
    }
    setFlash(req, 'danger', 'Invalid or expired security token (CSRF). Please try again.');
    const back = req.get('referer');
    if (back && back.startsWith('/')) return res.redirect(back);
    return res.redirect(req.session && req.session.admin ? '/' : '/login');
  }
  next();
}

function requireAuth(req, res, next) {
  if (req.session && req.session.admin) return next();
  if (req.path.startsWith('/panel-api/')) {
    return res.status(401).json({ success: false, message: 'Unauthorized' });
  }
  return res.redirect('/login');
}

function requirePerm(perm) {
  return (req, res, next) => {
    const admin = req.session && req.session.admin;
    const perms = admin ? getPermsForRole(admin.role) : {};
    if (perms[perm]) return next();

    const t = res.locals.t || ((k) => k);
    const wantsJson =
      req.path.startsWith('/panel-api/') ||
      (req.get('accept') || '').includes('application/json') ||
      req.is('application/json');
    if (wantsJson) {
      return res.status(403).json({ success: false, message: t('common.denied_generic') });
    }
    setFlash(req, 'warning', t('common.denied_generic'));
    return res.redirect(req.get('referer') || '/');
  };
}

module.exports = {
  ROLE_PERMS,
  getPermsForRole,
  setFlash,
  sessionLocals,
  verifyCsrf,
  requireAuth,
  requirePerm,
  safeEqual,
};
