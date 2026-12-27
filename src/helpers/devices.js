const crypto = require('crypto');

const ONLINE_WINDOW_MS = 120 * 1000;

function computeExpiryFromDuration(duration, defaultExpiryDays = 30) {
  const val = String(duration ?? '').trim().toLowerCase();
  if (val === '0' || val === 'lifetime') return null;

  const now = new Date();
  if (val === 'trial') {
    const days = Math.max(1, parseInt(defaultExpiryDays, 10) || 30);
    now.setDate(now.getDate() + days);
    return now;
  }

  const months = parseInt(val, 10);
  if ([1, 3, 6, 12, 24].includes(months)) {
    now.setMonth(now.getMonth() + months);
    return now;
  }

  // Fallback to default trial days
  const days = Math.max(1, parseInt(defaultExpiryDays, 10) || 30);
  now.setDate(now.getDate() + days);
  return now;
}

function extendExpiryDate(currentExpiry, duration, defaultExpiryDays = 30) {
  const val = String(duration ?? '').trim().toLowerCase();
  if (val === '0' || val === 'lifetime') return null;

  const now = Date.now();
  const cur = currentExpiry ? new Date(currentExpiry).getTime() : 0;
  const base = new Date(Math.max(now, Number.isFinite(cur) ? cur : 0));

  if (val === 'trial') {
    const days = Math.max(1, parseInt(defaultExpiryDays, 10) || 30);
    base.setDate(base.getDate() + days);
    return base;
  }

  const months = parseInt(val, 10);
  if (months > 0) {
    base.setMonth(base.getMonth() + months);
    return base;
  }

  base.setMonth(base.getMonth() + 1);
  return base;
}

function effectiveStatus(device) {
  if (!device) return 'expired';
  if (device.status === 'blocked') return 'blocked';
  if (device.status === 'expired') return 'expired';
  if (device.expires_at) {
    const exp = new Date(device.expires_at).getTime();
    if (Number.isFinite(exp) && exp < Date.now()) {
      return 'expired';
    }
  }
  return 'active';
}

function isOnline(device) {
  if (!device || !device.last_seen) return false;
  const ts = new Date(device.last_seen).getTime();
  if (!Number.isFinite(ts)) return false;
  return Date.now() - ts <= ONLINE_WINDOW_MS;
}

function toIsoSafe(val) {
  if (!val) return '';
  const d = new Date(val);
  return Number.isFinite(d.getTime()) ? d.toISOString() : String(val);
}

function syncSig(device) {
  if (!device) return '';
  const raw = [
    device.device_name || '',
    device.device_id || '',
    device.bound_account || '',
    device.platform || '',
    effectiveStatus(device),
    device.status || '',
    toIsoSafe(device.activated_at),
    toIsoSafe(device.expires_at),
    device.block_vpn ? '1' : '0',
    device.custom_domain || '',
  ].join('|');
  return crypto.createHash('sha256').update(raw).digest('hex').slice(0, 8);
}

function formatDateTime(dt, lifetimeLabel = 'Lifetime') {
  if (!dt) return lifetimeLabel;
  const d = new Date(dt);
  if (!Number.isFinite(d.getTime())) return String(dt);
  const pad = (n) => String(n).padStart(2, '0');
  return `${pad(d.getDate())}/${pad(d.getMonth() + 1)}/${d.getFullYear()} ${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function toDateTimeLocalValue(dt) {
  if (!dt) return '';
  const d = new Date(dt);
  if (!Number.isFinite(d.getTime())) return '';
  const pad = (n) => String(n).padStart(2, '0');
  return `${d.getFullYear()}-${pad(d.getMonth() + 1)}-${pad(d.getDate())}T${pad(d.getHours())}:${pad(d.getMinutes())}`;
}

function platformIconMeta(platform) {
  const p = String(platform || 'android').toLowerCase();
  if (p.includes('ios') || p.includes('iphone') || p.includes('ipad')) {
    return { icon: 'fab fa-apple', color: '#e2e8f0', label: 'iOS' };
  }
  if (p.includes('mac')) {
    return { icon: 'fab fa-apple', color: '#cbd5e1', label: 'macOS' };
  }
  if (p.includes('win')) {
    return { icon: 'fab fa-windows', color: '#38bdf8', label: 'Windows' };
  }
  if (p.includes('tv') || p.includes('tizen') || p.includes('webos') || p.includes('roku') || p.includes('fire')) {
    return { icon: 'fas fa-tv', color: '#a78bfa', label: 'Smart TV' };
  }
  if (p.includes('web') || p.includes('browser')) {
    return { icon: 'fas fa-globe', color: '#38bdf8', label: 'Web' };
  }
  if (p.includes('android')) {
    return { icon: 'fab fa-android', color: '#3DDC84', label: 'Android' };
  }
  return { icon: 'fas fa-mobile-screen', color: '#94a3b8', label: platform || 'Other' };
}

function safeJsonParse(str, fallback = []) {
  if (typeof str !== 'string' || !str.trim()) return fallback;
  try {
    const parsed = JSON.parse(str);
    return parsed === null || parsed === undefined ? fallback : parsed;
  } catch {
    return fallback;
  }
}

function normalizeArray(val) {
  if (Array.isArray(val)) return val;
  if (val === undefined || val === null) return [];
  return [val];
}

function isValidPlaylistCode(code) {
  const c = String(code || '').trim();
  return /^\d{5,6}$/.test(c);
}

function daysUntil(dt) {
  if (!dt) return null;
  const ms = new Date(dt).getTime() - Date.now();
  return Math.ceil(ms / (24 * 3600 * 1000));
}

function isCodeExpired(pc) {
  if (!pc || !pc.expires_at) return false;
  const exp = new Date(pc.expires_at).getTime();
  return Number.isFinite(exp) && exp < Date.now();
}

function codeAccountTag(pc) {
  if (!pc) return '';
  const label = String(pc.label || '').trim();
  if (label) return label;
  const user = String(pc.xtream_username || '').trim();
  if (user) return user;
  return `code_${pc.code || ''}`.trim();
}

module.exports = {
  ONLINE_WINDOW_MS,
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
};
