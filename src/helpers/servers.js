const crypto = require('crypto');

const DEFAULT_M3U_PARAMS = 'type=m3u_plus&output=mpegts';
const MAX_PREVIOUS_URLS = 10;

function normalizeServerUrl(raw) {
  let s = String(raw || '').trim();
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) {
    s = `http://${s}`;
  }
  try {
    const u = new URL(s);
    return u.origin.toLowerCase().replace(/\/+$/, '');
  } catch {
    return s.replace(/\/+$/, '');
  }
}

function extractOrigin(raw) {
  let s = String(raw || '').trim();
  if (!s) return '';
  if (!/^https?:\/\//i.test(s)) s = `http://${s}`;
  try {
    return new URL(s).origin.toLowerCase();
  } catch {
    return '';
  }
}

function parseLoginServers(rawJson) {
  let arr = [];
  if (Array.isArray(rawJson)) {
    arr = rawJson;
  } else if (typeof rawJson === 'string' && rawJson.trim()) {
    try {
      const parsed = JSON.parse(rawJson);
      if (Array.isArray(parsed)) arr = parsed;
    } catch {
      arr = [];
    }
  }

  const out = [];
  const usedIds = new Set();

  for (let i = 0; i < arr.length; i++) {
    const item = arr[i];
    if (!item || typeof item !== 'object') continue;
    const url = normalizeServerUrl(item.url);
    if (!url) continue;

    let id = String(item.id || '').trim();
    if (!id) {
      id = `srv_${i + 1}`;
    }
    while (usedIds.has(id)) {
      id = `${id}_${i + 1}`;
    }
    usedIds.add(id);

    const prevRaw = Array.isArray(item.previous_urls) ? item.previous_urls : [];
    const prevClean = [];
    const prevSeen = new Set([url]);
    for (const p of prevRaw) {
      const norm = normalizeServerUrl(p);
      if (norm && !prevSeen.has(norm)) {
        prevSeen.add(norm);
        prevClean.push(norm);
      }
      if (prevClean.length >= MAX_PREVIOUS_URLS) break;
    }

    out.push({
      id,
      name: String(item.name || url).trim() || url,
      url,
      previous_urls: prevClean,
    });
  }
  return out;
}

function mergeUpdatedLoginServers(existingRaw, postedIds, postedNames, postedUrls) {
  const existing = parseLoginServers(existingRaw);
  const byId = new Map(existing.map((s) => [s.id, s]));
  const updated = [];
  const changedServers = []; // { id, name, oldUrl, newUrl }
  const usedIds = new Set();

  const len = Math.max(postedIds.length, postedNames.length, postedUrls.length);
  for (let i = 0; i < len; i++) {
    const newUrl = normalizeServerUrl(postedUrls[i]);
    if (!newUrl) continue;

    let id = String(postedIds[i] || '').trim();
    const name = String(postedNames[i] || '').trim() || newUrl;
    const prevEntry = id && byId.has(id) ? byId.get(id) : null;

    if (!id || usedIds.has(id)) {
      id = `srv_${crypto.randomBytes(4).toString('hex')}`;
    }
    usedIds.add(id);

    const previousUrls = [];
    const seen = new Set([newUrl]);

    if (prevEntry) {
      if (prevEntry.url && prevEntry.url !== newUrl) {
        previousUrls.push(prevEntry.url);
        seen.add(prevEntry.url);
        changedServers.push({
          id,
          name,
          oldUrl: prevEntry.url,
          newUrl,
        });
      }
      for (const old of prevEntry.previous_urls || []) {
        const norm = normalizeServerUrl(old);
        if (norm && !seen.has(norm)) {
          seen.add(norm);
          previousUrls.push(norm);
        }
        if (previousUrls.length >= MAX_PREVIOUS_URLS) break;
      }
    }

    updated.push({
      id,
      name,
      url: newUrl,
      previous_urls: previousUrls,
    });
  }

  return { servers: updated, changedServers };
}

function parseM3uCredentials(rawUrl) {
  const s = String(rawUrl || '').trim();
  if (!s) return null;
  try {
    const u = new URL(s);
    const username = (u.searchParams.get('username') || '').trim();
    const password = (u.searchParams.get('password') || '').trim();
    if (!username || !password) return null;

    const extras = new URLSearchParams();
    for (const [k, v] of u.searchParams.entries()) {
      const kl = k.toLowerCase();
      if (kl !== 'username' && kl !== 'password') {
        extras.append(k, v);
      }
    }
    const params = extras.toString() || DEFAULT_M3U_PARAMS;
    return {
      host: u.origin.toLowerCase(),
      username,
      password,
      params,
    };
  } catch {
    return null;
  }
}

function buildM3uUrl(serverUrl, username, password, params = DEFAULT_M3U_PARAMS) {
  const base = normalizeServerUrl(serverUrl);
  const user = encodeURIComponent(String(username || '').trim());
  const pass = encodeURIComponent(String(password || '').trim());
  const cleanParams = String(params || '').trim().replace(/^[?&]+/, '') || DEFAULT_M3U_PARAMS;
  return `${base}/get.php?username=${user}&password=${pass}&${cleanParams}`;
}

function replaceUrlHost(rawUrl, newServerUrl) {
  const target = normalizeServerUrl(newServerUrl);
  const s = String(rawUrl || '').trim();
  if (!s || !target) return s;
  try {
    const oldUrl = new URL(s);
    const nextOrigin = new URL(target);
    oldUrl.protocol = nextOrigin.protocol;
    oldUrl.host = nextOrigin.host;
    return oldUrl.toString();
  } catch {
    return s;
  }
}

function findServerByUrl(loginServers, rawUrl) {
  const origin = extractOrigin(rawUrl);
  if (!origin) return null;
  for (const srv of loginServers) {
    if (normalizeServerUrl(srv.url) === origin) return srv;
    if (Array.isArray(srv.previous_urls) && srv.previous_urls.some((p) => normalizeServerUrl(p) === origin)) {
      return srv;
    }
  }
  return null;
}

function resolvePlaylistCode(pc, loginServers) {
  const servers = Array.isArray(loginServers) ? loginServers : parseLoginServers(loginServers);
  const serverId = String(pc.server_id || '').trim();
  const username = String(pc.xtream_username || '').trim();
  const password = String(pc.xtream_password || '').trim();
  const params = String(pc.m3u_params || '').trim() || DEFAULT_M3U_PARAMS;
  const fallbackUrl = String(pc.m3u_url || '').trim();

  if (serverId) {
    const srv = servers.find((s) => s.id === serverId);
    if (srv) {
      if (username && password) {
        return {
          m3u_url: buildM3uUrl(srv.url, username, password, params),
          server_id: srv.id,
          server_name: srv.name,
          server_url: srv.url,
          username,
          password,
        };
      }
      if (fallbackUrl) {
        const parsed = parseM3uCredentials(fallbackUrl);
        return {
          m3u_url: replaceUrlHost(fallbackUrl, srv.url),
          server_id: srv.id,
          server_name: srv.name,
          server_url: srv.url,
          username: parsed ? parsed.username : '',
          password: parsed ? parsed.password : '',
        };
      }
    }
  }

  if (fallbackUrl) {
    const matched = findServerByUrl(servers, fallbackUrl);
    if (matched) {
      const parsed = parseM3uCredentials(fallbackUrl);
      return {
        m3u_url: replaceUrlHost(fallbackUrl, matched.url),
        server_id: matched.id,
        server_name: matched.name,
        server_url: matched.url,
        username: username || (parsed ? parsed.username : ''),
        password: password || (parsed ? parsed.password : ''),
      };
    }
  }

  const parsed = parseM3uCredentials(fallbackUrl);
  return {
    m3u_url: fallbackUrl,
    server_id: serverId || '',
    server_name: '',
    server_url: parsed ? parsed.host : '',
    username: username || (parsed ? parsed.username : ''),
    password: password || (parsed ? parsed.password : ''),
  };
}

module.exports = {
  DEFAULT_M3U_PARAMS,
  normalizeServerUrl,
  extractOrigin,
  parseLoginServers,
  mergeUpdatedLoginServers,
  parseM3uCredentials,
  buildM3uUrl,
  replaceUrlHost,
  findServerByUrl,
  resolvePlaylistCode,
};
