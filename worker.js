/* Venue dashboard Worker.
   Money figures come from Xero, ex-GST, except Doughgirlz's Revenue, which comes
   from Square's own totals (ex-GST) since Square is Doughgirlz-only and its Xero
   tagging isn't reliably split yet. Read-only everywhere. */

import dashboardHtml from './dashboard.html';

const SESSION_TTL = 60 * 60 * 24 * 30;

function b64url(buf) {
  return btoa(String.fromCharCode.apply(null, new Uint8Array(buf)))
    .replace(/\+/g, '-').replace(/\//g, '_').replace(/=+$/, '');
}
async function hmacB64(secret, msg) {
  const key = await crypto.subtle.importKey('raw', new TextEncoder().encode(secret), { name: 'HMAC', hash: 'SHA-256' }, false, ['sign']);
  return b64url(await crypto.subtle.sign('HMAC', key, new TextEncoder().encode(msg)));
}
async function pbkdf2B64(passcode, saltHex) {
  const salt = Uint8Array.from((saltHex.match(/.{2}/g) || []).map((h) => parseInt(h, 16)));
  const km = await crypto.subtle.importKey('raw', new TextEncoder().encode(passcode), 'PBKDF2', false, ['deriveBits']);
  const bits = await crypto.subtle.deriveBits({ name: 'PBKDF2', salt, iterations: 100000, hash: 'SHA-256' }, km, 256);
  return b64url(bits);
}
function timingSafeEqual(a, b) {
  if (typeof a !== 'string' || typeof b !== 'string' || a.length !== b.length) return false;
  let r = 0; for (let i = 0; i < a.length; i++) r |= a.charCodeAt(i) ^ b.charCodeAt(i); return r === 0;
}
let _sessionKeyCache = null;
async function getSessionKey(env) {
  if (env.SESSION_SECRET) return env.SESSION_SECRET;
  if (_sessionKeyCache) return _sessionKeyCache;
  let k = await env.TOKENS.get('sys:session_secret');
  if (!k) {
    const b = new Uint8Array(32); crypto.getRandomValues(b);
    k = Array.from(b).map((x) => x.toString(16).padStart(2, '0')).join('');
    await env.TOKENS.put('sys:session_secret', k);
  }
  _sessionKeyCache = k; return k;
}
async function passcodeSet(env) { return !!(await env.TOKENS.get('sys:passcode_hash')); }
async function makeSession(env) {
  const payload = 'v1.' + Math.floor(Date.now() / 1000);
  return payload + '.' + await hmacB64(await getSessionKey(env), payload);
}
async function validSession(env, token) {
  if (!token) return false;
  const i = token.lastIndexOf('.'); if (i < 0) return false;
  const payload = token.slice(0, i);
  if (!timingSafeEqual(token.slice(i + 1), await hmacB64(await getSessionKey(env), payload))) return false;
  const issued = parseInt(payload.split('.')[1], 10);
  return !!issued && (Date.now() / 1000 - issued) <= SESSION_TTL;
}
function getCookie(request, name) {
  const m = (request.headers.get('Cookie') || '').match(new RegExp('(?:^|; )' + name + '=([^;]*)'));
  return m ? decodeURIComponent(m[1]) : null;
}
async function isLoggedIn(request, env) { return await validSession(env, getCookie(request, 'vd_session')); }
function sessionCookie(token, maxAge) {
  return 'vd_session=' + encodeURIComponent(token) + '; HttpOnly; Secure; SameSite=Lax; Path=/; Max-Age=' + maxAge;
}
function json(obj, status) {
  return new Response(JSON.stringify(obj), { status: status || 200, headers: { 'Content-Type': 'application/json', 'Cache-Control': 'no-store' } });
}
function htmlResponse(html) {
  return new Response(html, { headers: { 'Content-Type': 'text/html; charset=utf-8', 'Cache-Control': 'no-store', 'X-Frame-Options': 'DENY', 'Referrer-Policy': 'no-referrer' } });
}

function setupPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Set your password</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>body{font-family:system-ui,sans-serif;background:#0f1720;color:#eee;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
  .box{background:#1b2530;padding:32px;border-radius:12px;max-width:360px;width:100%}
  h1{font-size:20px;margin:0 0 8px} p{color:#9aa5b1;font-size:14px}
  input{width:100%;padding:10px;border-radius:8px;border:1px solid #34404c;background:#0f1720;color:#eee;margin:12px 0;box-sizing:border-box}
  button{width:100%;padding:10px;border-radius:8px;border:none;background:#3b82f6;color:#fff;font-weight:600;cursor:pointer}
  .err{color:#f87171;font-size:13px;min-height:18px}</style></head>
  <body><div class="box"><h1>Set your dashboard password</h1>
  <p>Choose a password you'll use to open your dashboard. At least 6 characters.</p>
  <input id="p1" type="password" placeholder="New password">
  <input id="p2" type="password" placeholder="Confirm password">
  <div class="err" id="err"></div>
  <button onclick="go()">Save and open my dashboard</button></div>
  <script>
  async function go(){
    const p1=document.getElementById('p1').value, p2=document.getElementById('p2').value;
    const err=document.getElementById('err');
    if(p1.length<6){err.textContent='Please use at least 6 characters.';return;}
    if(p1!==p2){err.textContent='Passwords do not match.';return;}
    const r=await fetch('/api/setup',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({passcode:p1})});
    if(r.ok){location.href='/';}else{err.textContent='Something went wrong. Try again.';}
  }
  </script></body></html>`;
}
function loginPage() {
  return `<!doctype html><html><head><meta charset="utf-8"><title>Sign in</title>
  <meta name="viewport" content="width=device-width,initial-scale=1">
  <style>body{font-family:system-ui,sans-serif;background:#0f1720;color:#eee;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
  .box{background:#1b2530;padding:32px;border-radius:12px;max-width:360px;width:100%}
  h1{font-size:20px;margin:0 0 8px}
  input{width:100%;padding:10px;border-radius:8px;border:1px solid #34404c;background:#0f1720;color:#eee;margin:12px 0;box-sizing:border-box}
  button{width:100%;padding:10px;border-radius:8px;border:none;background:#3b82f6;color:#fff;font-weight:600;cursor:pointer}
  .err{color:#f87171;font-size:13px;min-height:18px}</style></head>
  <body><div class="box"><h1>Your dashboard</h1>
  <input id="p" type="password" placeholder="Password" onkeydown="if(event.key==='Enter')go()">
  <div class="err" id="err"></div>
  <button onclick="go()">Sign in</button></div>
  <script>
  async function go(){
    const p=document.getElementById('p').value;
    const r=await fetch('/api/login',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({passcode:p})});
    if(r.ok){location.href='/';}else{document.getElementById('err').textContent='Wrong password.';}
  }
  </script></body></html>`;
}

async function apiSetup(env, request) {
  if (await passcodeSet(env)) return json({ ok: false, error: 'exists' }, 403);
  let body; try { body = await request.json(); } catch (e) { return json({ ok: false }, 400); }
  const passcode = String((body && body.passcode) || '');
  if (passcode.length < 6) return json({ ok: false }, 400);
  const saltB = new Uint8Array(16); crypto.getRandomValues(saltB);
  const saltHex = Array.from(saltB).map((x) => x.toString(16).padStart(2, '0')).join('');
  await env.TOKENS.put('sys:passcode_hash', saltHex + '.' + (await pbkdf2B64(passcode, saltHex)));
  const token = await makeSession(env);
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json', 'Set-Cookie': sessionCookie(token, SESSION_TTL) } });
}
async function apiLogin(env, request) {
  if (!(await passcodeSet(env))) return json({ ok: false, error: 'no_passcode' }, 400);
  let body; try { body = await request.json(); } catch (e) { return json({ ok: false }, 400); }
  const passcode = String((body && body.passcode) || '');
  const stored = await env.TOKENS.get('sys:passcode_hash');
  const dot = stored.indexOf('.');
  const okPass = timingSafeEqual(await pbkdf2B64(passcode, stored.slice(0, dot)), stored.slice(dot + 1));
  if (!okPass) return json({ ok: false }, 401);
  const token = await makeSession(env);
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json', 'Set-Cookie': sessionCookie(token, SESSION_TTL) } });
}
function apiLogout() {
  return new Response(JSON.stringify({ ok: true }), { status: 200, headers: { 'Content-Type': 'application/json', 'Set-Cookie': sessionCookie('', 0) } });
}

/* ---------------- Token store for OAuth (Xero) ---------------- */
async function getTokens(env, source) { const raw = await env.TOKENS.get('tokens:' + source); return raw ? JSON.parse(raw) : null; }
async function saveTokens(env, source, t) { await env.TOKENS.put('tokens:' + source, JSON.stringify(t)); }
async function clearTokens(env, source) { await env.TOKENS.delete('tokens:' + source); }
const SYNC_NOTED = {};
async function noteSync(env, source) {
  const now = Date.now();
  if (SYNC_NOTED[source] && now - SYNC_NOTED[source] < 10 * 60 * 1000) return;   // at most every 10 minutes
  SYNC_NOTED[source] = now;
  try { await env.TOKENS.put('lastSync:' + source, new Date().toISOString()); } catch (e) {}
}
async function lastSync(env, source) { return await env.TOKENS.get('lastSync:' + source); }

const XERO = {
  authorizeUrl: 'https://login.xero.com/identity/connect/authorize',
  tokenUrl: 'https://identity.xero.com/connect/token',
  scopes: 'offline_access accounting.reports.profitandloss.read accounting.settings.read payroll.employees.read payroll.payruns.read'
};

// Roubler addresses. Staging by default; for production set ROUBLER_TOKEN_URL and ROUBLER_GRAPHQL_URL as
// Cloudflare variables (from Roubler's PROD document) — no code change needed to switch.
const ROUBLER_STAGING = {
  tokenUrl: 'https://oidc.staging.roubler.net/oauth2/token',
  graphqlUrl: 'https://graphql.au.staging.roubler.net/graphql'
};
const roublerCfg = (env) => ({
  tokenUrl: (env && env.ROUBLER_TOKEN_URL) || ROUBLER_STAGING.tokenUrl,
  graphqlUrl: (env && env.ROUBLER_GRAPHQL_URL) || ROUBLER_STAGING.graphqlUrl
});
// Read-only Roubler (staging) integration: rotates access/refresh tokens in KV, seeded once from a
// Cloudflare secret (ROUBLER_INITIAL_REFRESH_TOKEN) obtained via the one-time Postman login Roubler described.
// Roubler's login token is also held in this server's memory (not just in storage), and simultaneous requests
// share one refresh. So a storage hiccup or the free plan's daily save limit can't make the wages disappear
// or lose the new refresh token, which Roubler replaces on every use.
const cleanToken = (x) => String(x || '').replace(/["'\s]/g, '');
const roublerAuthCfg = (env) => ({ seed: cleanToken(env.ROUBLER_INITIAL_REFRESH_TOKEN), clientId: env.ROUBLER_CLIENT_ID || '', clientSecret: env.ROUBLER_CLIENT_SECRET || '', tokenUrl: roublerCfg(env).tokenUrl });
async function roublerRefresh(env) {
  if (!env.ROUBLER_AUTH) return roublerRefreshKV(env);   // no Durable Object configured: use the older method
  const stub = env.ROUBLER_AUTH.get(env.ROUBLER_AUTH.idFromName('roubler'));
  const res = await stub.fetch('https://roubler-auth/token', { method: 'POST', body: JSON.stringify(roublerAuthCfg(env)) });
  const j = await res.json().catch(() => ({}));
  if (!res.ok || !j.access_token) { const e = new Error(j.error || 'roubler login failed'); e.status = j.status || 500; throw e; }
  return j.access_token;
}
// Holds the Roubler login. Roubler swaps the refresh token for a new one every time it's used and kills the old
// one, so only one thing may ever use it at a time. Durable Objects process requests for one name in a single
// place, which guarantees that. The tokens live in the object's own storage (not the KV storage).
export class RoublerAuth {
  constructor(state) { this.state = state; this.pending = null; }
  async fetch(request) {
    const cfg = await request.json().catch(() => ({}));
    const j = (o, status) => new Response(JSON.stringify(o), { status: status || 200, headers: { 'content-type': 'application/json' } });
    if (new URL(request.url).pathname === '/status') {
      const t = await this.state.storage.get('t'), err = await this.state.storage.get('lastError');
      return j({ hasStoredToken: !!t, storedFromCurrentSecret: !!(t && t.seed === cfg.seed), secretLength: (cfg.seed || '').length,
        accessTokenMinutesLeft: t && t.expires_at ? Math.round((t.expires_at - Date.now()) / 60000) : null, lastError: err || null });
    }
    try { return j({ access_token: await this.token(cfg) }); }
    catch (e) {
      await this.state.storage.put('lastError', { at: new Date().toISOString(), message: String(e && e.message || e).slice(0, 300) });
      return j({ error: String(e && e.message || e), status: e && e.status || 500 }, 500);
    }
  }
  token(cfg) {
    if (!this.pending) this.pending = this.refresh(cfg).finally(() => { this.pending = null; });
    return this.pending;
  }
  async refresh(cfg) {
    let t = await this.state.storage.get('t');
    // A new refresh token put in the Cloudflare secret always takes over from the stored one.
    if (cfg.seed && (!t || t.seed !== cfg.seed)) t = { refresh_token: cfg.seed, seed: cfg.seed };
    if (!t || !t.refresh_token) { const e = new Error('no roubler refresh token configured'); e.status = 401; throw e; }
    if (t.access_token && t.expires_at && Date.now() < t.expires_at - 60000) return t.access_token;
    const res = await fetch(cfg.tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + btoa(cfg.clientId + ':' + cfg.clientSecret) },
      body: new URLSearchParams({ grant_type: 'refresh_token', refresh_token: t.refresh_token }).toString()
    });
    if (!res.ok) { const e = new Error('roubler refresh failed: ' + (await res.text().catch(() => ''))); e.status = res.status; throw e; }
    const fresh = await res.json();
    const updated = { access_token: fresh.access_token, refresh_token: fresh.refresh_token || t.refresh_token, expires_at: Date.now() + ((fresh.expires_in || 1800) * 1000), seed: t.seed || cfg.seed };
    await this.state.storage.put('t', updated);
    await this.state.storage.delete('lastError');
    return updated.access_token;
  }
}
const ROUBLER_TOK = { v: null };
let ROUBLER_REFRESHING = null;
async function roublerRefreshKV(env) {
  let stored = null;
  try { stored = await getTokens(env, 'roubler'); } catch (e) {}
  let t = ROUBLER_TOK.v;
  if (!t || (stored && (stored.expires_at || 0) > (t.expires_at || 0))) t = stored || t;
  // A new refresh token put in the Cloudflare secret (e.g. after a fresh Postman login) always takes over
  // from whatever is stored, so recovering from a dead token is just: new Postman login → update the secret.
  const seed = cleanToken(env.ROUBLER_INITIAL_REFRESH_TOKEN);
  if (seed && (!t || t.seed !== seed)) t = { refresh_token: seed, seed };
  if (!t || !t.refresh_token) { const e = new Error('no roubler refresh token configured'); e.status = 401; throw e; }
  if (t.access_token && t.expires_at && Date.now() < t.expires_at - 60000) return t.access_token;
  if (ROUBLER_REFRESHING) return ROUBLER_REFRESHING;   // someone is already refreshing: share their result
  ROUBLER_REFRESHING = (async () => {
    // Best-effort lock across servers, so two of them don't send the same refresh token at once.
    try {
      if (await env.TOKENS.get('roubler-refresh-lock')) {
        for (let i = 0; i < 6; i++) {
          await new Promise((r) => setTimeout(r, 1000));
          const again = await getTokens(env, 'roubler');
          if (again && again.access_token && again.expires_at && Date.now() < again.expires_at - 60000) return again.access_token;
        }
      }
      await env.TOKENS.put('roubler-refresh-lock', '1', { expirationTtl: 60 });
    } catch (e) {}
    const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: t.refresh_token });
    const res = await fetch(roublerCfg(env).tokenUrl, {
      method: 'POST',
      headers: { 'Content-Type': 'application/x-www-form-urlencoded', Authorization: 'Basic ' + btoa((env.ROUBLER_CLIENT_ID || '') + ':' + (env.ROUBLER_CLIENT_SECRET || '')) },
      body: body.toString()
    });
    if (!res.ok) { const e = new Error('roubler refresh failed: ' + (await res.text().catch(() => ''))); e.status = res.status; throw e; }
    const fresh = await res.json();
    const updated = { access_token: fresh.access_token, refresh_token: fresh.refresh_token || t.refresh_token, expires_at: Date.now() + ((fresh.expires_in || 1800) * 1000), seed: t.seed || seed || null };
    ROUBLER_TOK.v = updated;                       // memory first, so it's never lost
    try { await saveTokens(env, 'roubler', updated); } catch (e) {}
    try { await env.TOKENS.delete('roubler-refresh-lock'); } catch (e) {}
    return updated.access_token;
  })().finally(() => { ROUBLER_REFRESHING = null; });
  return ROUBLER_REFRESHING;
}
async function roublerGraphQL(env, query, variables, accessToken) {
  const token = accessToken || await roublerRefresh(env);
  const res = await fetch(roublerCfg(env).graphqlUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/json', Authorization: 'Bearer ' + token },
    body: JSON.stringify({ operationName: query.operationName, variables: variables || {}, query: query.query })
  });
  const data = await res.json().catch(() => null);
  if (!res.ok) { const e = new Error('roubler graphql failed'); e.status = res.status; e.body = data; throw e; }
  return data;
}
// Small generic cache for slow, rarely-changing status checks — avoids hitting Square/Roubler
// on every single dashboard load just to show a "connected" badge.
// Short-term memory for slow answers. Kept in this server's memory first (free and instant), and in storage
// as a backup. If storage is unavailable (e.g. the daily write limit is reached), the dashboard keeps working.
const MEMO = new Map();
async function cached(env, key, ttlSeconds, fn) {
  const m = MEMO.get(key);
  if (m && Date.now() < m.exp) return m.v;
  let hit = null;
  try { hit = await env.TOKENS.get(key); } catch (e) {}
  if (hit) { const v = JSON.parse(hit); MEMO.set(key, { v, exp: Date.now() + ttlSeconds * 1000 }); return v; }
  const value = await fn();
  MEMO.set(key, { v: value, exp: Date.now() + ttlSeconds * 1000 });
  if (MEMO.size > 500) MEMO.delete(MEMO.keys().next().value);
  try { await env.TOKENS.put(key, JSON.stringify(value), { expirationTtl: Math.max(60, ttlSeconds) }); } catch (e) {}
  return value;
}
async function roublerStatus(env) {
  return cached(env, 'status-cache:roubler', 60, async () => {
    const configured = !!(env.ROUBLER_CLIENT_ID && env.ROUBLER_CLIENT_SECRET && (env.ROUBLER_INITIAL_REFRESH_TOKEN || (await getTokens(env, 'roubler'))));
    if (!configured) return { configured: false, connected: false };
    // Deliberately doesn't refresh the token here: Roubler cancels the whole token chain if an old refresh
    // token is ever reused, and overlapping dashboard loads refreshing at once can trigger exactly that.
    return { configured: true, connected: null, lastSync: await lastSync(env, 'roubler') };
  });
}

async function xeroRefresh(env) {
  const t = await getTokens(env, 'accounting');
  if (!t || !t.access_token) { const e = new Error('no tokens'); e.status = 401; throw e; }
  if (t.expires_at && Date.now() < t.expires_at - 60000) return t.access_token;
  if (!t.refresh_token) { const e = new Error('cannot refresh'); e.status = 401; throw e; }
  const body = new URLSearchParams({ grant_type: 'refresh_token', refresh_token: t.refresh_token });
  const res = await fetch(XERO.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Authorization': 'Basic ' + btoa((env.ACCOUNTING_CLIENT_ID || '') + ':' + (env.ACCOUNTING_CLIENT_SECRET || '')) },
    body: body.toString()
  });
  if (!res.ok) { const e = new Error('refresh failed'); e.status = 401; throw e; }
  const fresh = await res.json();
  const updated = { ...t, access_token: fresh.access_token, refresh_token: fresh.refresh_token || t.refresh_token, expires_at: Date.now() + ((fresh.expires_in || 1800) * 1000) };
  await saveTokens(env, 'accounting', updated);
  return updated.access_token;
}

async function xeroTenantId(env) {
  const t = await getTokens(env, 'accounting');
  if (t && t.tenant_id) return t.tenant_id;
  const token = await xeroRefresh(env);
  const res = await fetch('https://api.xero.com/connections', { headers: { Authorization: 'Bearer ' + token } });
  if (!res.ok) { const e = new Error('connections failed'); e.status = res.status; throw e; }
  const list = await res.json();
  if (!list.length) { const e = new Error('no tenant'); e.status = 401; throw e; }
  const tenantId = list[0].tenantId, tenantName = list[0].tenantName;
  const cur = await getTokens(env, 'accounting');
  await saveTokens(env, 'accounting', { ...cur, tenant_id: tenantId, tenant_name: tenantName });
  return tenantId;
}

function walkPL(rows, sectionAcc) {
  for (const row of rows || []) {
    if (row.RowType === 'Section') {
      const title = (row.Title || '').toLowerCase();
      let key = null;
      if (title.includes('income') && !title.includes('other')) key = 'income';
      else if (title.includes('cost of sales') || title.includes('cost of goods')) key = 'cogs';
      else if (title.includes('operating expense') || title === 'expenses') key = 'opex';
      if (key) {
        for (const r of row.Rows || []) {
          if (r.RowType === 'Row' && r.Cells && r.Cells.length >= 2) {
            const label = (r.Cells[0].Value || '').toString();
            const amount = parseFloat(r.Cells[r.Cells.length - 1].Value || '0') || 0;
            sectionAcc[key].push({ label, amount });
          }
        }
      }
      walkPL(row.Rows, sectionAcc);
    }
  }
}
const WAGE_RE = /wages|salaries|superannuation|\bsuper\b|payroll|annual leave|long service|workcover/i;

async function xeroPL(env, from, to, trackingIds) {
  const token = await xeroRefresh(env);
  const tenantId = await xeroTenantId(env);
  let url = 'https://api.xero.com/api.xro/2.0/Reports/ProfitAndLoss?fromDate=' + from + '&toDate=' + to;
  if (trackingIds) url += '&trackingCategoryID=' + encodeURIComponent(trackingIds.categoryId) + '&trackingOptionID=' + encodeURIComponent(trackingIds.optionId);
  const res = await fetch(url, { headers: { Authorization: 'Bearer ' + token, 'Xero-Tenant-Id': tenantId, Accept: 'application/json' } });
  if (!res.ok) { const e = new Error('xero pl failed'); e.status = res.status; throw e; }
  const data = await res.json();
  const rows = (data.Reports && data.Reports[0] && data.Reports[0].Rows) || [];
  const acc = { income: [], cogs: [], opex: [] };
  walkPL(rows, acc);
  const sum = (arr) => arr.reduce((a, r) => a + r.amount, 0);
  const revenue = sum(acc.income);
  const cogs = sum(acc.cogs);
  const wageRows = acc.opex.filter((r) => WAGE_RE.test(r.label));
  const wagesSuper = sum(wageRows);
  const opexTotal = sum(acc.opex);
  const overheads = opexTotal - wagesSuper;
  return { revenue, cogs, wagesSuper, overheads, wageLabels: wageRows.map((r) => r.label) };
}

// Venues map to one or more options on Xero's existing "Location" tracking category — Xero can't
// OR multiple options of the same category in one report call, so we fetch each and sum them.
const VENUE_TRACKING_OPTIONS = { guncotton: ['Cafe'], doughgirlz: ['Dough Girlz', 'Cart'] };
async function xeroPLCombined(env, from, to, trackingIdsList) {
  if (!trackingIdsList || !trackingIdsList.length) return xeroPL(env, from, to, null);
  const parts = await Promise.all(trackingIdsList.map((ids) => xeroPL(env, from, to, ids)));
  return parts.reduce((a, p) => ({
    revenue: a.revenue + p.revenue,
    cogs: a.cogs + p.cogs,
    wagesSuper: a.wagesSuper + p.wagesSuper,
    overheads: a.overheads + p.overheads,
    wageLabels: [...a.wageLabels, ...p.wageLabels]
  }), { revenue: 0, cogs: 0, wagesSuper: 0, overheads: 0, wageLabels: [] });
}

// Looks up both GUIDs Xero needs (category + option) for a tracking option, caching in KV since they never change.
async function getTrackingIds(env, categoryName, optionName) {
  const cacheKey = 'trackingids3:' + categoryName + ':' + optionName;
  const cached = await env.TOKENS.get(cacheKey);
  if (cached) return JSON.parse(cached);
  const token = await xeroRefresh(env);
  const tenantId = await xeroTenantId(env);
  const res = await fetch('https://api.xero.com/api.xro/2.0/TrackingCategories', {
    headers: { Authorization: 'Bearer ' + token, 'Xero-Tenant-Id': tenantId, Accept: 'application/json' }
  });
  if (!res.ok) { const e = new Error('xero tracking categories failed'); e.status = res.status; throw e; }
  const data = await res.json();
  const cat = (data.TrackingCategories || []).find((c) => c.Name === categoryName);
  const opt = cat && (cat.Options || []).find((o) => o.Name === optionName);
  if (!cat || !opt) throw new Error('tracking option not found: ' + categoryName + ' / ' + optionName);
  const ids = { categoryId: cat.TrackingCategoryID, optionId: opt.TrackingOptionID };
  await env.TOKENS.put(cacheKey, JSON.stringify(ids), { expirationTtl: 86400 });
  return ids;
}

// Sums Bepoz's per-hour records (already parsed and stored by /api/bepoz-raw) across a date range.
async function bepozRangeStats(env, from, to) {
  const days = await bepozDailyBreakdown(env, from, to);
  return days.reduce((a, d) => ({ count: a.count + d.count, sales: a.sales + d.sales }), { count: 0, sales: 0 });
}
// Same data, broken out per day instead of summed — powers the "Daily sales" panel.
async function bepozDailyBreakdown(env, from, to) {
  const dateStrs = [];
  const start = new Date(from + 'T00:00:00'), end = new Date(to + 'T00:00:00');
  for (let d = new Date(start); d <= end; d.setDate(d.getDate() + 1)) {
    dateStrs.push(d.getFullYear() + '-' + String(d.getMonth() + 1).padStart(2, '0') + '-' + String(d.getDate()).padStart(2, '0'));
  }
  // Every day's KV reads are independent, so fetch all days concurrently instead of one at a time.
  return Promise.all(dateStrs.map(async (dateStr) => {
    const list = await env.TOKENS.list({ prefix: 'bpzhour:' + dateStr + ':' });
    const records = await Promise.all(list.keys.map((k) => env.TOKENS.get(k.name)));
    let count = 0, sales = 0;
    for (const raw of records) {
      if (!raw) continue;
      const rec = JSON.parse(raw);
      if (typeof rec.count === 'number') count += rec.count;
      // Bepoz's nett already includes GST; Revenue is kept ex-GST everywhere (the dashboard adds GST back for display).
      if (typeof rec.nett === 'number') sales += rec.nett / 1.1;
    }
    return { date: dateStr, count, sales };
  }));
}

/* ---------------- Square (POS) ---------------- */
// Queensland is fixed UTC+10 year-round (no daylight saving), so this conversion never needs DST handling.
function toBrisbane(dateObj) {
  const d = new Date(dateObj.getTime() + 10 * 3600 * 1000);
  const dateStr = d.getUTCFullYear() + '-' + String(d.getUTCMonth() + 1).padStart(2, '0') + '-' + String(d.getUTCDate()).padStart(2, '0');
  return { dateStr, hour: d.getUTCHours() };
}
// ---- Two Square accounts ----
// 'old' = the original Doughgirlz account (POS_API_TOKEN): used for days before SQUARE_NEW_FROM.
// 'new' = the new account that has both venues in it (POS_API_TOKEN_2): used from SQUARE_NEW_FROM on.
// Gun Cotton was on Bepoz before then. (The evening of 16 Nov in the new account was set-up, so it's left out.)
const SQUARE_NEW_FROM = '2026-11-17';
const sqToken = (env, acct) => (acct === 'new' ? env.POS_API_TOKEN_2 : env.POS_API_TOKEN);
const sqAcctFor = (dateStr) => (dateStr >= SQUARE_NEW_FROM ? 'new' : 'old');
async function squareFetchPayments(env, from, to, venue, acct) {
  acct = acct || 'old';
  const token = sqToken(env, acct);
  if (!token) { const e = new Error('no token'); e.status = 401; throw e; }
  const base = 'https://connect.squareup.com';
  const out = [];
  let locationIds = [];
  try { locationIds = await squareLocationIds(env, venue, acct); } catch (err) { if (acct === 'new') throw err; }
  // The new account holds both venues, so never fall back to "every location" there.
  if (acct === 'new' && !locationIds.length) return out;
  for (const locationId of (locationIds.length ? locationIds : [null])) {
    let cursor = null, iterations = 0;
    do {
      const params = new URLSearchParams({ begin_time: from + 'T00:00:00+10:00', end_time: to + 'T23:59:59+10:00', sort_order: 'ASC' });
      if (locationId) params.set('location_id', locationId);
      if (cursor) params.set('cursor', cursor);
      const res = await fetch(base + '/v2/payments?' + params.toString(), {
        headers: { Authorization: 'Bearer ' + token, 'Square-Version': '2025-01-23' }
      });
      if (!res.ok) { const e = new Error('square failed'); e.status = res.status; throw e; }
      const data = await res.json();
      for (const p of data.payments || []) {
        if (p.status === 'COMPLETED') out.push({ createdAt: new Date(p.created_at), amountCents: (p.total_money && p.total_money.amount) || 0, orderId: p.order_id || null });
      }
      cursor = data.cursor; iterations++;
    } while (cursor && iterations < 20);
  }
  return out;
}
function listDates(from, to) {
  const out = [];
  const d = new Date(from + 'T00:00:00Z'), end = new Date(to + 'T00:00:00Z');
  for (; d <= end; d.setUTCDate(d.getUTCDate() + 1)) out.push(d.toISOString().slice(0, 10));
  return out;
}
// Square only returns 100 payments a page and a Worker can only make so many calls per request, so long
// periods (a month, a year) used to be cut off at ~2,000 payments. Finished days never change, so each one
// is fetched once and its totals stored; today is always fetched live. A few uncached days are filled in per
// request (budget.left), so a long period completes over the next refresh or two (`pending` = days still to load).
async function squareDailySummary(env, from, to, budget, venue) {
  venue = venue || 'doughgirlz';
  budget = budget || { left: 10 };
  const today = toBrisbane(new Date()).dateStr;
  // Gun Cotton's sales were in Bepoz before the switch, so Square only has them from SQUARE_NEW_FROM.
  const dates = listDates(from, to).filter((d) => d <= today && (venue !== 'guncotton' || d >= SQUARE_NEW_FROM));
  const cachedVals = await Promise.all(dates.map((d) => (d < today ? env.TOKENS.get('sqday3:' + venue + ':' + d) : null)));
  const days = [];
  let pending = 0;
  for (let i = 0; i < dates.length; i++) {
    const d = dates[i];
    let rec = cachedVals[i] ? JSON.parse(cachedVals[i]) : null;
    if (!rec) {
      if (d < today && budget.left <= 0) { pending++; continue; }
      const payments = await squareFetchPayments(env, d, d, venue, sqAcctFor(d));
      rec = { count: payments.length, cents: payments.reduce((a, p) => a + p.amountCents, 0) };
      if (d < today) { await env.TOKENS.put('sqday3:' + venue + ':' + d, JSON.stringify(rec)); budget.left--; }
    }
    // Square's totals are GST-inclusive; every other figure on this dashboard is ex-GST, so back out the standard 10%.
    days.push({ date: d, count: rec.count, sales: (rec.cents / 100) / 1.1 });
  }
  return { days, pending };
}
async function squareCount(env, from, to, budget, venue) {
  const { days, pending } = await squareDailySummary(env, from, to, budget, venue);
  return { count: days.reduce((a, d) => a + d.count, 0), salesExGst: days.reduce((a, d) => a + d.sales, 0), pending };
}
// Gun Cotton by day: Bepoz up to the switch, Square (the new account) from then on.
async function gcDaily(env, from, to, budget) {
  const bepTo = to < SQUARE_NEW_FROM ? to : addDaysStr(SQUARE_NEW_FROM, -1);
  const bep = from <= bepTo ? await bepozDailyBreakdown(env, from, bepTo) : [];
  let sq = { days: [], pending: 0 };
  if (to >= SQUARE_NEW_FROM && env.POS_API_TOKEN_2) sq = await squareDailySummary(env, from, to, budget, 'guncotton');
  return { days: [...bep, ...sq.days], pending: sq.pending };
}
function bucketPaymentsHourly(payments, targetDateStr) {
  const buckets = {};
  for (const p of payments) {
    const { dateStr, hour } = toBrisbane(p.createdAt);
    if (dateStr !== targetDateStr) continue;
    if (!buckets[hour]) buckets[hour] = { count: 0, cents: 0 };
    buckets[hour].count++; buckets[hour].cents += p.amountCents;
  }
  const hours = [];
  for (let h = 0; h < 24; h++) {
    if (buckets[h]) hours.push({ hourLabel: h + ':00-' + (h + 1) + ':00', count: buckets[h].count, nett: (buckets[h].cents / 100) / 1.1 });
  }
  return hours;
}
function bucketPaymentsDaily(payments) {
  const buckets = {};
  for (const p of payments) {
    const { dateStr } = toBrisbane(p.createdAt);
    if (!buckets[dateStr]) buckets[dateStr] = { count: 0, cents: 0 };
    buckets[dateStr].count++; buckets[dateStr].cents += p.amountCents;
  }
  return Object.keys(buckets).sort().map((d) => ({ date: d, count: buckets[d].count, sales: (buckets[d].cents / 100) / 1.1 }));
}
/* ---------------- Square item / category breakdown ---------------- */
async function squareApi(env, path, method, body, acct) {
  const res = await fetch('https://connect.squareup.com' + path, {
    method: method || 'GET',
    headers: { Authorization: 'Bearer ' + sqToken(env, acct), 'Square-Version': '2025-01-23', 'Content-Type': 'application/json' },
    body: body ? JSON.stringify(body) : undefined
  });
  const data = await res.json().catch(() => ({}));
  if (!res.ok) {
    const detail = data.errors && data.errors[0] ? (data.errors[0].detail || data.errors[0].code) : '';
    const e = new Error('Square ' + path + ' failed (' + res.status + ')' + (detail ? ': ' + detail : ''));
    e.status = res.status; throw e;
  }
  return data;
}
// Name lookups for the discount list. Results are stored, so each customer / team member is only fetched once.
async function squareCustomerName(env, id, acct) {
  const key = 'sqcust:' + id;
  const hit = await env.TOKENS.get(key); if (hit !== null) return hit || null;
  const d = await squareApi(env, '/v2/customers/' + encodeURIComponent(id), undefined, undefined, acct);
  const c = d.customer || {};
  const name = [c.given_name, c.family_name].filter(Boolean).join(' ') || c.company_name || c.nickname || '';
  try { await env.TOKENS.put(key, name, { expirationTtl: 60 * 60 * 24 * 30 }); } catch (e) {}
  return name || null;
}
async function squarePaymentStaff(env, paymentId, acct) {
  const p = (await squareApi(env, '/v2/payments/' + encodeURIComponent(paymentId), undefined, undefined, acct)).payment || {};
  const tm = p.team_member_id || p.employee_id;
  if (!tm) return null;
  const key = 'sqteam:' + tm;
  const hit = await env.TOKENS.get(key); if (hit !== null) return hit || null;
  const m = (await squareApi(env, '/v2/team-members/' + encodeURIComponent(tm), undefined, undefined, acct)).team_member || {};
  const name = [m.given_name, m.family_name].filter(Boolean).join(' ');
  try { await env.TOKENS.put(key, name, { expirationTtl: 60 * 60 * 24 * 30 }); } catch (e) {}
  return name || null;
}
// ---- Wages from Roubler ----
// People never counted in wage %. Mary and Queila ARE counted when rostered (it shows how many people a
// shift really needs). Roasters aren't cafe labour, so they're left out too.
const ROUBLER_DIRECTORS = ['ian griggs'];
// Superannuation added on top of Roubler's wage cost (Roubler's cost doesn't include it). Under-18s only
// get super for a week in which they work more than 30 hours.
// Super guarantee rate by date (ATO). Each shift uses the rate for the day it was worked, so past
// periods use the rate that applied then. If the government changes it, add a new line at the top.
const SUPER_RATES = [
  ['2025-07-01', 0.12],   // 12% from 1 July 2025 (final legislated step; no further rises scheduled)
  ['2024-07-01', 0.115],
  ['2023-07-01', 0.11],
  ['2022-07-01', 0.105],
  ['2021-07-01', 0.10],
  ['2000-01-01', 0.095]
];
const superRateOn = (dateStr) => (SUPER_RATES.find(([from]) => dateStr >= from) || SUPER_RATES[SUPER_RATES.length - 1])[1];
// People paid a set hourly rate (dollars before super) that Roubler doesn't cost correctly. Matched by name (capitals and
// extra spaces don't matter), so every Roubler profile with that name uses it.
// leave: true = also add the holiday & sick pay share (the same as for salaried staff). Super is added for everyone 18+.
const PERSON_RATES = {
  'emily griggs': { rate: 30.36 },
  'sunil regmi': { rate: 36.17, leave: true },
  'maria maldonado daza': { rate: 35.78, leave: true },
  'lexi thorn': { rate: 34.96, auto: true },
  'ruby underwood': { rate: 19.83, under18: true }   // under 18: super only in a week over 30 hours (add dob: 'YYYY-MM-DD' to switch on her 18th automatically)
};
const personOf = (r) => PERSON_RATES[String((r.employee && r.employee.fullName) || '').toLowerCase().replace(/\s+/g, ' ').trim()] || null;
// auto: true = use the base rate held in Roubler for that person (so a rate change in Roubler flows through within the hour),
// falling back to the number here if Roubler has none or it doesn't look like an hourly rate.
// The dashboard remembers each auto person's rate and the day it first saw it change, so earlier days keep the old rate and
// the new rate starts on the day it changed. (history: [{ from: 'YYYY-MM-DD', rate }] in PERSON_RATES adds known past rates by hand.)
let RATEHIST = {}, RATEHIST_T = 0;
const nameKey = (n) => String(n || '').toLowerCase().replace(/\s+/g, ' ').trim();
async function ensureRateHist(env) {
  if (Date.now() - RATEHIST_T < 300000) return;
  try { const raw = await env.TOKENS.get('ratehist:v1'); RATEHIST = raw ? JSON.parse(raw) : {}; RATEHIST_T = Date.now(); } catch (e) {}
}
async function recordRateChanges(env, empRes) {
  await ensureRateHist(env);
  const today = toBrisbane(new Date()).dateStr; let changed = false;
  ((empRes && empRes.data && empRes.data.employees) || []).forEach((e) => {
    const key = nameKey(e.fullName), p = PERSON_RATES[key];
    if (!p || !p.auto) return;
    const v = parseFloat(e.payRate); if (!(v >= 10 && v <= 200)) return;
    const h = RATEHIST[key] || (RATEHIST[key] = []);
    if (!h.length) { h.push({ from: '2000-01-01', rate: v }); changed = true; }
    else if (h[h.length - 1].rate !== v) { h.push({ from: today, rate: v }); changed = true; }
  });
  if (changed) { try { await env.TOKENS.put('ratehist:v1', JSON.stringify(RATEHIST)); } catch (e) {} }
}
const personRateOf = (r, info, day) => {
  const p = personOf(r); if (!p) return null;
  if (p.auto) {
    const key = nameKey(r.employee && r.employee.fullName);
    const hist = [...(p.history || []), ...(RATEHIST[key] || [])].sort((a, b) => String(a.from).localeCompare(String(b.from)));
    if (hist.length) { let rate = hist[0].rate; hist.forEach((h) => { if (h.from <= (day || '9999-12-31')) rate = h.rate; }); return rate; }
    if (info && r.employee && info[r.employee.id]) { const v = parseFloat(info[r.employee.id].payRate); if (v >= 10 && v <= 200) return v; }
  }
  return p.rate;
};
// New-person trials are paid a flat rate and no super. A trial is anyone whose name or position in Roubler says "trial".
const TRIAL_RATE = 30;   // dollars an hour
const isTrialRow = (r) => /trial/i.test((r.employee && r.employee.fullName) || '') || /trial/i.test((r.position && r.position.name) || '');
// Salaried staff are paid on their annual leave (4 weeks) and sick days (10) too, but don't work those
// days, so each worked day really costs 260 ÷ 230 of the day's salary.
const SALARY_LEAVE_FACTOR = 260 / 230;
// Which venue (and, for Gun Cotton, which section) a shift or timesheet belongs to.
function roublerClassify(locName, posName, mainPos, empName) {
  const loc = String(locName || ''), pos = String(posName || ''), main = String(mainPos || ''), who = String(empName || '').toLowerCase().replace(/\s+/g, ' ').trim();
  if (ROUBLER_DIRECTORS.includes(who)) return null;
  if (/roast/i.test(pos) || /roast/i.test(main) || /roastery/i.test(loc)) return null;
  // Anything labelled Dough Girlz / DG / Bakehouse (including the DG Bakehouse chefs) is Doughgirlz.
  if (/dough\s*girl|\bDG\b|bakehouse|\bcart\b/i.test(loc + ' ' + pos)) return { venue: 'doughgirlz', section: null };
  // Everything else is Gun Cotton cafe: kitchen (chefs, cooks, kitchen hands, dishes) or front of house.
  // "Cold Drinks/dishes" is a front of house job (even though it mentions dishes). Dishes done round the back
  // ("Kitchen Hand/Dishes", "Dishes") count as kitchen.
  const coldDrinks = /cold\s*drinks/i.test(pos || main);
  const kitchen = !coldDrinks && (/kitchen/i.test(loc) || /chef|cook|kitchen|dish/i.test(pos) || (!pos && /chef|cook|kitchen|dish/i.test(main)));
  return { venue: 'guncotton', section: kitchen ? 'kitchen' : 'foh' };
}
const addDaysStr = (d, n) => { const x = new Date(d + 'T00:00:00Z'); x.setUTCDate(x.getUTCDate() + n); return x.toISOString().slice(0, 10); };
// Days when someone worked at a different venue from the one Roubler has them under. The cleanest fix is to
// change the location/position on that shift in Roubler; this is for when that isn't possible.
// section (Gun Cotton only): 'kitchen' or 'foh'.
const VENUE_OVERRIDES = [
  { name: 'maria maldonado daza', from: '2026-11-13', to: '2026-11-13', venue: 'guncotton', section: 'kitchen' }
];
// Days someone was rostered (or has a timesheet) but did NOT work, so they shouldn't count in the wages. The cleanest fix is
// to remove the shift or timesheet in Roubler; this is for when that isn't done.
const NOT_WORKED = [
  { name: 'jacinta borges', from: '2026-11-10', to: '2026-11-10' },
  { name: 'jamey bartholomew', from: '2026-11-14', to: '2026-11-15' },   // spelled "Jamey" in Roubler
  { name: 'zayne pokarier', from: '2026-11-28', to: '2026-11-28' }
];
const notWorkedOn = (fullName, day) => {
  const n = String(fullName || '').toLowerCase().replace(/\s+/g, ' ').trim();
  return NOT_WORKED.some((o) => o.name === n && day >= o.from && day <= o.to);
};
// Days when one shift was split between the two venues. Between those times (Brisbane time) they count at `venue`;
// the rest of the shift counts at `otherwise`. Hours and cost are split by time.
const TIME_OVERRIDES = [
  { name: 'kailee freeman', from: '2026-11-14', to: '2026-11-14', between: ['08:30', '13:00'], venue: 'doughgirlz', otherwise: { venue: 'guncotton', section: 'foh' } }
];
const timeOverrideFor = (fullName, day) => {
  const n = String(fullName || '').toLowerCase().replace(/\s+/g, ' ').trim();
  return TIME_OVERRIDES.find((o) => o.name === n && day >= o.from && day <= o.to) || null;
};
function applyTimeOverrides(rows) {
  const out = [], now = Date.now();
  rows.forEach((r) => {
    const day = toBrisbane(new Date(r.startTime)).dateStr, o = timeOverrideFor(r.employee && r.employee.fullName, day);
    const st = new Date(r.startTime).getTime(), en = r.endTime ? new Date(r.endTime).getTime() : 0;
    if (!o || !(en > st)) { out.push(r); return; }
    const w0 = new Date(day + 'T' + o.between[0] + ':00+10:00').getTime(), w1 = new Date(day + 'T' + o.between[1] + ':00+10:00').getTime();
    const piece = (a, b, dest) => {
      if (!(b > a)) return;
      const share = (b - a) / (en - st);
      out.push({ ...r, startTime: new Date(a).toISOString(), endTime: new Date(b).toISOString(), hours: (r.hours || 0) * share, cost: r.cost == null ? null : r.cost * share,
        frac: r.kind === 'shift' ? Math.max(0, Math.min(1, (now - a) / (b - a))) : r.frac, _ov: dest });
    };
    const a = Math.max(st, w0), b = Math.min(en, w1), other = o.otherwise;
    if (!(b > a)) { piece(st, en, other); return; }
    piece(st, a, other); piece(a, b, { venue: o.venue, section: o.section || null }); piece(b, en, other);
  });
  return out;
}
// ---- Cart break cover ----
// A shift on the Cart (e.g. "Cart 8-11, break cover") is Doughgirlz for those hours only. The rest of that person's day
// (until they clock off) counts at their normal place, which for the cafe is front of house. The Cart hours come from the
// shift itself, or from a time range written in its location/position name ("Cart 8-11").
const CART_RE = /\bcart\b/i;
const LEAVE_RE = /\bleave\b|\bannual\b|\bsick\b|\bcarer'?s?\b|\bRDO\b|\bTOIL\b|\bunavailab/i;
function cartTimeRange(text, day) {
  const m = String(text || '').match(/(\d{1,2})(?::?(\d{2}))?\s*(am|pm)?\s*(?:-|–|—|to)\s*(\d{1,2})(?::?(\d{2}))?\s*(am|pm)?/i);
  if (!m) return null;
  const to24 = (h, mi, ap) => { h = +h; if (ap) { ap = ap.toLowerCase(); if (ap === 'pm' && h < 12) h += 12; if (ap === 'am' && h === 12) h = 0; } return h * 60 + (mi ? +mi : 0); };
  let a = to24(m[1], m[2], m[3]), b = to24(m[4], m[5], m[6]);
  if (!m[3] && !m[6] && b <= a) b += 12 * 60;   // "11-1" means 11am to 1pm
  if (!(b > a) || b > 24 * 60) return null;
  const at = (mins) => new Date(day + 'T' + String(Math.floor(mins / 60)).padStart(2, '0') + ':' + String(mins % 60).padStart(2, '0') + ':00+10:00').getTime();
  return [at(a), at(b)];
}
const isCartRow = (r) => CART_RE.test(((r.location && r.location.name) || '') + ' ' + ((r.position && r.position.name) || ''));
function cartWindowsFrom(shifts) {
  const w = {};
  (shifts || []).forEach((x) => {
    if (!x || !x.employee || x.published === false || !isCartRow(x)) return;
    const day = toBrisbane(new Date(x.startTime)).dateStr;
    const txt = ((x.location && x.location.name) || '') + ' ' + ((x.position && x.position.name) || '');
    const win = cartTimeRange(txt, day) || [new Date(x.startTime).getTime(), new Date(x.endTime).getTime()];
    if (!(win[1] > win[0])) return;
    (w[String(x.employee.id) + '|' + day] = w[String(x.employee.id) + '|' + day] || []).push(win);
  });
  return w;
}
// Splits each row of a person who has Cart hours that day: the Cart hours go to Doughgirlz, the rest to outFor(row).
function applyCartSplit(rows, windows, outFor) {
  const out = [], now = Date.now();
  rows.forEach((r) => {
    const id = r.employee && String(r.employee.id), day = toBrisbane(new Date(r.startTime)).dateStr;
    const w = id && windows[id + '|' + day];
    const st = new Date(r.startTime).getTime(), en = r.endTime ? new Date(r.endTime).getTime() : 0;
    if (!w || !w.length || !(en > st)) { out.push(r); return; }
    const cuts = [st, en];
    w.forEach(([a, b]) => { if (a > st && a < en) cuts.push(a); if (b > st && b < en) cuts.push(b); });
    cuts.sort((a, b) => a - b);
    const rest = outFor(r);
    for (let k = 0; k < cuts.length - 1; k++) {
      const a = cuts[k], b = cuts[k + 1]; if (!(b > a)) continue;
      const mid = (a + b) / 2, inside = w.some(([x, y]) => mid >= x && mid < y), share = (b - a) / (en - st);
      out.push({ ...r, startTime: new Date(a).toISOString(), endTime: new Date(b).toISOString(), hours: (r.hours || 0) * share, cost: r.cost == null ? null : r.cost * share,
        frac: r.kind === 'shift' ? Math.max(0, Math.min(1, (now - a) / (b - a))) : r.frac, _ov: inside ? { venue: 'doughgirlz', section: null } : rest });
    }
  });
  return out;
}
const venueOverrideFor = (fullName, day) => {
  const n = String(fullName || '').toLowerCase().replace(/\s+/g, ' ').trim();
  return VENUE_OVERRIDES.find((o) => o.name === n && day >= o.from && day <= o.to) || null;
};
const ROUBLER_EMP_MEMO = { t: 0, v: null };
// Each person's actual hourly pay from the most recent finalised pay run (what Roubler's Payroll → Pay runs
// screen shows). Used when a shift has no cost yet. Kept in this server's memory for 6 hours only.
const PAYRUN_MEMO = { t: 0, v: null };
async function roublerPayRunRates(env, token) {
  if (PAYRUN_MEMO.t && Date.now() - PAYRUN_MEMO.t < 6 * 3600000) return PAYRUN_MEMO.v;
  const out = {};
  try {
    const list = await roublerGraphQL(env, { operationName: 'Runs', query: 'query Runs { payRuns(showFinalised: true) { id endDate status } }' }, {}, token);
    const runs = ((list && list.data && list.data.payRuns) || []).filter((r) => r.endDate).sort((a, b) => String(b.endDate).localeCompare(String(a.endDate))).slice(0, 2);
    for (const run of runs) {
      const d = await roublerGraphQL(env, { operationName: 'Run', query: 'query Run($id: ID!) { payRun(id: $id) { payItems { quantity unitAmount amount employee { id } payType { name } } } }' }, { id: run.id }, token);
      ((d && d.data && d.data.payRun && d.data.payRun.payItems) || []).forEach((it) => {
        const id = it.employee && it.employee.id, name = (it.payType && it.payType.name) || '';
        // Hours actually worked (ordinary, weekend, overtime, public holiday…), not allowances, super, leave or bonuses.
        if (!id || out[id + ':done'] || !(it.quantity > 0) || /super|allowance|leave|bonus|tax|reimburse|deduct/i.test(name)) return;
        const x = out[id] || (out[id] = { c: 0, h: 0, base: null });
        x.c += it.amount || 0; x.h += it.quantity;
        if (/ordinary|base|normal/i.test(name) && it.unitAmount) x.base = it.unitAmount;
      });
      Object.keys(out).forEach((k) => { if (!k.includes(':')) out[k + ':done'] = true; }); // newest run wins
    }
  } catch (e) { PAYRUN_MEMO.err = String(e && e.message || e); return out; }
  if (Object.keys(out).length) { PAYRUN_MEMO.v = out; PAYRUN_MEMO.t = Date.now(); }
  return out;
}
// Spreads one shift's cost across the clock hours (Brisbane) it covers, in proportion to the time worked in each hour,
// so wages can be shown hour by hour. For today's roster only the part already worked is spread.
// People counted as "working" in an hour: those who worked at least half of it (so someone clocking out at 1:05 isn't
// counted for the 1–2pm hour). For the hour in progress, half of the time that has passed so far.
function staffCount(x) {
  const HR = 3600000, avail = Math.max(0, Math.min(HR, Date.now() - x.slotStart));
  return Object.values(x.mins).filter((ms) => ms >= 0.5 * avail && ms > 0).length;
}
// Who is in that count, with the minutes each worked in the hour and where the time came from (clock / timesheet / roster).
function staffWho(x) {
  const HR = 3600000, avail = Math.max(0, Math.min(HR, Date.now() - x.slotStart));
  return Object.entries(x.mins).filter(([, ms]) => ms > 0)
    .map(([id, ms]) => ({ name: x.who[id].name, mins: Math.round(ms / 60000), src: x.who[id].src, part: ms < 0.5 * avail })).sort((a, b) => a.name.localeCompare(b.name));
}
// People who worked part of the hour but not most of it (not in the staff count, but their wages are in the hour).
function staffPart(x) {
  const HR = 3600000, avail = Math.max(0, Math.min(HR, Date.now() - x.slotStart));
  return Object.values(x.mins).filter((ms) => ms > 0 && ms < 0.5 * avail).length;
}
function spreadHourly(map, r, total, day) {
  const st = new Date(r.startTime).getTime();
  let en = r.endTime ? new Date(r.endTime).getTime() : 0;
  if (r.kind === 'shift') en = Math.min(en, Date.now());
  if (!(en > st)) return;
  const dur = en - st, HR = 3600000, OFF = 10 * HR;
  for (let t = st; t < en;) {
    const slotEnd = (Math.floor((t + OFF) / HR) + 1) * HR - OFF, b = Math.min(slotEnd, en);
    const bt = toBrisbane(new Date(t));
    if (bt.dateStr === day) {
      const x = map[bt.hour] || (map[bt.hour] = { wages: 0, hours: 0, mins: {}, who: {}, slotStart: slotEnd - HR });
      x.wages += total * (b - t) / dur; x.hours += (b - t) / HR;
      const pid = String(r.employee && r.employee.id);
      x.mins[pid] = (x.mins[pid] || 0) + (b - t);   // how long each person worked in this hour
      x.who[pid] = { name: String((r.employee && r.employee.fullName) || 'Unknown').replace(/\s+/g, ' ').trim(), src: r._clock ? 'clock' : (r.kind === 'shift' || r.kind === 'rosterOnly') ? 'roster' : 'timesheet' };
    }
    t = b;
  }
}
async function roublerWages(env, from, to) {
  const incToday = to >= toBrisbane(new Date()).dateStr;
  return cached(env, 'rbw48:' + from + ':' + to, incToday ? 60 : 3600, async () => {   // today refreshes every minute, so an early clock-out shows up quickly
    const token = await roublerRefresh(env);
    const today = toBrisbane(new Date()).dateStr;
    const start = from + 'T00:00:00+10:00', end = to + 'T23:59:59+10:00';
    const inclToday = to >= today && from <= today;
    // The staff list rarely changes, so it's kept in this server's memory for up to an hour (never saved to storage).
    const empP = (ROUBLER_EMP_MEMO.t && Date.now() - ROUBLER_EMP_MEMO.t < 3600000) ? Promise.resolve(ROUBLER_EMP_MEMO.v)
      : roublerGraphQL(env, { operationName: 'Emp', query: 'query Emp { employees { id fullName payBasis payType payRate payLevel { id name } position { name } person { dateOfBirth } } }' }, {}, token)
          .then(async (v) => { ROUBLER_EMP_MEMO.v = v; ROUBLER_EMP_MEMO.t = Date.now(); await recordRateChanges(env, v); return v; });
    const tsP = roublerGraphQL(env, { operationName: 'Ts', query: 'query Ts($s: DateTime!, $e: DateTime!) { timesheets(startTime: $s, endTime: $e, includePending: true) { startTime endTime hours cost status employee { id fullName } location { name } position { name } } }' }, { s: start, e: end }, token);
    const shP = inclToday ? roublerGraphQL(env, { operationName: 'Sh', query: 'query Sh($s: DateTime!, $e: DateTime!) { shifts(startTime: $s, endTime: $e, includeCostings: true) { startTime endTime hours cost published employee { id fullName } location { name } position { name } } }' }, { s: today + 'T00:00:00+10:00', e: today + 'T23:59:59+10:00' }, token) : Promise.resolve(null);
    const pastEnd = (to < today ? to : addDaysStr(today, -1));
    const rosterP = from <= pastEnd ? roublerGraphQL(env, { operationName: 'Ro', query: 'query Ro($s: DateTime!, $e: DateTime!) { shifts(startTime: $s, endTime: $e, includeCostings: true) { startTime endTime hours cost published employee { id fullName } location { name } position { name } } }' }, { s: start, e: pastEnd + 'T23:59:59+10:00' }, token).catch(() => null) : Promise.resolve(null);
    // Who has clocked in today (only needed for today's roster): a rostered person who never clocked in isn't counted.
    const clocksP = inclToday ? roublerGraphQL(env, { operationName: 'Cl', query: 'query Cl($s: DateTime, $e: DateTime) { clocks(startTime: $s, endTime: $e) { clockStatus employeeId timeServer } }' }, { s: today + 'T00:00:00+10:00', e: new Date().toISOString() }, token).catch(() => null) : Promise.resolve(null);
    const [emp, ts, shRes, payRates, roster, clocksRes] = await Promise.all([empP, tsP, shP, roublerPayRunRates(env, token), rosterP, clocksP]);
    const clocksOk = !!(clocksRes && clocksRes.data && Array.isArray(clocksRes.data.clocks));
    const clockedIn = new Set(((clocksOk && clocksRes.data.clocks) || []).filter((c) => /in/i.test(c.clockStatus || '')).map((c) => String(c.employeeId)));
    // Rostered cost per hour for each person on each day: used for timesheets Roubler hasn't costed yet
    // (not approved), since the roster for that same shift usually is costed.
    const rosterRate = {};
    ((roster && roster.data && roster.data.shifts) || []).forEach((x) => {
      if (x.cost == null || !(x.hours > 0) || !x.employee) return;
      const k = x.employee.id + '|' + toBrisbane(new Date(x.startTime)).dateStr;
      const y = rosterRate[k] || (rosterRate[k] = { c: 0, h: 0 }); y.c += x.cost / 100; y.h += x.hours;
    });
    const mainPos = {}, info = {};
    ((emp && emp.data && emp.data.employees) || []).forEach((e) => {
      mainPos[e.id] = e.position && e.position.name;
      // Only the birth date's year/month/day is used, to work out if someone is under 18.
      // Roubler pay type 2 = salary. (Pay basis alone isn't enough: some casuals have an annual figure entered.)
      info[e.id] = { setup: PERSON_RATES[nameKey(e.fullName)] || null, salaried: e.payType === 2, payRate: e.payRate, level: e.payLevel && e.payLevel.id, dob: e.person && e.person.dateOfBirth ? String(e.person.dateOfBirth).slice(0, 10) : null };
    });
    const under18 = (id, dateStr) => {
      const su = info[id] && info[id].setup;
      if (su && su.under18 && !su.dob) return true;   // marked under 18 by hand
      const d = (su && su.dob) || (info[id] && info[id].dob); if (!d) return false;
      const [y, m, dd] = d.split('-').map(Number), [Y, M, D] = dateStr.split('-').map(Number);
      return (Y - y - ((M < m || (M === m && D < dd)) ? 1 : 0)) < 18;
    };
    let rows = ((ts && ts.data && ts.data.timesheets) || []).map((t) => ({ ...t, kind: 'timesheet' }))
      // A timesheet counts on the day it STARTED. Roubler also returns timesheets that merely overlap the dates asked for,
      // e.g. one left open from yesterday (someone forgot to clock out) that runs into today. Without this, that long
      // timesheet was being counted in today's total as well.
      .filter((t) => { const d = toBrisbane(new Date(t.startTime)).dateStr; return d < today && d >= from && d <= to; });
    // Today hasn't been clocked off yet, so today uses the roster (rostered shifts and their cost).
    if (to >= today && from <= today) {
      const sh = shRes;
      // Only count the part of each shift that has happened so far, so today's wage % compares wages so far
      // with sales so far (not the whole day's roster against a half-finished day of sales).
      const nowMs = Date.now();
      rows = rows.concat(((sh && sh.data && sh.data.shifts) || []).filter((x) => x.published !== false).map((x) => {
        const st = new Date(x.startTime).getTime(), en = new Date(x.endTime).getTime();
        const frac = en > st ? Math.max(0, Math.min(1, (nowMs - st) / (en - st))) : 0;
        return { ...x, kind: 'shift', frac };
      }));
    }
    // Hourly cost per person from rows that have a cost, to estimate rows Roubler hasn't costed yet
    // (timesheets not approved yet show no cost).
    // Someone who was rostered on a past day but has NO timesheet (e.g. forgot to clock in) still worked, so
    // their rostered shift is counted, and flagged so the timesheet can be fixed in Roubler.
    const hadTimesheet = new Set(rows.map((t) => (t.employee && t.employee.id) + '|' + toBrisbane(new Date(t.startTime)).dateStr));
    ((roster && roster.data && roster.data.shifts) || []).forEach((x) => {
      if (x.published === false || !x.employee) return;
      const day = toBrisbane(new Date(x.startTime)).dateStr;
      if (day < from || day > pastEnd || hadTimesheet.has(x.employee.id + '|' + day)) return;
      rows.push({ ...x, kind: 'rosterOnly' });
    });
    // Today: use the times people ACTUALLY clocked in and out, not the rostered times. Someone who clocked out at 1:05 doesn't
    // count as working until 2pm. A person who has clocked in gets their rostered shifts replaced by their real worked time
    // (still working = up to now), at the same hourly cost as their rostered shifts. Anyone not clocked in yet stays on the roster.
    if (clocksOk) {
      const evs = (clocksRes.data.clocks || []).filter((c) => c.timeServer && /^clock(in|out)$/i.test(c.clockStatus || '')).sort((a, b) => String(a.timeServer).localeCompare(String(b.timeServer)));
      const open = {}, iv = {};
      evs.forEach((c) => {
        const id = String(c.employeeId), t = new Date(c.timeServer).getTime();
        if (/^clockin$/i.test(c.clockStatus)) { if (open[id] == null) open[id] = t; }
        else if (open[id] != null) { (iv[id] = iv[id] || []).push({ st: open[id], en: t }); delete open[id]; }
      });
      Object.keys(open).forEach((id) => { (iv[id] = iv[id] || []).push({ st: open[id], en: null }); });
      const nowMs = Date.now(), kept = [], byPerson = {};
      rows.forEach((r) => {
        const id = r.employee && String(r.employee.id);
        if (r.kind === 'shift' && id && iv[id]) (byPerson[id] = byPerson[id] || []).push(r); else kept.push(r);
      });
      Object.entries(byPerson).forEach(([id, shifts]) => {
        const cost = shifts.reduce((a, r) => a + (r.cost == null ? 0 : r.cost), 0), hrs = shifts.reduce((a, r) => a + (r.hours || 0), 0);
        const costed = shifts.every((r) => r.cost != null) && hrs > 0;
        const rosterEnd = Math.max(...shifts.map((r) => new Date(r.endTime).getTime()));
        iv[id].forEach((w) => {
          let en = w.en == null ? nowMs : w.en, forgot = false;
          // Still clocked in well after their rostered finish = they forgot to clock out. Count them only until the rostered
          // end (and flag it) rather than letting the time run on. One hour's grace for finishing off.
          if (w.en == null && rosterEnd > w.st && nowMs > rosterEnd + 60 * 60000) { en = rosterEnd; forgot = true; }
          const h = (en - w.st) / 3600000;
          if (!(h > 0)) return;
          kept.push({ ...shifts[0], kind: 'shift', startTime: new Date(w.st).toISOString(), endTime: new Date(en).toISOString(), hours: h, cost: costed ? Math.round(cost / hrs * h) : null, frac: 1, _clock: true, _open: w.en == null && !forgot, _forgot: forgot });
        });
      });
      rows = kept;
    }
    // Cart break cover: Cart hours count at Doughgirlz, the rest of that person's day at their normal place.
    {
      const cartW = cartWindowsFrom([...((shRes && shRes.data && shRes.data.shifts) || []), ...((roster && roster.data && roster.data.shifts) || [])]);
      rows = applyCartSplit(rows, cartW, (r) => {
        const c = isCartRow(r) ? null : roublerClassify(r.location && r.location.name, r.position && r.position.name, mainPos[r.employee && r.employee.id], r.employee && r.employee.fullName);
        return c || { venue: 'guncotton', section: 'foh' };
      });
    }
    // Leave isn't time worked at the venue, so it stays out of the wage % and the hours. (Rows whose position or location is a kind of leave.)
    rows = rows.filter((r) => !LEAVE_RE.test(((r.position && r.position.name) || '') + ' ' + ((r.location && r.location.name) || '')));
    rows = rows.filter((r) => !notWorkedOn(r.employee && r.employee.fullName, toBrisbane(new Date(r.startTime)).dateStr));
    rows = applyTimeOverrides(rows);
    const rate = {}; let allCost = 0, allHrs = 0;
    rows.forEach((r) => { if (r.cost != null && r.hours > 0 && !isTrialRow(r) && personRateOf(r, info) == null) { const id = r.employee && r.employee.id; const x = rate[id] || (rate[id] = { c: 0, h: 0 }); x.c += r.cost / 100; x.h += r.hours; allCost += r.cost / 100; allHrs += r.hours; } });
    const avg = allHrs ? allCost / allHrs : 0;
    // Average hourly cost per award pay level (e.g. "Level 2 - Casual"), from staff on that level whose
    // shifts Roubler has costed. Used before the overall average, as it's much closer to the person's real rate.
    const lvl = {};
    Object.entries(rate).forEach(([eid, x]) => { const L = info[eid] && info[eid].level; if (L && x.h) { const y = lvl[L] || (lvl[L] = { c: 0, h: 0 }); y.c += x.c; y.h += x.h; } });
    const estRate = (eid) => {
      const x = rate[eid]; if (x && x.h) return x.c / x.h;                     // their own costed shifts
      const pr = payRates && payRates[eid]; if (pr && pr.h) return pr.c / pr.h;  // their latest pay run (actual pay per hour)
      const L = info[eid] && info[eid].level, y = L && lvl[L]; if (y && y.h) return y.c / y.h;  // others on the same pay level
      return avg;                                                                // everyone's average
    };
    const blank = () => ({ wages: 0, hours: 0, estimated: 0, rostered: false });
    const out = { doughgirlz: blank(), guncotton: { ...blank(), sections: { foh: blank(), kitchen: blank() } } };
    // First pass: each counted shift's base cost, its day and week, so under-18s' weekly hours are known.
    const counted = [], weekHrs = {}, people = {}, notClocked = {};
    const single = from === to ? from : null, hourlyAgg = {}, dailyAgg = {};   // one day: also work out wages hour by hour; every period: wages per day
    const weekOf = (dateStr) => { const d = new Date(dateStr + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7)); return d.toISOString().slice(0, 10); };
    rows.forEach((r) => {
      const id = r.employee && r.employee.id;
      let cls = roublerClassify(r.location && r.location.name, r.position && r.position.name, mainPos[id], r.employee && r.employee.fullName);
      if (!cls) return;
      // A day where someone actually worked at the other venue from what Roubler says (see VENUE_OVERRIDES).
      const ov = venueOverrideFor(r.employee && r.employee.fullName, toBrisbane(new Date(r.startTime)).dateStr);
      if (ov) cls = { venue: ov.venue, section: ov.venue === 'guncotton' ? (ov.section || 'foh') : null };
      if (r._ov) cls = { venue: r._ov.venue, section: r._ov.venue === 'guncotton' ? (r._ov.section || 'foh') : null };
      // Today: rostered, their shift started over an hour ago, and they haven't clocked in. They're still COUNTED (people
      // often forget to clock in), but flagged so it's easy to spot, in the staff table and in the note under it.
      if (r.kind === 'shift' && clocksOk && !clockedIn.has(String(id)) && Date.now() > new Date(r.startTime).getTime() + 60 * 60000) {
        const list = (notClocked[cls.venue] = notClocked[cls.venue] || {});
        const nm = (r.employee && r.employee.fullName || 'Unknown').replace(/\s+/g, ' ').trim();
        list[nm] = (list[nm] || 0) + (r.hours || 0);
        r._nc = true;
      }
      const f = r.kind === 'shift' ? r.frac : 1;
      let cost = r.cost != null ? r.cost / 100 : null, est = false;
      const trial = isTrialRow(r);
      const setRate = personRateOf(r, info, toBrisbane(new Date(r.startTime)).dateStr);
      if (trial) { cost = (r.hours || 0) * TRIAL_RATE; est = false; }   // flat trial rate, whatever Roubler says
      else if (setRate != null) { cost = (r.hours || 0) * setRate; est = false; }   // a set hourly rate for this person (PERSON_RATES)
      else if (cost == null) {
        // First choice: the same person's rostered cost for that day (Roubler's own figure, so no star).
        const rr = r.kind === 'timesheet' && rosterRate[id + '|' + toBrisbane(new Date(r.startTime)).dateStr];
        if (rr && rr.h) cost = (r.hours || 0) * (rr.c / rr.h);
        else { cost = (r.hours || 0) * estRate(id); est = true; }
      }
      const day = toBrisbane(new Date(r.startTime)).dateStr, wk = weekOf(day);
      const key = id + '|' + wk; weekHrs[key] = (weekHrs[key] || 0) + (r.hours || 0);
      counted.push({ r, id, cls, f, cost, est, day, key, trial, leaveForced: !!(personOf(r) && personOf(r).leave) });
    });
    // Second pass: add super (and, for salaried staff, their paid leave) and total it up.
    counted.forEach(({ r, id, cls, f, cost, est, day, key, trial, leaveForced }) => {
      const gotSuper = !trial && (!under18(id, day) || weekHrs[key] > 30);   // no super on trials
      const salaried = !trial && (leaveForced || !!(info[id] && info[id].salaried));
      // Pay itself, then super on top, then (salaried only) the share of annual leave and sick pay.
      const base = cost * f;
      const sup = gotSuper ? base * superRateOn(day) : 0;
      const leave = salaried ? (base + sup) * (SALARY_LEAVE_FACTOR - 1) : 0;
      const total = base + sup + leave;
      const hrs = (r.hours || 0) * f;
      const add = (b) => { b.wages += total; b.hours += hrs; if (est) b.estimated += total; if (r.kind === 'shift') b.rostered = true; };
      add(out[cls.venue]);
      if (cls.venue === 'guncotton') add(out.guncotton.sections[cls.section]);
      if (single) spreadHourly(hourlyAgg[cls.venue] || (hourlyAgg[cls.venue] = {}), r, total, single);
      { const dv = dailyAgg[cls.venue] || (dailyAgg[cls.venue] = {}), dd = dv[day] || (dv[day] = { date: day, wages: 0, foh: 0, kitchen: 0 }); dd.wages += total; if (cls.section) dd[cls.section] += total; }
      // Per-person totals for the staff breakdown on the Wage % card (kept only as long as the totals are).
      const ppl = people[cls.venue] || (people[cls.venue] = {});
      const pr = ppl[id] || (ppl[id] = { name: (r.employee && r.employee.fullName || 'Unknown').replace(/\s+/g, ' ').trim(), hours: 0, cost: 0, base: 0, sup: 0, leave: 0, salaried, estimated: false, sections: {} });
      pr.hours += hrs; pr.cost += total; pr.base += base; pr.sup += sup; pr.leave += leave;
      if (r.kind === 'rosterOnly') pr.noClock = (pr.noClock || 0) + 1;
      if (r._nc) pr.notClockedIn = true;
      if (r._forgot) pr.forgotOut = true;
      // For a single day: when each person clocked in and out (or the rostered times if they haven't clocked).
      if (single) (pr.times = pr.times || []).push({ in: r.startTime, out: (r._open ? null : r.endTime) || null, src: r._clock ? 'clock' : (r.kind === 'shift' || r.kind === 'rosterOnly') ? 'roster' : 'timesheet', forgot: !!r._forgot });
      if (trial) pr.trial = true;
      if (r.kind === 'timesheet' && (r.hours || 0) > 12) pr.longShift = (pr.longShift || 0) + 1;   // probably forgot to clock out
      if (est) pr.estimated = true; if (cls.section) pr.sections[cls.section] = true;
    });
    Object.keys(dailyAgg).forEach((v) => { out[v].daily = Object.values(dailyAgg[v]).sort((a, b) => a.date.localeCompare(b.date)); });
    Object.keys(hourlyAgg).forEach((v) => { out[v].hourly = Object.entries(hourlyAgg[v]).map(([h, x]) => ({ hour: +h, wages: x.wages, hours: x.hours, people: staffCount(x), part: staffPart(x), who: staffWho(x) })).sort((a, b) => a.hour - b.hour); });
    Object.keys(notClocked).forEach((v) => { out[v].notClockedIn = Object.entries(notClocked[v]).map(([name, hours]) => ({ name, hours })); });
    Object.keys(people).forEach((v) => {
      out[v].people = Object.values(people[v]).map((p) => ({ name: p.name, hours: p.hours, cost: p.cost, perHour: p.hours ? p.cost / p.hours : 0,
        times: (p.times || []).sort((a, b) => String(a.in).localeCompare(String(b.in))),
        forgotOut: !!p.forgotOut, trial: !!p.trial, notClockedIn: !!p.notClockedIn, noClock: p.noClock || 0, longShift: p.longShift || 0, salaried: p.salaried, basePerHour: p.hours ? p.base / p.hours : 0, superPerHour: p.hours ? p.sup / p.hours : 0, leavePerHour: p.hours ? p.leave / p.hours : 0,
        estimated: p.estimated, section: Object.keys(p.sections).length === 1 ? Object.keys(p.sections)[0] : (Object.keys(p.sections).length ? 'both' : null) }))
        .sort((a, b) => b.cost - a.cost);
    });
    return out;
  });
}
// ---- Roster preview: rostered wages for upcoming days vs the usual sales for that weekday ----
async function roublerEmployeeList(env, token) {
  if (ROUBLER_EMP_MEMO.t && Date.now() - ROUBLER_EMP_MEMO.t < 3600000) return ROUBLER_EMP_MEMO.v;
  const v = await roublerGraphQL(env, { operationName: 'Emp', query: 'query Emp { employees { id fullName payBasis payType payRate payLevel { id name } position { name } person { dateOfBirth } } }' }, {}, token);
  ROUBLER_EMP_MEMO.v = v; ROUBLER_EMP_MEMO.t = Date.now(); await recordRateChanges(env, v); return v;
}
// Square categories at the cafe that count as kitchen food sales (what the kitchen makes). Change this list if the cafe's categories change.
const KITCHEN_FOOD_RE = /kitchen|kids?\s*food|^food$|breakfast|lunch|dinner|all\s*day|special|^sides?$|focaccia|smoothie\s*bowl|open\s*food/i;
async function rosterForecast(env, venue, days) {
  const today = toBrisbane(new Date()).dateStr, from = addDaysStr(today, 1), to = addDaysStr(today, days);
  return cached(env, 'rfc9:' + venue + ':' + from + ':' + days, 300, async () => {
    const token = await roublerRefresh(env);
    const [empRes, shRes] = await Promise.all([
      roublerEmployeeList(env, token),
      roublerGraphQL(env, { operationName: 'Fc', query: 'query Fc($s: DateTime!, $e: DateTime!) { shifts(startTime: $s, endTime: $e, includeCostings: true) { startTime endTime hours cost published employee { id fullName } location { name } position { name } } }' }, { s: from + 'T00:00:00+10:00', e: to + 'T23:59:59+10:00' }, token)
    ]);
    const mainPos = {}, info = {};
    ((empRes && empRes.data && empRes.data.employees) || []).forEach((e) => {
      mainPos[e.id] = e.position && e.position.name;
      info[e.id] = { setup: PERSON_RATES[nameKey(e.fullName)] || null, salaried: e.payType === 2, payRate: e.payRate, dob: e.person && e.person.dateOfBirth ? String(e.person.dateOfBirth).slice(0, 10) : null };
    });
    const under18 = (id, dateStr) => {
      const su = info[id] && info[id].setup;
      if (su && su.under18 && !su.dob) return true;   // marked under 18 by hand
      const d = (su && su.dob) || (info[id] && info[id].dob); if (!d) return false;
      const [y, m, dd] = d.split('-').map(Number), [Y, M, D] = dateStr.split('-').map(Number);
      return (Y - y - ((M < m || (M === m && D < dd)) ? 1 : 0)) < 18;
    };
    const weekOf = (dateStr) => { const d = new Date(dateStr + 'T00:00:00Z'); d.setUTCDate(d.getUTCDate() - ((d.getUTCDay() + 6) % 7)); return d.toISOString().slice(0, 10); };
    // The shifts that belong to this venue, with where each person works.
    const shifts = [];
    let rawShifts = ((shRes && shRes.data && shRes.data.shifts) || []).filter((x) => x.employee && x.hours > 0 && (() => { const d = toBrisbane(new Date(x.startTime)).dateStr; return d >= from && d <= to; })());
    // Cart break cover: Cart hours are Doughgirlz, the rest of that shift is the person's normal place.
    rawShifts = applyCartSplit(rawShifts, cartWindowsFrom(rawShifts), (r) => (isCartRow(r) ? null : roublerClassify(r.location && r.location.name, r.position && r.position.name, mainPos[r.employee.id], r.employee.fullName)) || { venue: 'guncotton', section: 'foh' });
    rawShifts.forEach((x) => {
      const day = toBrisbane(new Date(x.startTime)).dateStr;
      const cls = x._ov || roublerClassify(x.location && x.location.name, x.position && x.position.name, mainPos[x.employee.id], x.employee.fullName);
      if (!cls || cls.venue !== venue) return;
      shifts.push({ x, day, cls });
    });
    // A usual cost per hour for shifts Roubler hasn't costed (their own costed shifts first, then everyone's average).
    const own = {}; let allC = 0, allH = 0;
    shifts.forEach(({ x }) => { if (x.cost != null && !isTrialRow(x) && personRateOf(x, info) == null) { const o = own[x.employee.id] || (own[x.employee.id] = { c: 0, h: 0 }); o.c += x.cost / 100; o.h += x.hours; allC += x.cost / 100; allH += x.hours; } });
    const avgRate = allH ? allC / allH : 0;
    const weekHrs = {}; shifts.forEach(({ x, day }) => { const k = x.employee.id + '|' + weekOf(day); weekHrs[k] = (weekHrs[k] || 0) + x.hours; });
    const byDay = {};
    shifts.forEach(({ x, day, cls }) => {
      const id = x.employee.id, trial = isTrialRow(x), setRate = personRateOf(x, info, day), pr = personOf(x);
      let base = x.cost != null ? x.cost / 100 : null, est = false;
      if (trial) base = x.hours * TRIAL_RATE;
      else if (setRate != null) base = x.hours * setRate;
      else if (base == null) { const o = own[id]; base = x.hours * (o && o.h ? o.c / o.h : avgRate); est = true; }
      const gotSuper = !trial && (!under18(id, day) || weekHrs[id + '|' + weekOf(day)] > 30);
      const sup = gotSuper ? base * superRateOn(day) : 0;
      const salaried = !trial && ((pr && pr.leave) || (info[id] && info[id].salaried));
      const leave = salaried ? (base + sup) * (SALARY_LEAVE_FACTOR - 1) : 0;
      const d = byDay[day] || (byDay[day] = { date: day, wages: 0, hours: 0, sections: { foh: 0, kitchen: 0 }, people: [] });
      const total = base + sup + leave;
      d.wages += total; d.hours += x.hours;
      if (cls.section) d.sections[cls.section] += total;
      d.people.push({ name: String(x.employee.fullName || '').replace(/\s+/g, ' ').trim(), start: x.startTime, end: x.endTime, hours: x.hours, cost: total, section: cls.section, draft: x.published === false, estimated: est });
    });
    // The usual sales for each weekday: the average of that weekday over its last 4 occurrences (incl. GST).
    const hFrom = addDaysStr(today, -35), hTo = addDaysStr(today, -1), budget = { left: 25 };
    let hist = { days: [], pending: 0 };
    try { hist = venue === 'guncotton' ? await gcDaily(env, hFrom, hTo, budget) : await squareDailySummary(env, hFrom, hTo, budget, 'doughgirlz'); } catch (e) {}
    const sales = {}; hist.days.forEach((d) => { sales[d.date] = (sales[d.date] || 0) + d.sales * 1.1; });
    // Cafe only: kitchen food sales per day (from Square's categories, so only from the day the cafe moved to Square).
    const kitchen = {}; let kPending = 0;
    if (venue === 'guncotton' && env.POS_API_TOKEN_2) {
      try {
        const kd = await squareCategoryDays(env, hFrom > SQUARE_NEW_FROM ? hFrom : SQUARE_NEW_FROM, hTo, { left: 12 }, 'guncotton');
        kPending = kd.pending || 0;
        kd.days.forEach((d) => { kitchen[d.date] = Object.entries(d.cats || {}).reduce((a, [n, c]) => a + (KITCHEN_FOOD_RE.test(n) ? (c.gross || 0) : 0), 0); });
      } catch (e) {}
    }
    const out = [];
    for (let d = from; d <= to; d = addDaysStr(d, 1)) {
      const r = byDay[d] || { date: d, wages: 0, hours: 0, sections: { foh: 0, kitchen: 0 }, people: [] };
      const same = []; for (let k = 1; k <= 6 && same.length < 4; k++) { const hd = addDaysStr(d, -7 * k); if (hd < today && sales[hd] > 0) same.push(sales[hd]); }
      const usual = same.length ? same.reduce((a, b) => a + b, 0) / same.length : null;
      r.people.sort((a, b) => String(a.start).localeCompare(String(b.start)) || a.name.localeCompare(b.name));
      // Three roster percentages (cafe): everyone vs all sales; front of house vs sales without kitchen food; kitchen vs kitchen food.
      const kDates = []; for (let k = 1; k <= 6 && kDates.length < 4; k++) { const hd = addDaysStr(d, -7 * k); if (hd < today && sales[hd] > 0 && kitchen[hd] != null) kDates.push(hd); }
      const usualKitchen = kDates.length ? kDates.reduce((a, hd) => a + kitchen[hd], 0) / kDates.length : null;
      const usualNoKitchen = kDates.length ? kDates.reduce((a, hd) => a + (sales[hd] - kitchen[hd]), 0) / kDates.length : null;
      out.push({ ...r, usualSales: usual, weeksUsed: same.length, wagePct: usual ? r.wages / usual : null,
        usualKitchen, usualNoKitchen, kitchenWeeks: kDates.length, fohWages: r.sections.foh, kitchenWages: r.sections.kitchen,
        fohPct: usualNoKitchen > 0 ? r.sections.foh / usualNoKitchen : null, kitchenPct: usualKitchen > 0 ? r.sections.kitchen / usualKitchen : null,
        weekday: new Date(d + 'T00:00:00Z').toLocaleDateString('en-AU', { weekday: 'long', timeZone: 'UTC' }) });
    }
    return { venue, from, to, pending: (hist.pending || 0) + kPending, days: out };
  });
}
// Each item's sizes as a list, smallest first (Small, Regular, Medium, Large…), then anything else by how many sold.
const SIZE_RANK = { small: 1, mini: 1, regular: 2, 'regular price': 2, standard: 2, medium: 3, large: 4, 'extra large': 5 };
function finishItem(it) {
  const sizes = Array.isArray(it.sizes) ? it.sizes : Object.entries(it.sizes || {}).map(([name, v]) => ({ name, qty: v.qty, gross: v.gross }));
  sizes.sort((a, b) => ((SIZE_RANK[a.name.toLowerCase()] || 9) - (SIZE_RANK[b.name.toLowerCase()] || 9)) || (b.qty - a.qty));
  const details = (Array.isArray(it.details) ? it.details : Object.values(it.details || {})).sort((a, b) => b.qty - a.qty);
  return { ...it, sizes, details };
}
// Both cafes now use Square, so each Square location belongs to one venue, matched by its name. If a venue's name
// doesn't match any location, all locations are used (the old behaviour, when Square was Doughgirlz only).
const SQUARE_VENUE_LOCATIONS = { doughgirlz: /dough/i, guncotton: /gun|cotton|caf[eé]/i };
async function squareLocations(env, acct) {
  return cached(env, 'status-cache:sqlocs2' + (acct === 'new' ? 'n' : ''), 3600, async () => {
    const data = await squareApi(env, '/v2/locations', undefined, undefined, acct);
    return (data.locations || []).filter((l) => l.status === 'ACTIVE').map((l) => ({ id: l.id, name: l.name || '' }));
  });
}
async function squareLocationIds(env, venue, acct) {
  const locs = await squareLocations(env, acct), rx = SQUARE_VENUE_LOCATIONS[venue || 'doughgirlz'];
  const picked = rx ? locs.filter((l) => rx.test(l.name)) : [];
  if (acct === 'new') return picked.map((l) => l.id);   // the new account holds both venues: only the one asked for
  return (picked.length ? picked : locs).map((l) => l.id);
}
const squareCatIdOf = (item) => {
  const d = item && item.item_data; if (!d) return null;
  return (d.reporting_category && d.reporting_category.id) || (d.categories && d.categories[0] && d.categories[0].id) || d.category_id || null;
};
// Maps item-variation ids to { category, item }, remembering answers in KV so the catalog is only asked once per product.
async function squareCategoriesFor(env, variationIds, acct) {
  const out = {}, missing = [];
  const hits = await Promise.all(variationIds.map((id) => env.TOKENS.get('sqcat3:' + id)));
  variationIds.forEach((id, i) => { if (hits[i]) out[id] = JSON.parse(hits[i]); else missing.push(id); });
  if (!missing.length) return out;
  const data = await squareApi(env, '/v2/catalog/batch-retrieve', 'POST', { object_ids: missing, include_related_objects: true }, acct);
  const byId = {};
  (data.related_objects || []).forEach((o) => { byId[o.id] = o; });
  (data.objects || []).forEach((o) => { byId[o.id] = o; });
  const itemOf = (vid) => { const v = byId[vid]; return v && v.item_variation_data ? byId[v.item_variation_data.item_id] : null; };
  const needCats = new Set();
  missing.forEach((vid) => { const cid = squareCatIdOf(itemOf(vid)); if (cid && !byId[cid]) needCats.add(cid); });
  if (needCats.size) {
    const c = await squareApi(env, '/v2/catalog/batch-retrieve', 'POST', { object_ids: [...needCats] }, acct);
    (c.objects || []).forEach((o) => { byId[o.id] = o; });
  }
  await Promise.all(missing.map((vid) => {
    const item = itemOf(vid), cid = squareCatIdOf(item), cat = cid && byId[cid];
    const rec = { category: cat && cat.category_data ? cat.category_data.name : 'Uncategorised', item: item && item.item_data ? item.item_data.name : null };
    out[vid] = rec;
    return env.TOKENS.put('sqcat3:' + vid, JSON.stringify(rec), { expirationTtl: 6 * 3600 });
  }));
  return out;
}
// The day's orders. The old account closes every order when it's paid ("COMPLETED"), so those are read by closing time.
// The new (restaurant) account leaves many paid orders "OPEN" and never closes them, so there every order created in
// the window is read, and an open one counts only if it has been paid (has a payment on it).
async function squareDayOrders(env, locationIds, startIso, endIso, acct) {
  const useCreated = acct === 'new';
  const filter = useCreated
    ? { state_filter: { states: ['COMPLETED', 'OPEN'] }, date_time_filter: { created_at: { start_at: startIso, end_at: endIso } } }
    : { state_filter: { states: ['COMPLETED'] }, date_time_filter: { closed_at: { start_at: startIso, end_at: endIso } } };
  const orders = [];
  let cursor = null, pages = 0;
  do {
    const body = { location_ids: locationIds, limit: 500, query: { filter, sort: { sort_field: useCreated ? 'CREATED_AT' : 'CLOSED_AT', sort_order: 'ASC' } } };
    if (cursor) body.cursor = cursor;
    const data = await squareApi(env, '/v2/orders/search', 'POST', body, acct);
    orders.push(...(data.orders || []));
    cursor = data.cursor; pages++;
  } while (cursor && pages < 10);
  return useCreated ? orders.filter((o) => o.state === 'COMPLETED' || (o.tenders && o.tenders.length)) : orders;
}
// What sold in a day (or one hour of it), grouped by Square category — numbers are Square's own net item figures (after discounts, before tax).
async function squareBreakdown(env, date, hour, venue) {
  venue = venue || 'doughgirlz';
  const acct = sqAcctFor(date);
  const pad = (n) => String(n).padStart(2, '0');
  const startIso = date + 'T' + (hour == null ? '00:00:00' : pad(hour) + ':00:00') + '+10:00';
  const endIso = date + 'T' + (hour == null ? '23:59:59' : pad(hour) + ':59:59') + '+10:00';
  const locationIds = await squareLocationIds(env, venue, acct);
  // Gun Cotton was on Bepoz (no item detail) before the switch; and the new account only has the venues' own locations.
  const noData = (venue === 'guncotton' && date < SQUARE_NEW_FROM) || (acct === 'new' && !locationIds.length) || !sqToken(env, acct);
  if (noData) return { date, hour: hour == null ? null : hour, orders: 0, totalQty: 0, totalNet: 0, surchargeGross: 0, extras: [], discounts: [], categories: [], noItemData: true };
  const orders = await squareDayOrders(env, locationIds, startIso, endIso, acct);
  const lines = [];
  orders.forEach((o) => (o.line_items || []).forEach((li) => { li._ticket = o.ticket_name || null; lines.push(li); }));
  const variationIds = [...new Set(lines.map((li) => li.catalog_object_id).filter(Boolean))];
  const catMap = variationIds.length ? await squareCategoriesFor(env, variationIds, acct) : {};
  const cats = {}, canonCats = {};
  let totalQty = 0, totalCents = 0, surchargeCents = 0;
  const amt = (m) => (m && m.amount) || 0;
  // Flavour counts for cookies and donuts: a box (e.g. "Cookie 4 Box") is broken into the flavours picked as
  // modifiers on the till, and single items count as their own flavour, so each flavour's total includes both.
  const flavourKind = (s) => /cookie/i.test(s) ? 'cookie' : /donut|doughnut/i.test(s) ? 'donut' : null;
  // Letters typed in till notes → flavour. Add a code here when a new one is used.
  const NOTE_CODES = {
    b: 'Biscoff', n: 'Nutella', sc: 'Salted Caramel', o: 'Oreo', ch: 'Choc Sprinkles', c: 'Cinnamon',
    'r-b': 'Rainbow Sprinkles', 'r-n': 'Rainbow Sprinkles', rb: 'Rainbow Sprinkles', rn: 'Rainbow Sprinkles', r: 'Rainbow Sprinkles'
  };
  // One spelling per flavour across the whole report, whatever the capitals ("choc sprinkles" = "Choc Sprinkles").
  const canonNames = {};
  Object.values(NOTE_CODES).forEach((n) => { canonNames[n.toLowerCase()] = n; });
  const canon = (f) => { const k = String(f).toLowerCase().replace(/\s+/g, ' ').trim(); return canonNames[k] || (canonNames[k] = f); };
  // A note word → flavour: a code ("b", "r-n"), or the start of a flavour's words ("choc sprink" → Choc Sprinkles).
  const noteFlavour = (text, picked) => {
    const t = String(text).toLowerCase().trim();
    const tryCode = (x) => NOTE_CODES[x.replace(/\s+/g, '')] || null;
    const first = t.split(/[\s,]+/)[0] || '';
    const byCode = tryCode(t) || tryCode(first);
    if (byCode) return byCode;
    const words = t.replace(/-/g, ' ').split(/\s+/).filter(Boolean);
    const names = [...new Set([...(picked || []), ...Object.values(NOTE_CODES)])];
    const hit = names.find((n) => { const nw = n.toLowerCase().split(/\s+/); return words.length <= nw.length && words.every((w, i) => nw[i].startsWith(w)); });
    return hit ? canon(hit) : null;
  };
  const cleanFlavour = (name) => {
    const t = String(name || '').replace(/\b(cookies?|donuts?|doughnuts?)\b/ig, ' ').replace(/[\s\-–:·]+/g, ' ').trim();
    // Till shorthand: "Cinn" is the cinnamon donut, so it groups with "Cinnamon".
    // Every rainbow option ("Rainbow Biscoff", "Rainbow Nutella", the single Rainbow Sprinkles donut) is the
    // same rainbow donut, just with a different sauce base, so they all count as "Rainbow Sprinkles".
    if (/rainbow/i.test(t)) return 'Rainbow Sprinkles';
    return (t || String(name || 'Unknown')).replace(/\bcinn\b/i, 'Cinnamon');
  };
  for (const li of lines) {
    // What the item itself sold for, incl. GST, after discounts — excludes surcharges (e.g. public holiday 15%),
    // which Square spreads across the line items. Square's gross_sales_money on these orders is already after
    // discounts (a $6.50 latte with the 50c Keep cup discount shows 6.00), so the discount isn't taken off again.
    const itemCents = amt(li.gross_sales_money) || amt(li.total_money);
    const sc = amt(li.total_money) - itemCents;
    if (sc > 0) surchargeCents += sc;
    const qty = parseFloat(li.quantity) || 0;
    const cents = ((li.total_money && li.total_money.amount) || 0) - ((li.total_tax_money && li.total_tax_money.amount) || 0);
    const meta = li.catalog_object_id ? catMap[li.catalog_object_id] : null;
    let itemName = li.name || (meta && meta.item) || 'Item';
    // A one-off sale that isn't in the catalogue (so it lands in "Uncategorised") has no real name. Use what the till
    // recorded to say what it was: the note typed on the item, a variation name, or the name put on the sale.
    if (!meta && (!li.name || /^(custom amount|item|misc|other)$/i.test(String(li.name).trim()))) {
      const said = String(li.note || '').trim()
        || (li.variation_name && !/^regular/i.test(String(li.variation_name)) ? String(li.variation_name).trim() : '')
        || String(li._ticket || '').trim();
      if (said) itemName = said;
    }
    let catName = meta ? meta.category : 'Uncategorised';
    // The two venues share one Square catalogue, so a category used by one of them can be named with a venue prefix
    // ("DG - Cold drinks", "GC - Kids"). The prefix is only there to tell them apart in Square, so it's dropped here.
    // A venue tag can come before ("DG - Cold drinks") or after ("Cold drinks DG", "Cold drinks - DG", "Cold drinks (DG)").
    catName = String(catName).replace(/^\s*(dg|dough\s*girlz?|gc|gun\s*cotton)\s*[-–—:_]\s*/i, '')
      .replace(/\s*[-–—:_(]?\s*\b(dg|dough\s*girlz?|gc|gun\s*cotton)\s*\)?\s*$/i, '').trim() || catName;
    // Items Square files under the wrong category for how we track them. Add a line here to move another item.
    const CATEGORY_OVERRIDES = [
      [/\bpods?\b/i, 'Retail'],                    // coffee pods → Retail, not Retail Coffee (the bags)
      [/suz(ie|y)\s*june/i, 'Retail'],             // Suzie June → Retail, not Retail Coffee
      [/air\s*scapes?/i, 'Retail'],               // Airscape canisters → Retail, not Barista
      [/lemon\s*iced\s*tea/i, 'Bottled drinks'],    // lemon iced tea → Bottled drinks, not Cold drinks
      [/bunda?b[eu]rg|\bbundy\b/i, 'Bottled drinks'], // Bundaberg drinks → Bottled drinks, not Cold drinks
      [/thick\s*shakes?/i, 'Shakes'],              // thickshakes → Shakes (they weren't in a category)
      [/e-?\s*gift\s*cards?|gift\s*cards?/i, 'Gift Cards'],   // gift cards (eGift Card isn't in a category)
    ];
    // Gun Cotton's own placements (the cafe files these differently from the bakehouse).
    const GC_OVERRIDES = [
      [/bunda?b[eu]rg|\bbundy\b|lemon\s*iced\s*tea/i, 'Cold drinks (screen)'],   // bottled drinks sit with the cold drinks
      [/thick\s*shakes?/i, 'Cold drinks (screen)'],
      [/baby\s*c+h?ino|babyccino/i, 'Hot Coffee']
    ];
    const ov = (venue === 'guncotton' && GC_OVERRIDES.find(([re]) => re.test(itemName))) || CATEGORY_OVERRIDES.find(([re]) => re.test(itemName));
    if (ov) catName = ov[1];
    else {
      // Square's catalogue has the same category spelled several ways (and the cafe and bakehouse set theirs up
      // separately). These are tidied into one name each so a category isn't split across rows.
      const CATEGORY_MERGE = [
        [/^bottled\s+(cold\s+)?drinks?$/i, 'Bottled drinks'],
        [/^cold\s+drinks?$/i, 'Cold drinks'],
        [/^juices?$/i, 'Juices'],
        [/^milks?$/i, 'Milks'],
        [/^smoothies?$/i, 'Smoothies'],
        [/^(dog|doggy)\s+treats?$/i, 'Dog Treats'],
        [/^(alcohol\s+)?spirits?$/i, 'Spirits'],
        [/^kids?$/i, 'Kids'],
        [/^teas?$/i, 'Teas'],
        [/^sides?$/i, 'Sides'],
        [/^syrups?\s*\/\s*powders?$/i, 'Retail'],   // syrups and powders are sold as retail
        [/^wholesale\s+coffee$/i, 'Wholesale Coffee'],
        [/^(hot\s+)?coffee$/i, 'Hot Coffee'],   // "Coffee" and "Hot Coffee" are the same thing
        [/^retail\s+coffee$/i, 'Retail Coffee'],
        [/^keep\s*cups?$/i, 'Keep cups']
      ];
      // Doughgirlz only: its focaccias are toasties (Square calls that category "Breakfast", shown as Toasties).
      if (venue === 'doughgirlz') CATEGORY_MERGE.unshift([/^foc+acc?i[ao]s?$/i, 'Breakfast']);
      else CATEGORY_MERGE.unshift([/^foc+acc?i[ao]s?$/i, 'Focaccia'], [/^bottled\s+(cold\s+)?drinks?$/i, 'Cold drinks (screen)'], [/^(other\s+)?hot\s+drinks?$/i, 'Hot Coffee']);   // the cafe's own categories: all hot drinks count as Hot Coffee
      const mg = CATEGORY_MERGE.find(([re]) => re.test(String(catName).trim()));
      if (mg) catName = mg[1];
      else {   // anything else: names that differ only by capitals or spacing are one category (first spelling seen wins)
        const key = String(catName).toLowerCase().replace(/\s+/g, ' ').trim();
        catName = canonCats[key] || (canonCats[key] = String(catName).replace(/\s+/g, ' ').trim());
      }
    }
    const c = cats[catName] || (cats[catName] = { name: catName, qty: 0, net: 0, gross: 0, items: {}, flavours: {}, boxes: {}, unclear: [] });
    c.qty += qty; c.net += cents / 100; c.gross += itemCents / 100;
    if (flavourKind(catName) || flavourKind(itemName)) {
      // "Warm" is a serving option, not a flavour, so it's left out of the flavour counts.
      const mods = (li.modifiers || []).filter((m) => m && m.name && !/^\s*warm(ed)?\s*$/i.test(m.name));
      // Only boxes are broken into flavours: items named with "box" or starting with a number ("4 Cinn", "6 Box").
      // A single donut or cookie counts as its own flavour, even if it has modifiers (e.g. the Rainbow Sprinkles
      // donut's Biscoff or Nutella sauce base is a choice on that donut, not extra donuts).
      const nBox = itemName.match(/^\s*(\d{1,2})\s*x?\s+(.+)$/i);
      const per = nBox ? parseInt(nBox[1], 10) : 0;
      // Mixed boxes count as boxes however they're named on the till ("4 Mix", "Mix 4", "4-Mix", "Mixed box").
      const isBox = /\b(box|mix|mixed|pack)\b/i.test(itemName) || /\d\s*-?\s*mix/i.test(itemName) || (per >= 2 && per <= 24);
      if (isBox) {
        c.boxes[itemName] = (c.boxes[itemName] || 0) + qty;
        // How many donuts/cookies one box holds: the number in its name ("4 Mix" → 4, "Cookie 6 Box" → 6).
        const sizeM = itemName.match(/(\d{1,2})/);
        const size = sizeM ? parseInt(sizeM[1], 10) : 0;
        const one = {};   // flavours in ONE box
        const add = (f, n) => { f = canon(f); one[f] = (one[f] || 0) + n; };
        mods.forEach((m) => {
          // A "2x Biscoff" / "2x Rainbow Nutella" button means two of that flavour in the box.
          const mx = String(m.name).match(/^\s*(\d+)\s*x\s*(.+)$/i);
          add(cleanFlavour(mx ? mx[2] : m.name), (mx ? parseInt(mx[1], 10) : 1) * (parseFloat(m.quantity) || 1));
        });
        if (!mods.length && per >= 2 && nBox[2] && !/^\s*(box|mix(ed)?|assorted)\s*$/i.test(nBox[2])) {
          // A box written as "4 Cinn" / "6 Cinn" (no modifiers) is that many of one flavour.
          add(cleanFlavour(nBox[2]), per);
        }
        // Notes typed on the till: codes ("4b", "2r-n", "3o") or words ("4 choc sprink"), read per number.
        const note = String(li.note || '').trim();
        const fromNote = {}; let noteUnknown = false;
        (note.match(/(\d+)\s*x?\s*([a-z][a-z\s\-]*)/ig) || []).forEach((tok) => {
          const mm = tok.match(/(\d+)\s*x?\s*([a-z][a-z\s\-]*)/i);
          const flav = noteFlavour(mm[2], Object.keys(one));
          if (flav) fromNote[flav] = (fromNote[flav] || 0) + parseInt(mm[1], 10); else noteUnknown = true;
        });
        const sum = (o) => Object.values(o).reduce((a, b) => a + b, 0);
        let counts = one;
        // The note can also just say how many of one picked flavour there were: picked Cinnamon, Nutella and
        // Salted Caramel with a note "4c" in a 6 box = 4 Cinnamon + 1 Nutella + 1 Salted Caramel.
        const combined = { ...one };
        Object.entries(fromNote).forEach(([f, n]) => { combined[f] = Math.max(combined[f] || 0, n); });
        if (size && sum(fromNote) === size && !noteUnknown) counts = fromNote;           // the note spells out the whole box
        else if (size && Object.keys(fromNote).length) {
          counts = combined;
          // Still short? The flavour the note talks about makes up the rest (6 Mix: Cinnamon + "4 choc sprink" = 1 + 5).
          const noteFlavs = Object.keys(fromNote);
          if (sum(counts) < size && noteFlavs.length === 1) counts = { ...counts, [noteFlavs[0]]: counts[noteFlavs[0]] + (size - sum(counts)) };
        }
        else if (size && sum(one) < size && Object.keys(one).length === 1) {              // one flavour pressed → the whole box
          const only = Object.keys(one)[0]; counts = { [only]: size };
        }
        else if (size && sum(one) < size && Object.keys(one).length > 1 && size % Object.keys(one).length === 0
                 && Object.values(one).every((n) => n <= size / Object.keys(one).length)) {
          // (Also when one flavour was pressed twice, e.g. Cinnamon, 2x Nutella, Rainbow in a 6 Mix = 2 of each.)
          // Two flavours pressed once each in a 4 box (no note) = 2 of each; three in a 6 box = 2 of each.
          const each = size / Object.keys(one).length; counts = {};
          Object.keys(one).forEach((f) => { counts[f] = each; });
        }
        // Anything still not accounted for goes under "Not specified", with the note kept so it can be checked.
        let short = size ? size - sum(counts) : 0;
        // Big packs (12+): too many to spell out on the till, so whatever isn't specified is shared across the
        // flavours that were picked, so the box still adds up to its full size.
        if (short > 0 && size >= 12 && Object.keys(counts).length > 0) {
          const keys = Object.keys(counts), k = keys.length, base = Math.floor(short / k), extra = short % k;
          counts = { ...counts };
          keys.forEach((f, i) => { counts[f] += base + (i < extra ? 1 : 0); });
          short = 0;
        }
        if (short > 0) {
          // Nothing picked at all is a till mistake (staff should always pick the flavours), so it's labelled as such.
          const label = sum(one) === 0 && !note ? 'No flavours picked on till' : 'Not specified';
          counts = { ...counts, [label]: (counts[label] || 0) + short };
          c.unclear.push({ item: itemName, note, picked: Object.keys(one).join(', ') || 'nothing', missing: short * qty, nonePicked: label !== 'Not specified' });
        }
        Object.entries(counts).forEach(([f, n]) => { c.flavours[f] = (c.flavours[f] || 0) + n * qty; });
      } else {
        const f = canon(cleanFlavour(itemName)); c.flavours[f] = (c.flavours[f] || 0) + qty;
      }
    }
    const it = c.items[itemName] || (c.items[itemName] = { name: itemName, qty: 0, net: 0, gross: 0, sizes: {} });
    it.qty += qty; it.net += cents / 100; it.gross += itemCents / 100;
    const vnClean = String(li.variation_name || '').trim().replace(/\s+/g, ' ') || 'Regular';
    const vnLow = vnClean.toLowerCase();
    // Size words are tidied so "large" and "Large" count as the same size; any other name (e.g. "Ham + Cheese") is kept as typed.
    const vn = SIZE_RANK[vnLow] ? vnLow.charAt(0).toUpperCase() + vnLow.slice(1) : vnClean;
    const vKey = Object.keys(it.sizes).find((k) => k.toLowerCase() === vn.toLowerCase()) || vn;   // same name in different capitals = one line
    const z = it.sizes[vKey] || (it.sizes[vKey] = { qty: 0, gross: 0 }); z.qty += qty; z.gross += itemCents / 100;
    if (/misc|shake/i.test(itemName)) {   // "Misc toasties" and shakes: keep what was typed or picked (flavours, add-ons, notes) to say which one it was
      const det = it.details || (it.details = {});
      const bump = (kind, name) => { if (!name) return; const k = kind + '|' + name; const y = det[k] || (det[k] = { kind, name, qty: 0 }); y.qty += qty; };
      (li.modifiers || []).forEach((m) => bump('modifier', String(m.name || '').trim()));
      if (li.note) bump('note', String(li.note).trim());
    }
    totalQty += qty; totalCents += cents;
  }
  // Name the extras from the orders' own service charges (e.g. "Public holiday surcharge", "Card surcharge"),
  // so the dashboard shows what each one actually is. Anything left over that has no name goes under "Other".
  const extrasByName = {};
  orders.forEach((o) => (o.service_charges || []).forEach((sc) => {
    const n = sc.name || 'Service charge';
    extrasByName[n] = (extrasByName[n] || 0) + amt(sc.total_money || sc.applied_money);
  }));
  let namedCents = Object.values(extrasByName).reduce((a, b) => a + b, 0);
  const extras = Object.entries(extrasByName).map(([name, c]) => ({ name, gross: c / 100 }));
  if (surchargeCents - namedCents > 1) extras.push({ name: 'Other (no name in Square)', gross: (surchargeCents - namedCents) / 100 });
  // Discounts given (Keep cup, Staff half price, bulk coffee…) — already taken off the sales above; listed for info.
  const discByName = {};
  orders.forEach((o) => (o.discounts || []).forEach((d) => {
    const n = String(d.name || 'Discount').trim();
    const r = discByName[n] || (discByName[n] = { name: n, amount: 0, count: 0, tx: [] });
    r.amount += amt(d.applied_money) / 100; r.count += 1;
    // Each sale that used this discount, so it can be opened on the dashboard.
    if (r.tx.length < 60) r.tx.push({ order: o, time: o.closed_at || o.created_at, amount: amt(d.applied_money) / 100, total: amt(o.total_money) / 100,
      items: (o.line_items || []).map((li) => ({ name: li.name + (li.variation_name && !/^regular$/i.test(li.variation_name) ? ' (' + li.variation_name + ')' : ''), qty: parseFloat(li.quantity) || 1 })) });
  }));
  // Who each staff-discount sale was for (customer / name on the order) and who rang it up (team member).
  // Looked up only for staff discounts, a limited number per day; names are remembered so they're fetched once.
  let lookups = 0;
  for (const r of Object.values(discByName)) {
    const staff = /staff/i.test(r.name);
    for (const t of r.tx) {
      const o = t.order; delete t.order;
      const named = o.ticket_name || ((o.fulfillments || []).map((f) => (f.pickup_details && f.pickup_details.recipient && f.pickup_details.recipient.display_name) || '').find(Boolean)) || '';
      t.name = named || null;
      t.note = (o.line_items || []).map((li) => li.note).filter(Boolean).join(' · ') || null;
      // A customer can be attached to the order or to the payment.
      const custId = o.customer_id || (o.tenders || []).map((x) => x.customer_id).find(Boolean) || null;
      t.hasCustomer = !!custId;
      if (!staff || lookups >= 100) continue;
      lookups++;
      // If a name can't be read, say why (e.g. Square permission) instead of quietly showing "no name".
      try { if (!t.name && custId) t.name = await squareCustomerName(env, custId, acct); } catch (e) { t.lookupError = String(e && e.message || e).slice(0, 120); }
      try {
        const payId = (o.tenders || []).map((x) => x.payment_id || x.id).find(Boolean);
        if (payId) t.servedBy = await squarePaymentStaff(env, payId, acct);
      } catch (e) { t.servedByError = String(e && e.message || e).slice(0, 120); }
    }
    r.tx.sort((a, b) => String(a.time).localeCompare(String(b.time)));
  }
  const discounts = Object.values(discByName).sort((a, b) => b.amount - a.amount);
  const categories = Object.values(cats)
    .map((c) => ({ name: c.name, qty: c.qty, net: c.net, gross: c.gross, items: Object.values(c.items).map(finishItem).sort((a, b) => b.qty - a.qty),
      flavours: Object.entries(c.flavours).map(([name, qty]) => ({ name, qty })).sort((a, b) => b.qty - a.qty),
      boxes: Object.entries(c.boxes).map(([name, qty]) => ({ name, qty })).sort((a, b) => b.qty - a.qty),
      unclear: c.unclear.slice(0, 30) }))
    .sort((a, b) => b.net - a.net);
  return { date, hour: hour == null ? null : hour, orders: orders.length, totalQty, totalNet: totalCents / 100, surchargeGross: surchargeCents / 100, extras, discounts, categories };
}

// Per-day items sold + gross (incl. GST) by Square category — powers the Doughgirlz sales goals panel.
// Finished days never change, so each is worked out once and stored; today is always live. Only a few
// uncached days are filled per request (budget.left), so long periods complete over a refresh or two.
async function squareCategoryDays(env, from, to, budget, venue) {
  venue = venue || 'doughgirlz';
  budget = budget || { left: 4 };
  const today = toBrisbane(new Date()).dateStr;
  const dates = listDates(from, to).filter((d) => d <= today && (venue !== 'guncotton' || d >= SQUARE_NEW_FROM));
  const cachedVals = await Promise.all(dates.map((d) => (d < today ? env.TOKENS.get('sqgoal24:' + venue + ':' + d) : null)));
  const days = [];
  let pending = 0;
  for (let i = 0; i < dates.length; i++) {
    const d = dates[i];
    let rec = cachedVals[i] ? JSON.parse(cachedVals[i]) : null;
    if (!rec) {
      if (d < today && budget.left <= 0) { pending++; continue; }
      const b = await squareBreakdown(env, d, null, venue);
      rec = { cats: {} };
      // `units` is the real number of donuts/cookies sold (a box counts as everything inside it); `qty` is the till's
      // item count, where a box is 1.
      b.categories.forEach((c) => { const units = (c.flavours || []).reduce((t, f) => t + (f.qty || 0), 0); rec.cats[c.name] = { qty: c.qty, gross: c.gross, units: units || undefined }; });
      if (b.surchargeGross > 0.005) rec.cats['Surcharges'] = { qty: 0, gross: b.surchargeGross };
      if (d < today) { await env.TOKENS.put('sqgoal24:' + venue + ':' + d, JSON.stringify(rec)); budget.left--; }
    }
    days.push({ date: d, cats: rec.cats });
  }
  return { days, pending };
}

async function squareStatus(env) {
  return cached(env, 'status-cache:square', 60, async () => {
    if (!env.POS_API_TOKEN && !env.POS_API_TOKEN_2) return { connected: false };
    const res = await fetch('https://connect.squareup.com/v2/locations', { headers: { Authorization: 'Bearer ' + (env.POS_API_TOKEN_2 || env.POS_API_TOKEN), 'Square-Version': '2025-01-23' } });
    if (!res.ok) return { connected: false, error: res.status };
    const data = await res.json();
    const loc = (data.locations || [])[0];
    return { connected: true, org: loc ? loc.name : null, sandbox: false };
  });
}

/* ---------------- OAuth begin/callback (Xero only) ---------------- */
function randomState() { const a = new Uint8Array(16); crypto.getRandomValues(a); return Array.from(a).map((b) => b.toString(16).padStart(2, '0')).join(''); }

async function authStart(env, url) {
  const state = randomState();
  await env.TOKENS.put('oauthstate:accounting', state, { expirationTtl: 600 });
  const redirectUri = url.origin + '/auth/accounting/callback';
  const p = new URLSearchParams({ response_type: 'code', client_id: env.ACCOUNTING_CLIENT_ID || '', redirect_uri: redirectUri, scope: XERO.scopes, state });
  return Response.redirect(XERO.authorizeUrl + '?' + p.toString(), 302);
}
async function authCallback(env, url) {
  const code = url.searchParams.get('code');
  const gotState = url.searchParams.get('state');
  const wantState = await env.TOKENS.get('oauthstate:accounting');
  if (!code || !gotState || gotState !== wantState) {
    return new Response('That authorisation did not complete cleanly. Go back and click Reconnect to try again.', { status: 400 });
  }
  await env.TOKENS.delete('oauthstate:accounting');
  const redirectUri = url.origin + '/auth/accounting/callback';
  const body = new URLSearchParams({ grant_type: 'authorization_code', code, redirect_uri: redirectUri });
  const res = await fetch(XERO.tokenUrl, {
    method: 'POST',
    headers: { 'Content-Type': 'application/x-www-form-urlencoded', 'Authorization': 'Basic ' + btoa((env.ACCOUNTING_CLIENT_ID || '') + ':' + (env.ACCOUNTING_CLIENT_SECRET || '')) },
    body: body.toString()
  });
  if (!res.ok) return new Response('The connection could not be finished (Xero said no). Check the redirect address matches exactly.', { status: 502 });
  const t = await res.json();
  await saveTokens(env, 'accounting', { access_token: t.access_token, refresh_token: t.refresh_token || null, expires_at: Date.now() + ((t.expires_in || 1800) * 1000) });
  return Response.redirect(url.origin + '/', 302);
}

/* ---------------- Metrics API ---------------- */
async function accountingStatus(env) {
  const t = await getTokens(env, 'accounting');
  if (!t) return { configured: true, connected: false };
  try {
    const tenantId = await xeroTenantId(env);
    const cur = await getTokens(env, 'accounting');
    const sandbox = (cur.tenant_name || '').toLowerCase().includes('demo company');
    return { configured: true, connected: true, org: cur.tenant_name || null, sandbox, lastSync: await lastSync(env, 'accounting') };
  } catch (err) {
    return { configured: true, connected: false, error: { code: err.status || 0 } };
  }
}
async function slot(env, from, to, trackingIdsList, venue, budget) {
  const out = { accounting: null, pos: null };
  try {
    // Xero's profit & loss is slow to fetch, so it's remembered briefly: 5 minutes for periods that include
    // today, an hour for finished periods (bills entered later still appear within the hour).
    const today = toBrisbane(new Date()).dateStr;
    const key = 'xpl:' + from + ':' + to + ':' + JSON.stringify(trackingIdsList || null);
    out.accounting = await cached(env, key, to >= today ? 300 : 3600, () => xeroPLCombined(env, from, to, trackingIdsList));
    await noteSync(env, 'accounting');
  } catch (e) { out.accountingError = String(e && e.message || e); }
  // Revenue comes from the till (Bepoz / Square), not Xero. If Xero doesn't answer (rate limit, login expired), the cards
  // still need a place for revenue, so use an empty record where the Xero-only costs are marked unavailable.
  if (!out.accounting) out.accounting = { revenue: 0, cogs: null, wagesSuper: null, overheads: null, wageLabels: [], xeroFailed: true };
  if (venue === 'guncotton') {
    try {
      // Bepoz up to the switch, then the new Square account (see SQUARE_NEW_FROM).
      const g = await gcDaily(env, from, to, budget);
      const b = { count: g.days.reduce((a, d) => a + d.count, 0), sales: g.days.reduce((a, d) => a + d.sales, 0) };
      out.pos = { count: b.count, sales: b.sales, pending: g.pending };
      if (g.days.some((d) => d.date >= SQUARE_NEW_FROM)) await noteSync(env, 'pos');
      // Same situation as Doughgirlz below: Cafe's till sales aren't tagged with a Location in Xero
      // (only its bills/expenses are), so use the till's own total as Revenue instead.
      if (out.accounting) out.accounting.revenue = b.sales;
    } catch (e) {}
  } else if (env.POS_API_TOKEN || env.POS_API_TOKEN_2) {
    try {
      out.pos = await squareCount(env, from, to, budget, 'doughgirlz');
      await noteSync(env, 'pos');
      // Doughgirlz's Xero tagging isn't reliable yet, but every one of its transactions is genuinely
      // theirs (Square is Doughgirlz-only) — so use Square's own total as revenue here instead of Xero's.
      if (venue === 'doughgirlz' && out.accounting) out.accounting.revenue = out.pos.salesExGst;
    } catch (e) {}
  }
  if (out.accounting && out.accounting.xeroFailed && !out.pos) out.accounting = null;
  return out;
}
/* ---------------- Bepoz hourly sales report parsing ---------------- */
function ru16(b, o) { return b[o] | (b[o + 1] << 8); }
function ru32(b, o) { return (b[o] | (b[o + 1] << 8) | (b[o + 2] << 16) | (b[o + 3] << 24)) >>> 0; }

async function inflateRaw(bytes) {
  const ds = new DecompressionStream('deflate-raw');
  const stream = new Blob([bytes]).stream().pipeThrough(ds);
  return new Uint8Array(await new Response(stream).arrayBuffer());
}

// Unzips an xlsx (a standard zip) into { filename: Uint8Array }
async function unzipXlsx(buf) {
  let eocd = -1;
  for (let i = buf.length - 22; i >= 0 && i >= buf.length - 22 - 65557; i--) {
    if (ru32(buf, i) === 0x06054b50) { eocd = i; break; }
  }
  if (eocd < 0) throw new Error('not a valid xlsx (no EOCD)');
  const entryCount = ru16(buf, eocd + 10);
  const cdOffset = ru32(buf, eocd + 16);
  const files = {};
  let p = cdOffset;
  for (let i = 0; i < entryCount; i++) {
    if (ru32(buf, p) !== 0x02014b50) throw new Error('corrupt central directory');
    const method = ru16(buf, p + 10);
    const compSize = ru32(buf, p + 20);
    const nameLen = ru16(buf, p + 28);
    const extraLen = ru16(buf, p + 30);
    const commentLen = ru16(buf, p + 32);
    const localOffset = ru32(buf, p + 42);
    const name = new TextDecoder().decode(buf.slice(p + 46, p + 46 + nameLen));
    const lNameLen = ru16(buf, localOffset + 26);
    const lExtraLen = ru16(buf, localOffset + 28);
    const dataStart = localOffset + 30 + lNameLen + lExtraLen;
    const compData = buf.slice(dataStart, dataStart + compSize);
    files[name] = method === 8 ? await inflateRaw(compData) : compData;
    p += 46 + nameLen + extraLen + commentLen;
  }
  return files;
}
function parseSharedStrings(xml) {
  if (!xml) return [];
  const out = [];
  const siRe = /<si>([\s\S]*?)<\/si>/g;
  let m;
  while ((m = siRe.exec(xml))) {
    const texts = [...m[1].matchAll(/<t[^>]*>([\s\S]*?)<\/t>/g)].map((x) => x[1]);
    out.push(texts.join('').replace(/&amp;/g, '&').replace(/&lt;/g, '<').replace(/&gt;/g, '>'));
  }
  return out;
}
function parseSheetCells(xml, sharedStrings) {
  const cells = {};
  const cellRe = /<c r="([A-Z]+\d+)"(?:[^>]*t="([a-zA-Z]+)")?[^>]*>([\s\S]*?)<\/c>/g;
  let m;
  while ((m = cellRe.exec(xml))) {
    const [, ref, type, inner] = m;
    let value = null;
    if (type === 's') { const v = inner.match(/<v>(\d+)<\/v>/); value = v ? sharedStrings[parseInt(v[1], 10)] : null; }
    else if (type === 'inlineStr') { const t = inner.match(/<t[^>]*>([\s\S]*?)<\/t>/); value = t ? t[1] : null; }
    else { const v = inner.match(/<v>([^<]*)<\/v>/); value = v ? v[1] : null; }
    cells[ref] = value;
  }
  return cells;
}
// Parses a decoded xlsx into { sheetName: { cellRef: value } }
async function parseXlsxSheets(bytes) {
  const files = await unzipXlsx(bytes);
  const dec = new TextDecoder();
  const shared = parseSharedStrings(files['xl/sharedStrings.xml'] ? dec.decode(files['xl/sharedStrings.xml']) : null);
  const sheets = {};
  for (const name of Object.keys(files)) {
    if (/^xl\/worksheets\/sheet\d+\.xml$/.test(name)) {
      sheets[name] = parseSheetCells(dec.decode(files[name]), shared);
    }
  }
  return sheets;
}

// Extracts the first file attachment's raw bytes from a multipart/form-data body.
// Operates on raw bytes throughout (never decodes to text) so binary attachments survive intact.
function extractAttachment(bodyBytes, boundary) {
  const boundaryBytes = new TextEncoder().encode('--' + boundary);
  const dec = new TextDecoder('utf-8', { fatal: false });
  const indices = [];
  for (let i = 0; i <= bodyBytes.length - boundaryBytes.length; i++) {
    let match = true;
    for (let j = 0; j < boundaryBytes.length; j++) { if (bodyBytes[i + j] !== boundaryBytes[j]) { match = false; break; } }
    if (match) indices.push(i);
  }
  for (let k = 0; k < indices.length - 1; k++) {
    const partStart = indices[k] + boundaryBytes.length;
    const partEnd = indices[k + 1];
    const part = bodyBytes.slice(partStart, partEnd);
    // headers end at the first CRLFCRLF
    let headerEnd = -1;
    for (let i = 0; i < part.length - 3; i++) {
      if (part[i] === 13 && part[i + 1] === 10 && part[i + 2] === 13 && part[i + 3] === 10) { headerEnd = i; break; }
    }
    if (headerEnd < 0) continue;
    const headerText = dec.decode(part.slice(0, headerEnd));
    if (!/name="attachments\[\]"/.test(headerText)) continue;
    const filenameMatch = headerText.match(/filename="([^"]*)"/);
    let dataStart = headerEnd + 4;
    let dataEnd = part.length;
    // trim trailing CRLF before the next boundary marker
    if (part[dataEnd - 2] === 13 && part[dataEnd - 1] === 10) dataEnd -= 2;
    return { filename: filenameMatch ? filenameMatch[1] : null, bytes: part.slice(dataStart, dataEnd) };
  }
  return null;
}
function b64encode(bytes) {
  let s = ''; const chunk = 0x8000;
  for (let i = 0; i < bytes.length; i += chunk) s += String.fromCharCode.apply(null, bytes.subarray(i, i + chunk));
  return btoa(s);
}

async function apiMetrics(env, url) {
  const cur = url.searchParams.get('cur'); const prev = url.searchParams.get('prev'); const yoy = url.searchParams.get('yoy');
  const venue = url.searchParams.get('venue'); // 'guncotton' | 'doughgirlz' | null (combined, whole business)
  const parseR = (s) => { const m = /^(\d{4}-\d{2}-\d{2}):(\d{4}-\d{2}-\d{2})$/.exec(s || ''); return m ? { from: m[1], to: m[2] } : null; };
  const c = parseR(cur); if (!c) return json({ error: 'bad range' }, 400);
  const p = parseR(prev), y = parseR(yoy);

  let trackingIdsList = null, trackingError = null;
  const optionNames = venue && VENUE_TRACKING_OPTIONS[venue];
  if (optionNames) {
    try { trackingIdsList = await Promise.all(optionNames.map((name) => getTrackingIds(env, 'Location', name))); }
    catch (e) { trackingError = String(e && e.message || e); }
  }

  const [accStatus, posStatus, rosterStatus] = await Promise.all([accountingStatus(env), squareStatus(env), roublerStatus(env)]);
  const periods = {};
  const budget = { left: 10 };
  [periods.cur, periods.prev, periods.yoy] = await Promise.all([
    slot(env, c.from, c.to, trackingIdsList, venue, budget),
    p ? slot(env, p.from, p.to, trackingIdsList, venue, budget) : null,
    y ? slot(env, y.from, y.to, trackingIdsList, venue, budget) : null
  ]);
  return json({
    generatedAt: new Date().toISOString(),
    venue: venue || 'combined',
    trackingError,
    sources: {
      accounting: accStatus,
      pos: { configured: true, connected: venue === 'guncotton' ? true : (!!posStatus.connected || !!env.POS_API_TOKEN_2), org: venue === 'guncotton' ? 'Bepoz, then Square' : (posStatus.org || null), sandbox: false, lastSync: await lastSync(env, 'pos') },
      rostering: rosterStatus
    },
    periods
  });
}

/* ---------------- Weekly report: a printable page and an email ---------------- */
// Everything in the dashboard for a Monday–Sunday week, for both venues: a summary, then a page for each day with an
// hour-by-hour chart. Built from tables and coloured cells (no scripts or images) so it works in email and prints cleanly.
const REPORT_VENUES = [['guncotton', 'Gun Cotton Cafe'], ['doughgirlz', 'Doughgirlz Bakehouse']];
const mondayOf = (d) => { const x = new Date(d + 'T00:00:00Z'); x.setUTCDate(x.getUTCDate() - ((x.getUTCDay() + 6) % 7)); return x.toISOString().slice(0, 10); };
const lastWeekStart = () => addDaysStr(mondayOf(toBrisbane(new Date()).dateStr), -7);
// Doughgirlz sales goals (the same numbers as in the dashboard page).
const RPT_DG_GOALS = {
  prices: { 'Retail Coffee': 40, 'Hot Coffee': 6.5, 'Toasties': 22, 'Cookies': 8.5, 'Cold drinks': 8 },
  items: { 'Retail Coffee': [25, 25, 25, 25, 25, 50, 50], 'Hot Coffee': [100, 90, 90, 90, 100, 250, 250], 'Toasties': [35, 30, 30, 30, 35, 75, 75], 'Cookies': [35, 30, 30, 30, 35, 75, 75], 'Cold drinks': [40, 30, 30, 30, 40, 50, 50] }
};
const RPT_DONUTS = { weekdaysFrom: '2026-11-11', perDay: [60, 60, 75, 60, 70, 200, 200], fallbackPrice: 4.5 };
const rptNorm = (s) => String(s).toLowerCase().replace(/[^a-z]/g, '').replace(/s$/, '');

async function hourlySalesFor(env, venue, date) {
  if (venue === 'guncotton' && date < SQUARE_NEW_FROM) {
    const list = await env.TOKENS.list({ prefix: 'bpzhour:' + date + ':' }), hours = [];
    for (const k of list.keys) { const raw = await env.TOKENS.get(k.name); if (raw) { const h = JSON.parse(raw); hours.push({ hour: parseInt(h.hourLabel, 10), count: h.count || 0, sales: h.nett || 0 }); } }
    return hours.sort((a, b) => a.hour - b.hour);
  }
  const pays = await squareFetchPayments(env, date, date, venue, sqAcctFor(date));
  return bucketPaymentsHourly(pays, date).map((h) => ({ hour: parseInt(h.hourLabel, 10), count: h.count, sales: h.nett * 1.1 }));
}
async function reportBreakdown(env, venue, date) {
  const today = toBrisbane(new Date()).dateStr, key = 'rptbd1:' + venue + ':' + date;
  if (date < today) { try { const hit = await env.TOKENS.get(key); if (hit) return JSON.parse(hit); } catch (e) {} }
  const b = await squareBreakdown(env, date, null, venue);
  // Keep it small and free of customer / staff names.
  const slim = { ...b, discounts: (b.discounts || []).map((d) => ({ name: d.name, amount: d.amount, count: d.count })),
    categories: (b.categories || []).map((c) => ({ name: c.name, qty: c.qty, gross: c.gross, units: (c.flavours || []).reduce((t, f) => t + (f.qty || 0), 0) || undefined,
      items: (c.items || []).slice(0, 12).map((i) => ({ name: i.name, qty: i.qty, gross: i.gross })) })) };
  if (date < today) { try { await env.TOKENS.put(key, JSON.stringify(slim), { expirationTtl: 3 * 86400 }); } catch (e) {} }
  return slim;
}

async function buildWeekReport(env, weekStart) {
  const from = weekStart, to = addDaysStr(weekStart, 6), pFrom = addDaysStr(weekStart, -7), pTo = addDaysStr(weekStart, -1), dates = listDates(from, to);
  const budget = { left: 80 };
  const [wWeek, wPrev] = await Promise.all([roublerWages(env, from, to).catch(() => null), roublerWages(env, pFrom, pTo).catch(() => null)]);
  const out = { from, to, generatedAt: new Date().toISOString(), target: parseFloat(env.WAGE_TARGET) || 31, venues: [] };
  for (const [venue, label] of REPORT_VENUES) {
    let ids = null; try { ids = await Promise.all((VENUE_TRACKING_OPTIONS[venue] || []).map((n) => getTrackingIds(env, 'Location', n))); } catch (e) {}
    const [cur, prev] = await Promise.all([slot(env, from, to, ids, venue, budget).catch(() => ({})), slot(env, pFrom, pTo, ids, venue, budget).catch(() => ({}))]);
    const salesDays = async (a, b) => { try { return (venue === 'guncotton' ? await gcDaily(env, a, b, budget) : await squareDailySummary(env, a, b, budget, 'doughgirlz')).days; } catch (e) { return []; } };
    const [sd, psd] = await Promise.all([salesDays(from, to), salesDays(pFrom, pTo)]);
    const sBy = {}, pBy = {}; sd.forEach((d) => { sBy[d.date] = d; }); psd.forEach((d) => { pBy[d.date] = d; });
    const wv = (wWeek && wWeek[venue]) || null, pwv = (wPrev && wPrev[venue]) || null;
    const days = [];
    for (const d of dates) {
      const dw = await roublerWages(env, d, d).then((r) => r && r[venue]).catch(() => null);
      const hs = await hourlySalesFor(env, venue, d).catch(() => []);
      const bd = (venue === 'doughgirlz' || d >= SQUARE_NEW_FROM) ? await reportBreakdown(env, venue, d).catch(() => null) : null;
      const sales = sBy[d] ? sBy[d].sales * 1.1 : 0, pdate = addDaysStr(d, -7), pSales = pBy[pdate] ? pBy[pdate].sales * 1.1 : null;
      const hmap = {}; hs.forEach((h) => { hmap[h.hour] = { sales: h.sales, count: h.count }; });
      ((dw && dw.hourly) || []).forEach((h) => { hmap[h.hour] = { ...(hmap[h.hour] || { sales: 0, count: 0 }), wages: h.wages, people: h.people }; });
      const hrs = Object.keys(hmap).map(Number).sort((a, b) => a - b), hourly = [];
      if (hrs.length) for (let h = hrs[0]; h <= hrs[hrs.length - 1]; h++) hourly.push({ hour: h, sales: (hmap[h] && hmap[h].sales) || 0, count: (hmap[h] && hmap[h].count) || 0, wages: (hmap[h] && hmap[h].wages) || 0, people: (hmap[h] && hmap[h].people) || 0 });
      const kitchenSales = bd ? (bd.categories || []).reduce((a, c) => a + (KITCHEN_FOOD_RE.test(c.name) ? (c.gross || 0) : 0), 0) : null;
      days.push({ date: d, weekday: new Date(d + 'T00:00:00Z').toLocaleDateString('en-AU', { weekday: 'long', timeZone: 'UTC' }), sales, count: sBy[d] ? sBy[d].count : 0, prevSales: pSales,
        wages: (dw && dw.wages) || 0, hours: (dw && dw.hours) || 0, foh: (dw && dw.sections && dw.sections.foh && dw.sections.foh.wages) || 0, kitchenWages: (dw && dw.sections && dw.sections.kitchen && dw.sections.kitchen.wages) || 0,
        kitchenSales, hourly, people: (dw && dw.people) || [], categories: bd ? bd.categories : null, discounts: bd ? bd.discounts : null, noItems: !bd });
    }
    // Week totals from the days.
    const sum = (f) => days.reduce((a, d) => a + (f(d) || 0), 0), catMap = {}, discMap = {};
    days.forEach((d) => { (d.categories || []).forEach((c) => { const x = catMap[c.name] || (catMap[c.name] = { name: c.name, qty: 0, gross: 0, units: 0, any: false }); x.qty += c.qty || 0; x.gross += c.gross || 0; x.units += (c.units != null ? c.units : (c.qty || 0)); });
      (d.discounts || []).forEach((x) => { const y = discMap[x.name] || (discMap[x.name] = { name: x.name, amount: 0, count: 0 }); y.amount += x.amount || 0; y.count += x.count || 0; }); });
    const revenueEx = cur.accounting ? cur.accounting.revenue : null, revenueIncl = revenueEx != null ? revenueEx * 1.1 : sum((d) => d.sales);
    const pRevEx = prev.accounting ? prev.accounting.revenue : null, pIncl = pRevEx != null ? pRevEx * 1.1 : null;
    const kd = days.filter((d) => d.kitchenSales != null), ks = kd.reduce((a, d) => a + d.kitchenSales, 0), ksales = kd.reduce((a, d) => a + d.sales, 0);
    const wages = wv ? wv.wages : null;
    const week = { revenue: revenueIncl, prevRevenue: pIncl, count: cur.pos ? cur.pos.count : sum((d) => d.count), prevCount: prev.pos ? prev.pos.count : null,
      wages, hours: wv ? wv.hours : null, wagePct: wages != null && revenueIncl ? wages / revenueIncl : null, prevWages: pwv ? pwv.wages : null,
      prevWagePct: pwv && pIncl ? pwv.wages / pIncl : null,
      cogs: cur.accounting && cur.accounting.cogs != null ? cur.accounting.cogs : null, cogsPct: cur.accounting && cur.accounting.cogs != null && revenueEx ? cur.accounting.cogs / revenueEx : null,
      fohPct: venue === 'guncotton' && (ksales - ks) > 0 ? kd.reduce((a, d) => a + d.foh, 0) / (ksales - ks) : null, kitchenPct: venue === 'guncotton' && ks > 0 ? kd.reduce((a, d) => a + d.kitchenWages, 0) / ks : null, kitchenSales: venue === 'guncotton' ? ks : null,
      fohWages: wv && wv.sections ? wv.sections.foh.wages : null, kitchenWages: wv && wv.sections ? wv.sections.kitchen.wages : null };
    // Doughgirlz sales goals for the week.
    let goals = null;
    if (venue === 'doughgirlz') {
      const rows = {}, other = {}; Object.keys(RPT_DG_GOALS.items).forEach((k) => { rows[k] = { gross: 0, goal: 0, count: 0 }; });
      const donut = { goalUnits: 0, units: 0, gross: 0 }; let total = 0, goal = 0;
      const byNorm = {}; Object.keys(RPT_DG_GOALS.items).forEach((k) => { byNorm[rptNorm(k)] = k; }); byNorm[rptNorm('Breakfast')] = 'Toasties'; byNorm[rptNorm('Bottled drinks')] = 'Cold drinks';
      days.forEach((d) => {
        const w = (new Date(d.date + 'T00:00:00Z').getUTCDay() + 6) % 7;
        Object.keys(RPT_DG_GOALS.items).forEach((k) => { const g = RPT_DG_GOALS.items[k][w] * RPT_DG_GOALS.prices[k]; rows[k].goal += g; goal += g; });
        donut.goalUnits += (w < 5 && d.date < RPT_DONUTS.weekdaysFrom) ? 0 : RPT_DONUTS.perDay[w];
        (d.categories || []).forEach((c) => { total += c.gross || 0; const key = byNorm[rptNorm(c.name)]; if (key) { rows[key].gross += c.gross || 0; rows[key].count += (c.units != null ? c.units : (c.qty || 0)); } else if (rptNorm(c.name) === 'donut') { donut.units += (c.units != null ? c.units : (c.qty || 0)); donut.gross += c.gross || 0; } });
      });
      const avgDonut = donut.units >= 5 ? donut.gross / donut.units : RPT_DONUTS.fallbackPrice; goal += donut.goalUnits * avgDonut;
      goals = { rows, donut: { ...donut, goalGross: donut.goalUnits * avgDonut }, total, goal };
    }
    // Things worth a look.
    const flags = [];
    ((wv && wv.people) || []).forEach((p) => {
      if (p.noClock) flags.push(p.name + ': ' + p.noClock + ' rostered shift' + (p.noClock > 1 ? 's' : '') + ' counted with no timesheet (check they actually worked, or remove from the roster)');
      if (p.longShift) flags.push(p.name + ': ' + p.longShift + ' timesheet' + (p.longShift > 1 ? 's' : '') + ' over 12 hours (probably forgot to clock out)');
      if (p.estimated) flags.push(p.name + ': some shifts have an estimated cost (Roubler hasn\'t costed them)');
    });
    out.venues.push({ key: venue, label, week, days, categories: Object.values(catMap).sort((a, b) => b.gross - a.gross), discounts: Object.values(discMap).sort((a, b) => b.amount - a.amount),
      goals, staff: ((wv && wv.people) || []).slice(), flags, xeroOk: !!(cur.accounting && !cur.accounting.xeroFailed) });
  }
  return out;
}

/* ---- drawing it ---- */
const R = { ink: '#1a202c', muted: '#6b7280', line: '#e5e7eb', navy: '#0f1720', blue: '#3b82f6', good: '#16a34a', warn: '#d97706', bad: '#dc2626', soft: '#f3f4f6' };
const rEsc = (s) => String(s == null ? '' : s).replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;');
const rMoney = (n) => n == null || !isFinite(n) ? '–' : '$' + Math.round(n).toLocaleString('en-AU');
const rPct = (x, dp) => x == null || !isFinite(x) ? '–' : (x * 100).toFixed(dp == null ? 1 : dp) + '%';
const rDelta = (a, b) => (a == null || b == null || !b) ? '' : (() => { const d = (a - b) / b * 100; return '<span style="color:' + (d >= 0 ? R.good : R.bad) + ';font-size:12px">' + (d >= 0 ? '▲ ' : '▼ ') + Math.abs(d).toFixed(0) + '%</span>'; })();
const rWageCol = (x, t) => x == null ? R.ink : (x * 100 > t ? R.warn : R.good);
const rTime = (iso) => new Date(iso).toLocaleTimeString('en-AU', { hour: 'numeric', minute: '2-digit', timeZone: 'Australia/Brisbane' }).replace(' ', '').toLowerCase();
const rDate = (d, opts) => new Date(d + 'T00:00:00Z').toLocaleDateString('en-AU', { timeZone: 'UTC', ...(opts || { weekday: 'short', day: 'numeric', month: 'short' }) });
function rVBars(items, height) {
  const H = height || 130, usable = H - 16, max = Math.max(1, ...items.map((i) => i.value || 0));
  return '<table cellpadding="0" cellspacing="0" border="0" width="100%" style="border-collapse:collapse"><tr>' + items.map((i) => {
    const h = Math.max(1, Math.round((i.value || 0) / max * usable)), gap = H - h;
    return '<td align="center" valign="bottom" style="padding:0 2px"><table cellpadding="0" cellspacing="0" border="0" width="100%" style="border-collapse:collapse"><tr><td height="' + gap + '" align="center" valign="bottom" style="height:' + gap + 'px;font-size:10px;line-height:12px;color:' + R.muted + '">' + (i.display || '') + '</td></tr>' +
      '<tr><td height="' + h + '" bgcolor="' + (i.color || R.blue) + '" style="height:' + h + 'px;font-size:0;line-height:0">&nbsp;</td></tr></table>' +
      '<div style="font-size:11px;color:' + R.muted + ';padding-top:3px">' + rEsc(i.label) + '</div></td>';
  }).join('') + '</tr></table>';
}
function rHBar(value, max, color) {
  const p = max > 0 ? Math.max(1, Math.min(100, value / max * 100)) : 1;
  return '<table cellpadding="0" cellspacing="0" border="0" width="100%" style="border-collapse:collapse"><tr><td width="' + p.toFixed(1) + '%" height="8" bgcolor="' + (color || R.blue) + '" style="height:8px;font-size:0;line-height:0">&nbsp;</td><td style="font-size:0">&nbsp;</td></tr></table>';
}
const rTh = (t, al) => '<td style="padding:6px 8px;font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:' + R.muted + ';border-bottom:2px solid ' + R.line + ';text-align:' + (al || 'right') + '">' + t + '</td>';
const rTd = (t, al, extra) => '<td style="padding:6px 8px;font-size:13px;border-bottom:1px solid ' + R.line + ';text-align:' + (al || 'right') + ';' + (extra || '') + '">' + t + '</td>';
const rTable = (inner) => '<table cellpadding="0" cellspacing="0" border="0" width="100%" style="border-collapse:collapse;font-family:Arial,Helvetica,sans-serif">' + inner + '</table>';
const rH2 = (t) => '<div style="font-size:15px;font-weight:bold;color:' + R.navy + ';margin:22px 0 6px;font-family:Arial,Helvetica,sans-serif">' + t + '</div>';
function rKpis(items) {
  return '<table cellpadding="0" cellspacing="8" border="0" width="100%" style="border-collapse:separate;font-family:Arial,Helvetica,sans-serif"><tr>' + items.map((k) =>
    '<td valign="top" width="' + Math.floor(100 / items.length) + '%" style="background:' + R.soft + ';border-radius:8px;padding:10px 12px"><div style="font-size:11px;letter-spacing:.04em;text-transform:uppercase;color:' + R.muted + '">' + k.label + '</div>' +
    '<div style="font-size:22px;font-weight:bold;color:' + (k.color || R.ink) + ';padding-top:2px">' + k.value + '</div><div style="font-size:12px;color:' + R.muted + ';padding-top:2px;min-height:15px">' + (k.sub || '') + '</div></td>').join('') + '</tr></table>';
}

function rVenueSummary(v, t, pageBreak) {
  const w = v.week, cafe = v.key === 'guncotton';
  let h = '<div style="' + (pageBreak ? 'page-break-before:always;' : '') + 'font-family:Arial,Helvetica,sans-serif">';
  h += '<div style="background:' + R.navy + ';color:#fff;padding:12px 16px;border-radius:8px;font-size:18px;font-weight:bold;margin-top:18px">' + rEsc(v.label) + ' <span style="font-weight:normal;font-size:13px;color:#9aa5b1">· week summary</span></div>';
  h += rKpis([
    { label: 'Revenue (incl. GST)', value: rMoney(w.revenue), sub: (w.prevRevenue != null ? rDelta(w.revenue, w.prevRevenue) + ' vs last week' : '') },
    { label: 'Transactions', value: (w.count || 0).toLocaleString('en-AU'), sub: w.prevCount ? rDelta(w.count, w.prevCount) + ' vs last week' : '' },
    { label: 'Average spend', value: w.count ? '$' + (w.revenue / w.count).toFixed(2) : '–', sub: w.prevCount && w.prevRevenue ? 'last week $' + (w.prevRevenue / w.prevCount).toFixed(2) : '' },
    { label: 'Wage %', value: rPct(w.wagePct), color: rWageCol(w.wagePct, t), sub: (w.prevWagePct != null ? 'last week ' + rPct(w.prevWagePct) : '') + ' · target ' + t + '%' }
  ]);
  h += rKpis([
    { label: 'Wages (incl. super & leave)', value: rMoney(w.wages), sub: w.hours != null ? Math.round(w.hours) + ' hours' : '' },
    { label: 'Cost of goods %', value: rPct(w.cogsPct), sub: v.xeroOk ? '' : 'Xero not available' },
    cafe ? { label: 'Front of house %', value: rPct(w.fohPct), sub: 'vs sales without kitchen food' } : { label: 'Sales goals', value: v.goals && v.goals.goal ? Math.round(v.goals.total / v.goals.goal * 100) + '%' : '–', sub: 'of the weekly goal' },
    cafe ? { label: 'Kitchen %', value: rPct(w.kitchenPct), sub: 'vs kitchen food sales ' + rMoney(w.kitchenSales) } : { label: 'Discounts given', value: rMoney(v.discounts.reduce((a, d) => a + d.amount, 0)), sub: '' }
  ]);
  // Sales by day
  h += rH2('Sales by day') + rVBars(v.days.map((d) => ({ label: rDate(d.date, { weekday: 'short' }), value: d.sales, display: d.sales ? rMoney(d.sales) : '' })), 140);
  h += '<div style="height:10px"></div>' + rTable('<tr>' + rTh('Day', 'left') + rTh('Sales') + rTh('Txns') + rTh('Wages') + rTh('Wage %') + (cafe ? rTh('Front') + rTh('Kitchen') : '') + rTh('vs last wk') + '</tr>' +
    v.days.map((d) => { const wp = d.sales ? d.wages / d.sales : null, kd = d.kitchenSales != null && d.kitchenSales > 0;
      return '<tr>' + rTd(rDate(d.date), 'left') + rTd(rMoney(d.sales)) + rTd(d.count) + rTd(rMoney(d.wages)) + rTd(rPct(wp), 'right', 'font-weight:bold;color:' + rWageCol(wp, t)) +
        (cafe ? rTd(d.sales - (d.kitchenSales || 0) > 0 && kd ? rPct(d.foh / (d.sales - d.kitchenSales)) : '–') + rTd(kd ? rPct(d.kitchenWages / d.kitchenSales) : '–') : '') + rTd(d.prevSales ? rDelta(d.sales, d.prevSales) : '–') + '</tr>'; }).join('') + '</table>');
  // Wage % by day bars
  const maxW = Math.max(0.0001, ...v.days.map((d) => (d.sales ? d.wages / d.sales : 0)));
  h += rH2('Wage % by day') + rVBars(v.days.map((d) => { const wp = d.sales ? d.wages / d.sales : 0; return { label: rDate(d.date, { weekday: 'short' }), value: wp, display: d.sales ? rPct(wp, 0) : '', color: rWageCol(wp, t) === R.warn ? R.warn : R.good }; }), 110);
  if (v.goals) {
    const g = v.goals; h += rH2('Sales goals for the week') + rTable('<tr>' + rTh('Category', 'left') + rTh('Sold') + rTh('Sales') + rTh('Goal') + rTh('% of goal') + rTh('', 'left') + '</tr>' +
      Object.keys(g.rows).map((k) => { const x = g.rows[k], r = x.goal ? x.gross / x.goal : null; return '<tr>' + rTd(rEsc(k), 'left') + rTd(Math.round(x.count)) + rTd(rMoney(x.gross)) + rTd(rMoney(x.goal)) + rTd(r == null ? '–' : Math.round(r * 100) + '%', 'right', 'font-weight:bold;color:' + (r >= 1 ? R.good : r >= 0.8 ? R.warn : R.bad)) + '<td style="width:22%;border-bottom:1px solid ' + R.line + '">' + rHBar(x.gross, x.goal, r >= 1 ? R.good : r >= 0.8 ? R.warn : R.bad) + '</td></tr>'; }).join('') +
      (g.donut.goalUnits || g.donut.units ? (() => { const r = g.donut.goalUnits ? g.donut.units / g.donut.goalUnits : null; return '<tr>' + rTd('Donuts', 'left') + rTd(Math.round(g.donut.units)) + rTd(rMoney(g.donut.gross)) + rTd(rMoney(g.donut.goalGross)) + rTd(r == null ? '–' : Math.round(r * 100) + '%', 'right', 'font-weight:bold;color:' + (r >= 1 ? R.good : r >= 0.8 ? R.warn : R.bad)) + '<td style="border-bottom:1px solid ' + R.line + '">' + rHBar(g.donut.units, g.donut.goalUnits, r >= 1 ? R.good : r >= 0.8 ? R.warn : R.bad) + '</td></tr>'; })() : '') +
      '<tr>' + rTd('<b>Total gross sales</b>', 'left') + rTd('') + rTd('<b>' + rMoney(g.total) + '</b>') + rTd('<b>' + rMoney(g.goal) + '</b>') + rTd('<b>' + (g.goal ? Math.round(g.total / g.goal * 100) + '%' : '–') + '</b>') + '<td></td></tr></table>');
  }
  if (v.categories.length) { const maxC = v.categories[0].gross || 1;
    h += rH2('What sold (week)') + rTable('<tr>' + rTh('Category', 'left') + rTh('Sold') + rTh('Sales') + rTh('', 'left') + '</tr>' + v.categories.slice(0, 14).map((c) => '<tr>' + rTd(rEsc(c.name), 'left') + rTd(Math.round(c.qty)) + rTd(rMoney(c.gross)) + '<td style="width:34%;padding:0 8px;border-bottom:1px solid ' + R.line + '">' + rHBar(c.gross, maxC) + '</td></tr>').join('') + '</table>'); }
  if (v.discounts.length) h += rH2('Discounts given') + rTable('<tr>' + rTh('Discount', 'left') + rTh('Times') + rTh('Amount') + '</tr>' + v.discounts.map((d) => '<tr>' + rTd(rEsc(d.name), 'left') + rTd(d.count) + rTd(rMoney(d.amount)) + '</tr>').join('') + '</table>');
  if (v.staff.length) h += rH2('Staff costs (week)') + rTable('<tr>' + rTh('Name', 'left') + rTh('Hours') + rTh('Per hour') + rTh('Total cost') + '</tr>' + v.staff.slice().sort((a, b) => b.cost - a.cost).map((p) => '<tr>' + rTd(rEsc(p.name) + (p.trial ? ' <span style="color:#6366f1;font-size:11px">trial</span>' : ''), 'left') + rTd((Math.round(p.hours * 10) / 10)) + rTd('$' + p.perHour.toFixed(2)) + rTd(rMoney(p.cost)) + '</tr>').join('') + '</table>');
  if (v.flags.length) h += rH2('Worth a look') + '<div style="font-size:13px;color:' + R.ink + ';line-height:1.6;font-family:Arial,Helvetica,sans-serif">' + v.flags.map((f) => '• ' + rEsc(f)).join('<br>') + '</div>';
  return h + '</div>';
}
function rDayPage(v, d, t) {
  const cafe = v.key === 'guncotton', wp = d.sales ? d.wages / d.sales : null, tx = d.count;
  let h = '<div class="daypage" style="page-break-before:always;font-family:Arial,Helvetica,sans-serif">';
  h += '<div style="background:' + R.navy + ';color:#fff;padding:12px 16px;border-radius:8px;font-size:18px;font-weight:bold;margin-top:18px">' + rEsc(v.label) + ' <span style="font-weight:normal;font-size:14px;color:#9aa5b1">· ' + rDate(d.date, { weekday: 'long', day: 'numeric', month: 'long', year: 'numeric' }) + '</span></div>';
  h += rKpis([{ label: 'Sales (incl. GST)', value: rMoney(d.sales), sub: d.prevSales ? rDelta(d.sales, d.prevSales) + ' vs last ' + d.weekday : '' }, { label: 'Transactions', value: tx, sub: tx ? 'avg $' + (d.sales / tx).toFixed(2) : '' },
    { label: 'Wage %', value: rPct(wp), color: rWageCol(wp, t), sub: rMoney(d.wages) + ' wages · ' + Math.round(d.hours * 10) / 10 + ' hrs' }, cafe ? { label: 'Front / kitchen %', value: (d.kitchenSales > 0 && d.sales - d.kitchenSales > 0 ? rPct(d.foh / (d.sales - d.kitchenSales), 0) : '–') + ' / ' + (d.kitchenSales > 0 ? rPct(d.kitchenWages / d.kitchenSales, 0) : '–'), sub: 'kitchen food ' + (d.kitchenSales != null ? rMoney(d.kitchenSales) : 'n/a') } : { label: 'Staff', value: d.people.length, sub: 'people worked' }]);
  if (d.hourly.length) {
    const peak = d.hourly.reduce((b, x) => (x.sales > b.sales ? x : b), d.hourly[0]);
    h += rH2('Revenue per hour') + rVBars(d.hourly.map((x) => ({ label: (x.hour % 12 || 12) + (x.hour < 12 ? 'a' : 'p'), value: x.sales, display: x.sales && (d.hourly.length <= 12 || x === peak) ? rMoney(x.sales) : '', color: x === peak && x.sales ? R.blue : '#93b4f5' })), 140);
    let cs = 0, cw = 0;
    h += '<div style="height:8px"></div>' + rTable('<tr>' + rTh('Hour', 'left') + rTh('Sales') + rTh('Txns') + rTh('Wages') + rTh('Wage %') + rTh('Staff') + rTh('Day so far') + '</tr>' + d.hourly.map((x) => { cs += x.sales; cw += x.wages; const cum = cs > 0 ? cw / cs : null;
      return '<tr>' + rTd(x.hour + ':00–' + (x.hour + 1) + ':00', 'left') + rTd(x.sales ? rMoney(x.sales) : '–') + rTd(x.count || '–') + rTd(x.wages ? rMoney(x.wages) : '–') + rTd(x.sales && x.wages ? rPct(x.wages / x.sales, 0) : '–') + rTd(x.people || '–') + rTd(rPct(cum, 0), 'right', 'font-weight:bold;color:' + rWageCol(cum, t)) + '</tr>'; }).join('') + '</table>');
  } else h += '<div style="color:' + R.muted + ';font-size:13px;padding:14px 0">No hourly figures for this day.</div>';
  if (d.categories && d.categories.length) {
    const maxC = d.categories.slice().sort((a, b) => b.gross - a.gross)[0].gross || 1;
    h += rH2('What sold') + rTable('<tr>' + rTh('Category', 'left') + rTh('Sold') + rTh('Sales') + rTh('', 'left') + '</tr>' + d.categories.slice().sort((a, b) => b.gross - a.gross).slice(0, 12).map((c) => '<tr>' + rTd(rEsc(c.name), 'left') + rTd(Math.round(c.qty)) + rTd(rMoney(c.gross)) + '<td style="width:34%;padding:0 8px;border-bottom:1px solid ' + R.line + '">' + rHBar(c.gross, maxC) + '</td></tr>').join('') + '</table>');
    const items = []; d.categories.forEach((c) => (c.items || []).forEach((i) => items.push({ ...i, cat: c.name }))); items.sort((a, b) => b.qty - a.qty);
    h += rH2('Top items') + rTable('<tr>' + rTh('Item', 'left') + rTh('Category', 'left') + rTh('Sold') + rTh('Sales') + '</tr>' + items.slice(0, 10).map((i) => '<tr>' + rTd(rEsc(i.name), 'left') + rTd('<span style="color:' + R.muted + '">' + rEsc(i.cat) + '</span>', 'left') + rTd(Math.round(i.qty)) + rTd(rMoney(i.gross)) + '</tr>').join('') + '</table>');
  } else if (d.noItems) h += '<div style="color:' + R.muted + ';font-size:12px;padding-top:8px">Item detail isn\'t available for this day (the cafe used Bepoz, which didn\'t record items, before 17 Nov).</div>';
  if (d.discounts && d.discounts.length) h += rH2('Discounts given') + rTable('<tr>' + rTh('Discount', 'left') + rTh('Times') + rTh('Amount') + '</tr>' + d.discounts.map((x) => '<tr>' + rTd(rEsc(x.name), 'left') + rTd(x.count) + rTd(rMoney(x.amount)) + '</tr>').join('') + '</table>');
  if (d.people.length) h += rH2('Who worked') + rTable('<tr>' + rTh('Name', 'left') + (cafe ? rTh('Section', 'left') : '') + rTh('Times', 'left') + rTh('Hours') + rTh('Cost') + '</tr>' + d.people.slice().sort((a, b) => String((a.times[0] || {}).in).localeCompare(String((b.times[0] || {}).in))).map((p) => '<tr>' + rTd(rEsc(p.name) + (p.forgotOut ? ' <span style="color:' + R.warn + ';font-size:11px">no clock-out</span>' : '') + (p.noClock ? ' <span style="color:' + R.warn + ';font-size:11px">no timesheet</span>' : ''), 'left') +
    (cafe ? rTd(p.section === 'kitchen' ? 'Kitchen' : p.section === 'both' ? 'Both' : 'Front', 'left') : '') + rTd((p.times || []).map((x) => rTime(x.in) + ' – ' + (x.out ? rTime(x.out) : 'still in')).join(', '), 'left') + rTd(Math.round(p.hours * 10) / 10) + rTd(rMoney(p.cost)) + '</tr>').join('') + '</table>');
  return h + '</div>';
}
function renderWeekReportHtml(data, opts) {
  opts = opts || {}; const t = data.target, title = 'Weekly summary · ' + rDate(data.from, { day: 'numeric', month: 'short' }) + ' – ' + rDate(data.to, { day: 'numeric', month: 'short', year: 'numeric' });
  let body = '<div style="font-family:Arial,Helvetica,sans-serif"><div style="font-size:24px;font-weight:bold;color:' + R.navy + '">Gun Cotton Coffee Roastery</div><div style="font-size:15px;color:' + R.muted + ';margin-bottom:4px">' + title + '</div>' +
    '<div style="font-size:12px;color:' + R.muted + '">All dollar figures include GST. Wages include super and holiday & sick pay, and exclude bonuses paid in pay runs.</div></div>';
  data.venues.forEach((v, i) => { body += rVenueSummary(v, t, i > 0); });
  if (opts.link) body += '<div style="margin:26px 0 6px;padding:14px 16px;border:1px solid ' + R.line + ';border-radius:8px;font-family:Arial,Helvetica,sans-serif;font-size:14px">' + opts.link + '</div>';
  if (opts.full) data.venues.forEach((v) => { v.days.forEach((d) => { body += rDayPage(v, d, t); }); });
  return '<!doctype html><html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>' + rEsc(title) + '</title>' +
    '<style>@page{size:A4;margin:12mm}body{margin:0;padding:0;background:#fff}.wrap{max-width:780px;margin:0 auto;padding:18px}@media print{.noprint{display:none}}</style></head><body><div class="wrap">' +
    (opts.printBar ? '<div class="noprint" style="font-family:Arial,sans-serif;font-size:13px;color:#374151;background:#eef2ff;padding:10px 14px;border-radius:8px;margin-bottom:10px">Use your browser\'s <b>Print</b> and choose <b>Save as PDF</b> to keep this report. Each day starts on a new page.</div>' : '') + body + '</div></body></html>';
}

/* ---- sending it ---- */
// Two ways to send: (1) from your own Gmail, through a small Google Apps Script you deploy (GMAIL_SCRIPT_URL + GMAIL_SCRIPT_SECRET), or
// (2) Resend (RESEND_API_KEY). Gmail is used if it's set up.
const emailMethod = (env) => env.GMAIL_SCRIPT_URL ? 'gmail' : env.RESEND_API_KEY ? 'resend' : null;
async function sendEmailNow(env, m) {
  const mime = (n) => /\.pdf$/i.test(n) ? 'application/pdf' : 'text/html';
  if (env.GMAIL_SCRIPT_URL) {
    const r = await fetch(env.GMAIL_SCRIPT_URL, { method: 'POST', redirect: 'follow', headers: { 'Content-Type': 'text/plain;charset=utf-8' },
      body: JSON.stringify({ secret: env.GMAIL_SCRIPT_SECRET || '', to: m.to, subject: m.subject, html: m.html, fromName: 'Gun Cotton Dashboard', attachments: m.attachments.map((a) => ({ filename: a.filename, content: a.content, type: mime(a.filename) })) }) });
    const txt = await r.text().catch(() => ''); let j = null; try { j = JSON.parse(txt); } catch (e) {}
    if (j && j.ok) return { ok: true, via: 'gmail' };
    return { ok: false, error: 'Your Gmail script said no: ' + String((j && j.error) || ('it answered with status ' + r.status + ' (check the web app is deployed to "Anyone")')).slice(0, 200) };
  }
  const res = await fetch('https://api.resend.com/emails', { method: 'POST', headers: { Authorization: 'Bearer ' + env.RESEND_API_KEY, 'Content-Type': 'application/json' },
    body: JSON.stringify({ from: env.REPORT_FROM || 'Gun Cotton Dashboard <onboarding@resend.dev>', to: m.to, subject: m.subject, html: m.html, attachments: m.attachments }) });
  const j = await res.json().catch(() => ({}));
  if (!res.ok) return { ok: false, error: 'Resend said no (' + res.status + '): ' + String(j.message || j.error || '').slice(0, 200) };
  return { ok: true, via: 'resend', id: j.id || null };
}
async function sendWeeklyReport(env, weekStart, opts) {
  opts = opts || {};
  if (!emailMethod(env)) return { ok: false, error: 'No email sending is set up yet (add GMAIL_SCRIPT_URL and GMAIL_SCRIPT_SECRET, or RESEND_API_KEY, in Cloudflare)' };
  const to = String(env.REPORT_EMAIL_TO || '').split(/[,;\s]+/).filter(Boolean);
  if (!to.length) return { ok: false, error: 'REPORT_EMAIL_TO is not set in Cloudflare yet' };
  const week = weekStart || lastWeekStart(), data = await buildWeekReport(env, week);
  const link = (env.PUBLIC_URL ? '<b>Full report with a page for every day:</b> <a href="' + rEsc(env.PUBLIC_URL) + '/report?week=' + week + '">open it in the dashboard</a> (you\'ll need to sign in), or open the attached file.' : 'The attached file has the full report with a page for every day.');
  const summaryHtml = renderWeekReportHtml(data, { link }), fullHtml = renderWeekReportHtml(data, { full: true, printBar: true });
  const name = 'Weekly-report-' + week;
  const attachments = [{ filename: name + '.html', content: b64encode(new TextEncoder().encode(fullHtml)) }];
  let pdfNote = '';
  if (env.CF_ACCOUNT_ID && env.CF_API_TOKEN) {   // optional: a real PDF with a page per day (Cloudflare Browser Rendering)
    try {
      const r = await fetch('https://api.cloudflare.com/client/v4/accounts/' + env.CF_ACCOUNT_ID + '/browser-rendering/pdf', { method: 'POST', headers: { Authorization: 'Bearer ' + env.CF_API_TOKEN, 'Content-Type': 'application/json' }, body: JSON.stringify({ html: renderWeekReportHtml(data, { full: true }), pdfOptions: { format: 'a4', printBackground: true, margin: { top: '12mm', bottom: '12mm', left: '10mm', right: '10mm' } } }) });
      if (r.ok && /pdf/i.test(r.headers.get('content-type') || '')) { attachments.unshift({ filename: name + '.pdf', content: b64encode(new Uint8Array(await r.arrayBuffer())) }); }
      else pdfNote = 'PDF not made (' + r.status + ')';
    } catch (e) { pdfNote = 'PDF not made: ' + String(e && e.message || e).slice(0, 80); }
  }
  const sent = await sendEmailNow(env, { to, subject: 'Weekly summary · ' + rDate(data.from, { day: 'numeric', month: 'short' }) + ' – ' + rDate(data.to, { day: 'numeric', month: 'short' }), html: summaryHtml, attachments });
  if (!sent.ok) return { ok: false, error: sent.error, week };
  return { ok: true, week, to, via: sent.via, attached: attachments.map((a) => a.filename), pdfNote };
}

export default {
  // Once a week (see the cron time in wrangler.toml) the weekly report is emailed.
  async scheduled(event, env, ctx) {
    ctx.waitUntil(sendWeeklyReport(env, null).then((r) => env.TOKENS.put('report:last', JSON.stringify({ at: new Date().toISOString(), ...r }))).catch((e) => env.TOKENS.put('report:last', JSON.stringify({ at: new Date().toISOString(), ok: false, error: String(e && e.message || e).slice(0, 300) }))));
  },
  async fetch(request, env) {
    const url = new URL(request.url); const path = url.pathname;
    if (path === '/favicon.ico') return new Response(null, { status: 204 });
    if (path === '/api/setup' && request.method === 'POST') return apiSetup(env, request);
    if (path === '/api/login' && request.method === 'POST') return apiLogin(env, request);
    if (path === '/api/logout' && request.method === 'POST') return apiLogout();

    const loggedIn = await isLoggedIn(request, env);

    if (path === '/api/debug-daily') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      try {
        const token = await xeroRefresh(env);
        const tenantId = await xeroTenantId(env);
        const days = ['2026-09-08','2026-09-09','2026-09-10','2026-09-11','2026-09-12','2026-09-13','2026-09-14'];
        const out = [];
        for (const d of days) {
          const r = await fetch('https://api.xero.com/api.xro/2.0/Reports/ProfitAndLoss?fromDate=' + d + '&toDate=' + d,
            { headers: { Authorization: 'Bearer ' + token, 'Xero-Tenant-Id': tenantId, Accept: 'application/json' } });
          const data = await r.json();
          const rows = (data.Reports && data.Reports[0] && data.Reports[0].Rows) || [];
          const acc = { income: [], cogs: [], opex: [] };
          walkPL(rows, acc);
          out.push({ date: d, revenue: acc.income.reduce((a,r)=>a+r.amount,0) });
        }
        return json({ out });
      } catch (e) { return json({ error: String(e), status: e.status }, 500); }
    }

    if (path === '/api/debug-pl3') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const from = url.searchParams.get('from') || '2026-09-07';
      const to = url.searchParams.get('to') || '2026-09-13';
      try {
        const token = await xeroRefresh(env);
        const tenantId = await xeroTenantId(env);
        const r = await fetch('https://api.xero.com/api.xro/2.0/Reports/ProfitAndLoss?fromDate=' + from + '&toDate=' + to,
          { headers: { Authorization: 'Bearer ' + token, 'Xero-Tenant-Id': tenantId, Accept: 'application/json' } });
        const data = await r.json();
        const rows = (data.Reports && data.Reports[0] && data.Reports[0].Rows) || [];
        const topLevel = rows.map(r => ({ RowType: r.RowType, Title: r.Title, cellCount: r.Cells ? r.Cells.length : null, childCount: r.Rows ? r.Rows.length : null, childTitles: (r.Rows||[]).map(c=>({RowType:c.RowType, Title:c.Title})) }));
        return json({ topLevel });
      } catch (e) { return json({ error: String(e), status: e.status }, 500); }
    }

    if (path === '/api/debug-pl2') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const from = url.searchParams.get('from') || '2026-09-07';
      const to = url.searchParams.get('to') || '2026-09-14';
      try {
        const token = await xeroRefresh(env);
        const tenantId = await xeroTenantId(env);
        const r = await fetch('https://api.xero.com/api.xro/2.0/Reports/ProfitAndLoss?fromDate=' + from + '&toDate=' + to,
          { headers: { Authorization: 'Bearer ' + token, 'Xero-Tenant-Id': tenantId, Accept: 'application/json' } });
        const data = await r.json();
        const rows = (data.Reports && data.Reports[0] && data.Reports[0].Rows) || [];
        const acc = { income: [], cogs: [], opex: [] };
        walkPL(rows, acc);
        const sectionTitles = [];
        (function collectTitles(rws){ for (const row of rws||[]) { if (row.RowType==='Section') { sectionTitles.push(row.Title); collectTitles(row.Rows); } } })(rows);
        return json({ acc, sectionTitles });
      } catch (e) { return json({ error: String(e), status: e.status }, 500); }
    }

    if (path === '/api/bepoz-raw' && request.method === 'POST') {
      const token = url.searchParams.get('token');
      if (!env.BEPOZ_INGEST_TOKEN || token !== env.BEPOZ_INGEST_TOKEN) return json({ error: 'unauthorized' }, 401);
      const contentType = request.headers.get('content-type') || '';
      const boundaryMatch = contentType.match(/boundary="?([^";]+)"?/);
      const bodyBytes = new Uint8Array(await request.arrayBuffer());
      const record = { receivedAt: new Date().toISOString(), ok: false };
      try {
        if (!boundaryMatch) throw new Error('no multipart boundary in content-type');
        const attachment = extractAttachment(bodyBytes, boundaryMatch[1]);
        if (!attachment || !attachment.bytes || !attachment.bytes.length) throw new Error('no attachment found in email');
        record.filename = attachment.filename;
        // Bepoz names attachments like "7_00-8_00 Sales by Hour_24Sep2026_080032.xlsx" — pull the hour label straight from the filename.
        const hourMatch = (attachment.filename || '').match(/^(\d{1,2}_\d{2}-\d{1,2}_\d{2})/);
        record.hourLabel = hourMatch ? hourMatch[1].replace(/_/g, ':') : null;
        const sheets = await parseXlsxSheets(attachment.bytes);
        record.ok = true;
        record.sheets = sheets;
        // Keep the original file too (safe, lossless — base64 of the real bytes), so we can always re-parse later if needed.
        record.attachmentB64 = b64encode(attachment.bytes);

        // Bepoz's summary sheet (sheet1) has the raw numbers on row 3: A3 = nett sales (incl. GST), B3 = transaction count.
        const sheet1 = sheets['xl/worksheets/sheet1.xml'];
        const nett = sheet1 && sheet1.A3 != null ? parseFloat(sheet1.A3) : null;
        const count = sheet1 && sheet1.B3 != null ? parseInt(sheet1.B3, 10) : null;
        // Filenames look like "..._24Sep2026_090032.xlsx" — pull the report's own date so hours group correctly
        // even if this Worker processes the email a little after midnight.
        const dateMatch = (attachment.filename || '').match(/_(\d{2})([A-Za-z]{3})(\d{4})_/);
        const months = { Jan: '01', Feb: '02', Mar: '03', Apr: '04', May: '05', Jun: '06', Jul: '07', Aug: '08', Sep: '09', Oct: '10', Nov: '11', Dec: '12' };
        const reportDate = dateMatch ? (dateMatch[3] + '-' + months[dateMatch[2]] + '-' + dateMatch[1]) : null;
        const startHour = record.hourLabel ? record.hourLabel.split(':')[0].padStart(2, '0') : null;
        if (reportDate && startHour && nett != null) {
          await env.TOKENS.put('bpzhour:' + reportDate + ':' + startHour, JSON.stringify({
            date: reportDate, hourLabel: record.hourLabel, nett, count, receivedAt: record.receivedAt
          }));
        }
      } catch (e) {
        record.error = String(e && e.message || e);
      }
      const key = 'bepoz:' + record.receivedAt;
      await env.TOKENS.put(key, JSON.stringify(record));
      return json({ ok: record.ok, error: record.error || null });
    }
    if (path === '/api/bepoz-hours') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const date = url.searchParams.get('date') || new Date().toISOString().slice(0, 10);
      const list = await env.TOKENS.list({ prefix: 'bpzhour:' + date + ':' });
      const hours = [];
      for (const k of list.keys) {
        const raw = await env.TOKENS.get(k.name);
        if (raw) hours.push(JSON.parse(raw));
      }
      hours.sort((a, b) => a.hourLabel.localeCompare(b.hourLabel, undefined, { numeric: true }));
      return json({ date, hours });
    }
    // Unified hourly panel for either venue: Gun Cotton reads its already-parsed Bepoz records,
    // Doughgirlz buckets Square's payments for that one day by the hour.
    if (path === '/api/pos-hours') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const venue = url.searchParams.get('venue');
      const date = url.searchParams.get('date') || new Date().toISOString().slice(0, 10);
      if (venue === 'guncotton' && date >= SQUARE_NEW_FROM) {
        try { return json({ date, hours: bucketPaymentsHourly(await squareFetchPayments(env, date, date, 'guncotton', 'new'), date) }); }
        catch (e) { return json({ date, hours: [], error: String(e && e.message || e) }); }
      }
      if (venue === 'guncotton') {
        const list = await env.TOKENS.list({ prefix: 'bpzhour:' + date + ':' });
        const hours = [];
        for (const k of list.keys) { const raw = await env.TOKENS.get(k.name); if (raw) { const h = JSON.parse(raw); if (typeof h.nett === 'number') h.nett = h.nett / 1.1; hours.push(h); } }
        hours.sort((a, b) => a.hourLabel.localeCompare(b.hourLabel, undefined, { numeric: true }));
        return json({ date, hours });
      } else {
        try {
          const payments = await squareFetchPayments(env, date, date, 'doughgirlz', sqAcctFor(date));
          const hours = bucketPaymentsHourly(payments, date);
          return json({ date, hours });
        } catch (e) { return json({ date, hours: [], error: String(e && e.message || e) }); }
      }
    }
    // Day-by-day breakdown for the currently selected period, either venue.
    if (path === '/api/pos-daily') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const venue = url.searchParams.get('venue');
      const from = url.searchParams.get('from'), to = url.searchParams.get('to');
      if (!from || !to) return json({ error: 'bad range' }, 400);
      if (venue === 'guncotton') {
        try { const g = await gcDaily(env, from, to, { left: 10 }); return json({ from, to, days: g.days, pending: g.pending }); }
        catch (e) { return json({ from, to, days: [], error: String(e && e.message || e) }); }
      } else {
        try {
          const { days, pending } = await squareDailySummary(env, from, to, { left: 10 }, 'doughgirlz');
          return json({ from, to, days, pending });
        } catch (e) { return json({ from, to, days: [], error: String(e && e.message || e) }); }
      }
    }
    // Click-through detail: what sold (by category, then item) in a day or an hour. Square only — Bepoz's
    // hourly email has no item detail.
    // What sold across a range of days (e.g. one week), combining each day's category/item breakdown.
    // Finished days never change, so each is worked out once and stored; today is always live. Only a few
    // uncached days are worked out per request, so a long range may report `pending` and fill in on a retry.
    // One-off, read-only check: finds the day's sales where Square charged more than the items' own prices
    // and that extra isn't a named service charge (the dashboard's "Other (no name in Square)"), and shows
    // what Square says about each one so the cause can be identified.
    if (path === '/api/square-extras') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const date = url.searchParams.get('date') || toBrisbane(new Date()).dateStr;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date)) return json({ error: 'bad date' }, 400);
      try {
        const amt = (m) => (m && m.amount) || 0;
        const xVenue = url.searchParams.get('venue') || 'doughgirlz', xAcct = sqAcctFor(date);
        const locationIds = await squareLocationIds(env, xVenue, xAcct);
        const orders = []; let cursor = null, pages = 0;
        do {
          const body = { location_ids: locationIds, limit: 500, query: { filter: { state_filter: { states: ['COMPLETED'] }, date_time_filter: { closed_at: { start_at: date + 'T00:00:00+10:00', end_at: date + 'T23:59:59+10:00' } } }, sort: { sort_field: 'CLOSED_AT', sort_order: 'ASC' } } };
          if (cursor) body.cursor = cursor;
          const data = await squareApi(env, '/v2/orders/search', 'POST', body, xAcct);
          orders.push(...(data.orders || [])); cursor = data.cursor; pages++;
        } while (cursor && pages < 10);
        const found = [];
        let totalExtra = 0, count = 0;
        for (const o of orders) {
          let extra = 0;
          const lines = (o.line_items || []).map((li) => {
            const item = amt(li.gross_sales_money) || amt(li.total_money);
            const x = amt(li.total_money) - item; extra += x;
            return { name: li.name, variation: li.variation_name || null, qty: li.quantity, extra: x / 100,
              total: amt(li.total_money) / 100, grossSales: amt(li.gross_sales_money) / 100, discount: amt(li.total_discount_money) / 100,
              tax: amt(li.total_tax_money) / 100, serviceCharge: amt(li.total_service_charge_money) / 100,
              modifiers: (li.modifiers || []).map((m) => ({ name: m.name, price: amt(m.total_price_money || m.base_price_money) / 100 })),
              appliedTaxes: (li.applied_taxes || []).map((t) => ({ uid: t.tax_uid, amount: amt(t.applied_money) / 100 })) };
          });
          const named = (o.service_charges || []).reduce((a, sc) => a + amt(sc.total_money || sc.applied_money), 0);
          const unexplained = extra - named;
          if (unexplained > 1) {
            totalExtra += unexplained; count++;
            if (found.length < 8) found.push({
              closedAt: o.closed_at, unexplainedExtra: unexplained / 100, orderTotal: amt(o.total_money) / 100,
              tip: amt(o.total_tip_money) / 100, totalTax: amt(o.total_tax_money) / 100, rounding: amt(o.rounding_adjustment && o.rounding_adjustment.amount_money) / 100,
              taxes: (o.taxes || []).map((t) => ({ uid: t.uid, name: t.name, type: t.type, percentage: t.percentage, scope: t.scope })),
              serviceCharges: (o.service_charges || []).map((sc) => ({ name: sc.name, type: sc.type, calculationPhase: sc.calculation_phase, amount: amt(sc.total_money || sc.applied_money) / 100 })),
              discounts: (o.discounts || []).map((d) => ({ name: d.name, amount: amt(d.applied_money) / 100 })),
              tenders: (o.tenders || []).map((t) => ({ type: t.type, amount: amt(t.amount_money) / 100, processingFee: (t.processing_fee_money ? amt(t.processing_fee_money) / 100 : null) })),
              lines: lines.filter((l) => Math.abs(l.extra) > 0.005)
            });
          }
        }
        return json({ date, orders: orders.length, ordersWithUnexplainedExtra: count, totalUnexplained: totalExtra / 100, examples: found });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/roubler-auth-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const out = { durableObjectConfigured: !!env.ROUBLER_AUTH, secretSet: !!cleanToken(env.ROUBLER_INITIAL_REFRESH_TOKEN) };
      if (env.ROUBLER_AUTH) {
        try {
          const stub = env.ROUBLER_AUTH.get(env.ROUBLER_AUTH.idFromName('roubler'));
          const r = await stub.fetch('https://roubler-auth/status', { method: 'POST', body: JSON.stringify(roublerAuthCfg(env)) });
          out.login = await r.json();
        } catch (e) { out.error = String(e && e.message || e); }
      }
      return json(out);
    }
    if (path === '/api/roubler-payrun-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const res = { steps: [] };
      try {
        const token = await roublerRefresh(env);
        // Try every way Roubler offers to list pay runs, and report how many each one finds.
        const tries = {};
        const q = async (label, query, vars) => {
          try {
            const d = await roublerGraphQL(env, { query }, vars || {}, token);
            if (d && d.errors) { tries[label] = { errors: d.errors.map((e) => e.message).slice(0, 3) }; return null; }
            return d && d.data;
          } catch (e) { tries[label] = { error: String(e && e.message || e).slice(0, 200) }; return null; }
        };
        const en = await q('status values', 'query { __type(name: "PayRunStatus") { enumValues { name } } }');
        const statusNames = ((en && en.__type && en.__type.enumValues) || []).map((v) => v.name);
        res.payRunStatusValues = statusNames;
        let runs = [];
        const add = (label, arr) => { tries[label] = tries[label] || { found: (arr || []).length }; (arr || []).forEach((r) => { if (!runs.find((x) => x.id === r.id)) runs.push(r); }); };
        let d1 = await q('payRuns (no filter)', 'query { payRuns { id endDate status } }'); if (d1) add('payRuns (no filter)', d1.payRuns);
        let d2 = await q('payRuns showFinalised:true', 'query { payRuns(showFinalised: true) { id endDate status } }'); if (d2) add('payRuns showFinalised:true', d2.payRuns);
        if (statusNames.length) { const d3 = await q('payRuns all statuses', 'query($s: [PayRunStatus!]) { payRuns(statuses: $s, showFinalised: true) { id endDate status } }', { s: statusNames }); if (d3) add('payRuns all statuses', d3.payRuns); }
        const d4 = await q('payRunTemplates', 'query { payRunTemplates { id payRuns { id endDate status } } }');
        if (d4) add('payRunTemplates', (d4.payRunTemplates || []).flatMap((t) => t.payRuns || []));
        res.tries = tries;
        res.payRunsFound = runs.length;
        res.statuses = [...new Set(runs.map((r) => r.status))];
        const latest = runs.filter((r) => r.endDate).sort((a, b) => String(b.endDate).localeCompare(String(a.endDate)))[0];
        res.latestEndDate = latest ? latest.endDate : null;
        if (latest) {
          const d = await roublerGraphQL(env, { operationName: 'Run', query: 'query Run($id: ID!) { payRun(id: $id) { payItems { quantity unitAmount amount employee { id } payType { name } } } }' }, { id: latest.id }, token);
          if (d && d.errors) res.steps.push({ step: 'read latest pay run', errors: d.errors.map((e) => e.message) });
          const items = (d && d.data && d.data.payRun && d.data.payRun.payItems) || [];
          res.payItemsInLatestRun = items.length;
          res.peopleInLatestRun = new Set(items.map((i) => i.employee && i.employee.id)).size;
          res.payTypeNames = [...new Set(items.map((i) => i.payType && i.payType.name))].slice(0, 40);
        }
      } catch (e) { res.error = String(e && e.message || e); }
      res.lastLookupError = PAYRUN_MEMO.err || null;
      return json(res);
    }
    // Cafe, live: for each day, sales, kitchen food sales and wages (front of house / kitchen), for the three percentages.
    if (path === '/api/cafe-split') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const from = url.searchParams.get('from'), to = url.searchParams.get('to');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(from || '') || !/^\d{4}-\d{2}-\d{2}$/.test(to || '') || to < from) return json({ error: 'bad range' }, 400);
      try {
        const today = toBrisbane(new Date()).dateStr;
        const res = await cached(env, 'cs3:' + from + ':' + to, to >= today ? 60 : 600, async () => {
          const budget = { left: 6 };
          const [wr, sales] = await Promise.all([roublerWages(env, from, to), gcDaily(env, from, to, budget)]);
          const kitchen = {}; let kPending = 0;
          if (env.POS_API_TOKEN_2 && to >= SQUARE_NEW_FROM) {
            const kd = await squareCategoryDays(env, from > SQUARE_NEW_FROM ? from : SQUARE_NEW_FROM, to, { left: 4 }, 'guncotton');
            kPending = kd.pending || 0;
            kd.days.forEach((d) => { kitchen[d.date] = Object.entries(d.cats || {}).reduce((a, [n, c]) => a + (KITCHEN_FOOD_RE.test(n) ? (c.gross || 0) : 0), 0); });
          }
          const wd = {}; ((wr && wr.guncotton && wr.guncotton.daily) || []).forEach((d) => { wd[d.date] = d; });
          const days = sales.days.map((d) => ({ date: d.date, sales: d.sales * 1.1, kitchenSales: kitchen[d.date] != null ? kitchen[d.date] : null,
            wages: (wd[d.date] && wd[d.date].wages) || 0, foh: (wd[d.date] && wd[d.date].foh) || 0, kitchenWages: (wd[d.date] && wd[d.date].kitchen) || 0 }));
          return { from, to, pending: (sales.pending || 0) + kPending, days };
        });
        return json(res);
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    // Read-only: how a person's shifts and timesheets are recorded in Roubler (location / position names and times),
    // to see exactly how "Cart" shifts appear. Names are matched by part of the name: ?name=emily&days=14
    if (path === '/api/roster-names-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const q = String(url.searchParams.get('name') || '').toLowerCase().trim(), days = Math.min(30, parseInt(url.searchParams.get('days') || '14', 10) || 14);
      if (!q) return json({ error: 'add ?name=emily to the address' }, 400);
      try {
        const token = await roublerRefresh(env), today = toBrisbane(new Date()).dateStr;
        const bt = (iso) => new Date(new Date(iso).getTime() + 10 * 3600000).toISOString().slice(0, 16).replace('T', ' ');
        const [sh, ts] = await Promise.all([
          roublerGraphQL(env, { operationName: 'Cn', query: 'query Cn($s: DateTime!, $e: DateTime!) { shifts(startTime: $s, endTime: $e) { startTime endTime published employee { fullName } location { name } position { name } } }' }, { s: addDaysStr(today, -days) + 'T00:00:00+10:00', e: addDaysStr(today, days) + 'T23:59:59+10:00' }, token),
          roublerGraphQL(env, { operationName: 'Cm', query: 'query Cm($s: DateTime!, $e: DateTime!) { timesheets(startTime: $s, endTime: $e, includePending: true) { startTime endTime employee { fullName } location { name } position { name } } }' }, { s: addDaysStr(today, -days) + 'T00:00:00+10:00', e: today + 'T23:59:59+10:00' }, token)
        ]);
        const mine = (a) => (a || []).filter((x) => x.employee && String(x.employee.fullName || '').toLowerCase().includes(q));
        const fmt = (x, extra) => ({ when: bt(x.startTime) + ' to ' + bt(x.endTime).slice(11), location: x.location && x.location.name, position: x.position && x.position.name, ...extra });
        return json({ rostered: mine(sh && sh.data && sh.data.shifts).map((x) => fmt(x, { published: x.published })).sort((a, b) => a.when.localeCompare(b.when)),
                      timesheets: mine(ts && ts.data && ts.data.timesheets).map((x) => fmt(x)).sort((a, b) => a.when.localeCompare(b.when)) });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    // Read-only: what Roubler holds for a person's pay (pay type, pay rate, pay level) and what it has costed their recent hours at.
    // For one person at a time: ?name=lexi
    if (path === '/api/roubler-rate-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const q = String(url.searchParams.get('name') || '').toLowerCase().trim();
      if (!q) return json({ error: 'add ?name=lexi to the address' }, 400);
      try {
        const token = await roublerRefresh(env), today = toBrisbane(new Date()).dateStr;
        const emp = await roublerGraphQL(env, { operationName: 'Ep', query: 'query Ep { employees { id fullName payBasis payType payRate payHoursPerWeek payLevel { name } } }' }, {}, token);
        const hits = ((emp && emp.data && emp.data.employees) || []).filter((e) => String(e.fullName || '').toLowerCase().includes(q));
        const ts = await roublerGraphQL(env, { operationName: 'Et', query: 'query Et($s: DateTime!, $e: DateTime!) { timesheets(startTime: $s, endTime: $e, includePending: true) { startTime hours cost status employee { id } } }' }, { s: addDaysStr(today, -21) + 'T00:00:00+10:00', e: today + 'T23:59:59+10:00' }, token);
        return json({ matches: hits.map((e) => {
          const mine = ((ts && ts.data && ts.data.timesheets) || []).filter((t) => t.employee && t.employee.id === e.id && t.hours > 0);
          return { name: String(e.fullName || '').replace(/\s+/g, ' ').trim(), payType: e.payType, payBasis: e.payBasis, payRate: e.payRate, payHoursPerWeek: e.payHoursPerWeek, payLevel: e.payLevel && e.payLevel.name,
            lastThreeWeeksTimesheets: mine.map((t) => ({ day: toBrisbane(new Date(t.startTime)).dateStr, hours: Math.round(t.hours * 100) / 100, cost: t.cost != null ? Math.round(t.cost) / 100 : null, costPerHour: t.cost != null ? Math.round(t.cost / 100 / t.hours * 100) / 100 : null, status: t.status })).sort((a, b) => a.day.localeCompare(b.day)) };
        }) });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    // Read-only: which pay-related fields does Roubler offer on an employee (to see if it keeps a rate history)?
    if (path === '/api/roubler-employee-fields') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      try {
        const token = await roublerRefresh(env);
        const typeStr = (t) => !t ? '?' : t.kind === 'NON_NULL' ? typeStr(t.ofType) + '!' : t.kind === 'LIST' ? '[' + typeStr(t.ofType) + ']' : t.name;
        const d = await roublerGraphQL(env, { operationName: 'Ef', query: 'query Ef { __type(name: "Employee") { fields { name type { name kind ofType { name kind ofType { name kind } } } } } }' }, {}, token);
        const fields = ((d && d.data && d.data.__type && d.data.__type.fields) || []).map((f) => f.name + ': ' + typeStr(f.type));
        return json({ payRelated: fields.filter((f) => /pay|rate|hist|effect|version|wage|salar|award|level|commenc/i.test(f)), allFieldCount: fields.length });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    // Read-only: does Roubler's API offer leave / absence information? Lists any queries about it and their fields.
    if (path === '/api/roubler-leave-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      try {
        const token = await roublerRefresh(env);
        const typeStr = (t) => !t ? '?' : t.kind === 'NON_NULL' ? typeStr(t.ofType) + '!' : t.kind === 'LIST' ? '[' + typeStr(t.ofType) + ']' : t.name;
        const baseName = (t) => !t ? null : (t.name || baseName(t.ofType));
        const d = await roublerGraphQL(env, { operationName: 'Lv', query: 'query Lv { __schema { queryType { name } types { name kind fields { name args { name type { name kind ofType { name kind ofType { name kind } } } } type { name kind ofType { name kind ofType { name kind } } } } } } }' }, {}, token);
        const types = (d && d.data && d.data.__schema && d.data.__schema.types) || [], by = {}; types.forEach((t) => { by[t.name] = t; });
        const root = by[d.data.__schema.queryType.name] || { fields: [] }, rx = /leave|absence|unavailab|timeoff|time_off/i;
        const queries = (root.fields || []).filter((f) => rx.test(f.name)).map((f) => ({ name: f.name, args: (f.args || []).map((a) => a.name + ': ' + typeStr(a.type)), returns: typeStr(f.type), fields: ((by[baseName(f.type)] || {}).fields || []).map((x) => x.name + ': ' + typeStr(x.type)) }));
        return json({ leaveQueries: queries, otherTypesAboutLeave: types.filter((t) => rx.test(t.name)).map((t) => t.name) });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/report') {
      if (!loggedIn) return Response.redirect(url.origin + '/', 302);
      const wk = url.searchParams.get('week'), week = /^\d{4}-\d{2}-\d{2}$/.test(wk || '') ? mondayOf(wk) : lastWeekStart();
      try { const data = await cached(env, 'rptdata1:' + week, 600, () => buildWeekReport(env, week)); return htmlResponse(renderWeekReportHtml(data, { full: true, printBar: true })); }
      catch (e) { return htmlResponse('<p style="font-family:Arial">The report could not be built: ' + rEsc(String(e && e.message || e)) + '</p>'); }
    }
    if (path === '/api/send-weekly-report' && request.method === 'POST') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const wk = url.searchParams.get('week'), week = /^\d{4}-\d{2}-\d{2}$/.test(wk || '') ? mondayOf(wk) : lastWeekStart();
      try { const r = await sendWeeklyReport(env, week); try { await env.TOKENS.put('report:last', JSON.stringify({ at: new Date().toISOString(), manual: true, ...r })); } catch (e) {} return json(r); }
      catch (e) { return json({ ok: false, error: String(e && e.message || e).slice(0, 300) }); }
    }
    if (path === '/api/report-status') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      let last = null; try { last = JSON.parse(await env.TOKENS.get('report:last') || 'null'); } catch (e) {}
      return json({ emailKeySet: !!emailMethod(env), emailMethod: emailMethod(env), recipients: String(env.REPORT_EMAIL_TO || '').split(/[,;\s]+/).filter(Boolean), from: env.REPORT_FROM || 'Gun Cotton Dashboard <onboarding@resend.dev>',
        linkInEmail: !!env.PUBLIC_URL, pdfSetUp: !!(env.CF_ACCOUNT_ID && env.CF_API_TOKEN), defaultWeek: lastWeekStart(), schedule: 'every Monday at 6:00am Brisbane time (set in wrangler.toml)', lastSend: last });
    }
    if (path === '/api/roster-forecast') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const venue = url.searchParams.get('venue') === 'doughgirlz' ? 'doughgirlz' : 'guncotton';
      const days = Math.max(1, Math.min(21, parseInt(url.searchParams.get('days') || '14', 10) || 14));
      try { return json(await rosterForecast(env, venue, days)); }
      catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/roubler-wages') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const ok = (x) => /^\d{4}-\d{2}-\d{2}:\d{4}-\d{2}-\d{2}$/.test(x || '');
      const cur = url.searchParams.get('cur'), prev = url.searchParams.get('prev');
      if (!ok(cur)) return json({ error: 'bad range' }, 400);
      try {
        await roublerRefresh(env);
        const [c, p] = await Promise.all([roublerWages(env, ...cur.split(':')), ok(prev) ? roublerWages(env, ...prev.split(':')) : null]);
        return json({ cur: c, prev: p });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/square-breakdown-range') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const from = url.searchParams.get('from'), to = url.searchParams.get('to');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(from || '') || !/^\d{4}-\d{2}-\d{2}$/.test(to || '') || to < from) return json({ error: 'bad range' }, 400);
      try {
        const today = toBrisbane(new Date()).dateStr;
        const dates = listDates(from, to).filter((d) => d <= today).slice(0, 31);
        const bdVenue = url.searchParams.get('venue') || 'doughgirlz';
        const stored = await Promise.all(dates.map((d) => (d < today ? env.TOKENS.get('sqbd43:' + bdVenue + ':' + d) : null)));
        let budget = 4, pending = 0, orders = 0, totalQty = 0, totalNet = 0, surchargeGross = 0;
        const cats = {}, extras = {}, discs = {};
        for (let i = 0; i < dates.length; i++) {
          const d = dates[i];
          let b = stored[i] ? JSON.parse(stored[i]) : null;
          if (!b) {
            if (d < today && budget <= 0) { pending++; continue; }
            b = await squareBreakdown(env, d, null, bdVenue);
            if (d < today) { await env.TOKENS.put('sqbd43:' + bdVenue + ':' + d, JSON.stringify(b)); budget--; }
          }
          orders += b.orders || 0; totalQty += b.totalQty || 0; totalNet += b.totalNet || 0; surchargeGross += b.surchargeGross || 0;
          (b.extras || []).forEach((x) => { extras[x.name] = (extras[x.name] || 0) + (x.gross || 0); });
          (b.discounts || []).forEach((x) => { const r = discs[x.name] || (discs[x.name] = { name: x.name, amount: 0, count: 0, tx: [] }); r.amount += x.amount || 0; r.count += x.count || 0; if (r.tx.length < 200) r.tx.push(...(x.tx || [])); });
          (b.categories || []).forEach((c) => {
            const cc = cats[c.name] || (cats[c.name] = { name: c.name, qty: 0, net: 0, gross: 0, items: {}, flavours: {}, boxes: {} });
            cc.qty += c.qty || 0; cc.net += c.net || 0; cc.gross += c.gross || 0;
            (c.flavours || []).forEach((f) => { cc.flavours[f.name] = (cc.flavours[f.name] || 0) + (f.qty || 0); });
            (c.boxes || []).forEach((f) => { cc.boxes[f.name] = (cc.boxes[f.name] || 0) + (f.qty || 0); });
            (cc.unclear || (cc.unclear = [])).push(...(c.unclear || []));
            (c.items || []).forEach((it) => {
              const ii = cc.items[it.name] || (cc.items[it.name] = { name: it.name, qty: 0, net: 0, gross: 0, sizes: {} });
              ii.qty += it.qty || 0; ii.net += it.net || 0; ii.gross += it.gross || 0;
              (it.sizes || []).forEach((z) => { const y = ii.sizes[z.name] || (ii.sizes[z.name] = { qty: 0, gross: 0 }); y.qty += z.qty || 0; y.gross += z.gross || 0; });
              ii.details = ii.details || {};
              (it.details || []).forEach((d) => { const k = d.kind + '|' + d.name; const y = ii.details[k] || (ii.details[k] = { kind: d.kind, name: d.name, qty: 0 }); y.qty += d.qty || 0; });
            });
          });
        }
        const categories = Object.values(cats)
          .map((c) => ({ ...c, items: Object.values(c.items).map(finishItem).sort((a, b) => b.qty - a.qty),
            flavours: Object.entries(c.flavours).map(([name, qty]) => ({ name, qty })).sort((a, b) => b.qty - a.qty),
            boxes: Object.entries(c.boxes).map(([name, qty]) => ({ name, qty })).sort((a, b) => b.qty - a.qty),
            unclear: (c.unclear || []).slice(0, 30) }))
          .sort((a, b) => b.net - a.net);
        return json({ from, to, days: dates.length - pending, pending, orders, totalQty, totalNet, surchargeGross,
          extras: Object.entries(extras).map(([name, gross]) => ({ name, gross })), discounts: Object.values(discs).sort((a, b) => b.amount - a.amount), categories });
      } catch (e) {
        const denied = e && (e.status === 401 || e.status === 403);
        return json({ error: denied ? 'Square wouldn\'t share item details. The Square access token needs "Orders (read)" and "Items (read)" permission.' : String(e && e.message || e) });
      }
    }
    // Read-only check: for one day, the most-sold items with the size (variation) names and the modifier names the
    // till sent for each. Shows whether sizes arrive as variations or as modifiers. Item names and counts only.
    // Read-only look at the NEW Square account (the one with both venues in it): its locations, when sales first
    // appeared in each (so the changeover time is visible), sales per day, and its category names.
    // Needs the new account's access token saved in Cloudflare as POS_API_TOKEN_2.
    // Read-only: why would a day's item breakdown not add up to the day's sales? Compares the payments with the orders
    // the breakdown reads, and shows what state any missing orders are in. Counts and totals only, no customer details.
    if (path === '/api/sales-reconcile-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const date = url.searchParams.get('date'), venue = url.searchParams.get('venue') || 'guncotton';
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return json({ error: 'add ?date=YYYY-MM-DD&venue=guncotton (or doughgirlz) to the address' }, 400);
      try {
        const acct = sqAcctFor(date), locs = await squareLocationIds(env, venue, acct);
        const pays = await squareFetchPayments(env, date, date, venue, acct);
        const out = { date, venue, account: acct, payments: { count: pays.length, totalInclGst: Math.round(pays.reduce((a, x) => a + x.amountCents, 0)) / 100, withOrderId: pays.filter((x) => x.orderId).length } };
        const search = async (filter) => { const all = []; let cursor = null, pages = 0; do { const body = { location_ids: locs, limit: 500, query: { filter } }; if (cursor) body.cursor = cursor; const d = await squareApi(env, '/v2/orders/search', 'POST', body, acct); all.push(...(d.orders || [])); cursor = d.cursor; pages++; } while (cursor && pages < 10); return all; };
        const sum = (arr) => Math.round(arr.reduce((a, o) => a + ((o.total_money && o.total_money.amount) || 0), 0)) / 100;
        const closed = await search({ state_filter: { states: ['COMPLETED'] }, date_time_filter: { closed_at: { start_at: date + 'T00:00:00+10:00', end_at: date + 'T23:59:59+10:00' } } });
        out.ordersTheBreakdownReads = { count: closed.length, totalInclGst: sum(closed), lineItems: closed.reduce((a, o) => a + (o.line_items || []).length, 0) };
        const created = await search({ date_time_filter: { created_at: { start_at: date + 'T00:00:00+10:00', end_at: date + 'T23:59:59+10:00' } } });
        const byState = {}; created.forEach((o) => { byState[o.state] = byState[o.state] || { count: 0, totalInclGst: 0 }; byState[o.state].count++; byState[o.state].totalInclGst += ((o.total_money && o.total_money.amount) || 0) / 100; });
        Object.values(byState).forEach((v) => { v.totalInclGst = Math.round(v.totalInclGst * 100) / 100; });
        out.allOrdersCreatedThatDay = { count: created.length, byState };
        const have = new Set(closed.map((o) => o.id)), wanted = [...new Set(pays.map((x) => x.orderId).filter(Boolean))];
        const missing = wanted.filter((id) => !have.has(id));
        out.paymentsWhoseOrderIsNotInTheBreakdown = missing.length;
        if (missing.length) {
          const d = await squareApi(env, '/v2/orders/batch-retrieve', 'POST', { order_ids: missing.slice(0, 10) }, acct);
          out.sampleOfThoseOrders = (d.orders || []).map((o) => ({ state: o.state, createdAt: o.created_at, closedAt: o.closed_at || null, lineItems: (o.line_items || []).length, totalInclGst: ((o.total_money && o.total_money.amount) || 0) / 100, hasTenders: !!(o.tenders && o.tenders.length), locationMatches: locs.includes(o.location_id) }));
        }
        return json(out);
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/square2-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const tok = env.POS_API_TOKEN_2;
      if (!tok) return json({ error: 'POS_API_TOKEN_2 is not saved in Cloudflare yet' });
      const H = { Authorization: 'Bearer ' + tok, 'Square-Version': '2025-01-23', 'Content-Type': 'application/json' };
      const get = async (p) => { const r = await fetch('https://connect.squareup.com' + p, { headers: H }); const j = await r.json().catch(() => ({})); if (!r.ok) throw new Error('Square ' + p.split('?')[0] + ' failed (' + r.status + '): ' + ((j.errors && j.errors[0] && (j.errors[0].detail || j.errors[0].code)) || '')); return j; };
      const fmt = (iso) => { const d = new Date(new Date(iso).getTime() + 10 * 3600 * 1000); return d.toISOString().replace('T', ' ').slice(0, 16) + ' (Brisbane)'; };
      try {
        const locs = ((await get('/v2/locations')).locations || []).filter((l) => l.status === 'ACTIVE');
        const today = toBrisbane(new Date()).dateStr, from = addDaysStr(today, -10);
        const out = { locations: [] };
        for (const l of locs) {
          let cursor = null, pages = 0; const pays = [];
          do {
            const q = new URLSearchParams({ begin_time: from + 'T00:00:00+10:00', end_time: today + 'T23:59:59+10:00', location_id: l.id, sort_order: 'ASC' }); if (cursor) q.set('cursor', cursor);
            const j = await get('/v2/payments?' + q.toString()); pays.push(...(j.payments || []).filter((p) => p.status === 'COMPLETED')); cursor = j.cursor; pages++;
          } while (cursor && pages < 8);
          const perDay = {}; pays.forEach((p) => { const d = toBrisbane(new Date(p.created_at)).dateStr; perDay[d] = (perDay[d] || 0) + 1; });
          out.locations.push({ name: l.name, id: l.id, countedAs: Object.keys(SQUARE_VENUE_LOCATIONS).filter((v) => SQUARE_VENUE_LOCATIONS[v].test(l.name)),
            firstSaleInLast10Days: pays.length ? fmt(pays[0].created_at) : null, latestSale: pays.length ? fmt(pays[pays.length - 1].created_at) : null, paymentsPerDay: perDay });
        }
        const cats = []; let cur = null, n = 0;
        do { const j = await get('/v2/catalog/list?types=CATEGORY' + (cur ? '&cursor=' + encodeURIComponent(cur) : '')); (j.objects || []).forEach((o) => cats.push((o.category_data && o.category_data.name) || '?')); cur = j.cursor; n++; } while (cur && n < 5);
        out.categories = cats.sort();
        return json(out);
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/square-locations-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      try {
        const locs = await squareLocations(env);
        const today = toBrisbane(new Date()).dateStr, out = { today, locations: [] };
        for (const l of locs) {
          const pay = await (async () => { const r = await fetch('https://connect.squareup.com/v2/payments?' + new URLSearchParams({ begin_time: today + 'T00:00:00+10:00', end_time: today + 'T23:59:59+10:00', location_id: l.id }).toString(), { headers: { Authorization: 'Bearer ' + env.POS_API_TOKEN, 'Square-Version': '2025-01-23' } }); return r.ok ? ((await r.json()).payments || []).filter((p) => p.status === 'COMPLETED') : null; })();
          out.locations.push({ name: l.name, id: l.id, countedAs: Object.keys(SQUARE_VENUE_LOCATIONS).filter((v) => SQUARE_VENUE_LOCATIONS[v].test(l.name)), todayPayments: pay ? pay.length : 'could not read', todaySalesInclGst: pay ? Math.round(pay.reduce((a, p) => a + ((p.total_money && p.total_money.amount) || 0), 0)) / 100 : null });
        }
        out.doughgirlzUses = (await squareLocationIds(env, 'doughgirlz')).map((id) => (locs.find((l) => l.id === id) || {}).name);
        out.gunCottonWillUse = (await squareLocationIds(env, 'guncotton')).map((id) => (locs.find((l) => l.id === id) || {}).name);
        return json(out);
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/discount-names-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const date = url.searchParams.get('date'), to = url.searchParams.get('to') || date;
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '') || !/^\d{4}-\d{2}-\d{2}$/.test(to || '')) return json({ error: 'add ?date=YYYY-MM-DD (and optionally &to=YYYY-MM-DD, up to 14 days) to the address' }, 400);
      try {
        const dnVenue = url.searchParams.get('venue') || 'doughgirlz';
        const days = []; for (let d = date; d <= to && days.length < 14; d = addDaysStr(d, 1)) days.push(d);
        const total = { staffDiscountSales: 0, withTicketName: 0, withCustomerOnOrder: 0, withCustomerOnPayment: 0, withPickupRecipientName: 0, withItemNote: 0, withNoNameAnywhere: 0 };
        const perDay = []; let cid = null, pid = null;
        for (const d of days) {
          const dnAcct = sqAcctFor(d), dnLocs = await squareLocationIds(env, dnVenue, dnAcct);
          const data = { orders: await squareDayOrders(env, dnLocs, d + 'T00:00:00+10:00', d + 'T23:59:59+10:00', dnAcct) };
          const staff = (data.orders || []).filter((o) => (o.discounts || []).some((x) => /staff/i.test(x.name || '')));
          const n = (f) => staff.filter(f).length;
          const hasRecipient = (o) => (o.fulfillments || []).some((f) => f.pickup_details && f.pickup_details.recipient && f.pickup_details.recipient.display_name);
          const payCust = (o) => (o.tenders || []).some((t) => t.customer_id);
          const noName = n((o) => !o.ticket_name && !o.customer_id && !payCust(o) && !hasRecipient(o));
          total.staffDiscountSales += staff.length; total.withTicketName += n((o) => !!o.ticket_name); total.withCustomerOnOrder += n((o) => !!o.customer_id);
          total.withCustomerOnPayment += n(payCust); total.withPickupRecipientName += n(hasRecipient); total.withItemNote += n((o) => (o.line_items || []).some((li) => li.note)); total.withNoNameAnywhere += noName;
          perDay.push({ date: d, staffDiscountSales: staff.length, noNameAnywhere: noName });
          cid = cid || staff.map((o) => o.customer_id || (o.tenders || []).map((t) => t.customer_id).find(Boolean)).find(Boolean);
          pid = pid || staff.map((o) => (o.tenders || []).map((t) => t.payment_id || t.id).find(Boolean)).find(Boolean);
        }
        const out = { from: days[0], to: days[days.length - 1], ...total, perDay };
        if (cid) { try { const d = await squareApi(env, '/v2/customers/' + encodeURIComponent(cid), undefined, undefined, sqAcctFor(to)); const c = d.customer || {}; out.customerLookup = (c.given_name || c.family_name || c.company_name || c.nickname) ? 'works (name found)' : 'works, but that customer has no name saved'; } catch (e) { out.customerLookup = 'FAILED: ' + String(e && e.message || e).slice(0, 160); } }
        else out.customerLookup = 'no customer was attached to any staff discount sale in this period';
        if (pid) { try { const p = (await squareApi(env, '/v2/payments/' + encodeURIComponent(pid), undefined, undefined, sqAcctFor(to))).payment || {}; out.servedBy = (p.team_member_id || p.employee_id) ? 'payment shows who served' : 'payment has no team member'; } catch (e) { out.servedBy = 'FAILED: ' + String(e && e.message || e).slice(0, 160); } }
        return json(out);
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/square-sizes-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const date = url.searchParams.get('date');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return json({ error: 'add ?date=YYYY-MM-DD to the address' }, 400);
      try {
        const szVenue = url.searchParams.get('venue') || 'doughgirlz', szAcct = sqAcctFor(date);
        const locationIds = await squareLocationIds(env, szVenue, szAcct);
        const dayOrders = await squareDayOrders(env, locationIds, date + 'T00:00:00+10:00', date + 'T23:59:59+10:00', szAcct);
        const data = { orders: dayOrders };
        const items = {}, unnamed = [];
        (data.orders || []).forEach((o) => (o.line_items || []).forEach((li) => {
          // Lines with no name at all (these show as "Item" / land in Uncategorised): list what else the till recorded for them.
          if (!li.name && unnamed.length < 8) unnamed.push({ itemType: li.item_type || null, note: li.note || null, variationName: li.variation_name || null, inCatalogue: !!li.catalog_object_id,
            saleTicketName: o.ticket_name || null, saleReferenceId: o.reference_id || null, saleSource: (o.source && o.source.name) || null, modifiers: (li.modifiers || []).map((m) => m.name), sold: li.quantity, total: ((li.total_money && li.total_money.amount) || 0) / 100 });
          const it = items[li.name || '(no name)'] || (items[li.name || '(no name)'] = { qty: 0, variationNames: {}, modifierNames: {}, notes: {} });
          if (li.note) it.notes[li.note] = (it.notes[li.note] || 0) + (parseFloat(li.quantity) || 0);
          const q = parseFloat(li.quantity) || 0; it.qty += q;
          const vn = li.variation_name == null ? '(none)' : li.variation_name; it.variationNames[vn] = (it.variationNames[vn] || 0) + q;
          (li.modifiers || []).forEach((m) => { it.modifierNames[m.name] = (it.modifierNames[m.name] || 0) + 1; });
        }));
        const want = (url.searchParams.get('item') || '').toLowerCase();
        const top = Object.entries(items).filter(([n]) => !want || n.toLowerCase().includes(want)).sort((a, b) => b[1].qty - a[1].qty).slice(0, want ? 30 : 12).map(([name, v]) => ({ name, qty: v.qty, variationNames: v.variationNames, modifierNames: v.modifierNames, notes: v.notes }));
        return json({ date, ordersFound: (data.orders || []).length, topItems: top, linesWithNoName: unnamed });
      } catch (e) { return json({ error: String(e && e.message || e) }); }
    }
    if (path === '/api/square-breakdown') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const date = url.searchParams.get('date');
      const hourParam = url.searchParams.get('hour');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(date || '')) return json({ error: 'bad date' }, 400);
      const hour = hourParam == null || hourParam === '' ? null : parseInt(hourParam, 10);
      try {
        return json(await squareBreakdown(env, date, hour, url.searchParams.get('venue') || 'doughgirlz'));
      } catch (e) {
        const denied = e && (e.status === 401 || e.status === 403);
        return json({ error: denied ? 'Square wouldn\'t share item details. The Square access token needs "Orders (read)" and "Items (read)" permission.' : String(e && e.message || e) });
      }
    }
    if (path === '/api/goal-progress') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const from = url.searchParams.get('from'), to = url.searchParams.get('to');
      if (!/^\d{4}-\d{2}-\d{2}$/.test(from || '') || !/^\d{4}-\d{2}-\d{2}$/.test(to || '')) return json({ error: 'bad range' }, 400);
      try { return json(await squareCategoryDays(env, from, to, { left: 4 }, url.searchParams.get('venue') || 'doughgirlz')); }
      catch (e) { return json({ days: [], pending: 0, error: String(e && e.message || e) }); }
    }
    // Two periods side by side (current vs previous), for the section-specific comparison chart.
    if (path === '/api/pos-compare') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const venue = url.searchParams.get('venue');
      const from = url.searchParams.get('from'), to = url.searchParams.get('to');
      const pfrom = url.searchParams.get('pfrom'), pto = url.searchParams.get('pto');
      if (!from || !to || !pfrom || !pto) return json({ error: 'bad range' }, 400);
      try {
        if (venue === 'guncotton') {
          const budget = { left: 10 };
          const cur = await gcDaily(env, from, to, budget), prev = await gcDaily(env, pfrom, pto, budget);
          return json({ cur, prev });
        }
        const budget = { left: 10 };
        const cur = await squareDailySummary(env, from, to, budget, 'doughgirlz');
        const prev = await squareDailySummary(env, pfrom, pto, budget, 'doughgirlz');
        return json({ cur, prev });
      } catch (e) { return json({ error: String(e && e.message || e) }, 200); }
    }
    // One-off, read-only test of the Roubler staging integration — runs the ListEmployees query
    // Roubler's own docs gave us. Its raw output/errors are exactly the "test results" Joyce asked for.
    if (path === '/api/roubler-test') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const listEmployees = {
        operationName: 'ListEmployees',
        query: 'query ListEmployees($rosterable: Boolean, $onlyDeleted: Boolean, $statuses: [EmployeeStatus!], $visible: Boolean, $locationId: ID, $positionId: ID, $paygroupId: ID) {  employees(rosterable: $rosterable, onlyDeleted: $onlyDeleted, statuses: $statuses, visible: $visible, locationId: $locationId, positionId: $positionId, paygroupId: $paygroupId) {id location { id name } position { id name } payType startDate person { id firstName lastName fullName gender dateOfBirth } rosterable }}'
      };
      try {
        const data = await roublerGraphQL(env, listEmployees, { statuses: ['Active'], rosterable: true, visible: true, locationId: null, positionId: null, paygroupId: null });
        await noteSync(env, 'roubler');
        return json({ ok: true, testedAt: new Date().toISOString(), result: data });
      } catch (e) {
        return json({ ok: false, testedAt: new Date().toISOString(), error: String(e && e.message || e), status: e.status || null, body: e.body || null }, 200);
      }
    }
    // Read-only staging test of every query we've asked Roubler for (Employees, Locations, Rosters/Shifts,
    // Timesheets/Clock events, Pay rates & costs). Returns each query, its variables, and Roubler's raw
    // response or error — exactly the "test results" Roubler asked for before approving production.
    // Runs the queries one after another on ONE access token (no parallel token refreshes).
    if (path === '/api/roubler-tests') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const end = new Date();
      const start = new Date(end.getTime() - 14 * 86400000);
      const range = { startTime: start.toISOString(), endTime: end.toISOString() };
      const tests = [
        { area: 'Employees', operationName: 'TestEmployees', variables: { statuses: ['Active'] },
          query: 'query TestEmployees($statuses: [EmployeeStatus!]) { employees(statuses: $statuses) { id fullName status rosterable startDate location { id name } position { id name } payType payBasis payRate payHoursPerWeek payLevel { id name } payGroup { id name } } }' },
        { area: 'Locations', operationName: 'TestLocations', variables: {},
          query: 'query TestLocations { locations { id name alias timeZone archived rosterable reportable parent { id name } } }' },
        { area: 'Rosters/Shifts', operationName: 'TestShifts', variables: { ...range, includeCostings: true },
          query: 'query TestShifts($startTime: DateTime!, $endTime: DateTime!, $includeCostings: Boolean) { shifts(startTime: $startTime, endTime: $endTime, includeCostings: $includeCostings) { id startTime endTime timezone hours breakHours cost published employeeId employee { id fullName } location { id name } position { id name } } }' },
        { area: 'Timesheets', operationName: 'TestTimesheets', variables: { ...range, includePending: true },
          query: 'query TestTimesheets($startTime: DateTime!, $endTime: DateTime!, $includePending: Boolean) { timesheets(startTime: $startTime, endTime: $endTime, includePending: $includePending) { id startTime endTime hours breakHours cost status employee { id fullName } location { id name } position { id name } } }' },
        { area: 'Clock events', operationName: 'TestClocks', variables: range,
          query: 'query TestClocks($startTime: DateTime, $endTime: DateTime) { clocks(startTime: $startTime, endTime: $endTime) { id clockStatus timeLocal timeServer employeeId shiftId location { id name } timesheet { id } } }' },
        { area: 'Pay rates (pay levels)', operationName: 'TestPayLevels', variables: { includeGlobal: true },
          query: 'query TestPayLevels($includeGlobal: Boolean) { payLevels(includeGlobal: $includeGlobal) { id name alias isGlobal versions { id name amount commencedAt } } }' },
        { area: 'Pay rates (pay types)', operationName: 'TestPayTypes', variables: {},
          query: 'query TestPayTypes { payTypes { id name amount multiplier externalId } }' },
        { area: 'Labour cost metrics (timesheets)', operationName: 'TestTimesheetMetrics', variables: { ...range, timezone: 'Australia/Brisbane' },
          query: 'query TestTimesheetMetrics($startTime: DateTime!, $endTime: DateTime!, $timezone: String) { timesheetMetrics(startTime: $startTime, endTime: $endTime, timezone: $timezone) { date hours cost count } }' },
        { area: 'Labour cost metrics (rostered shifts)', operationName: 'TestShiftMetrics', variables: { ...range, timezone: 'Australia/Brisbane' },
          query: 'query TestShiftMetrics($startTime: DateTime!, $endTime: DateTime!, $timezone: String) { shiftMetrics(startTime: $startTime, endTime: $endTime, timezone: $timezone) { date hours cost count } }' }
      ];
      let token;
      try { token = await roublerRefresh(env); }
      catch (e) { return json({ ok: false, step: 'token', error: String(e && e.message || e) }, 200); }
      const results = [];
      for (const t of tests) {
        try {
          const raw = await roublerGraphQL(env, { operationName: t.operationName, query: t.query }, t.variables, token);
          const dataVal = raw && raw.data ? Object.values(raw.data)[0] : null;
          results.push({ area: t.area, passed: !(raw && raw.errors && raw.errors.length), records: Array.isArray(dataVal) ? dataVal.length : (dataVal ? 1 : 0), errors: (raw && raw.errors) || null, query: t.query, variables: t.variables, rawResponse: raw });
        } catch (e) {
          results.push({ area: t.area, passed: false, records: 0, errors: [String(e && e.message || e)], httpStatus: e.status || null, query: t.query, variables: t.variables, rawResponse: e.body || null });
        }
      }
      await noteSync(env, 'roubler');
      return json({ environment: /staging/.test(roublerCfg(env).graphqlUrl) ? 'staging' : 'production', readOnly: true, testedAt: new Date().toISOString(), summary: results.map((r) => ({ area: r.area, passed: r.passed, records: r.records, errors: r.errors ? r.errors.map((x) => x.message || x) : null })), results });
    }
    // One-off, read-only: asks Roubler's staging GraphQL API to describe itself (standard GraphQL
    // introspection), so we can write the exact Locations / Shifts / Timesheets / Pay-rate test queries
    // Roubler asked for. Returns only the parts relevant to those, keeping the output readable.
    if (path === '/api/roubler-schema') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const introspect = {
        operationName: 'Schema',
        query: 'query Schema { __schema { queryType { name } types { name kind fields { name args { name type { name kind ofType { name kind ofType { name kind ofType { name kind } } } } } type { name kind ofType { name kind ofType { name kind ofType { name kind } } } } } enumValues { name } inputFields { name type { name kind ofType { name kind ofType { name kind } } } } } } }'
      };
      const typeStr = (t) => !t ? '?' : t.kind === 'NON_NULL' ? typeStr(t.ofType) + '!' : t.kind === 'LIST' ? '[' + typeStr(t.ofType) + ']' : t.name;
      const baseName = (t) => !t ? null : (t.name || baseName(t.ofType));
      try {
        const data = await roublerGraphQL(env, introspect, {});
        const schema = data && data.data && data.data.__schema;
        if (!schema) return json({ ok: false, note: 'introspection returned no schema (it may be disabled)', raw: data });
        const byName = {}; schema.types.forEach((t) => { byName[t.name] = t; });
        const root = byName[schema.queryType.name];
        const kw = /location|shift|roster|timesheet|clock|attendance|pay|rate|cost|wage|employee|award/i;
        const queries = (root.fields || []).filter((f) => kw.test(f.name)).map((f) => ({
          name: f.name,
          args: (f.args || []).map((a) => a.name + ': ' + typeStr(a.type)),
          returns: typeStr(f.type)
        }));
        // Describe the object types those queries return (and the types one level inside them).
        const want = new Set(); queries.forEach((q) => { const b = baseName((root.fields.find((f) => f.name === q.name) || {}).type); if (b) want.add(b); });
        [...want].forEach((n) => ((byName[n] && byName[n].fields) || []).forEach((f) => { const b = baseName(f.type); if (b && byName[b] && byName[b].kind === 'OBJECT' && kw.test(b)) want.add(b); }));
        const types = {};
        want.forEach((n) => { const t = byName[n]; if (!t) return; types[n] = t.fields ? t.fields.map((f) => f.name + ': ' + typeStr(f.type)) : t.enumValues ? t.enumValues.map((e) => e.name) : (t.inputFields || []).map((f) => f.name + ': ' + typeStr(f.type)); });
        return json({ ok: true, allQueryNames: (root.fields || []).map((f) => f.name), relevantQueries: queries, types });
      } catch (e) {
        return json({ ok: false, error: String(e && e.message || e), status: e.status || null, body: e.body || null }, 200);
      }
    }
    // One-off diagnostic: compares the untracked (whole-business) P&L total against the sum of every
    // known "Location" option for the same period, so we can see how much revenue/COGS isn't tagged at all.
    // Flags if Bepoz's hourly emails have gone quiet during trading hours — catches a broken
    // pipeline (mail rule turned off, CloudMailin issue, etc.) the same day rather than days later.
    if (path === '/api/bepoz-health') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      // Page through every stored report key (a single list call stops at 1,000 keys, the oldest ones).
      const keys = [];
      let cursor;
      do {
        const list = await env.TOKENS.list({ prefix: 'bepoz:', cursor });
        list.keys.forEach((k) => keys.push(k.name));
        cursor = list.list_complete ? null : list.cursor;
      } while (cursor);
      keys.sort();
      const lastKey = keys[keys.length - 1] || null;
      const lastReceivedAt = lastKey ? lastKey.slice('bepoz:'.length) : null;
      const minutesSinceLast = lastReceivedAt ? Math.round((Date.now() - new Date(lastReceivedAt).getTime()) / 60000) : null;

      // Learn this weekday's trading window from when reports actually arrived on the same weekday over
      // the last 4 weeks, so there's no alert before opening, after close, or on a day we're shut.
      const minsOfDay = (t) => { const d = new Date(t.getTime() + 10 * 3600 * 1000); return d.getUTCHours() * 60 + d.getUTCMinutes(); };
      const weekdayOf = (t) => new Date(t.getTime() + 10 * 3600 * 1000).getUTCDay();
      const now = new Date();
      const nowMins = minsOfDay(now), today = weekdayOf(now);
      const cutoff = now.getTime() - 28 * 86400000;
      const todayStart = now.getTime() - nowMins * 60000;
      let first = null, last = null, daysSeen = new Set();
      for (const k of keys) {
        const t = new Date(k.slice('bepoz:'.length));
        if (isNaN(t) || t.getTime() < cutoff || t.getTime() >= todayStart || weekdayOf(t) !== today) continue;
        const m = minsOfDay(t);
        daysSeen.add(toBrisbane(t).dateStr);
        if (first === null || m < first) first = m;
        if (last === null || m > last) last = m;
      }
      let withinTradingHours;
      if (daysSeen.size) {
        // Allow 90 minutes after the usual first report before worrying, and stop once the usual last report time has passed.
        withinTradingHours = nowMins >= first + 90 && nowMins <= last;
      } else {
        // No reports on this weekday in the last 4 weeks: likely a day we don't trade, so stay quiet.
        withinTradingHours = false;
      }
      // Gun Cotton moved to Square on SQUARE_NEW_FROM, so Bepoz emails stopping is expected from then on.
      const warning = toBrisbane(new Date()).dateStr < SQUARE_NEW_FROM && withinTradingHours && (minutesSinceLast === null || minutesSinceLast > 90);
      const fmtHM = (m) => m == null ? null : String(Math.floor(m / 60)).padStart(2, '0') + ':' + String(m % 60).padStart(2, '0');
      return json({ lastReceivedAt, minutesSinceLast, withinTradingHours, usualFirstReport: fmtHM(first), usualLastReport: fmtHM(last), warning });
    }
    if (path === '/api/tracking-audit') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const from = url.searchParams.get('from'), to = url.searchParams.get('to');
      if (!from || !to) return json({ error: 'bad range' }, 400);
      const optionNames = ['Cafe', 'Cart', 'Dough Girlz', 'Other', 'Pending Job Code', 'Roastery'];
      const combined = await xeroPL(env, from, to, null);
      const byOption = {};
      for (const name of optionNames) {
        try {
          const ids = await getTrackingIds(env, 'Location', name);
          const r = await xeroPL(env, from, to, ids);
          byOption[name] = { revenue: r.revenue, cogs: r.cogs };
        } catch (e) { byOption[name] = { error: String(e && e.message || e) }; }
      }
      const sumRevenue = Object.values(byOption).reduce((a, o) => a + (o.revenue || 0), 0);
      const sumCogs = Object.values(byOption).reduce((a, o) => a + (o.cogs || 0), 0);
      return json({
        from, to,
        combined: { revenue: combined.revenue, cogs: combined.cogs },
        byOption,
        untagged: { revenue: combined.revenue - sumRevenue, cogs: combined.cogs - sumCogs }
      });
    }
    // Read-only: what's actually inside the Bepoz reports that get emailed to the dashboard? Lists each sheet's size and a
    // sample of its cells, so we can see whether any item/product detail comes through. Sales figures and labels only.
    if (path === '/api/bepoz-report-check') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const keys = []; let cursor;
      do { const list = await env.TOKENS.list({ prefix: 'bepoz:', cursor }); list.keys.forEach((k) => keys.push(k.name)); cursor = list.list_complete ? null : list.cursor; } while (cursor);
      keys.sort();
      const out = { reportsStored: keys.length, firstReceived: keys[0] ? keys[0].slice(6) : null, lastReceived: keys.length ? keys[keys.length - 1].slice(6) : null, newest: [] };
      for (const k of keys.slice(-2)) {
        const raw = await env.TOKENS.get(k); if (!raw) continue;
        const rec = JSON.parse(raw);
        const sheets = {};
        Object.entries(rec.sheets || {}).forEach(([name, cells]) => { const e = Object.entries(cells || {}); sheets[name] = { cells: e.length, sample: e.slice(0, 40).map(([ref, v]) => ref + '=' + String(v).slice(0, 40)) }; });
        out.newest.push({ filename: rec.filename, hourLabel: rec.hourLabel, receivedAt: rec.receivedAt, sheets });
      }
      return json(out);
    }
    if (path === '/api/bepoz-inbox') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const list = await env.TOKENS.list({ prefix: 'bepoz:' });
      const keys = list.keys.map(k => k.name).sort().reverse().slice(0, 5);
      const items = [];
      for (const k of keys) {
        const raw = await env.TOKENS.get(k);
        const rec = raw ? JSON.parse(raw) : null;
        // omit the base64 blob from this listing view — it's only needed for re-parsing, not for eyeballing the numbers
        if (rec) { const { attachmentB64, ...rest } = rec; items.push({ key: k, ...rest }); }
      }
      return json({ count: list.keys.length, items });
    }

    if (path === '/' || path === '/index.html') {
      if (loggedIn) return htmlResponse(dashboardHtml);
      return htmlResponse((await passcodeSet(env)) ? loginPage() : setupPage());
    }
    if (path === '/api/metrics' && request.method === 'GET') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      return apiMetrics(env, url);
    }
    if (path === '/auth/accounting/start') { if (!loggedIn) return Response.redirect(url.origin + '/', 302); return authStart(env, url); }
    if (path === '/auth/accounting/callback') { if (!loggedIn) return Response.redirect(url.origin + '/', 302); return authCallback(env, url); }
    if (path === '/api/disconnect' && request.method === 'POST') {
      if (!loggedIn) return json({ error: 'auth' }, 401);
      const source = url.searchParams.get('source');
      if (source === 'accounting') { await clearTokens(env, 'accounting'); return json({ ok: true }); }
      return json({ error: 'unknown source' }, 400);
    }
    return new Response('Not found', { status: 404 });
  }
};
