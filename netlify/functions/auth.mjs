// Houdt de koppeling met Google Health in stand.
// De vernieuwsleutel staat versleuteld in een cookie op het apparaat zelf; de server bewaart niets.
import { createCipheriv, createDecipheriv, hkdfSync, randomBytes, timingSafeEqual } from 'node:crypto';

const CID = '944514708127-c1nrnvl5bm8ht11ounmi8qesv0es4udo.apps.googleusercontent.com';
const SITE = process.env.APP_ORIGIN || 'https://hiddo-gezondheid.netlify.app';
const TOKEN = process.env.TOKEN_URL || 'https://oauth2.googleapis.com/token';
const AUTH = process.env.AUTH_URL || 'https://accounts.google.com/o/oauth2/v2/auth';
const REVOKE = process.env.REVOKE_URL || 'https://oauth2.googleapis.com/revoke';
const SCOPES = 'openid email ' + ['activity_and_fitness', 'sleep', 'health_metrics_and_measurements', 'nutrition']
  .map(s => `https://www.googleapis.com/auth/googlehealth.${s}.readonly`).join(' ');
const YEAR = 400 * 86400;

const key = s => Buffer.from(hkdfSync('sha256', s, 'mijn-gezondheid', 'cookie-v1', 32));
const seal = (s, t) => {
  const iv = randomBytes(12), c = createCipheriv('aes-256-gcm', key(s), iv);
  return Buffer.concat([iv, c.update(t, 'utf8'), c.final(), c.getAuthTag()]).toString('base64url');
};
const unseal = (s, v) => {
  try {
    const b = Buffer.from(v, 'base64url'), d = createDecipheriv('aes-256-gcm', key(s), b.subarray(0, 12), { authTagLength: 16 });
    d.setAuthTag(b.subarray(-16));
    return Buffer.concat([d.update(b.subarray(12, -16)), d.final()]).toString('utf8');
  } catch { return null; }
};
const cookie = (n, v, age) => `__Host-${n}=${v}; Path=/; Max-Age=${age}; Secure; HttpOnly; SameSite=Lax`;
const read = (req, n) => (req.headers.get('cookie') || '').split(/;\s*/).find(c => c.startsWith(`__Host-${n}=`))?.slice(n.length + 8);
const reply = (status, body, cookies = [], extra = {}) => {
  const h = new Headers({ 'Cache-Control': 'no-store', 'Referrer-Policy': 'no-referrer', ...extra });
  if (body) h.set('Content-Type', 'application/json');
  for (const c of cookies) h.append('Set-Cookie', c);
  return new Response(body ? JSON.stringify(body) : null, { status, headers: h });
};
const home = (q, cookies) => reply(302, null, cookies, { Location: `${SITE}/${q}` });
const post = (url, data) => fetch(url, { method: 'POST', body: new URLSearchParams(data), signal: AbortSignal.timeout(8000) });
const same = (a, b) => !!a && !!b && a.length === b.length && timingSafeEqual(Buffer.from(a), Buffer.from(b));

// Alleen de eigenaar mag koppelen. Het adres staat in de instellingen van Netlify, niet in deze openbare code.
const owner = t => {
  try {
    const c = JSON.parse(Buffer.from(t.split('.')[1], 'base64url').toString('utf8'));
    return c.aud === CID && c.email_verified === true && c.email.toLowerCase() === process.env.ALLOWED_EMAIL.trim().toLowerCase();
  } catch { return false; }
};

export default async req => {
  const url = new URL(req.url), path = url.pathname, secret = process.env.ALLOWED_EMAIL && process.env.GOOGLE_CLIENT_SECRET;
  const uri = `${SITE}/api/callback`;

  if (path === '/api/login' || path === '/api/callback') {
    if (req.method !== 'GET') return reply(405, { error: 'method' });
    if (!secret) return home('?koppel=server');
    if (path === '/api/login') {
      const state = randomBytes(24).toString('base64url');
      const q = new URLSearchParams({ client_id: CID, redirect_uri: uri, response_type: 'code', scope: SCOPES, access_type: 'offline', prompt: 'select_account consent', state });
      return reply(302, null, [cookie('st', state, 600)], { Location: `${AUTH}?${q}` });
    }
    const wis = cookie('st', '', 0), code = url.searchParams.get('code');
    if (!same(url.searchParams.get('state'), read(req, 'st'))) return home('?koppel=verlopen', [wis]);
    if (!code) return home('?koppel=geweigerd', [wis]);
    try {
      const r = await post(TOKEN, { code, client_id: CID, client_secret: secret, redirect_uri: uri, grant_type: 'authorization_code' });
      const j = await r.json();
      if (!r.ok || !j.refresh_token) { console.error('koppelen mislukt', r.status, j.error); return home('?koppel=fout', [wis]); }
      if (!owner(j.id_token)) { await post(REVOKE, { token: j.refresh_token }).catch(() => {}); return home('?koppel=ander', [wis]); }
      return home('?koppel=ok', [wis, cookie('gh', seal(secret, j.refresh_token), YEAR)]);
    } catch (e) { console.error('koppelen mislukt', e.name); return home('?koppel=fout', [wis]); }
  }

  // Alleen de app zelf mag een toegangscode vragen of ontkoppelen
  if (req.method !== 'POST') return reply(405, { error: 'method' });
  if (req.headers.get('origin') !== SITE) return reply(403, { error: 'origin' });
  if (!secret) return reply(503, { error: 'server' });
  const raw = read(req, 'gh'), rt = raw && unseal(secret, raw);

  // Alleen dit apparaat: intrekken bij Google zou ook de andere apparaten uitloggen
  if (path === '/api/logout') {
    return reply(200, { ok: true }, [cookie('gh', '', 0)]);
  }
  if (!rt) return reply(401, { error: 'niet gekoppeld' });
  try {
    const r = await post(TOKEN, { refresh_token: rt, client_id: CID, client_secret: secret, grant_type: 'refresh_token' });
    const j = await r.json();
    if (r.ok && j.access_token) return reply(200, { t: j.access_token, e: j.expires_in }, [cookie('gh', j.refresh_token ? seal(secret, j.refresh_token) : raw, YEAR)]);
    console.error('vernieuwen mislukt', r.status, j.error);
    if (j.error === 'invalid_grant') return reply(401, { error: 'verlopen' }, [cookie('gh', '', 0)]);
  } catch (e) { console.error('vernieuwen mislukt', e.name); }
  return reply(502, { error: 'google' });
};

export const config = { path: ['/api/login', '/api/callback', '/api/token', '/api/logout'] };
