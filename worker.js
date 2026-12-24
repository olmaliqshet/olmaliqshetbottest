// OLMALIQ SHET · front proxy (Cloudflare Worker, free plan is enough).
// Telegram, the subscriber app and the dispatcher panel talk only to this address; the real server address is
// kept in the Worker's secret settings and is never shown to anyone. Junk is dropped here, before it costs
// anything on the server.
//
// Settings: Cloudflare → Workers → this worker → Settings → Variables and Secrets
//   ORIGIN_URL  (secret)  — the server /exec address           ← from proxySetup() in the editor log
//   TG_SECRET   (secret)  — the Telegram header secret         ← from proxySetup()
//   PAGES_URL   (text)    — where app.html and index.html are, e.g. https://name.github.io/repo
//                           (then the pages open from this domain: /app and /panel)

// Requests per minute. Mobile operators put hundreds of phones behind one address, so v2.21 counts each person separately
// (60 / 240 a minute) and only then the whole address (3000), otherwise a dark city would block itself.
// v2.22: a request whose Telegram signature is genuine has the limits above. A request that is not proven (a forged or a very old one) shares
// a smaller limit of its address (90 a minute, 600 for old phones without the signature); 40 refusals a minute from one address → its unproven requests stop here for the rest of the minute.
// v2.24: unproven requests of ALL addresses together (a flood from a thousand different phones) and session keys nobody has seen yet.
const LIMITS = { app: 60, dispatch: 240, ip: 3000, raw: 90, old: 600, bad: 40, probe: 10, rawall: 900, newkey: 60 };
const keys = new Map();                              // session keys of dispatchers the server has accepted
const MAX_BODY = 64000;
const hits = new Map();                              // best effort, per Worker instance

function count(key, limit) {
  const minute = Math.floor(Date.now() / 60000), k = key + ':' + minute, n = (hits.get(k) || 0) + 1; hits.set(k, n);
  if (hits.size > 20000) for (const x of hits.keys()) if (!x.endsWith(':' + minute)) hits.delete(x);
  return n <= limit;
}
function peek(key) { return hits.get(key + ':' + Math.floor(Date.now() / 60000)) || 0; }
function rate(req, kind, body, proven) {
  const ip = req.headers.get('CF-Connecting-IP') || 'x';
  if (proven !== 1 && peek('bad:' + ip) >= LIMITS.bad) return false;
  if (kind === 'app' && (proven === 0 && !count('raw:' + ip, LIMITS.raw) || proven === 2 && !count('old:' + ip, LIMITS.old))) return false;
  if (kind === 'app' && proven === 0 && !count('rawall', LIMITS.rawall)) return false;
  const m = /%22id%22%3A(\d{1,16})/i.exec(body), t = /"token"\s*:\s*"([A-Za-z0-9_-]{8,16})/.exec(body);
  const who = m ? m[1] : t ? t[1] : '-';
  return count(kind + ':' + ip + ':' + who, LIMITS[kind]) && count('ip:' + ip, LIMITS.ip);
}
// Compared in constant time.
function same(a, b) { a = String(a || ''); b = String(b || ''); let d = a.length ^ b.length; for (let i = 0; i < b.length; i++) d |= (a.charCodeAt(i % Math.max(1, a.length)) || 0) ^ b.charCodeAt(i); return d === 0 && b.length > 0; }
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2, '0')).join('');
// The key «this came through the proxy» — made from the shared secret, the secret itself is never sent to the server.
let pkMemo = null;
async function proxyKey(env) {
  if (!env.TG_SECRET) return '';
  if (!pkMemo || pkMemo.s !== env.TG_SECRET) pkMemo = { s: env.TG_SECRET, k: hex(await crypto.subtle.digest('SHA-256', new TextEncoder().encode('proxy|' + env.TG_SECRET))).slice(0, 40) };
  return pkMemo.k;
}
// ----- The signature of Telegram (Ed25519), checked here, before anything is spent on the server -----
// Telegram signs the data of every opened application; its public key is published by Telegram. Any problem → «not proven», never a refusal.
const TG_KEY = 'e7bf03a2fa4602af4580703d88dda5bb59f32ed8b02a56c187fe7d34caed242d';
let botMemo = { id: '', at: 0 }, keyMemo = null;
const proven = new Map();
async function botId(env) {
  if (env.BOT_ID) return String(env.BOT_ID);
  if (botMemo.id && Date.now() - botMemo.at < 6 * 3600000) return botMemo.id;
  if (Date.now() - botMemo.at < 60000) return botMemo.id;
  botMemo.at = Date.now();
  const r = await forward(env, '?api=bot', '{}', 'text/plain;charset=UTF-8');
  try { const j = JSON.parse(r.text); if (j.ok && /^\d{5,16}$/.test(j.bot)) botMemo.id = j.bot; } catch (e) {}
  return botMemo.id;
}
// 1 — genuine · 0 — forged or too old · 2 — an old Telegram that does not send this signature · 3 — cannot be checked right now
async function genuine(env, body) {
  let init; try { init = JSON.parse(body).initData; } catch (e) { return 0; }
  if (typeof init !== 'string' || init.length < 40 || init.length > 6000) return 0;
  const p = new URLSearchParams(init), sig = p.get('signature'), at = Number(p.get('auth_date')) * 1000;
  if (!at || Date.now() - at > 6 * 3600000) return 0;
  if (!sig) return 2;
  if (proven.has(sig)) return proven.get(sig) === init ? 1 : 0;
  try {
    const id = await botId(env); if (!id) return 3;
    p.delete('hash'); p.delete('signature');
    const text = id + ':WebAppData\n' + [...p.entries()].map(([k, v]) => k + '=' + v).sort().join('\n');
    if (!keyMemo) keyMemo = await crypto.subtle.importKey('raw', Uint8Array.from((env.TG_TEST_KEY || TG_KEY).match(/../g), x => parseInt(x, 16)), { name: 'Ed25519' }, false, ['verify']);
    let raw; try { raw = Uint8Array.from(atob(sig.replace(/-/g, '+').replace(/_/g, '/')), c => c.charCodeAt(0)); } catch (e) { return 0; }
    if (!await crypto.subtle.verify({ name: 'Ed25519' }, keyMemo, raw, new TextEncoder().encode(text))) return 0;
    if (proven.size > 5000) proven.clear(); proven.set(sig, init); return 1;
  } catch (e) { return 3; }
}
function stale(body) {
  try { const at = Number(new URLSearchParams(JSON.parse(body).initData).get('auth_date')) * 1000; return at > 0 && Date.now() - at > 6 * 3600000 + 60000; } catch (e) { return false; }
}
const SECURITY = {
  'Permissions-Policy': 'camera=(), microphone=(), payment=(), usb=(), geolocation=(self)',
  'Cross-Origin-Resource-Policy': 'cross-origin',
  'X-Content-Type-Options': 'nosniff',
  'Referrer-Policy': 'no-referrer',
  'Strict-Transport-Security': 'max-age=31536000',
  'Cache-Control': 'no-store'
};
function reply(body, status, type, extra) {
  return new Response(body, { status, headers: { 'Content-Type': type || 'text/plain;charset=UTF-8', ...SECURITY, ...(extra || {}) } });
}
const json = (o, extra) => reply(JSON.stringify(o), 200, 'application/json;charset=UTF-8', extra);
function cors(req, env, url) {
  const origin = req.headers.get('Origin') || '';
  let pages = ''; try { pages = env.PAGES_URL ? new URL(env.PAGES_URL).origin : ''; } catch (e) {}
  return origin && (origin === url.origin || origin === pages) ? { 'Access-Control-Allow-Origin': origin, 'Vary': 'Origin' } : {};
}
async function forward(env, query, body, type) {
  if (!/^https:\/\/[^\s]+\/exec$/.test(env.ORIGIN_URL || '')) return { status: 503, text: '{"ok":false,"error":"BUSY"}' };
  try {
    const pk = await proxyKey(env);
    const r = await fetch(env.ORIGIN_URL + query + (pk ? '&pk=' + pk : ''), { method: 'POST', body, headers: { 'Content-Type': type }, redirect: 'follow' });
    return { status: r.status, text: await r.text() };
  } catch (e) { return { status: 502, text: '' }; }
}
async function page(env, file) {
  const base = String(env.PAGES_URL || '').replace(/\/+$/, '');
  if (!/^https:\/\//.test(base)) return reply('Not found', 404);
  const r = await fetch(base + '/' + file, { cf: { cacheTtl: 300 } });
  if (!r.ok) return reply('Not found', 404);
  // Only our own headers go out: nothing tells where the page is stored.
  return reply(await r.text(), 200, 'text/html;charset=UTF-8', {
    'Cache-Control': 'public, max-age=300',
    'Content-Security-Policy': "frame-ancestors 'self' https://web.telegram.org https://*.telegram.org"
  });
}

// v2.15: pictures and short videos that live next to the pages (folder «media», and own background photos bg-*.jpg).
// The phone may ask for a part of a video (Range) — it is passed on, so videos start fast and loop smoothly.
async function media(env, req, file) {
  const base = String(env.PAGES_URL || '').replace(/\/+$/, '');
  if (!/^https:\/\//.test(base)) return reply('Not found', 404);
  const range = req.headers.get('Range');
  const r = await fetch(base + '/' + file, { headers: range ? { Range: range } : {}, cf: { cacheTtl: 86400, cacheEverything: true } });
  if (!r.ok && r.status !== 206) return reply('Not found', 404);
  const type = /\.mp4$/.test(file) ? 'video/mp4' : /\.webm$/.test(file) ? 'video/webm' : 'image/jpeg';
  const extra = { 'Cache-Control': 'public, max-age=86400', 'Accept-Ranges': 'bytes' };
  for (const k of ['Content-Range', 'Content-Length']) { const v = r.headers.get(k); if (v) extra[k] = v; }
  return new Response(r.body, { status: r.status, headers: { 'Content-Type': type, 'X-Content-Type-Options': 'nosniff', 'Referrer-Policy': 'no-referrer', ...extra } });
}

export default {
  async fetch(req, env) {
    const url = new URL(req.url);
    if (url.pathname === '/exec') {
      if (req.method === 'OPTIONS') return reply('', 204, '', { ...cors(req, env, url), 'Access-Control-Allow-Methods': 'POST', 'Access-Control-Allow-Headers': 'Content-Type', 'Access-Control-Max-Age': '86400' });
      if (req.method !== 'POST') return reply('Not found', 404);
      if (Number(req.headers.get('Content-Length') || 0) > MAX_BODY) return reply('Too large', 413);
      const body = await req.text(); if (body.length > MAX_BODY) return reply('Too large', 413);
      const hook = url.searchParams.get('hook'), api = url.searchParams.get('api');
      if (hook) {
        // Telegram sends the secret header; the one-time setup check (a probe) is verified by the server itself.
        const fromTelegram = !!env.TG_SECRET && same(req.headers.get('X-Telegram-Bot-Api-Secret-Token'), env.TG_SECRET);
        if (!fromTelegram && (body.length > 2000 || !/"probe"\s*:\s*"olmaliq-v200"/.test(body) || !count('probe:' + (req.headers.get('CF-Connecting-IP') || 'x'), LIMITS.probe))) return reply('OK', 200);
        if (!/^[A-Za-z0-9_-]{48,128}$/.test(hook)) return reply('OK', 200);
        // v2.21 «wr=1»: the server may put its answer right into the reply — Telegram takes it from here, and the server does
        // not spend one of its daily calls on it.
        const r = await forward(env, '?hook=' + encodeURIComponent(hook) + (fromTelegram ? '&wr=1' : ''), body, 'application/json');
        if (fromTelegram && r.status < 400 && /^\{"method":"(sendMessage|setMessageReaction|answerCallbackQuery)"/.test(r.text)) return reply(r.text, 200, 'application/json;charset=UTF-8');
        // A server error is passed on, so Telegram delivers the update again later instead of losing it.
        return reply(r.status < 400 ? r.text : 'Retry', r.status < 400 ? 200 : 502);
      }
      if (api === 'app' || api === 'dispatch') {
        const headers = cors(req, env, url);
        if (body.length > 20000 || !/^\s*\{/.test(body)) return json({ ok: false, error: 'BAD' }, headers);
        const real = await genuine(env, body);
        // Data older than 6 hours is refused by the server anyway: say it here, the server is not disturbed.
        if (api === 'app' && stale(body)) return json({ ok: false, error: 'AUTH' }, headers);
        const key = api === 'dispatch' ? (/"token"\s*:\s*"([A-Za-z0-9_-]{16,128})"/.exec(body) || [])[1] || '' : '';
        if (key && !keys.has(key) && !count('newkey:' + (req.headers.get('CF-Connecting-IP') || 'x'), LIMITS.newkey)) return json({ ok: false, error: 'RATE' }, headers);
        if (!rate(req, api, body, real)) return json({ ok: false, error: 'RATE' }, headers);
        const r = await forward(env, '?api=' + api, body, 'text/plain;charset=UTF-8');
        if (r.status >= 400 || !/^\s*\{/.test(r.text)) return json({ ok: false, error: 'BUSY' }, headers);
        if (key && /^\{"ok":true/.test(r.text)) { if (keys.size > 500) keys.clear(); keys.set(key, 1); }
        if (real !== 1 && r.text.length < 400 && /"error":"(AUTH|BAD|[^"]*(подпис|Сессия|сесси|Войдите|вход)[^"]*)"/i.test(r.text)) count('bad:' + (req.headers.get('CF-Connecting-IP') || 'x'), 1);
        return reply(r.text, 200, 'application/json;charset=UTF-8', headers);
      }
      return reply('Not found', 404);
    }
    if (req.method === 'GET' && (url.pathname === '/app' || url.pathname === '/app.html')) return page(env, 'app.html');
    if (req.method === 'GET' && (url.pathname === '/panel' || url.pathname === '/panel/')) return page(env, 'index.html');
    if (req.method === 'GET' && (url.pathname === '/terms' || url.pathname === '/terms.html')) return page(env, 'terms.html');
    if (req.method === 'GET' && (url.pathname === '/home' || url.pathname === '/home.html')) return page(env, 'home.html');
    if (req.method === 'GET' && /^\/(media\/[A-Za-z0-9._-]{1,60}\.(mp4|webm|jpg)|bg-(morning|day|evening|night)\.jpg)$/.test(url.pathname)) return media(env, req, url.pathname.slice(1));
    return reply('Not found', 404);
  }
};
