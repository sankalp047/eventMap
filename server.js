'use strict';
// Seating map server: serves index.html behind an access code and keeps one shared copy of the map.
// No dependencies. Settings (environment variables):
//   ACCESS_CODE  required  people with this code can view and edit
//   VIEW_CODE    optional  people with this code can only view
//   DATA_DIR     optional  folder for the saved map (on Render: the persistent disk's mount path)
//   PORT         optional  defaults to 3000
const http = require('http'), fs = require('fs'), path = require('path'), crypto = require('crypto');

const PORT = process.env.PORT || 3000;
const DATA_DIR = process.env.DATA_DIR || path.join(__dirname, 'data');
const EDIT_CODE = (process.env.ACCESS_CODE || '').trim();
const VIEW_CODE = (process.env.VIEW_CODE || '').trim();
if (!EDIT_CODE) { console.error('Set the ACCESS_CODE environment variable before starting.'); process.exit(1); }

fs.mkdirSync(DATA_DIR, {recursive: true});
const FILE = path.join(DATA_DIR, 'seating.json');
let state = {rev: 1, title: null, tables: {}};
try { Object.assign(state, JSON.parse(fs.readFileSync(FILE, 'utf8'))); } catch (e) { /* first run */ }

let saveTimer = null;
function saveNow() {
  clearTimeout(saveTimer); saveTimer = null;
  const tmp = FILE + '.tmp';
  fs.writeFileSync(tmp, JSON.stringify(state));
  fs.renameSync(tmp, FILE);
}
function save() { if (!saveTimer) saveTimer = setTimeout(saveNow, 200); }
for (const sig of ['SIGTERM', 'SIGINT']) process.on(sig, () => { if (saveTimer) saveNow(); process.exit(0); });

// Sessions: a signed cookie. Changing a code signs everyone out.
const SECRET = crypto.createHash('sha256').update(['masti', EDIT_CODE, VIEW_CODE, process.env.SESSION_SECRET || ''].join('|')).digest();
const sign = role => role + '.' + crypto.createHmac('sha256', SECRET).update(role).digest('hex');
const same = (a, b) => { const x = Buffer.from(String(a)), y = Buffer.from(String(b)); return x.length === y.length && crypto.timingSafeEqual(x, y); };
function roleOf(req) {
  const m = /(?:^|;\s*)sid=([^;]+)/.exec(req.headers.cookie || '');
  if (!m) return null;
  for (const role of ['edit', 'view']) if (same(m[1], sign(role))) return role;
  return null;
}

const attempts = new Map();   // ip -> [count, windowStart]
function tooMany(ip) {
  const now = Date.now(), a = attempts.get(ip);
  if (!a || now - a[1] > 60000) { attempts.set(ip, [1, now]); return false; }
  return ++a[0] > 10;
}

function cleanTable(d) {
  const out = {name: '', note: '', color: '', status: 'sold', price: 0, guests: Array(10).fill('')};
  if (!d || typeof d !== 'object') return null;
  if (typeof d.name === 'string') out.name = d.name.slice(0, 40);
  if (typeof d.note === 'string') out.note = d.note.slice(0, 200);
  if (typeof d.color === 'string' && /^#[0-9a-f]{6}$/i.test(d.color)) out.color = d.color;
  if (d.status === 'available') out.status = 'available';
  if (Number.isFinite(d.price) && d.price >= 0 && d.price <= 100000) out.price = d.price;
  if (Array.isArray(d.guests)) out.guests = out.guests.map((_, i) => typeof d.guests[i] === 'string' ? d.guests[i].slice(0, 60) : '');
  return out;
}

function readBody(req, limit) {
  return new Promise((resolve, reject) => {
    let size = 0; const parts = [];
    req.on('data', c => { size += c.length; if (size > limit) { reject(new Error('too large')); req.destroy(); } else parts.push(c); });
    req.on('end', () => resolve(Buffer.concat(parts).toString('utf8')));
    req.on('error', reject);
  });
}
const send = (res, code, body, headers) => { res.writeHead(code, Object.assign({'Cache-Control': 'no-store', 'X-Content-Type-Options': 'nosniff'}, headers)); res.end(body); };
const json = (res, code, obj) => send(res, code, JSON.stringify(obj), {'Content-Type': 'application/json; charset=utf-8'});

const loginPage = failed => `<!DOCTYPE html><html lang="en"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width, initial-scale=1">
<meta name="robots" content="noindex"><title>Seating map</title>
<style>body{margin:0;min-height:100vh;display:grid;place-items:center;background:#F3F0F7;color:#1D1626;font:15px/1.45 "Helvetica Neue",Arial,sans-serif}
form{background:#fff;border:1px solid #DAD3E4;border-radius:14px;padding:26px;width:min(340px,90vw);display:grid;gap:12px}
h1{font-size:21px;margin:0}p{margin:0;color:#685E77}.bad{color:#B4231F}
input,button{font:inherit;padding:10px 12px;border-radius:9px;border:1px solid #DAD3E4}
button{background:#8A1C5B;border-color:#8A1C5B;color:#fff;font-weight:600;cursor:pointer}</style></head>
<body><form method="post" action="/login"><h1>Seating map</h1><p>Enter the access code you were given.</p>
${failed ? '<p class="bad">That code did not work. Check it and try again.</p>' : ''}
<input type="password" name="code" aria-label="Access code" placeholder="Access code" required autofocus>
<button type="submit">Open the map</button></form></body></html>`;

http.createServer(async (req, res) => {
  try {
    const url = new URL(req.url, 'http://x'), p = url.pathname;
    if (p === '/healthz') return send(res, 200, 'ok redesign');

    if (p === '/login' && req.method === 'POST') {
      const ip = (req.headers['x-forwarded-for'] || req.socket.remoteAddress || '').split(',')[0].trim();
      if (tooMany(ip)) return send(res, 429, 'Too many tries. Wait a minute and try again.');
      const code = (new URLSearchParams(await readBody(req, 2000)).get('code') || '').trim();
      const role = same(code, EDIT_CODE) ? 'edit' : (VIEW_CODE && same(code, VIEW_CODE)) ? 'view' : null;
      if (!role) return send(res, 303, '', {Location: '/?e=1'});
      const secure = req.headers['x-forwarded-proto'] === 'https' ? '; Secure' : '';
      return send(res, 303, '', {Location: '/', 'Set-Cookie': `sid=${sign(role)}; HttpOnly; SameSite=Lax; Path=/; Max-Age=2592000${secure}`});
    }
    if (p === '/logout') return send(res, 303, '', {Location: '/', 'Set-Cookie': 'sid=; HttpOnly; SameSite=Lax; Path=/; Max-Age=0'});

    const role = roleOf(req);
    if (!role) {
      if (p.startsWith('/api/')) return json(res, 401, {error: 'sign in'});
      if (p === '/') return send(res, 200, loginPage(url.searchParams.has('e')), {'Content-Type': 'text/html; charset=utf-8'});
      return send(res, 303, '', {Location: '/'});
    }

    if (p === '/' && req.method === 'GET')
      return send(res, 200, fs.readFileSync(path.join(__dirname, 'index.html')), {'Content-Type': 'text/html; charset=utf-8', 'X-Robots-Tag': 'noindex'});

    if (p === '/api/state' && req.method === 'GET') {
      if (Number(url.searchParams.get('rev')) === state.rev) return send(res, 204, '');
      return json(res, 200, {rev: state.rev, title: state.title, tables: state.tables, canEdit: role === 'edit'});
    }

    if (req.method === 'PUT' && p.startsWith('/api/')) {
      if (role !== 'edit') return json(res, 403, {error: 'view only'});
      if (!(req.headers['content-type'] || '').includes('application/json')) return json(res, 400, {error: 'json only'});
      let body; try { body = JSON.parse(await readBody(req, 20000)); } catch (e) { return json(res, 400, {error: 'bad body'}); }
      const m = /^\/api\/table\/(\d{1,2})$/.exec(p);
      if (m && +m[1] >= 1 && +m[1] <= 53) {
        const t = cleanTable(body); if (!t) return json(res, 400, {error: 'bad table'});
        state.tables[+m[1]] = t;
      } else if (p === '/api/title' && body && typeof body.title === 'string') {
        state.title = body.title.slice(0, 80);
      } else return json(res, 404, {error: 'not found'});
      state.rev++; save();
      return json(res, 200, {rev: state.rev});
    }
    return send(res, 404, 'Not found');
  } catch (e) {
    console.error(e); try { send(res, 500, 'Something went wrong.'); } catch (_) {}
  }
}).listen(PORT, () => console.log('Seating map running on port ' + PORT));
