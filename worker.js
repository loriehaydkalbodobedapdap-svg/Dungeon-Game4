// Pixel Crypt API v2: Cloudflare Worker + D1 database ("lorie").
// The game (public/index.html) and admin page (public/admin.html) are served as static assets; this worker handles /api/*.
// Tables are created automatically on the first request. Every table starts with pc_ so it can share the D1 database with other projects.
//
// PLAYER API                                   ADMIN API (header x-admin-key = your ADMIN_KEY secret)
//  GET    /api/ping                             GET/POST/PUT/DELETE /api/admin/users
//  GET    /api/leaderboard                      GET/POST/PUT/DELETE /api/admin/records
//  GET    /api/stages        (world records)    GET/POST/PUT/DELETE /api/admin/stages
//  POST   /api/register | /api/login            GET/DELETE          /api/admin/runs
//  POST   /api/logout                           GET                 /api/admin/stats
//  GET    /api/me                               POST                /api/admin/sql, /api/admin/cleanup
//  POST   /api/run  /api/sync
//  GET    /api/runs   DELETE /api/runs
//  PUT    /api/account/password | /api/account/rename
//  DELETE /api/account/records | /api/account

const SCHEMA = [
`CREATE TABLE IF NOT EXISTS pc_users(
  k TEXT PRIMARY KEY, name TEXT NOT NULL, salt TEXT NOT NULL, hash TEXT NOT NULL,
  iter INTEGER NOT NULL DEFAULT 100000, created INTEGER NOT NULL,
  fails INTEGER NOT NULL DEFAULT 0, lockto INTEGER NOT NULL DEFAULT 0)`,
`CREATE TABLE IF NOT EXISTS pc_sessions(t TEXT PRIMARY KEY, k TEXT NOT NULL, exp INTEGER NOT NULL)`,
`CREATE TABLE IF NOT EXISTS pc_runs(
  id INTEGER PRIMARY KEY AUTOINCREMENT, k TEXT NOT NULL, name TEXT NOT NULL, hero TEXT,
  room INTEGER, score INTEGER, kills INTEGER, gems INTEGER, ts INTEGER)`,
`CREATE INDEX IF NOT EXISTS pc_runs_k ON pc_runs(k,ts)`,
`CREATE TABLE IF NOT EXISTS pc_records(
  k TEXT PRIMARY KEY, name TEXT, hero TEXT, score INTEGER NOT NULL DEFAULT 0, room INTEGER NOT NULL DEFAULT 0,
  kills INTEGER NOT NULL DEFAULT 0, gems INTEGER NOT NULL DEFAULT 0, boss INTEGER NOT NULL DEFAULT 0,
  runs INTEGER NOT NULL DEFAULT 0, updated INTEGER)`,
`CREATE INDEX IF NOT EXISTS pc_records_score ON pc_records(score DESC)`,
// NEW: one row per player per stage (room): their fastest clear time and most kills in that stage
`CREATE TABLE IF NOT EXISTS pc_stages(
  k TEXT NOT NULL, name TEXT NOT NULL, room INTEGER NOT NULL, best_time INTEGER NOT NULL,
  best_kills INTEGER NOT NULL DEFAULT 0, clears INTEGER NOT NULL DEFAULT 1, updated INTEGER,
  PRIMARY KEY(k,room))`,
`CREATE INDEX IF NOT EXISTS pc_stages_room ON pc_stages(room,best_time)`,
`CREATE TABLE IF NOT EXISTS pc_save(k TEXT PRIMARY KEY, data TEXT NOT NULL, updated INTEGER)`,
`CREATE TABLE IF NOT EXISTS pc_reg(ip TEXT, ts INTEGER)`];

const HEROES = ['Yuki','Violet','Pip','Grum','Ember','Brak','Lumen','Azur','Rook','Nyx','Sol','Thorn'];
const SHOP = ['hp','pw','sp','fc','lk','rs'];
const NAME_RE = /^[A-Za-z0-9_]{3,12}$/;
const TABLES_BY_USER = ['pc_sessions','pc_runs','pc_records','pc_save','pc_stages']; // tables that hold rows per user key "k"

let ready = null;
const enc = new TextEncoder();
const now = () => Date.now();
const hex = b => [...new Uint8Array(b)].map(x => x.toString(16).padStart(2,'0')).join('');
const rnd = n => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha = async s => hex(await crypto.subtle.digest('SHA-256', enc.encode(s)));
const J = (d, s = 200) => new Response(JSON.stringify(d), { status: s, headers: { 'content-type': 'application/json', 'cache-control': 'no-store', 'x-content-type-options': 'nosniff' } });
const bad = (m, s = 400) => J({ error: m }, s);
const same = (a, b) => a.length == b.length && [...a].reduce((x, c, i) => x | (c.charCodeAt(0) ^ b.charCodeAt(i)), 0) == 0;
const int = (v, max) => Number.isInteger(v) && v >= 0 && v <= max;
const clamp = (v, max) => Math.min(max, Math.max(0, Math.floor(+v) || 0));
const tok = req => (req.headers.get('authorization') || '').replace(/^Bearer /, '');
class HttpError extends Error { constructor(m, s = 400) { super(m); this.status = s } }

// Free plan has a tiny CPU budget. If login/register hits CPU-limit errors, add a variable PBKDF2_ITER (e.g. 20000) in the worker settings.
const iterOf = env => Math.min(100000, Math.max(1000, parseInt(env.PBKDF2_ITER) || 100000));
async function pbk(pw, salt, iter) {
  const k = await crypto.subtle.importKey('raw', enc.encode(pw), 'PBKDF2', false, ['deriveBits']);
  return hex(await crypto.subtle.deriveBits({ name: 'PBKDF2', salt: enc.encode(salt), iterations: iter, hash: 'SHA-256' }, k, 256));
}

/* ---------- sessions ---------- */
async function who(req, env) {
  const t = tok(req);
  return t ? env.DB.prepare('SELECT u.k,u.name FROM pc_sessions s JOIN pc_users u ON u.k=s.k WHERE s.t=? AND s.exp>?').bind(await sha(t), now()).first() : null;
}
async function newSession(env, k) {
  const t = rnd(32);
  await env.DB.batch([
    env.DB.prepare('INSERT INTO pc_sessions(t,k,exp) VALUES(?,?,?)').bind(await sha(t), k, now() + 30 * 864e5),
    env.DB.prepare('DELETE FROM pc_sessions WHERE exp<?').bind(now())]);
  return t;
}

/* ---------- READ: everything the game needs for one player ---------- */
async function state(env, k) {
  const [r, s, st] = await Promise.all([
    env.DB.prepare('SELECT hero,score,room,kills,gems,boss,runs FROM pc_records WHERE k=?').bind(k).first(),
    env.DB.prepare('SELECT data FROM pc_save WHERE k=?').bind(k).first(),
    env.DB.prepare('SELECT room,best_time,best_kills,clears FROM pc_stages WHERE k=? ORDER BY room LIMIT 500').bind(k).all()]);
  return { rec: r || {}, save: s ? JSON.parse(s.data) : {}, stages: st.results };
}

/* ---------- CREATE: a user ---------- */
async function createUser(env, nm, pw) {
  if (!NAME_RE.test(nm)) throw new HttpError('Username: 3-12 letters, numbers or _');
  if (pw.length < 6 || pw.length > 72) throw new HttpError('Password must be 6-72 characters');
  const k = nm.toLowerCase();
  if (await env.DB.prepare('SELECT 1 x FROM pc_users WHERE k=?').bind(k).first()) throw new HttpError('That username is taken', 409);
  const salt = rnd(16), iter = iterOf(env);
  await env.DB.prepare('INSERT INTO pc_users(k,name,salt,hash,iter,created) VALUES(?,?,?,?,?,?)').bind(k, nm, salt, await pbk(pw, salt, iter), iter, now()).run();
  return k;
}

/* ---------- UPDATE: password + username (the username is the key, so every table is re-keyed in one transaction) ---------- */
async function setPassword(env, k, pw, keepToken) {
  if (pw.length < 6 || pw.length > 72) throw new HttpError('Password must be 6-72 characters');
  const salt = rnd(16), iter = iterOf(env);
  await env.DB.batch([
    env.DB.prepare('UPDATE pc_users SET salt=?,hash=?,iter=?,fails=0,lockto=0 WHERE k=?').bind(salt, await pbk(pw, salt, iter), iter, k),
    env.DB.prepare('DELETE FROM pc_sessions WHERE k=? AND t<>?').bind(k, keepToken || '')]); // log out every other device
}
async function renameUser(env, oldK, newName) {
  if (!NAME_RE.test(newName)) throw new HttpError('Username: 3-12 letters, numbers or _');
  const nk = newName.toLowerCase();
  if (nk != oldK && await env.DB.prepare('SELECT 1 x FROM pc_users WHERE k=?').bind(nk).first()) throw new HttpError('That username is taken', 409);
  await env.DB.batch([
    env.DB.prepare('UPDATE pc_users SET k=?,name=? WHERE k=?').bind(nk, newName, oldK),
    env.DB.prepare('UPDATE pc_sessions SET k=? WHERE k=?').bind(nk, oldK),
    env.DB.prepare('UPDATE pc_runs SET k=?,name=? WHERE k=?').bind(nk, newName, oldK),
    env.DB.prepare('UPDATE pc_records SET k=?,name=? WHERE k=?').bind(nk, newName, oldK),
    env.DB.prepare('UPDATE pc_save SET k=? WHERE k=?').bind(nk, oldK),
    env.DB.prepare('UPDATE pc_stages SET k=?,name=? WHERE k=?').bind(nk, newName, oldK)]);
  return newName;
}

/* ---------- DELETE: a user and everything they own, or just their records ---------- */
const deleteUser = (env, k) => env.DB.batch([
  ...TABLES_BY_USER.map(t => env.DB.prepare(`DELETE FROM ${t} WHERE k=?`).bind(k)),
  env.DB.prepare('DELETE FROM pc_users WHERE k=?').bind(k)]);
const resetRecords = (env, k) => env.DB.batch(['pc_stages', 'pc_runs', 'pc_records'].map(t => env.DB.prepare(`DELETE FROM ${t} WHERE k=?`).bind(k)));

async function checkPassword(env, k, pw) {
  const u = await env.DB.prepare('SELECT salt,hash,iter FROM pc_users WHERE k=?').bind(k).first();
  if (!u || !same(await pbk(String(pw || '').slice(0, 72), u.salt, u.iter || 100000), u.hash)) throw new HttpError('Wrong password', 401);
}

/* ---------- RUNS + STAGES ---------- */
// The client sends one entry per CLEARED room: {r: room, t: seconds spent in it, k: kills in it}. We sanity-check them.
function cleanStages(a, room, kills) {
  if (a === undefined) return [];
  if (!Array.isArray(a) || a.length > 500) return null;
  const seen = new Set(), out = []; let sum = 0;
  for (const s of a) {
    if (!s || !int(s.r, 500) || s.r < 1 || s.r >= room || seen.has(s.r) || !int(s.t, 3600) || s.t < 1 || !int(s.k, 60)) return null;
    seen.add(s.r); sum += s.k; out.push({ r: s.r, t: s.t, k: s.k });
  }
  return sum <= kills ? out : null;
}
// One statement upserts every stage of a run (json_each turns the JSON array into rows, so there is no 100-parameter limit)
const UPSERT_STAGES = `INSERT INTO pc_stages(k,name,room,best_time,best_kills,clears,updated)
  SELECT ?1, ?2, json_extract(value,'$.r'), json_extract(value,'$.t'), json_extract(value,'$.k'), 1, ?3 FROM json_each(?4) WHERE true
  ON CONFLICT(k,room) DO UPDATE SET best_time=MIN(best_time,excluded.best_time), best_kills=MAX(best_kills,excluded.best_kills), clears=clears+1, updated=excluded.updated`;

async function postRun(env, me, b) {
  const r = b.room, ki = b.kills, g = b.gems, bs = b.boss || 0;
  if (!HEROES.includes(b.hero) || !int(r, 500) || r < 1 || !int(ki, 20000) || !int(g, 60000) || !int(bs, 100) || b.score !== ki * 10 + (r - 1) * 50 + g * 2) throw new HttpError('Invalid run');
  if (ki > r * 30 || g > ki * 2 + bs * 8 + 10 || bs > Math.floor(r / 5)) throw new HttpError('Implausible run');
  const st = cleanStages(b.stages, r, ki);
  if (st === null) throw new HttpError('Invalid stage data');
  const last = await env.DB.prepare('SELECT MAX(ts) t FROM pc_runs WHERE k=?').bind(me.k).first();
  if (last && last.t && now() - last.t < 8000) throw new HttpError('Slow down: runs must be at least 8 seconds apart', 429);
  const t = now();
  const batch = [
    env.DB.prepare('INSERT INTO pc_runs(k,name,hero,room,score,kills,gems,ts) VALUES(?,?,?,?,?,?,?,?)').bind(me.k, me.name, b.hero, r, b.score, ki, g, t),
    env.DB.prepare(`INSERT INTO pc_records(k,name,hero,score,room,kills,gems,boss,runs,updated) VALUES(?,?,?,?,?,?,?,?,1,?)
      ON CONFLICT(k) DO UPDATE SET hero=CASE WHEN excluded.score>score THEN excluded.hero ELSE hero END, score=MAX(score,excluded.score),
      room=MAX(room,excluded.room), kills=MAX(kills,excluded.kills), gems=MAX(gems,excluded.gems), boss=boss+excluded.boss, runs=runs+1, updated=excluded.updated`)
      .bind(me.k, me.name, b.hero, b.score, r, ki, g, bs, t)];
  if (st.length) batch.push(env.DB.prepare(UPSERT_STAGES).bind(me.k, me.name, t, JSON.stringify(st)));
  await env.DB.batch(batch);
}

/* ---------- SYNC (gold, shop, quests) ---------- */
async function sync(env, me, body) {
  const c = body.save && typeof body.save == 'object' ? body.save : {}, o = (await state(env, me.k)).save,
    eco = (+c.gts || 0) >= (+o.gts || 0)
      ? { gold: clamp(c.gold, 1e7), shop: Object.fromEntries(SHOP.map(k => [k, clamp((c.shop || {})[k], 5)])), gts: clamp(c.gts, 9e15) }
      : { gold: o.gold || 0, shop: o.shop || {}, gts: o.gts || 0 },
    q = { ...(o.q || {}) };
  for (const k in (c.q || {})) if (/^[a-z_]{1,16}$/.test(k)) q[k] = Math.max(q[k] || 0, clamp(c.q[k], 1e6));
  const un = (a, b, f) => [...new Set([...(a || []), ...(Array.isArray(b) ? b : [])].filter(f))].slice(0, 40),
    save = { ...eco, q, qd: un(o.qd, c.qd, x => /^[a-z]$/.test(x)), pl: un(o.pl, c.pl, x => HEROES.includes(x)) };
  await env.DB.prepare('INSERT INTO pc_save(k,data,updated) VALUES(?,?,?) ON CONFLICT(k) DO UPDATE SET data=excluded.data,updated=excluded.updated').bind(me.k, JSON.stringify(save), now()).run();
  return { save, rec: (await state(env, me.k)).rec };
}

/* ======================= ADMIN ======================= */
async function admin(req, env, p, m, body, url) {
  const key = env.ADMIN_KEY || '';
  if (key.length < 12) return bad('Admin is off. Set a secret named ADMIN_KEY (12+ characters).', 503);
  if (!same(req.headers.get('x-admin-key') || '', key)) return bad('Wrong admin key', 401);
  const q = url.searchParams, db = env.DB, uk = v => String(v || '').trim().toLowerCase();

  if (p == '/api/admin/stats' && m == 'GET')
    return J(await db.prepare(`SELECT (SELECT COUNT(*) FROM pc_users) users, (SELECT COUNT(*) FROM pc_runs) runs,
      (SELECT COUNT(*) FROM pc_stages) stage_rows, (SELECT COUNT(*) FROM pc_sessions WHERE exp>?) sessions,
      (SELECT MAX(score) FROM pc_records) top_score, (SELECT MAX(room) FROM pc_records) top_room`).bind(now()).first());

  /* USERS */
  if (p == '/api/admin/users') {
    if (m == 'GET') return J((await db.prepare(`SELECT u.k,u.name,u.created,u.fails,u.lockto,COALESCE(r.score,0) score,COALESCE(r.room,0) room,COALESCE(r.runs,0) runs
      FROM pc_users u LEFT JOIN pc_records r ON r.k=u.k WHERE u.k LIKE ? ORDER BY u.created DESC LIMIT 200`).bind('%' + uk(q.get('q')) + '%').all()).results);
    if (m == 'POST') { await createUser(env, String(body.username || '').trim(), String(body.password || '')); return J({ ok: true }) }
    const k = uk(body.k);
    if (!k || !await db.prepare('SELECT 1 x FROM pc_users WHERE k=?').bind(k).first()) return bad('No such user', 404);
    if (m == 'PUT') {
      if (body.password) await setPassword(env, k, String(body.password));
      if (body.unlock) await db.prepare('UPDATE pc_users SET fails=0,lockto=0 WHERE k=?').bind(k).run();
      if (body.username && String(body.username) != k) await renameUser(env, k, String(body.username).trim());
      return J({ ok: true });
    }
    if (m == 'DELETE') { await deleteUser(env, k); return J({ ok: true }) }
  }

  /* RECORDS (personal bests) */
  if (p == '/api/admin/records') {
    if (m == 'GET') return J((await db.prepare('SELECT k,name,hero,score,room,kills,gems,boss,runs FROM pc_records ORDER BY score DESC LIMIT 200').all()).results);
    const k = uk(body.k);
    if (m == 'DELETE') { await db.prepare('DELETE FROM pc_records WHERE k=?').bind(k).run(); return J({ ok: true }) }
    if (m == 'POST' || m == 'PUT') {
      const u = await db.prepare('SELECT name FROM pc_users WHERE k=?').bind(k).first(); if (!u) return bad('No such user', 404);
      await db.prepare(`INSERT INTO pc_records(k,name,hero,score,room,kills,gems,boss,runs,updated) VALUES(?,?,?,?,?,?,?,?,?,?)
        ON CONFLICT(k) DO UPDATE SET hero=excluded.hero,score=excluded.score,room=excluded.room,kills=excluded.kills,gems=excluded.gems,boss=excluded.boss,runs=excluded.runs,updated=excluded.updated`)
        .bind(k, u.name, HEROES.includes(body.hero) ? body.hero : null, clamp(body.score, 1e9), clamp(body.room, 500), clamp(body.kills, 2e4), clamp(body.gems, 6e4), clamp(body.boss, 100), clamp(body.runs, 1e6), now()).run();
      return J({ ok: true });
    }
  }

  /* STAGE RECORDS */
  if (p == '/api/admin/stages') {
    if (m == 'GET') {
      const room = parseInt(q.get('room')) || 0;
      return J((await db.prepare('SELECT k,name,room,best_time,best_kills,clears FROM pc_stages WHERE (?1=0 OR room=?1) ORDER BY room, best_time LIMIT 300').bind(room).all()).results);
    }
    if (m == 'DELETE') {
      const k = uk(body.k), room = parseInt(body.room) || 0;
      if (k && room) await db.prepare('DELETE FROM pc_stages WHERE k=? AND room=?').bind(k, room).run();
      else if (k) await db.prepare('DELETE FROM pc_stages WHERE k=?').bind(k).run();
      else if (room) await db.prepare('DELETE FROM pc_stages WHERE room=?').bind(room).run();
      else return bad('Give a user (k), a room, or both');
      return J({ ok: true });
    }
    if (m == 'POST' || m == 'PUT') {
      const k = uk(body.k), room = clamp(body.room, 500), u = await db.prepare('SELECT name FROM pc_users WHERE k=?').bind(k).first();
      if (!u) return bad('No such user', 404); if (room < 1) return bad('Room must be 1-500');
      await db.prepare(`INSERT INTO pc_stages(k,name,room,best_time,best_kills,clears,updated) VALUES(?,?,?,?,?,?,?)
        ON CONFLICT(k,room) DO UPDATE SET best_time=excluded.best_time,best_kills=excluded.best_kills,clears=excluded.clears,updated=excluded.updated`)
        .bind(k, u.name, room, Math.max(1, clamp(body.best_time, 3600)), clamp(body.best_kills, 60), Math.max(1, clamp(body.clears, 1e6)), now()).run();
      return J({ ok: true });
    }
  }

  /* RUN HISTORY */
  if (p == '/api/admin/runs') {
    if (m == 'GET') return J((await db.prepare('SELECT id,name,hero,room,score,kills,gems,ts FROM pc_runs WHERE (?1=\'\' OR k=?1) ORDER BY ts DESC LIMIT 100').bind(uk(q.get('k'))).all()).results);
    if (m == 'DELETE') {
      if (body.id) await db.prepare('DELETE FROM pc_runs WHERE id=?').bind(parseInt(body.id) || 0).run();
      else if (body.k) await db.prepare('DELETE FROM pc_runs WHERE k=?').bind(uk(body.k)).run();
      else return bad('Give a run id or a user (k)');
      return J({ ok: true });
    }
  }

  /* housekeeping: DELETE expired sessions and old sign-up log rows */
  if (p == '/api/admin/cleanup' && m == 'POST') {
    const a = await db.prepare('DELETE FROM pc_sessions WHERE exp<?').bind(now()).run(), b = await db.prepare('DELETE FROM pc_reg WHERE ts<?').bind(now() - 36e5).run();
    return J({ sessions_deleted: a.meta.changes, signups_deleted: b.meta.changes });
  }

  /* SQL console: one SELECT / INSERT / UPDATE / DELETE statement, pc_ tables only. DDL (CREATE/ALTER/DROP) goes in schema.sql / the D1 console. */
  if (p == '/api/admin/sql' && m == 'POST') {
    const sql = String(body.sql || '').trim().replace(/;+\s*$/, '');
    if (!sql || sql.includes(';')) return bad('Type one statement at a time');
    if (!['SELECT', 'INSERT', 'UPDATE', 'DELETE', 'WITH'].includes(sql.split(/\s+/)[0].toUpperCase())) return bad('Only SELECT, INSERT, UPDATE and DELETE are allowed here');
    if (/\b(?:from|join|into|update)\s+(?!pc_)[a-z_"`\[]/i.test(sql) || /sqlite_|pragma|attach/i.test(sql)) return bad('Only pc_ tables can be used here');
    const params = Array.isArray(body.params) ? body.params.slice(0, 20) : [], st = db.prepare(sql).bind(...params);
    if (/^(select|with)/i.test(sql)) { const r = await st.all(); return J({ rows: r.results.slice(0, 200), count: r.results.length }) }
    const r = await st.run(); return J({ changes: r.meta.changes, last_id: r.meta.last_row_id });
  }
  return bad('Not found', 404);
}

/* ======================= MAIN ======================= */
export default {
  async fetch(req, env) {
    const url = new URL(req.url), p = url.pathname, m = req.method;
    if (!p.startsWith('/api/')) return env.ASSETS ? env.ASSETS.fetch(req) : new Response('Not found', { status: 404 });
    try {
      ready = ready || env.DB.batch(SCHEMA.map(s => env.DB.prepare(s)))
        .then(() => env.DB.prepare('SELECT iter FROM pc_users LIMIT 1').first().catch(() => // older database: add the new column
          env.DB.prepare('ALTER TABLE pc_users ADD COLUMN iter INTEGER NOT NULL DEFAULT 100000').run()))
        .catch(e => { ready = null; throw e });
      await ready;

      if (p == '/api/ping') return J({ ok: true, app: 'pixelcrypt', v: 2 });
      if (m == 'GET' && p == '/api/leaderboard')
        return J((await env.DB.prepare('SELECT name,hero,room,score FROM pc_records ORDER BY score DESC LIMIT 10').all()).results);
      // World record per stage = the fastest best_time of each room
      if (m == 'GET' && p == '/api/stages')
        return J((await env.DB.prepare(`SELECT s.room,s.name,s.best_time FROM pc_stages s
          JOIN (SELECT room,MIN(best_time) best FROM pc_stages GROUP BY room) x ON x.room=s.room AND x.best=s.best_time
          GROUP BY s.room ORDER BY s.room LIMIT 100`).all()).results);

      let body = {};
      if (m != 'GET' && m != 'HEAD') {
        const t = await req.text(); if (t.length > 16384) return bad('Request too large', 413);
        try { body = JSON.parse(t || '{}') } catch (e) { return bad('Bad JSON') }
        if (!body || typeof body != 'object') body = {};
      }
      if (p.startsWith('/api/admin/')) return await admin(req, env, p, m, body, url);

      if (m == 'POST' && p == '/api/register') {
        const nm = String(body.username || '').trim(), ip = req.headers.get('cf-connecting-ip') || '?', since = now() - 36e5;
        if ((await env.DB.prepare('SELECT COUNT(*) n FROM pc_reg WHERE ip=? AND ts>?').bind(ip, since).first()).n >= 5) return bad('Too many sign-ups from your network. Try again later.', 429);
        const k = await createUser(env, nm, String(body.password || ''));
        await env.DB.batch([env.DB.prepare('INSERT INTO pc_reg(ip,ts) VALUES(?,?)').bind(ip, now()), env.DB.prepare('DELETE FROM pc_reg WHERE ts<?').bind(since)]);
        return J({ token: await newSession(env, k), name: nm });
      }
      if (m == 'POST' && p == '/api/login') {
        const k = String(body.username || '').trim().toLowerCase(), pw = String(body.password || '').slice(0, 72),
          u = await env.DB.prepare('SELECT * FROM pc_users WHERE k=?').bind(k).first();
        if (u && u.lockto > now()) return bad('Too many attempts. Wait a minute and try again.', 429);
        const h = await pbk(pw, u ? u.salt : '0'.repeat(32), u ? u.iter || 100000 : iterOf(env));
        if (!u || !same(h, u.hash)) {
          if (u) await env.DB.prepare(`UPDATE pc_users SET fails=CASE WHEN lockto>0 AND lockto<=?1 THEN 1 ELSE fails+1 END,
            lockto=CASE WHEN (CASE WHEN lockto>0 AND lockto<=?1 THEN 1 ELSE fails+1 END)>=5 THEN ?2 ELSE 0 END WHERE k=?3`).bind(now(), now() + 6e4, u.k).run();
          return bad('Wrong username or password', 401);
        }
        await env.DB.prepare('UPDATE pc_users SET fails=0,lockto=0 WHERE k=?').bind(k).run();
        return J({ token: await newSession(env, k), name: u.name });
      }

      const me = await who(req, env); if (!me) return bad('Not logged in', 401);
      if (m == 'GET' && p == '/api/me') return J(await state(env, me.k));
      if (m == 'POST' && p == '/api/logout') { await env.DB.prepare('DELETE FROM pc_sessions WHERE t=?').bind(await sha(tok(req))).run(); return J({ ok: true }) }
      if (m == 'POST' && p == '/api/run') { await postRun(env, me, body); return J(await state(env, me.k)) }
      if (m == 'POST' && p == '/api/sync') return J(await sync(env, me, body));
      if (m == 'GET' && p == '/api/runs')
        return J((await env.DB.prepare('SELECT id,hero,room,score,kills,gems,ts FROM pc_runs WHERE k=? ORDER BY ts DESC LIMIT 20').bind(me.k).all()).results);
      if (m == 'DELETE' && p == '/api/runs') { await env.DB.prepare('DELETE FROM pc_runs WHERE id=? AND k=?').bind(parseInt(body.id) || 0, me.k).run(); return J({ ok: true }) }

      if (m == 'PUT' && p == '/api/account/password') {
        await checkPassword(env, me.k, body.old);
        await setPassword(env, me.k, String(body.new || ''), await sha(tok(req)));
        return J({ ok: true });
      }
      if (m == 'PUT' && p == '/api/account/rename') {
        await checkPassword(env, me.k, body.password);
        return J({ name: await renameUser(env, me.k, String(body.username || '').trim()) });
      }
      if (m == 'DELETE' && p == '/api/account/records') { await checkPassword(env, me.k, body.password); await resetRecords(env, me.k); return J({ ok: true }) }
      if (m == 'DELETE' && p == '/api/account') { await checkPassword(env, me.k, body.password); await deleteUser(env, me.k); return J({ ok: true }) }
      return bad('Not found', 404);
    } catch (e) {
      if (e instanceof HttpError) return bad(e.message, e.status);
      if (/UNIQUE|constraint/i.test(String(e && e.message))) return bad('That username is taken', 409);
      console.error(e); return bad('Server error', 500);
    }
  }
};
