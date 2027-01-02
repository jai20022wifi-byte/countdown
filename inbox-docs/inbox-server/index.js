// INBOX ເອກະສານ — server for DigitalOcean App Platform.
// Same API as the old Google Apps Script (POST /api with { action, token, ... } → { ok, data | error }),
// so the web page works unchanged. Data: Postgres. Attachments: Spaces. Approved PDFs: Google Drive (via Apps Script relay).
const express = require('express');
const crypto = require('crypto');
const path = require('path');
const fs = require('fs');
const { Pool } = require('pg');
const webpush = require('web-push');
const { S3Client, PutObjectCommand, GetObjectCommand } = require('@aws-sdk/client-s3');

const ENV = process.env;
const SESSION_DAYS = 7;
const isQuote = d => !!d && d.type === 'income' && (d.fields || {}).kind === 'quote';   // ໃບສະເໜີລາຄາ: ບໍ່ແມ່ນບິນ — ບໍ່ວາງບິນ, ບໍ່ຮັບເງິນ, ບໍ່ເປັນໜີ້
const PAY_REPEAT = 'ຄ່າໃຊ້ຈ່າຍ ທາງລາວ', PAY_STRAND = 'ຄ່າລົດຕົກຄ້າງ';   // ຄ່າທີ່ບັນທຶກ (ຊື່ທີ່ສະແດງຢູ່ PAY_LABEL)
const PAY_LABEL = { 'ຄ່າລົດຕົກຄ້າງ':'ຄ່າຕົກຄ້າງ ແລະ ລ່ວງເວລາ', 'ຄ່າຜ່ານສາງ CY':'ຄ່າຜ່ານສາງ CY ທາງໄທ', 'ຄ່າຜ່ານສາງ ບໍ່ເຕັນ':'ຄ່າຜ່ານສາງ ບໍ່ເຕັນ ທາງລົດ', 'ຄ່າໃຊ້ຈ່າຍ ທາງລາວ':'ຄ່າໃຊ້ຈ່າຍ ເພີ່ມເຕີມ' };
const PERMS = ['teamAll','kpiAll','shipView','shipLot','shipSet','shipDone','shipCost','shipTruck','intlRecv','intlSchedule','intlCreate','intlDone','intlDownload','rcvOverdue','createQuote','createExpense','viewAll','approveQuote','approveExpense','rpCheck','rpAccount','rpPresident','rpAccountIn','rpCheckIn','rpPresidentIn','manageApproved','edit','print','manageUsers','projCreate','projEdit','projDelete','tfCreate','tfDone','tfDownload','rcvBill','rcvPaid','rcvDownload','presidentOnly'];
const TZ = 'Asia/Vientiane';

// ---------- database ----------
const dbUrl = String(ENV.DATABASE_URL || '').replace(/([?&])sslmode=[^&]*&?/, '$1').replace(/[?&]$/, '');
const db = new Pool({ connectionString: dbUrl, ssl: /localhost|127\.0\.0\.1/.test(dbUrl) ? false : { rejectUnauthorized: false }, max: 10 });
const q = (sql, p) => db.query(sql, p).then(r => r.rows);
// Postgres jsonb re-orders object keys, so compare stored vs sent data with keys sorted.
const canon = v => JSON.stringify(v, (k, x) => x && typeof x === 'object' && !Array.isArray(x) ? Object.fromEntries(Object.keys(x).sort().map(y => [y, x[y]])) : x);

async function migrate() {
  await q(`create table if not exists users (id text primary key, name text, pw_hash text, salt text, perms jsonb default '{}'::jsonb, sig text default '', pos text default '', sort bigserial)`);
  await q(`create table if not exists sessions (token text primary key, user_id text, expires bigint)`);
  await q(`create table if not exists docs (id text primary key, no text, type text, status text, created_by text, updated_at timestamptz default now(), data jsonb)`);
  await q(`create table if not exists customers (id text primary key, data jsonb, sort bigserial)`);
  await q(`create table if not exists kv (k text primary key, v jsonb)`);
  await q(`create table if not exists fx (id text primary key, no text, date text, by_id text, sort bigserial, data jsonb)`);
  await q(`create table if not exists fx_drafts (user_id text primary key, data jsonb)`);
  await q(`create table if not exists pdfs (doc_id text primary key, file_id text)`);
  await q(`create table if not exists intl (id text primary key, no text, status text, sort bigserial, data jsonb)`);
  await q(`create table if not exists fxrate_backup (batch text, at timestamptz default now(), by_id text, id text, neu numeric, undone boolean default false, data jsonb)`);
  await q(`create table if not exists cash_accs (id text primary key, sort bigserial, data jsonb)`);
  await q(`create table if not exists cash_moves (id text primary key, sort bigserial, data jsonb)`);
  await q(`create table if not exists ship (id text primary key, kind text, sort bigserial, data jsonb)`);
  await q(`create table if not exists team (id text primary key, kind text, sort bigserial, data jsonb)`);
  await q(`create table if not exists push_subs (endpoint text primary key, user_id text, sub jsonb)`);
  let v = await kvGet('vapid'); if (!v) { v = webpush.generateVAPIDKeys(); await kvSet('vapid', v); }
  webpush.setVapidDetails('mailto:inboxsole@gmail.com', v.publicKey, v.privateKey); VAPID_PUB = v.publicKey;
  if (!(await kvGet('epoch'))) await kvSet('epoch', String(Date.now()));
  const [{ n }] = await q('select count(*)::int as n from users');
  if (n > 0) return;
  // First start: copy users, passwords, permissions, positions and signatures from Google; otherwise admin / 1234.
  try {
    const list = await relay('relayExportUsers', {});
    for (const u of list) await q('insert into users (id,name,pw_hash,salt,perms,sig,pos) values ($1,$2,$3,$4,$5,$6,$7) on conflict (id) do nothing',
      [String(u.id), u.name, u.pwHash, u.salt, JSON.stringify(u.perms || {}), u.sig || '', u.pos || '']);
    console.log('imported users from Google:', list.length);
  } catch (e) {
    console.warn('user import failed, creating admin / 1234:', e.message);
    await addUser({ id: 'admin', name: 'ຜູ້ດູແລລະບົບ', pw: '1234', perms: Object.fromEntries(PERMS.map(p => [p, true])) });
  }
}
async function kvGet(k) { const r = await q('select v from kv where k=$1', [k]); return r[0] ? r[0].v : null; }
async function kvSet(k, v) { await q('insert into kv (k,v) values ($1,$2) on conflict (k) do update set v=excluded.v', [k, JSON.stringify(v)]); }

// ---------- files (Spaces) ----------
const region = ENV.SPACES_REGION || 'sgp1', bucket = ENV.SPACES_BUCKET || '';
const s3 = new S3Client({ region: 'us-east-1', endpoint: `https://${region}.digitaloceanspaces.com`, forcePathStyle: false,
  credentials: { accessKeyId: ENV.SPACES_KEY || '', secretAccessKey: ENV.SPACES_SECRET || '' } });
const publicUrl = key => ENV.SPACES_CDN ? `${ENV.SPACES_CDN.replace(/\/$/, '')}/${key}` : `https://${bucket}.${region}.digitaloceanspaces.com/${key}`;

// ຮູບທີ່ຝັງໃນຂໍ້ມູນ (data:…;base64) → ຍ້າຍໄປ Spaces ແລະ ເກັບແຕ່ລິ້ງ. ອັບໂຫຼດບໍ່ໄດ້ = ປ່ອຍໄວ້ຄືເກົ່າ
async function offload(root) {
  if (!bucket) return 0; const done = new Map(); let n = 0;
  const put = async v => { if (done.has(v)) return done.get(v);
    const m = /^data:([^;,]+);base64,/.exec(v), mime = m[1], buf = Buffer.from(v.slice(m[0].length), 'base64'), p = parts(new Date());
    const key = `att/${p.year}-${p.month}/${crypto.randomUUID()}.${(mime.split('/')[1] || 'bin').replace('jpeg', 'jpg').replace(/[^a-z0-9]/gi, '').slice(0, 5)}`;
    await s3.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: buf, ContentType: mime, ACL: 'public-read', CacheControl: 'public, max-age=31536000, immutable' }));
    const back = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: key })), got = Buffer.from(await back.Body.transformToByteArray());
    if (!got.equals(buf)) throw new Error('ຮູບທີ່ບັນທຶກບໍ່ຄົບ');
    const o = { key, url: publicUrl(key) }; done.set(v, o); return o; };
  const walk = async o => { for (const k of Object.keys(o)) { const v = o[k];
    if (typeof v === 'string' && v.length > 2000 && /^data:[^;,]+;base64,/.test(v)) { const x = await put(v); o[k] = x.url; n++; if (k === 'url' && !Array.isArray(o)) { o.fileId = x.key; o.s3 = true; delete o.busy; } }
    else if (v && typeof v === 'object') await walk(v); } };
  await walk(root); return n;
}
// ຄັ້ງດຽວ: ຍ້າຍຮູບທີ່ຝັງໃນໃບແລກປ່ຽນເງິນເກົ່າ. ເກັບສຳເນົາໃບເດີມໄວ້ໃນ fx_img_backup ກ່ອນແກ້
async function fxImages() {
  if (!bucket) return; await q('create table if not exists fx_img_backup (id text, at timestamptz default now(), data jsonb)');
  for (const { id } of await q(`select id from fx where data::text like '%"data:%;base64,%'`)) await serial(async () => {
    const [row] = await q('select data from fx where id=$1', [id]); if (!row) return; const d = JSON.parse(JSON.stringify(row.data));
    try { if (!(await offload(d))) return; } catch (e) { console.warn('fxImages', id, e.message); return; }
    await q('insert into fx_img_backup (id,data) values ($1,$2)', [id, JSON.stringify(row.data)]); await q('update fx set data=$2 where id=$1', [id, JSON.stringify(d)]); console.log('fxImages moved', id); });
}

// ---------- Google relay (approved PDFs stay in Drive) ----------
async function relay(action, body) {
  if (!ENV.GAS_URL || !ENV.RELAY_KEY) throw new Error('ຍັງບໍ່ໄດ້ຕັ້ງ GAS_URL / RELAY_KEY');
  const res = await fetch(ENV.GAS_URL, { method: 'POST', redirect: 'follow', body: JSON.stringify({ ...body, action, relayKey: ENV.RELAY_KEY }), signal: AbortSignal.timeout(110000) });
  const t = await res.text(); let j;
  try { j = JSON.parse(t); } catch (e) { throw new Error('Google ຕອບກັບຜິດ (' + res.status + ')'); }
  if (!j.ok) throw new Error(j.error); return j.data;
}
const later = (label, fn) => { fn().catch(e => console.warn(label, e.message)); };

// ---------- helpers ----------
const hash = (pw, salt) => crypto.createHash('sha256').update(salt + '|' + pw, 'utf8').digest('base64');
const toUser = r => ({ id: r.id, name: r.name, pwHash: r.pw_hash, salt: r.salt, perms: r.perms || {}, sig: r.sig || '', pos: r.pos || '' });
const pub = u => ({ id: u.id, name: u.name, perms: u.perms, sig: u.sig || '', pos: u.pos || '' });
async function users() { return (await q('select * from users order by sort')).map(toUser); }
async function addUser(u) { const salt = crypto.randomUUID(); await q('insert into users (id,name,pw_hash,salt,perms,sig,pos) values ($1,$2,$3,$4,$5,$6,$7)', [u.id, u.name || u.id, hash(u.pw || '', salt), salt, JSON.stringify(u.perms || {}), u.sig || '', u.pos || '']); }
async function auth(r) {
  const s = (await q('select user_id, expires from sessions where token=$1', [String(r.token || '')]))[0];
  if (!s || Number(s.expires) < Date.now()) throw new Error('SESSION_EXPIRED');
  const u = (await q('select * from users where id=$1', [s.user_id]))[0];
  if (!u) throw new Error('SESSION_EXPIRED'); return toUser(u);
}
const parts = d => Object.fromEntries(new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year: 'numeric', month: '2-digit', day: '2-digit' }).formatToParts(d).map(p => [p.type, p.value]));
const day = iso => { try { const p = parts(new Date(iso)); return `${p.year}-${p.month}-${p.day}`; } catch (e) { return ''; } };
const MULTI = t => t === 'income' || t === 'payment' || t === 'expense';
const sg = d => d.stage ?? (d.type === 'expense' ? 0 : 1);
// ໃບລາຍຮັບ has its own rights; unset ones fall back to the old shared ones.
const pv = (p, k) => p[k] ?? (k === 'rpAccountIn' ? p.rpAccount : k === 'rpCheckIn' ? p.rpCheck : k === 'rpPresidentIn' ? p.rpPresident : undefined);
function canApprove(u, d) { const p = u.perms || {};
  if (d.status === 'approved') return !!p.manageApproved;
  if (d.type === 'income') return !!pv(p, d.status === 'pending' ? ({ 1: 'rpAccountIn', 2: 'rpCheckIn', 3: 'rpPresidentIn' }[sg(d)] || 'rpAccountIn') : 'rpPresidentIn');
  if (MULTI(d.type)) return !!p[d.status === 'pending' ? ({ 0: 'approveExpense', 1: 'rpAccount', 2: 'rpCheck', 3: 'rpPresident' }[sg(d)]) : 'rpPresident'];
  return d.type === 'quote' ? !!p.approveQuote : !!p.approveExpense; }
async function getDoc(id) { const r = await q('select data from docs where id=$1', [String(id)]); return r[0] ? r[0].data : null; }
function mergeAtts(old, d) { let n = 0; const add = (a, b) => { const s = new Set((a || []).map(x => x.fileId || x.url)), m = (b || []).filter(x => x.fileId && !s.has(x.fileId)); n += m.length; return [...(a || []), ...m]; };
  old.atts = add(old.atts, d.atts); if (old.bills && d.bills) old.bills = old.bills.map((b, i) => ({ ...b, atts: add(b.atts, (d.bills[i] || {}).atts) })); return n; }
async function putDoc(d) {
  await q(`insert into docs (id,no,type,status,created_by,updated_at,data) values ($1,$2,$3,$4,$5,now(),$6)
    on conflict (id) do update set no=excluded.no, type=excluded.type, status=excluded.status, created_by=excluded.created_by, updated_at=now(), data=excluded.data`,
    [String(d.id), d.no, d.type, d.status, d.createdBy, JSON.stringify(d)]);
}
// ໃບເກົ່າກວ່າຊ່ວງທີ່ໂຫຼດ ແຕ່ຍັງຮັບ / ຈ່າຍ ບໍ່ຄົບ ຫຼື ຫາກໍຮັບ / ໂອນ ເງິນໃນຊ່ວງນີ້: ຕ້ອງສົ່ງໄປນຳ
const stillLive = (d, from) => d.status === 'returned' || (d.status === 'approved' && MULTI(d.type) && !(isQuote(d) && !moneyMoved(d)) && ((d.tf || {}).status !== 'done' || tfParts(d.tf, 0).some(p => (p.recAt || p.doneAt || p.at) && day(p.recAt || p.doneAt || p.at) >= from)));
async function visibleDocs(me, from) {
  const p = me.perms || {}, out = [];
  for (const r of await q('select type,status,created_by,data from docs')) {
    const own = r.created_by === me.id, st = r.status;
    if (!own && (st === 'draft' || !(p.viewAll || (r.type === 'quote' ? p.approveQuote : r.type === 'income' ? (pv(p, 'rpAccountIn') || pv(p, 'rpCheckIn') || pv(p, 'rpPresidentIn')) : r.type === 'expense' ? (p.approveExpense || p.rpCheck || p.rpAccount || p.rpPresident) : (p.rpCheck || p.rpAccount || p.rpPresident))))) continue;
    if (!from || st === 'pending' || day(r.data.createdAt) >= from || stillLive(r.data, from)) out.push(r.data);
  }
  return out;
}
async function nextNo(type) {
  const p = parts(new Date()), pre = String(+p.month) + p.year.slice(2) + ({ quote: 'QT', expense: 'EX', income: 'RC', payment: 'PM' }[type] || 'EX');
  const n = (await q('select no from docs where no like $1', [pre + '%'])).reduce((m, x) => Math.max(m, +String(x.no).slice(pre.length) || 0), 0);
  return pre + String(n + 1).padStart(4, '0');
}
async function tmpNo() { const n = (await q(`select no from docs where no like 'TMP-%'`)).reduce((m, x) => Math.max(m, +String(x.no).slice(4) || 0), 0); return 'TMP-' + String(n + 1).padStart(4, '0'); }
async function names() { return Object.fromEntries((await users()).map(u => [u.id, u.name])); }
function dropPdf(id) { later('dropPdf', async () => { await relay('relayDropPdf', { id }); await q('delete from pdfs where doc_id=$1', [id]); }); }
// ຫຼັງແກ້ຍອດທີ່ໂອນແລ້ວ: ລາຍການບັນຊີໝູນວຽນທີ່ຜູກກັບງວດ ແລະ PDF ທີ່ເກັບໄວ້ ໃຫ້ເປັນຍອດໃໝ່
async function amtAfter(n, L) { const d = n, moves = [];
    for (const [pid, amt] of L) for (const m of (await q("select data from cash_moves where data->>'link'=$1", ['d' + d.id + '-' + pid])).map(x => x.data)) { const x = { ...m, amt }; await q('update cash_moves set data=$2 where id=$1', [String(m.id), JSON.stringify(x)]); moves.push(x); }
    // PDF ທີ່ເກັບໄວ້ເປັນຍອດເກົ່າ: ສ້າງໃໝ່ · ຖ້າສ້າງບໍ່ໄດ້ ໃຫ້ຂຶ້ນໃນ ກວດ PDF
    if ((await q('select 1 from pdfs where doc_id=$1', [String(d.id)])).length) later('pdf', async () => { await q('delete from pdfs where doc_id=$1', [String(d.id)]); const res = await relay('relayMakePdf', { doc: n, names: await names() }); if (res && res.fileId) await q('insert into pdfs values ($1,$2) on conflict (doc_id) do update set file_id=excluded.file_id', [String(d.id), res.fileId]); });
    return moves; }
function serverPdf(d) { later('serverPdf', async () => { const r = await relay('relayMakePdf', { doc: d, names: await names() }); if (r && r.fileId) await q('insert into pdfs values ($1,$2) on conflict (doc_id) do update set file_id=excluded.file_id', [String(d.id), r.fileId]); }); }
async function savePdfVia(r, root) {
  const { token, action, ...body } = r;
  const res = await relay('relaySavePdf', { ...body, root });
  if (r.docId && res && res.fileId) await q('insert into pdfs values ($1,$2) on conflict (doc_id) do update set file_id=excluded.file_id', [String(r.docId), res.fileId]);
  return res;
}
const lastAt = d => { const h = (d.history || []).filter(x => x.action === 'approved'); return h.length ? h[h.length - 1].at : (d.updatedAt || d.createdAt || new Date().toISOString()); };
async function fxList() { return (await q('select data from fx order by sort')).map(r => r.data); }

// ---------- Web Push ----------
let VAPID_PUB = '';
async function pushTo(ids, msg) {
  ids = [...new Set(ids.filter(Boolean).map(String))]; if (!ids.length || !VAPID_PUB) return;
  const subs = await q('select endpoint, user_id, sub from push_subs where user_id = any($1)', [ids]), badge = await badgeMap(ids);
  await Promise.all(subs.map(x => webpush.sendNotification(x.sub, JSON.stringify({ ...msg, badge: badge[x.user_id] || 0 }), { TTL: 86400 }).catch(async e => {
    if (e.statusCode === 404 || e.statusCode === 410) await q('delete from push_subs where endpoint=$1', [x.endpoint]); else console.warn('push', e.statusCode || e.message); })));
}
// ໃບແລກປ່ຽນເງິນ: stage 1 ກວດສອບ (fxAccount), stage 2 ປະທານ (fxDirector); old slips without status count as approved.
const fxSt = x => x.status || 'approved', fxSg = x => x.stage || 1;
const FX_STAGE = { 1: ['ກວດສອບ', 'fxAccount'], 2: ['ປະທານ', 'fxDirector'] };
function fxMine(u, x) { const p = u.perms || {};
  if (fxSt(x) === 'returned') return x.byId === u.id;
  if (fxSt(x) !== 'pending') return false;
  if (presOnly(u) && fxSg(x) !== 2) return false;
  return !!p[(FX_STAGE[fxSg(x)] || FX_STAGE[1])[1]]; }
function fxMsg(x, title) { return { title, body: 'ໃບແລກປ່ຽນເງິນ ' + (x.no || '') + (x.subject ? ' · ' + x.subject : ''), url: './', tag: 'fx-' + x.id }; }
// ລົງເລກບັນຊີ belongs to ກວດສອບ (position or tick); ສ້າງ ແລະ ໂອນ steps of ໂຍກຍ້າຍ / ແລກປ່ຽນເງິນ use the same rights as ໃບລາຍຈ່າຍ.
const acctReady = d => { const tf = d.tf || {}; return d.type === 'income' ? !!tf.billed || tf.status === 'done' : tf.status === 'created' || tf.status === 'done' || (Array.isArray(tf.parts) && tf.parts.length > 0); };
const isChk = u => u.pos === 'ກວດສອບ' || !!(u.perms || {}).rpCheck;
const canTfCreate = u => u.pos === 'ບັນຊີ' || !!(u.perms || {}).tfCreate, canTfDone = u => u.pos === 'ຜູ້ຈັດການ' || !!(u.perms || {}).tfDone;
function fxTfMine(u, x) { if (fxSt(x) !== 'approved' || !x.tf) return false; const s = x.tf.status, pr = !!x.tf.pres;
  if (presOnly(u)) return pr && s === 'created';
  return (s === 'new' && canTfCreate(u)) || (s === 'created' && !pr && canTfDone(u)) || (s === 'done' && !x.tf.dl && !!(u.perms || {}).tfDownload); }
function notifyFx(old, x, me) { later('push', async () => {
  const us = await users(), ids = f => us.filter(u => u.id !== me.id && f(u)).map(u => u.id);
  if (fxSt(x) === 'pending' && (!old || fxSt(old) !== 'pending' || fxSg(old) !== fxSg(x)))
    await pushTo(ids(u => fxMine(u, x)), fxMsg(x, 'ມີໃບແລກປ່ຽນເງິນລໍຖ້າ' + (FX_STAGE[fxSg(x)] || FX_STAGE[1])[0]));
  if (old && fxSt(old) !== fxSt(x) && x.byId && x.byId !== me.id) {
    const t = { returned: 'ໃບແລກປ່ຽນເງິນຖືກສົ່ງກັບແກ້ໄຂ', rejected: 'ໃບແລກປ່ຽນເງິນບໍ່ອະນຸມັດ', approved: 'ໃບແລກປ່ຽນເງິນອະນຸມັດແລ້ວ' }[fxSt(x)];
    if (t) await pushTo([x.byId], fxMsg(x, t)); }
  const os = old && old.tf ? old.tf.status : '', ns = x.tf && fxSt(x) === 'approved' ? x.tf.status : '';
  if (ns && ns !== os) {
    if (ns === 'new') await pushTo(ids(u => !presOnly(u) && canTfCreate(u)), fxMsg(x, 'ລໍຖ້າສ້າງໃບໂອນ'));
    if (ns === 'created') await pushTo(ids(u => x.tf.pres ? presOnly(u) : !presOnly(u) && canTfDone(u)), fxMsg(x, 'ລໍຖ້າໂອນເງິນ'));
    if (ns === 'done') await pushTo(ids(u => !presOnly(u) && ((u.perms || {}).tfDownload || u.id === x.byId)), fxMsg(x, 'ໂອນເງິນສຳເລັດແລ້ວ'));
  }
}); }
// Transfers can be paid in several installments (tf.parts). Old single transfers become one part for the full amount.
const EPS = 0.005;
// Money already received / paid out: an approved doc can then only be sent back by ຜູ້ດູແລ (manageUsers), not even ປະທານ.
const moneyMoved = d => !!d && MULTI(d.type) && ((d.tf || {}).status === 'done' || tfParts(d.tf, 0).some(p => p.status === 'done'));
function tfParts(tf, T) { tf = tf || {}; if (Array.isArray(tf.parts)) return tf.parts;
  if (tf.status === 'created' || tf.status === 'done') return [{ id:'p1', amt: +T || 0, img: tf.img || null, status: tf.status, by: tf.by, at: tf.at, doneBy: tf.doneBy, doneAt: tf.doneAt }];
  return []; }
// ວັນທີ ລູກຄ້າຈ່າຍເງິນ (ເລືອກຍ້ອນຫຼັງໄດ້) · recAt = ເວລາທີ່ບັນທຶກແທ້
const payAt = (d, now) => /^20\d\d-\d\d-\d\d$/.test(d || '') && !isNaN(new Date(d)) && d < day(now) ? d + 'T05:00:00.000Z' : now;
// ລົງເລກບັນຊີ: ຕື່ມ / ແກ້ / ຍົກເລີກ — ແຕະສະເພາະ acct, tf.parts[].acc ແລະ ປະຫວັດ (ບໍ່ແຕະ ຍອດ, ວັນທີ, ສະຖານະ, ສະລິບ, ໄຟລ໌)
// ແກ້ຄ່າທີ່ມີຢູ່ແລ້ວ ຫຼື ຍົກເລີກ ຕ້ອງມີເຫດຜົນ · links = ບັນຊີເງິນທີ່ລະບຸໄວ້ຜ່ານໜ້າ ບັນຊີໝູນວຽນ
// ແບ່ງຫຼາຍລະຫັດ: acctLines [{ code, amt, note }] ໃນສະກຸນເງິນຂອງໃບ · ຍອດລວມ = ຍອດໃບ ກ່ອນ ອມພ · acct = ລະຫັດແຖວທຳອິດ (ໝາຍວ່າລົງແລ້ວ)
const c2 = v => Math.round((+v || 0) * 100) / 100;
const docNets = d => { const L = (d.items || []).map(i => { const g = (+i.qty || 0) * (+i.price || 0); return g - Math.min(Math.max((i.discType || 'pct') === 'pct' ? g * (+i.disc || 0) / 100 : (+i.disc || 0), 0), g); }), G = (d.items || []).reduce((a, i) => a + (+i.qty || 0) * (+i.price || 0), 0), x = Math.min(Math.max(+d.discount || 0, 0), G), sum = L.reduce((a, v) => a + v, 0); return { L, net: c2(sum - x), sum }; };
const acctSplit = d => Array.isArray(d.acctLines) && d.acctLines.length ? d.acctLines : null;
const acctSig = d => { const L = acctSplit(d); return (L ? JSON.stringify(L.map(x => [x.code, +x.amt, x.note || ''])) : String(d.acct || '')) + (d.acctCtl ? '|' + d.acctCtl : ''); };
const acctCheck = (d, lines) => { const L = lines.map(x => ({ code: String((x || {}).code || '').trim(), amt: c2((x || {}).amt), note: String((x || {}).note || '').trim().slice(0, 300) }));
  if (!L.length || L.length > 100) throw new Error('ຈຳນວນແຖວບໍ່ຖືກ'); if (L.some(x => !/^\d[\d.]{0,19}$/.test(x.code))) throw new Error('ທຸກແຖວຕ້ອງມີເລກບັນຊີ'); if (L.some(x => !x.amt)) throw new Error('ທຸກແຖວຕ້ອງມີຍອດ');
  const left = c2(docNets(d).net - L.reduce((a, x) => a + x.amt, 0)); if (left) throw new Error('ຍອດລວມບໍ່ເທົ່າຍອດໃບ ກ່ອນ ອມພ · ເຫຼືອ ' + left.toLocaleString('en-US')); return L; };
// ແກ້ຍອດໃຫ້ຕົງສະລິບ (admin, ໃບທີ່ໂອນ / ຮັບເງິນ ສຳເລັດແລ້ວ): ປ່ຽນສະເພາະ ລາຄາ 1 ລາຍການ, ຍອດ 1 ງວດ, tf.total (ແລະ ຍອດແຖວບັນຊີ 1 ແຖວ ຖ້າແບ່ງຫຼາຍລະຫັດ)
// ບໍ່ແຕະ: ສະຖານະ, ວັນທີ, ຜູ້ໂອນ, ສະລິບ, ໄຟລ໌ · ຍອດໃບ = ລວມທຸກງວດ ສະເໝີ
const afLine = (i, dv) => { const g = (+i.qty || 0) * (+i.price || 0), x = Math.min(Math.max((i.discType || 'pct') === 'pct' ? g * (+i.disc || 0) / 100 : (+i.disc || 0), 0), g), t = i.tax || (dv ? 'vat' : 'none'), v = i.vatPct, rt = t === 'vat' ? (v === '' || v == null || isNaN(+v) ? 7 : +v) / 100 : 0; return { g, rt, tot: (g - x) * (1 + rt) }; };
const afTotal = d => { const L = (d.items || []).map(i => afLine(i, d.vat)), g = L.reduce((a, l) => a + l.g, 0); return L.reduce((a, l) => a + l.tot, 0) - Math.min(Math.max(+d.discount || 0, 0), g); };
const afOk = d => !!d && d.status === 'approved' && ['income','payment','expense'].includes(d.type) && !(d.type === 'income' && (d.fields || {}).kind === 'quote') && (d.tf || {}).status === 'done';
const amtFix = (d, o, by, at) => { const why = String(o.reason || '').trim().slice(0, 500), amt = c2(o.amt), f = v => c2(v).toLocaleString('en-US'), base = o.base || {};
  if (!afOk(d)) throw new Error('ແກ້ໄດ້ສະເພາະໃບທີ່ໂອນ / ຮັບເງິນ ສຳເລັດແລ້ວ'); if (!(amt > 0)) throw new Error('ກະລຸນາໃສ່ຍອດຈິງ'); if (!why) throw new Error('ກະລຸນາໃສ່ເຫດຜົນ');
  const T0 = afTotal(d), parts = tfParts(d.tf, T0).map(x => ({ ...x })), pi = parts.length === 1 && !o.part ? 0 : parts.findIndex(x => x.id === o.part), items = (d.items || []).map(x => ({ ...x })), ii = items.length === 1 && o.item == null ? 0 : o.item == null || o.item === '' ? -1 : +o.item;
  if (pi < 0) throw new Error('ກະລຸນາເລືອກງວດ'); if (!items[ii]) throw new Error('ກະລຸນາເລືອກລາຍການ'); if (parts.some(x => x.status !== 'done')) throw new Error('ໃບນີ້ຍັງມີງວດທີ່ບໍ່ທັນໂອນ');
  const was = c2(parts[pi].amt), it = items[ii], ln = afLine(it, d.vat), wasP = +it.price || 0;
  if (('amt' in base && c2(base.amt) !== was) || ('total' in base && c2(base.total) !== c2(T0))) throw new Error('ມີຄົນອື່ນແກ້ໃບນີ້ໄປກ່ອນແລ້ວ ກະລຸນາກວດຄືນ');
  parts[pi].amt = amt; const T1 = c2(parts.reduce((a, x) => a + (+x.amt || 0), 0)); if (amt === was && c2(T0) === T1) throw new Error('ຍອດນີ້ຄືກັບຍອດເກົ່າ');
  const q = +it.qty || 0, want = ln.tot + T1 - T0; if (!(q > 0)) throw new Error('ລາຍການນີ້ ຈຳນວນເປັນ 0 ກະລຸນາເລືອກລາຍການອື່ນ'); if (!(want > 0)) throw new Error('ລາຍການນີ້ມີຍອດນ້ອຍກວ່າສ່ວນຕ່າງ ກະລຸນາເລືອກລາຍການອື່ນ');
  const pct = (it.discType || 'pct') === 'pct', k = pct ? 1 - Math.min(Math.max(+it.disc || 0, 0), 100) / 100 : 1; if (!(k > 0)) throw new Error('ລາຍການນີ້ ສ່ວນຫຼຸດ 100% ກະລຸນາເລືອກລາຍການອື່ນ');
  const raw = (want / (1 + ln.rt) / k + (pct ? 0 : Math.max(+it.disc || 0, 0))) / q, fits = v => { it.price = v; return Math.abs(afTotal({ ...d, items }) - T1) < 0.004; };
  if (!fits(c2(raw)) && !fits(Math.round(raw * 1e6) / 1e6) && !fits(Math.round(raw * 1e9) / 1e9)) throw new Error('ຄິດໄລ່ລາຄາບໍ່ໄດ້ ກະລຸນາເລືອກລາຍການອື່ນ');
  const n = { ...d, items, tf: { ...d.tf, total: T1, parts } }; if (Array.isArray(d.bills)) { const b = d.picked ?? 0; n.bills = d.bills.map((x, i) => i === (d.bills[b] ? b : 0) ? { ...x, items: items.map(y => ({ ...y })) } : x); }
  let ac = null; if (acctSplit(d)) { const df = c2(docNets(n).net - docNets(d).net), L = d.acctLines.map(x => ({ ...x })), li = L.length === 1 && (o.line == null || o.line === '') ? 0 : o.line == null || o.line === '' ? -1 : +o.line; if (!L[li]) throw new Error('ກະລຸນາເລືອກແຖວບັນຊີ'); const a0 = +L[li].amt, a1 = c2(a0 + df); if (!a1 || a1 * a0 < 0) throw new Error('ແຖວບັນຊີນີ້ມີຍອດນ້ອຍກວ່າສ່ວນຕ່າງ ກະລຸນາເລືອກແຖວອື່ນ'); L[li].amt = a1; n.acctLines = L; ac = { code: L[li].code, from: a0, to: a1 }; }
  const cur = d.currency || 'ກີບ', h = { at, by, action:'amtfix', from: was, to: amt, totalFrom: c2(T0), totalTo: T1, part: parts[pi].id, partNo: pi + 1, item: ii, itemDesc: String(it.desc || '').slice(0, 200), priceFrom: wasP, priceTo: it.price, ...(d.acct ? { acct: ac || { code: d.acct } } : {}), reason: why };
  h.comment = (parts.length > 1 ? 'ງວດ ' + (pi + 1) + ': ' : '') + f(was) + ' → ' + f(amt) + ' ' + cur + (parts.length > 1 || c2(T0) !== was ? ' · ຍອດໃບ ' + f(T0) + ' → ' + f(T1) : '') + (items.length > 1 ? ' · ລາຍການ ' + (ii + 1) + ' ' + h.itemDesc.slice(0, 60) : '') + (ac ? ' · ບັນຊີ ' + ac.code + ' ' + f(ac.from) + ' → ' + f(ac.to) : '') + ' · ເຫດຜົນ: ' + why;
  n.history = [...(d.history || []), h]; return n; };
// ປິດຍອດຕາມທີ່ໂອນຈິງ (admin, ໃບຈ່າຍ ທີ່ໂອນແລ້ວບາງງວດ ແລະ ຈະບໍ່ໂອນສ່ວນທີ່ເຫຼືອ): ຍອດງວດ = ຕາມສະລິບ, ຍອດລາຍການ = ຍອດໃບ = tf.total = ລວມທຸກງວດ, tf.status = done
// ບໍ່ສ້າງງວດໃໝ່ · ບໍ່ແຕະ ສະລິບ, ວັນທີໂອນ, ສະຖານະອະນຸມັດ · tf.doneAt = ວັນທີໂອນງວດສຸດທ້າຍ
const clOk = d => { if (!d || d.status !== 'approved' || !['payment','expense'].includes(d.type) || (d.tf || {}).status === 'done') return false; const P = Array.isArray((d.tf || {}).parts) ? d.tf.parts : []; return P.length > 0 && P.every(x => x.status === 'done'); };
const closeFix = (d, o, by, at, rest) => { const why = String(o.reason || '').trim().slice(0, 500), A = o.amts || {}, base = o.base || {}, f = v => c2(v).toLocaleString('en-US');
  if (!clOk(d)) throw new Error('ປິດໄດ້ສະເພາະໃບຈ່າຍ ທີ່ໂອນແລ້ວຢ່າງໜ້ອຍ 1 ງວດ ແລະ ບໍ່ມີງວດລໍຖ້າໂອນ'); const T0 = afTotal(d), P0 = d.tf.parts;
  if (('n' in base && +base.n !== P0.length) || ('total' in base && c2(base.total) !== c2(T0)) || (base.amts && P0.some(x => x.id in base.amts && c2(base.amts[x.id]) !== c2(x.amt)))) throw new Error('ມີຄົນອື່ນແກ້ໃບນີ້ໄປກ່ອນແລ້ວ ກະລຸນາກວດຄືນ');
  const parts = P0.map((x, i) => { const v = c2(A[x.id]); if (!(v > 0)) throw new Error('ກະລຸນາໃສ່ຍອດຈິງຕາມສະລິບ' + (P0.length > 1 ? ' ຂອງງວດ ' + (i + 1) : '')); return { ...x, amt: v }; }); if (!why) throw new Error('ກະລຸນາໃສ່ເຫດຜົນ');
  const T1 = c2(parts.reduce((a, x) => a + x.amt, 0)); if (T0 > 0 && T1 > T0 + 0.005) throw new Error('ຍອດຈິງ ' + f(T1) + ' ຫຼາຍກວ່າຍອດໃບ ' + f(T0) + ' — ກະລຸນາກວດຄືນ');
  const items = (d.items || []).map(x => ({ ...x })), ok = i => { const it = items[i]; return it && +it.qty > 0 && !((it.discType || 'pct') === 'pct' && +it.disc >= 100); }, one = o.item == null || o.item === '' ? (items.length === 1 ? 0 : -1) : +o.item;
  // ລາຄາ/ໜ່ວຍ ທີ່ເຮັດໃຫ້ຍອດແຖວ = want
  const price = (it, want) => { const ln = afLine(it, d.vat), pct = (it.discType || 'pct') === 'pct', k = pct ? 1 - Math.min(Math.max(+it.disc || 0, 0), 100) / 100 : 1; return (want / (1 + ln.rt) / k + (pct ? 0 : Math.max(+it.disc || 0, 0))) / +it.qty; };
  const settle = i => { const it = items[i], want = afLine(it, d.vat).tot + T1 - afTotal({ ...d, items }); if (!(want > 0)) return false; const raw = price(it, want); return [c2(raw), Math.round(raw * 1e6) / 1e6, Math.round(raw * 1e9) / 1e9].some(v => { it.price = v; return Math.abs(afTotal({ ...d, items }) - T1) < 0.004; }); };
  if (one >= 0) { if (!ok(one)) throw new Error('ລາຍການນີ້ປັບລາຄາບໍ່ໄດ້ ກະລຸນາເລືອກລາຍການອື່ນ'); if (!settle(one)) throw new Error('ລາຍການນີ້ມີຍອດນ້ອຍກວ່າສ່ວນຕ່າງ ກະລຸນາເລືອກ ຫຼຸດທຸກລາຍການຕາມສັດສ່ວນ'); }
  else { const dc = Math.min(Math.max(+d.discount || 0, 0), items.reduce((a, i) => a + (+i.qty || 0) * (+i.price || 0), 0)), k = T0 + dc > 0 ? (T1 + dc) / (T0 + dc) : 0, L = items.map(i => afLine(i, d.vat).tot), idx = items.map((_, i) => i).filter(i => ok(i) && L[i] > 0).sort((a, b) => L[b] - L[a]);
    if (!k || !idx.length) throw new Error('ກະລຸນາເລືອກລາຍການທີ່ຈະປັບລາຄາ'); idx.forEach(i => { items[i].price = c2(price(items[i], L[i] * k)); }); if (!idx.some(settle)) throw new Error('ແບ່ງຕາມສັດສ່ວນບໍ່ໄດ້ ກະລຸນາເລືອກລາຍການ'); }
  const last = parts.reduce((a, x) => String(x.doneAt || '') > String(a.doneAt || '') ? x : a, parts[0]); if (!last.doneAt) throw new Error('ງວດທີ່ໂອນ ບໍ່ມີວັນທີໂອນ');
  const tf = { ...d.tf, total: T1, parts, status:'done', doneBy: last.doneBy || last.by, doneAt: last.doneAt }; if (!tf.by) { tf.by = last.by; tf.at = last.at || last.doneAt; } delete tf.returned;
  const n = { ...d, items, tf }; if (Array.isArray(d.bills)) { const b = d.picked ?? 0; n.bills = d.bills.map((x, i) => i === (d.bills[b] ? b : 0) ? { ...x, items: items.map(y => ({ ...y })) } : x); }
  let ac = null; if (acctSplit(d)) { const N0 = docNets(d).net, N1 = docNets(n).net, L = d.acctLines.map(x => ({ ...x, amt: N0 ? c2(+x.amt * N1 / N0) : 0 })), big = L.reduce((a, x, i) => Math.abs(x.amt) > Math.abs(L[a].amt) ? i : a, 0); L[big].amt = c2(L[big].amt + N1 - L.reduce((a, x) => a + x.amt, 0)); if (L.some(x => !x.amt)) throw new Error('ແຖວບັນຊີຈະເປັນ 0 ກະລຸນາຍົກເລີກການລົງບັນຊີກ່ອນ ແລ້ວລົງໃໝ່'); n.acctLines = L; ac = L.map((x, i) => ({ code: x.code, from: +d.acctLines[i].amt, to: x.amt })); }
  const cur = d.currency || 'ກີບ', paid0 = c2(P0.reduce((a, x) => a + (+x.amt || 0), 0)), restNo = rest && rest.no ? String(rest.no) : '', h = { at, by, action:'tfclose', from: paid0, to: T1, totalFrom: c2(T0), totalTo: T1, parts: parts.map((x, i) => ({ id: x.id, from: c2(P0[i].amt), to: x.amt })), items: items.map((x, i) => ({ i, from: +d.items[i].price || 0, to: x.price })).filter(x => x.from !== x.to), ...(restNo ? { restNo, restId: rest.id } : {}), ...(d.acct ? { acct: ac || [{ code: d.acct }] } : {}), reason: why };
  h.comment = 'ຍອດໃບ ' + f(T0) + ' → ' + f(T1) + ' ' + cur + ' · ໂອນແລ້ວ ' + (parts.length > 1 ? parts.map((x, i) => 'ງວດ ' + (i + 1) + ' ' + f(P0[i].amt) + ' → ' + f(x.amt)).join(', ') : f(paid0) + ' → ' + f(T1)) + (restNo ? ' · ສ່ວນທີ່ເຫຼືອຈ່າຍໃນໃບ ' + restNo : '') + ' · ເຫດຜົນ: ' + why;
  n.history = [...(d.history || []), h]; return n; };
const acctApply = (d, o, by, at, T, links) => { const tf = d.tf || {}, why = String(o.reason || '').trim().slice(0, 500), N = o.names || {}, nm = v => v ? String(N[v] || v).slice(0, 160) : 'ຫວ່າງ', H = [], base = o.base || {}; let acct = d.acct || '', lines = acctSplit(d), parts = null, old = false; const was = lines || acct, txtL = v => Array.isArray(v) ? v.map(x => x.code + ' = ' + x.amt.toLocaleString('en-US') + (x.note ? ' (' + x.note.slice(0, 60) + ')' : '')).join(' + ').slice(0, 1500) : nm(v);
  if (d.status !== 'approved' || !['income','payment','expense'].includes(d.type)) throw new Error('ໃບນີ້ຍັງບໍ່ທັນອະນຸມັດ');
  if (('sig' in base && base.sig !== acctSig(d)) || ('acct' in base && String(base.acct || '') !== acct)) throw new Error('ມີຄົນອື່ນແກ້ໃບນີ້ໄປກ່ອນແລ້ວ ກະລຸນາກວດຄືນ');
  const add = (action, part, from, to, txt) => H.push({ at, by, action, comment: txt + (why ? ' · ເຫດຜົນ: ' + why : ''), from, to, ...(part ? { part } : {}), ...(why ? { reason: why } : {}) });
  if (o.undo) { if (!acct) throw new Error('ໃບນີ້ຍັງບໍ່ໄດ້ລົງເລກບັນຊີ'); old = true; add('acctundo', '', was, '', txtL(was)); acct = ''; lines = null; }
  else if (Array.isArray(o.lines) && o.lines.length) { const L = acctCheck(d, o.lines); if (acctSig({ acctLines: L, acctCtl: d.acctCtl }) !== acctSig(d)) { if (acct) old = true; add(acct ? 'acctedit' : 'acct', '', was, L, (acct ? txtL(was) + ' → ' : '') + txtL(L)); lines = L; acct = L[0].code; } }
  else if (o.acct && (lines || o.acct !== acct)) { if (!/^\d[\d.]{0,19}$/.test(o.acct)) throw new Error('ເລກບັນຊີບໍ່ຖືກ'); if (acct) old = true; add(acct ? 'acctedit' : 'acct', '', was, o.acct, acct ? txtL(was) + ' → ' + nm(o.acct) : nm(o.acct)); acct = o.acct; lines = null; }
  // ລູກໜີ້ / ເຈົ້າໜີ້ ສະເພາະໃບນີ້ ('' = ກັບໄປໃຊ້ຕາມລະບົບ)
  let ctl = o.undo ? '' : d.acctCtl || ''; if (!o.undo && o.ctl !== undefined && o.ctl !== null && String(o.ctl) !== ctl) { const v = String(o.ctl); if (v && !/^\d[\d.]{0,19}$/.test(v)) throw new Error('ເລກບັນຊີບໍ່ຖືກ'); if (d.acct) old = true; add('ctledit', '', ctl, v, (ctl ? nm(ctl) : 'ຕາມລະບົບ') + ' → ' + (v ? nm(v) : 'ຕາມລະບົບ')); ctl = v; }
  const E = Object.entries(o.accs || {}).filter(([, v]) => v); if (E.length) { const L = tfParts(tf, T).map(p => ({ ...p })), many = L.length > 1; let n = 0;
    for (const [id, v] of E) { const i = L.findIndex(p => p.id === id && p.status === 'done'); if (i < 0) throw new Error('ບໍ່ພົບງວດທີ່ຈ່າຍ / ຮັບແລ້ວ'); const cur = L[i].acc || (links || {})[id] || '';
      if (base.accs && id in base.accs && String(base.accs[id] || '') !== cur) throw new Error('ມີຄົນອື່ນແກ້ໃບນີ້ໄປກ່ອນແລ້ວ ກະລຸນາກວດຄືນ'); if (cur === v) continue; if (cur) old = true; L[i].acc = v; n++;
      add(cur ? 'cashedit' : 'cashset', id, cur, v, (many ? 'ງວດ ' + (i + 1) + ': ' : '') + (cur ? nm(cur) + ' → ' : '') + nm(v)); }
    if (n) { if (L.some(p => !(+p.amt > 0))) throw new Error('ບໍ່ຮູ້ຍອດຂອງງວດ'); parts = L; } }
  if (!H.length) return null; if (old && !why) throw new Error('ກະລຸນາໃສ່ເຫດຜົນ');
  const n = { ...d, acct, acctLines: lines || undefined, ...(parts ? { tf: { ...tf, parts } } : {}), history: [...(d.history || []), ...H] }; if (!lines) delete n.acctLines; if (ctl) n.acctCtl = ctl; else delete n.acctCtl; if (o.undo) { delete n.acct; delete n.acctBy; delete n.acctAt; } return n; };
function applyTf(tf0, T, op, me, now) {
  const tf = { ...(tf0 || {}) }; let parts = tfParts(tf0, T).map(p => ({ ...p }));
  if (!Array.isArray((tf0 || {}).parts) && (tf0 || {}).status && (tf0 || {}).status !== 'new') tf.img = null;
  if (op.status === 'created') { parts.push({ id: op.pid || ('p' + Date.now()), amt: +op.amt, img: op.img || null, acc: op.acc || '', status: 'created', by: me, at: now }); tf.img = null; }
  if (op.status === 'paid') { parts.push({ id: op.pid || ('p' + Date.now()), amt: +op.amt, img: op.img || null, acc: op.acc || '', status: 'done', by: me, at: now, doneBy: me, doneAt: payAt(op.day, now), recAt: now }); tf.img = null; }
  if (op.status === 'done') { let hit = false; parts = parts.map(p => !hit && p.status === 'created' && (!op.partId || p.id === op.partId) ? (hit = true, { ...p, acc: p.acc || op.acc || '', status: 'done', doneBy: me, doneAt: payAt(op.day, now), recAt: now }) : p); }
  if (op.status === 'return') { const k = parts.findIndex(p => p.status === 'created' && (!op.partId || p.id === op.partId)); if (k >= 0) { const pr = parts[k]; parts.splice(k, 1); tf.img = pr.img || tf.img || null; tf.returned = { by: me, at: now, reason: op.reason || '', amt: +pr.amt || 0 }; if (!parts.length) { delete tf.by; delete tf.at; } } }
  if (op.status === 'created' || op.status === 'done') delete tf.returned;
  tf.parts = parts; tf.total = +T || 0;
  const alloc = parts.reduce((a, p) => a + (+p.amt || 0), 0), paid = parts.filter(p => p.status === 'done').reduce((a, p) => a + (+p.amt || 0), 0);
  if (tf.total > 0 && paid >= tf.total - EPS) { tf.status = 'done'; tf.doneBy = me; tf.doneAt = parts.reduce((a, p) => String(p.doneAt || '') > a ? p.doneAt : a, '') || now; }
  else if (tf.total > 0 && alloc >= tf.total - EPS) { tf.status = 'created'; if (!tf.by) { tf.by = me; tf.at = now; } }
  else tf.status = 'new';
  return tf;
}
// Work waiting for each user — shown as the number on the app icon.
async function badgeMap(ids) {
  const us = (await users()).filter(u => ids.includes(u.id));
  const rows = (await q(`select data from docs where status in ('pending','returned') or (status='approved' and type in ('expense','payment','income') and (coalesce(data->'tf'->>'status','new') <> 'done' or data->'tf'->'dl' is null or coalesce(data->>'acct','') = ''))`)).map(r => r.data);
  const fxRows = (await q(`select data from fx where data->>'status' in ('pending','returned')`)).map(r => r.data);
  const m = {};
  const intlRows = (await q(`select data from intl where status not in ('done','rejected') or (status = 'done' and data->'dl' is null)`)).map(r => r.data);
  const fxTf = (await q(`select data from fx where coalesce(data->>'status','approved') = 'approved' and data->'tf' is not null and (data->'tf'->>'status' <> 'done' or data->'tf'->'dl' is null)`)).map(r => r.data);
  for (const u of us) { let n = fxRows.filter(x => fxMine(u, x)).length + fxTf.filter(x => fxTfMine(u, x)).length + intlRows.filter(x => intlMine(u, x)).length + intlRows.reduce((t, x) => t + intlDueN(u, x), 0);
    for (const d of rows) {
      if (isQuote(d) && d.status === 'approved' && !d.backReq && !moneyMoved(d)) continue;
      if (presOnly(u) && d.status === 'approved' && d.backReq && !moneyMoved(d)) n++;
      if (presOnly(u)) { const td = (o => `${o.year}-${o.month}-${o.day}`)(parts(new Date()));
        if ((d.status === 'pending' && MULTI(d.type) && sg(d) === 3 && canApprove(u, d)) || (d.status === 'returned' && d.createdBy === u.id)
          || (d.status === 'approved' && d.type === 'income' && (d.tf || {}).status !== 'done' && d.fields && d.fields.dueDate && d.fields.dueDate < td)) n++; continue; }
      if (d.status === 'pending') { if (canApprove(u, d)) n++; }
      else if (d.status === 'returned') { if (d.createdBy === u.id) n++; }
      else if (d.type === 'income') { const tf = d.tf || {}, p = u.perms || {}, td = (o => `${o.year}-${o.month}-${o.day}`)(parts(new Date()));
        if (tf.status !== 'done' && p.rcvOverdue && d.fields && d.fields.dueDate && d.fields.dueDate < td) n++;
        if (!d.acct && acctReady(d) && isChk(u)) n++; if (tf.status === 'done') { if (!tf.dl && p.rcvDownload) n++; } else if (tf.billed) { if (p.rcvPaid) n++; } else if (p.rcvBill) n++; }
      else { const st = (d.tf || {}).status, p = u.perms || {}, pend = tfParts(d.tf, (d.tf || {}).total).filter(x => x.status === 'created').length;
        if ((!st || st === 'new') && canTfCreate(u)) n++; if (canTfDone(u)) n += pend;
        if (!d.acct && acctReady(d) && isChk(u)) n++; if (st === 'done' && !(d.tf || {}).dl && p.tfDownload) n++; }
    }
    m[u.id] = n; }
  return m;
}
const TYPE_NAME = { quote: 'ໃບສະເໜີລາຄາ', expense: 'ໃບສະເໜີລາຍຈ່າຍ', income: 'ໃບລາຍຮັບ', payment: 'ໃບລາຍຈ່າຍ' };
const STAGE_NAME = { 0: 'ເລືອກບິນ', 1: 'ບັນຊີ', 2: 'ກວດສອບ', 3: 'ປະທານ' };
function docMsg(d, title) {
  const t = (d.type === 'quote' ? (d.fields || {}).customer : (d.fields || {}).purpose) || '';
  return { title, body: `${TYPE_NAME[d.type] || 'ເອກະສານ'} ${d.no || ''}${t ? ' · ' + t : ''}`, url: './?doc=' + encodeURIComponent(d.id), doc: String(d.id), tag: 'doc-' + d.id };
}
// ໄອດີປະທານ: every right, but pushed only for the ປະທານ step.
// Approved ລາຍຈ່າຍ whose transfer has not started (or an ອມພ not yet ໂອນສຳເລັດ) may still be pulled back or deleted.
const isPres = u => u.pos === 'ປະທານ' || presOnly(u) || !!(u.perms || {}).rpPresident;
function fastOpen(x) { const tf = x.tf || {}, parts = tf.parts || [], fast = x.type === 'payment' && (x.fields || {}).kind === 'fast';
  if (!['payment','expense'].includes(x.type) || x.status !== 'approved' || tf.status === 'done' || parts.some(p => p.status === 'done')) return false;
  return fast || (!parts.length && tf.status !== 'created'); }
// ສິດ ງານຂົນສົ່ງ / ຕູ້; ຜູ້ດູແລ (manageUsers) ໄດ້ທຸກສິດ.
const shipCan = (u, k) => !!((u.perms || {}).manageUsers || (u.perms || {})[k]);
const shipAny = u => ['shipView','shipLot','shipSet','shipDone','shipCost','shipTruck'].some(k => shipCan(u, k));
function presOnly(u) { return !!(u.perms || {}).presidentOnly; }
// ໂອນເງິນໄປຕ່າງປະເທດ: sched (ປະທານກຳນົດວັນ) › create (ບັນຊີສ້າງໃບໂອນ) › transfer (ຜູ້ຈັດການໂອນ) › done
const INTL_PERM = { sched: 'intlSchedule', create: 'intlCreate', transfer: 'intlCreate' };
const INTL_TITLE = { sched: 'ລໍຖ້າກຳນົດວັນໂອນເງິນໄປຕ່າງປະເທດ', create: 'ລໍຖ້າສ້າງໃບໂອນ (ຕ່າງປະເທດ)', transfer: 'ລໍຖ້າໂອນເງິນໄປຕ່າງປະເທດ' };
function intlDueN(u, x) { const p = u.perms || {}; if (!p.intlCreate || presOnly(u) || !['create','transfer'].includes(x.status)) return 0;
  const t = parts(new Date(Date.now() + 864e5)), tom = `${t.year}-${t.month}-${t.day}`;
  return (x.sends && x.sends.length ? x.sends : [{ date: x.schedDate }]).filter(y => y.date && y.date <= tom && !y.doneAt).length; }
function intlMine(u, x) { const p = u.perms || {};
  if (x.status === 'returned') return x.byId === u.id;
  if (x.status === 'rejected') return false;
  if (presOnly(u)) return x.status === 'sched';
  if (x.status === 'transfer') return !!(p.intlCreate || p.intlDone);
  return x.status === 'done' ? !x.dl && !!p.intlDownload : !!p[INTL_PERM[x.status]]; }
function intlMsg(x, title) { const n = v => (+v || 0).toLocaleString('en-US', { maximumFractionDigits: 2 });
  return { title, body: 'ໂອນເງິນໄປຕ່າງປະເທດ ' + (x.no || '') + ' · ' + n(x.sendAmt) + ' ' + (x.sendCur || '') + (x.schedDate ? ' · ' + x.schedDate.split('-').reverse().join('/') + ' ' + (x.schedTime || '') : ''), url: './', tag: 'intl-' + x.id }; }
function notifyIntl(x, me) { later('push', async () => {
  const us = (await users()).filter(u => u.id !== me.id);
  if (INTL_PERM[x.status]) await pushTo(us.filter(u => intlMine(u, x)).map(u => u.id), intlMsg(x, INTL_TITLE[x.status]));
  if (x.status === 'done' && !x.dl) await pushTo(us.filter(u => !presOnly(u) && ((u.perms || {}).intlDownload || u.id === x.byId)).map(u => u.id), intlMsg(x, 'ໂອນເງິນໄປຕ່າງປະເທດສຳເລັດ'));
  if ((x.status === 'returned' || x.status === 'rejected') && !x.recalled && x.byId && x.byId !== me.id) await pushTo([x.byId], intlMsg(x, x.status === 'returned' ? 'ໂອນເງິນໄປຕ່າງປະເທດ: ສົ່ງກັບແກ້ໄຂ' : 'ໂອນເງິນໄປຕ່າງປະເທດ: ບໍ່ອະນຸມັດ'));
  if (x.status === 'done') await pushTo(us.filter(u => u.id === x.byId || (!presOnly(u) && (u.perms || {}).intlDownload)).map(u => u.id), intlMsg(x, 'ໂອນເງິນໄປຕ່າງປະເທດສຳເລັດ'));
}); }
function notifyDoc(old, d, me) { later('push', async () => {
  const us = await users(), ids = f => us.filter(u => u.id !== me.id && f(u)).map(u => u.id);
  const pres = presOnly, okStage = u => !pres(u) || (MULTI(d.type) && sg(d) === 3);
  if (d.status === 'pending' && (!old || old.status !== 'pending' || sg(d) !== sg(old)))
    await pushTo(ids(u => canApprove(u, d) && okStage(u)), docMsg(d, MULTI(d.type) ? 'ມີເອກະສານລໍຖ້າ' + STAGE_NAME[sg(d)] : 'ມີເອກະສານລໍຖ້າອະນຸມັດ'));
  if (old && old.status !== d.status && d.createdBy !== me.id) {
    const t = { returned: 'ເອກະສານຖືກສົ່ງກັບແກ້ໄຂ', rejected: 'ເອກະສານບໍ່ອະນຸມັດ', approved: 'ເອກະສານອະນຸມັດແລ້ວ' }[d.status];
    if (t) await pushTo([d.createdBy], docMsg(d, t));
  }
  if (d.status === 'approved' && (!old || old.status !== 'approved') && (d.type === 'expense' || d.type === 'payment'))
    await pushTo(ids(u => !pres(u) && canTfCreate(u)), docMsg(d, 'ລໍຖ້າສ້າງໃບໂອນ'));
  if (old && !old.backReq && d.backReq && d.status === 'approved') await pushTo(ids(u => presOnly(u)), docMsg(d, 'ຄຳຂໍສົ່ງກັບແກ້ໄຂ'));
}); }

// ---------- API ----------
const API = {
  async login(r) {
    const u = (await q('select * from users where id=$1', [String(r.id || '').trim()]))[0];
    if (!u || hash(r.pw || '', u.salt) !== u.pw_hash) throw new Error('ໄອດີ ຫຼື ລະຫັດຜ່ານບໍ່ຖືກຕ້ອງ');
    const token = crypto.randomUUID(), expires = Date.now() + SESSION_DAYS * 864e5;
    await q('delete from sessions where expires < $1', [Date.now()]);
    await q('insert into sessions values ($1,$2,$3)', [token, u.id, expires]);
    return { token, expires, user: pub(toUser(u)) };
  },
  // Change password from the login page: old password required; signs out every device of that user.
  async changePassword(r) {
    const u = (await q('select * from users where id=$1', [String(r.id || '').trim()]))[0];
    if (!u || hash(r.oldPw || '', u.salt) !== u.pw_hash) throw new Error('ໄອດີ ຫຼື ລະຫັດຜ່ານເກົ່າບໍ່ຖືກຕ້ອງ');
    if (String(r.newPw || '').length < 4) throw new Error('ລະຫັດໃໝ່ຕ້ອງມີຢ່າງໜ້ອຍ 4 ຕົວ');
    const salt = crypto.randomUUID();
    await q('update users set pw_hash=$2, salt=$3 where id=$1', [u.id, hash(r.newPw, salt), salt]);
    await q('delete from sessions where user_id=$1', [u.id]);
    return true;
  },
  async logout(r) { await q('delete from sessions where token=$1', [String(r.token || '')]); return true; },
  async pushKey(r) { await auth(r); return { key: VAPID_PUB }; },
  async pushSubscribe(r) {
    const me = await auth(r), x = r.sub || {}; if (!x.endpoint) throw new Error('bad subscription');
    await q('insert into push_subs (endpoint,user_id,sub) values ($1,$2,$3) on conflict (endpoint) do update set user_id=excluded.user_id, sub=excluded.sub', [x.endpoint, me.id, JSON.stringify(x)]); return true;
  },
  async pushTest(r) {
    const me = await auth(r), n = (await q('select count(*)::int as n from push_subs where user_id=$1', [me.id]))[0].n;
    await pushTo([me.id], { title: 'ທົດສອບແຈ້ງເຕືອນ', body: 'ແຈ້ງເຕືອນຂອງ ' + me.name + ' ໃຊ້ໄດ້ແລ້ວ (' + n + ' ເຄື່ອງ)', url: './', tag: 'push-test' }); return n;
  },
  async pushUnsubscribe(r) { await q('delete from push_subs where endpoint=$1', [String(r.endpoint || '')]); return true; },
  async ver() { return true; },
  async me(r) { return pub(await auth(r)); },
  async load(r) {
    const me = await auth(r);
    const [us, docs, projects, customers, epoch, projSpecial] = await Promise.all([users(), visibleDocs(me, r.from || ''), kvGet('projects'), q('select data from customers order by sort'), kvGet('epoch'), kvGet('projSpecial')]);
    const intl = (await q('select data from intl order by sort desc')).map(x => x.data);
    const intlBanks = (await kvGet('intlBanks')) || [];
    const cp = me.perms || {}, cashOk = cp.cashView || cp.cashEdit || cp.manageUsers;
    // Everyone needs the account list for the ໂຍກຍ້າຍ / ແລກປ່ຽນເງິນ dropdowns; balances stay with those who may see ບັນຊີເງິນ.
    const cashAccs = (await q('select data from cash_accs order by sort')).map(x => x.data).map(a => cashOk ? a : { id:a.id, name:a.name, cur:a.cur, kind:a.kind, bank:a.bank, number:a.number, active:a.active, tfBy:a.tfBy }), cashMoves = cashOk ? (await q('select data from cash_moves order by sort')).map(x => x.data) : [];
    const acct = Object.fromEntries(await Promise.all(['jv','ob','coa','cfg','fx'].map(async k => [k, await kvGet('acct_' + k)])));
    return { users: us.map(pub), docs, intl, intlBanks, cashAccs, cashMoves, acct, projects: projects || [], projSpecial: projSpecial || [], customers: customers.map(x => x.data), epoch: epoch || '' };
  },
  // ບັນຊີ data shared by every device: ບັນຊີປະຈຳວັນ, ຍອດຍົກມາ, ເລກລະຫັດບັນຊີ edits, auto-posting settings, exchange rates (with history).
  async acctSave(r) {
    const me = await auth(r), k = String(r.key || '');
    if (!['jv','ob','coa','cfg','fx'].includes(k)) throw new Error('bad key');
    if (k === 'fx' && !(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດແກ້ອັດຕາແລກປ່ຽນ');
    if (k !== 'fx' && k !== 'jv' && !((me.perms || {}).manageUsers || (me.perms || {}).cashEdit || (me.perms || {}).acctEdit)) throw new Error('ບໍ່ມີສິດແກ້ຂໍ້ມູນບັນຊີ');
    await kvSet('acct_' + k, r.data ?? null); return true;
  },
  // ອັດຕາແລກປ່ຽນ ຕາມວັນທີ: ເພີ່ມ / ແກ້ / ລຶບ ສະເພາະວັນທີ່ສົ່ງມາ (ບໍ່ທັບວັນອື່ນ) · ວັນຍ້ອນຫຼັງ ບໍ່ປ່ຽນອັດຕາປັດຈຸບັນ
  async fxHistSave(r) {
    const me = await auth(r); if (!(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດແກ້ອັດຕາແລກປ່ຽນ');
    const now = new Date().toISOString(), today = day(now), fx = (await kvGet('acct_fx')) || {}, had = new Set((fx.hist || []).map(x => x.d)), set = Array.isArray(r.set) ? r.set.slice(0, 2000) : [];
    for (const x of set) { const d = String((x || {}).d || ''); if (!/^20\d\d-\d\d-\d\d$/.test(d) || isNaN(new Date(d)) || new Date(d).toISOString().slice(0, 10) !== d) throw new Error('ວັນທີບໍ່ຖືກ: ' + d);
      if ((d < FX_MIN && !had.has(d)) || d > today) throw new Error('ວັນທີຢູ່ນອກຊ່ວງ: ' + d); if (!Object.keys(fxClean(x.rates)).length) throw new Error('ບໍ່ມີອັດຕາ: ' + d); }
    const n = fxMerge(fx, { set, del: (Array.isArray(r.del) ? r.del : []).map(String), cur: r.cur }, today, now); await kvSet('acct_fx', n); return n;
  },
  // ໃບເກົ່າທີ່ອະນຸມັດແລ້ວ ແຕ່ອັດຕາຫວ່າງ ຫຼື ເປັນຄ່າຕັ້ງຕົ້ນ
  async fxFixList(r) {
    const me = await auth(r); if (!(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດ'); const H = ((await kvGet('acct_fx')) || {}).hist || [];
    const rows = (await q("select data from docs where status='approved' and type in ('income','payment','expense')")).map(x => fxFixOf(x.data, H, day)).filter(x => x && x.old !== x.neu);
    const batches = (await q('select batch, min(at) as at, min(by_id) as by, count(*)::int as n, bool_and(undone) as undone from fxrate_backup group by batch order by min(at) desc limit 20'));
    return { rows, batches };
  },
  // ສຳຮອງໃບເຕັມໄວ້ໃນ fxrate_backup ກ່ອນ ແລ້ວປ່ຽນແຕ່ fxRate + ປະຫວັດ (ທຳທັງໝົດ ຫຼື ບໍ່ທຳເລີຍ)
  async fxFixApply(r) {
    const me = await auth(r); if (!(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດ'); const H = ((await kvGet('acct_fx')) || {}).hist || [], now = new Date().toISOString(), batch = 'fr' + Date.now(), out = []; let skip = 0;
    const pick = new Map((Array.isArray(r.pick) ? r.pick : []).map(p => [String(p.id), p])), c = await db.connect();
    try { await c.query('begin');
      for (const [id, p] of pick) { const row = (await c.query('select data from docs where id=$1 for update', [id])).rows[0], d = row && row.data, x = d && fxFixOf(d, H, day);
        if (!x || !x.neu || x.old !== p.old || x.neu !== p.neu) { skip++; continue; }
        await c.query('insert into fxrate_backup (batch,at,by_id,id,neu,data) values ($1,$2,$3,$4,$5,$6)', [batch, now, me.id, id, x.neu, JSON.stringify(d)]);
        const history = [...(d.history || []), { at: now, by: me.id, action: 'fxrate', comment: fxNote(x.cur, x.old, x.neu, ' · ອັດຕາວັນທີ ' + x.nd.split('-').reverse().join('/')) }];
        await c.query('update docs set data=$2, updated_at=now() where id=$1', [id, JSON.stringify({ ...d, fxRate: x.neu, history })]); out.push({ id: d.id, fxRate: x.neu, history }); }
      await c.query('commit'); } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
    return { docs: out, skip };
  },
  // ກູ້ຄືນ: ປ່ຽນແຕ່ fxRate ກັບເປັນຄ່າເດີມ (ສະເພາະໃບທີ່ຍັງບໍ່ມີໃຜແກ້ອັດຕາຫຼັງຈາກນັ້ນ)
  async fxFixUndo(r) {
    const me = await auth(r); if (!(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດ'); const now = new Date().toISOString(), out = [], c = await db.connect(); let skip = 0;
    try { await c.query('begin');
      for (const b of (await c.query('select id, neu, data from fxrate_backup where batch=$1 and not undone', [String(r.batch || '')])).rows) { const row = (await c.query('select data from docs where id=$1 for update', [b.id])).rows[0], d = row && row.data;
        if (!d || +d.fxRate !== +b.neu) { skip++; continue; } const o = b.data.fxRate, n = { ...d, history: [...(d.history || []), { at: now, by: me.id, action: 'fxrate', comment: fxNote(d.currency, +d.fxRate, +o || 0, ' (ກູ້ຄືນ)') }] }; if (o === undefined || o === null) delete n.fxRate; else n.fxRate = o;
        await c.query('update docs set data=$2, updated_at=now() where id=$1', [b.id, JSON.stringify(n)]); out.push({ id: d.id, fxRate: o ?? null, history: n.history }); }
      await c.query('update fxrate_backup set undone=true where batch=$1', [String(r.batch || '')]); await c.query('commit'); } catch (e) { await c.query('rollback'); throw e; } finally { c.release(); }
    return { docs: out, skip };
  },
  // ຕັ້ງຄ່າ ບັນຊີອັດຕະໂນມັດ: ຮັບສະເພາະຊ່ອງ / ແຖວທີ່ປ່ຽນ ແລ້ວລວມໃສ່ຂອງເກົ່າ (null = ລຶບແຖວ)
  async acctCfgSave(r) {
    const me = await auth(r), p = me.perms || {}; if (!(p.manageUsers || p.rpAccount || p.cashEdit || p.acctEdit || me.pos === 'ບັນຊີ')) throw new Error('ບໍ່ມີສິດແກ້ການຕັ້ງຄ່າບັນຊີ');
    const ok = v => /^\d[\d.]{0,19}$/.test(String(v || '')), cur = (await kvGet('acct_cfg')) || {}, n = { ...cur, arBy: { ...(cur.arBy || {}) }, apBy: { ...(cur.apBy || {}) } };
    for (const [k, v] of Object.entries(r.set || {})) { if (!['ar','ap','vatOut','vatIn','fxGain','fxLoss','fee','intl'].includes(k) || !ok(v)) throw new Error('ເລກບັນຊີບໍ່ຖືກ'); n[k] = String(v); }
    for (const [id, v] of Object.entries(r.arBy || {})) { if (v === null) { delete n.arBy[id]; continue; } if (!ok(v)) throw new Error('ເລກລູກໜີ້ບໍ່ຖືກ'); if (!(await q('select 1 from customers where id=$1', [id])).length) throw new Error('ບໍ່ພົບລູກຄ້າ'); n.arBy[id] = String(v); }
    for (const [c, v] of Object.entries(r.apBy || {})) { if (v === null) { delete n.apBy[c]; continue; } if (!ok(c) || !ok(v)) throw new Error('ເລກເຈົ້າໜີ້ບໍ່ຖືກ'); n.apBy[c] = String(v); }
    await kvSet('acct_cfg', n); return n;
  },
  async listDocs(r) { return visibleDocs(await auth(r), r.from || ''); },
  async listUsers(r) { await auth(r); return (await users()).map(pub); },
  async saveCustomer(r) {
    await auth(r); const c = r.c || {}; if (!c.id || !String(c.name || '').trim()) throw new Error('ຂໍ້ມູນລູກຄ້າບໍ່ຄົບ');
    await q('insert into customers (id,data) values ($1,$2) on conflict (id) do update set data=excluded.data', [String(c.id), JSON.stringify(c)]); return c;
  },
  async saveProjects(r) {
    const me = await auth(r), p = me.perms || {};
    if (!(p.projCreate || p.projEdit || p.projDelete || p.manageUsers)) throw new Error('ບໍ່ມີສິດແກ້ໂຄງການ');
    const l = [...new Set((r.list || []).map(x => String(x).trim()).filter(Boolean))]; await kvSet('projects', l); return l;
  },
  async saveProjSpecial(r) {
    const me = await auth(r), p = me.perms || {};
    // ພິເສດ: ຕິກໄດ້ສະເພາະ admin ແລະ ໄອດີປະທານ · ຜູ້ອື່ນທີ່ແກ້ຊື່ໂຄງການໄດ້ ປ່ຽນໄດ້ແຕ່ຊື່ (ເຄື່ອງໝາຍ ພິເສດ ຕາມໄປນຳ)
    if (Array.isArray(r.rename)) { const [from, to] = r.rename.map(x => String(x || '').trim()), cur = (await kvGet('projSpecial')) || [], pj = (await kvGet('projects')) || [];
      if (!(p.projEdit || p.manageUsers)) throw new Error('ບໍ່ມີສິດແກ້ໂຄງການ');
      if (!to || !cur.includes(from) || (pj.includes(to) && pj.includes(from))) return cur;
      const n = [...new Set(cur.map(x => x === from ? to : x))]; await kvSet('projSpecial', n); return n; }
    if (!(p.manageUsers || p.presidentOnly)) throw new Error('ບໍ່ມີສິດ: ພິເສດ ຕິກໄດ້ສະເພາະ admin ແລະ ໄອດີປະທານ');
    const l = [...new Set((r.list || []).map(x => String(x).trim()).filter(Boolean))]; await kvSet('projSpecial', l); return l;
  },
  async upload(r) {
    await auth(r);
    if (!bucket) throw new Error('ຍັງບໍ່ໄດ້ຕັ້ງ SPACES_BUCKET');
    const [meta, b64] = String(r.dataUrl || '').split(',');
    const mime = (meta.match(/data:([^;]+)/) || [])[1] || 'application/octet-stream';
    const ext = (String(r.name || '').match(/\.([a-z0-9]{1,5})$/i) || [])[1] || (mime.split('/')[1] || 'bin').replace(/[^a-z0-9]/gi, '').slice(0, 5);
    const p = parts(new Date()), key = `att/${p.year}-${p.month}/${crypto.randomUUID()}.${ext.toLowerCase()}`;
    await s3.send(new PutObjectCommand({ Bucket: bucket, Key: key, Body: Buffer.from(b64 || '', 'base64'), ContentType: mime, ACL: 'public-read', CacheControl: 'public, max-age=31536000, immutable' }));
    const url = publicUrl(key);
    return { name: r.name, fileId: key, url, thumbUrl: url, img: mime.indexOf('image/') === 0, s3: true };
  },
  async getFile(r) {
    await auth(r);
    if (!/^att\//.test(String(r.fileId || ''))) return relay('relayGetFile', { fileId: r.fileId });
    const o = await s3.send(new GetObjectCommand({ Bucket: bucket, Key: r.fileId }));
    return { mime: o.ContentType || 'application/octet-stream', b64: Buffer.from(await o.Body.transformToByteArray()).toString('base64') };
  },
  async saveUser(r) {
    const me = await auth(r); if (!me.perms.manageUsers) throw new Error('ບໍ່ມີສິດຈັດການຜູ້ໃຊ້');
    const u = r.user || {}; u.perms = u.perms || {}; if (u.id === me.id) u.perms.manageUsers = true;
    const old = (await q('select id from users where id=$1', [String(u.id)]))[0];
    if (!old) { await addUser(u); return true; }
    await q('update users set name=$2, perms=$3, sig=$4, pos=$5 where id=$1', [u.id, u.name, JSON.stringify(u.perms), u.sig || '', u.pos || '']);
    if (u.pw) { const salt = crypto.randomUUID(); await q('update users set pw_hash=$2, salt=$3 where id=$1', [u.id, hash(u.pw, salt), salt]);
      if (u.id !== me.id) await q('delete from sessions where user_id=$1', [u.id]); }
    return true;
  },
  async deleteUser(r) {
    const me = await auth(r); if (!me.perms.manageUsers || r.id === me.id) throw new Error('ບໍ່ມີສິດ');
    await q('delete from users where id=$1', [String(r.id)]); await q('delete from sessions where user_id=$1', [String(r.id)]); return true;
  },

  // ---- documents ----
  async saveDoc(r) {
    const me = await auth(r), d = r.doc, old = await getDoc(d.id);
    if (!old && !(d.type === 'quote' ? me.perms.createQuote : me.perms.createExpense)) throw new Error('ບໍ່ມີສິດສ້າງເອກະສານ');
    // ໃບທີ່ສົ່ງມາເກົ່າກວ່າໃບຢູ່ເຊີບເວີ (ສົ່ງຊ້ຳຫຼັງເນັດຊ້າ, ເຄື່ອງທີ່ຍັງບໍ່ໄດ້ໂຫຼດໃໝ່): ຫ້າມທັບ — ບໍ່ດັ່ງນັ້ນ ຂັ້ນຕອນຈະເດັ້ງກັບ
    if (old) { const hk = x => [x && x.at, x && x.by, x && x.action].join('|'), a = (old.history || []).map(hk), b = (d.history || []).map(hk);
      let c = 0; while (c < a.length && c < b.length && a[c] === b[c]) c++;
      if (c < a.length && c === b.length) { const n = old.status === 'approved' ? 0 : mergeAtts(old, d); if (n) await putDoc(old); return old; }
      if (c < a.length) throw new Error('ມີຄົນອື່ນດຳເນີນການໃບນີ້ໄປກ່ອນແລ້ວ ແກ້ໄຂບໍ່ໄດ້ — ລະບົບໂຫຼດໃບລ່າສຸດໃຫ້ແລ້ວ ກະລຸນາກວດຄືນ');
      const same = x => { const { no, tf, ...rest } = x; return canon(JSON.parse(JSON.stringify(rest))); };
      // ບັນຊີເງິນຂອງແຕ່ລະງວດ (ກວດສອບ / admin): ຕື່ມໃສ່ງວດທີ່ຍັງຫວ່າງ · ຊ່ອງອື່ນຂອງ tf ບໍ່ຮັບຈາກ saveDoc
      let accN = 0; if (old.status === 'approved' && d.status === 'approved' && (isChk(me) || (me.perms || {}).manageUsers) && d.tf && Array.isArray(d.tf.parts)) { const in0 = new Map(d.tf.parts.filter(x => x && x.acc).map(x => [x.id, String(x.acc)])), T0 = +(old.tf || {}).total || d.tf.parts.reduce((x, y) => x + (+y.amt || 0), 0), L = [];
        for (const x of tfParts(old.tf, T0)) { const v = x.status === 'done' && !x.acc ? in0.get(x.id) : ''; if (v && (await q('select 1 from cash_accs where id=$1', [v])).length) { L.push({ ...x, acc: v }); accN++; } else L.push(x); }
        if (accN) old.tf = { ...old.tf, parts: L }; }
      if (old.status === 'approved' && d.status === 'approved' && old.acct && acctSig(d) !== acctSig(old)) throw new Error('ໃບນີ້ລົງເລກບັນຊີແລ້ວ ກະລຸນາແກ້ດ້ວຍປຸ່ມ ແກ້ໄຂ ພ້ອມເຫດຜົນ');
      if (a.length === b.length && same(old) === same(d)) { if (accN) await putDoc(old); return old; }
      // ການຮັບ / ໂອນເງິນ ປ່ຽນຜ່ານ setTransfer ເທົ່ານັ້ນ: ໃບເກົ່າຫ້າມລ້າງຍອດທີ່ຮັບແລ້ວ
      if (old.tf && old.status === 'approved' && d.status === 'approved') d.tf = old.tf; }
    // ແບ່ງຫຼາຍລະຫັດ: ລົງໃໝ່ຕ້ອງລວມເທົ່າຍອດໃບ · ໃບທີ່ຖືກດຶງກັບໄປແກ້ຍອດ → ລ້າງລະຫັດ ໃຫ້ລົງໃໝ່
    if (d.acctLines && !acctSplit(d)) delete d.acctLines; if (d.acctCtl && !/^\d[\d.]{0,19}$/.test(String(d.acctCtl))) throw new Error('ເລກລູກໜີ້ / ເຈົ້າໜີ້ ບໍ່ຖືກ');
    if (acctSplit(d)) { if (!old || acctSig(old) !== acctSig(d)) { d.acctLines = acctCheck(d, d.acctLines); d.acct = d.acctLines[0].code; } else if (c2(docNets(d).net - d.acctLines.reduce((x, y) => x + (+y.amt || 0), 0))) { delete d.acctLines; delete d.acct; } }
    const recall = old && d.status === 'returned' && ((old.status === 'pending' && old.createdBy === me.id) || (old.status === 'rejected' && presOnly(me)));
    // ໃບລາຍຈ່າຍ: the creator sends it straight to the manager for an urgent transfer (no approval steps).
    // ອມພ not transferred yet: its creator (or ແກ້ໄຂ/ລຶບ) may pull it back to a draft to fix it.
    const fastBack = old && fastOpen(old) && d.status === 'draft' && isPres(me);
    const fast = d.type === 'payment' && (d.fields || {}).kind === 'fast' && d.status === 'approved' && (!old ? true : old.createdBy === me.id && old.status !== 'approved');
    // Once money was received / paid, only ຜູ້ດູແລ may take an approved doc out of ອະນຸມັດ (ປະທານ neither).
    const leaving = old && old.status === 'approved' && d.status !== 'approved' && moneyMoved(old);
    if (leaving && !me.perms.manageUsers) throw new Error('ມີການຮັບ ຫຼື ຈ່າຍເງິນແລ້ວ ສົ່ງກັບແກ້ໄຂໄດ້ສະເພາະຜູ້ດູແລລະບົບ');
    if (old && old.status !== d.status && ['approved', 'rejected', 'returned'].includes(d.status) && !canApprove(me, old) && !recall && !fast && !leaving) throw new Error('ບໍ່ມີສິດອະນຸມັດ');
    // ລົງເລກບັນຊີ on an approved doc: ກວດສອບ (or admin) may change only the account fields.
    const strip = x => { const { acct, acctLines, acctCtl, acctBy, acctAt, history, ...rest } = x || {}; return canon(rest); };
    const oh = (old && old.history) || [], nh = d.history || [];
    const acctOnly = old && old.status === 'approved' && d.status === 'approved' && strip(old) === strip(d)
      && nh.length >= oh.length && canon(nh.slice(0, oh.length)) === canon(oh) && nh.slice(oh.length).every(x => x && x.action === 'acct');
    if (acctOnly && !(isChk(me) || (me.perms || {}).manageUsers || canApprove(me, old))) throw new Error('ບໍ່ມີສິດລົງເລກບັນຊີ');
    // ຂໍໃຫ້ປະທານສົ່ງກັບແກ້ໄຂ: anyone may add the request, nothing else, while no money has moved.
    const stripB = x => { const { backReq, history, ...rest } = x || {}; return canon(rest); };
    const askBack = old && old.status === 'approved' && d.status === 'approved' && MULTI(old.type) && !moneyMoved(old) && !old.backReq && !!d.backReq && d.backReq.by === me.id
      && stripB(old) === stripB(d) && nh.length === oh.length + 1 && canon(nh.slice(0, oh.length)) === canon(oh) && nh[oh.length] && nh[oh.length].action === 'backasked';
    if (old && old.status === 'approved' && !acctOnly && !fastBack && !askBack && !leaving && !canApprove(me, old)) throw new Error('ເອກະສານອະນຸມັດແລ້ວ ແກ້ໄຂບໍ່ໄດ້');
    if (old && MULTI(old.type) && old.status === 'pending' && d.status === 'pending' && sg(d) > sg(old) && !canApprove(me, old)) throw new Error('ບໍ່ມີສິດຜ່ານຂັ້ນຕອນນີ້');
    // ຂົນສົ່ງ / ຕູ້: 1 ຕູ້ ເກັບເງິນໄດ້ຄັ້ງດຽວ · 1 ຊຸດ ຈ່າຍແຕ່ລະປະເພດໄດ້ຄັ້ງດຽວ (ກວດທຸກໃບໃນລະບົບ)
    if (d.status !== 'rejected') { const f = d.fields || {};
      if (d.type === 'income' && !f.incExtra && Array.isArray(f.shipConts) && f.shipConts.length) {   // incExtra = ຄ່າໃຊ້ຈ່າຍ ເພີ່ມເຕີມ: ຕູ້ດຽວກັນ ເກັບໄດ້ຫຼາຍຄັ້ງ
        const rows = await q("select no, data->'fields'->'shipConts' as k from docs where type='income' and status<>'rejected' and id<>$1 and jsonb_typeof(data->'fields'->'shipConts')='array' and coalesce(data->'fields'->>'incExtra','')<>'true'", [String(d.id)]);
        const taken = new Map(); rows.forEach(r => (r.k || []).forEach(k => taken.set(k, r.no)));
        const hit = f.shipConts.filter(k => taken.has(k)); if (hit.length) throw new Error('ມີຕູ້ທີ່ເກັບເງິນແລ້ວໃນໃບອື່ນ (' + [...new Set(hit.map(k => taken.get(k)))].join(', ') + ') ກະລຸນາໂຫຼດໃໝ່'); }
      if ((d.type === 'payment' || d.type === 'expense') && f.payKind && f.payKind !== PAY_REPEAT && Array.isArray(f.shipSets) && f.shipSets.length) {
        const rows = await q("select no, data->'fields'->'shipSets' as k, data->'fields'->>'strandMode' as m, data->'fields'->'strandConts' as c from docs where type in ('payment','expense') and status<>'rejected' and id<>$1 and data->'fields'->>'payKind'=$2", [String(d.id), String(f.payKind)]);
        // ຄ່າຕົກຄ້າງ ເປັນຕູ້: ຊຸດດຽວກັນ ຄົນລະຕູ້ ຈ່າຍຄົນລະໃບໄດ້ — ກວດເປັນຕູ້
        const byCont = f.payKind === PAY_STRAND && f.strandMode === 'cont', mine = new Set(Array.isArray(f.strandConts) ? f.strandConts : []);
        if (byCont && !mine.size) throw new Error('ກະລຸນາຕິກເລືອກຕູ້ ຢ່າງໜ້ອຍ 1 ຕູ້');
        const taken = new Map(); rows.forEach(r => { if (byCont && r.m === 'cont' && !(Array.isArray(r.c) ? r.c : []).some(k => mine.has(k))) return; (Array.isArray(r.k) ? r.k : []).forEach(k => taken.set(k, r.no)); });
        const hit = f.shipSets.filter(k => taken.has(k)); if (hit.length) throw new Error('ມີຊຸດ / ຕູ້ ທີ່ຈ່າຍ ' + (PAY_LABEL[f.payKind] || f.payKind) + ' ແລ້ວໃນໃບອື່ນ (' + [...new Set(hit.map(k => taken.get(k)))].join(', ') + ')'); } }
    if (!old) { d.createdBy = me.id; d.no = await tmpNo(); }
    if (old && d.status !== 'approved') d.no = old.no;
    const fresh = d.status === 'approved' && (!old || old.status !== 'approved');
    if (fresh && !(old && old.no && !/^TMP/.test(String(old.no)))) d.no = await nextNo(d.type);
    if (false && fresh) later('push', async () => { const us = await users();
      await pushTo(us.filter(u => u.id !== me.id && !presOnly(u) && isChk(u)).map(u => u.id), docMsg(d, 'ລໍຖ້າລົງເລກບັນຊີ')); });
    if (old && old.tf && !d.tf && !fastBack) d.tf = old.tf;
    await putDoc(d);
    notifyDoc(old, d, me);
    if (old && old.status === 'approved' && d.status !== 'approved') dropPdf(String(d.id));
    if (fresh && fast) later('push', async () => { const us = await users();
      await pushTo(us.filter(u => u.id !== me.id && !presOnly(u) && canTfDone(u)).map(u => u.id), docMsg(d, 'ລາຍຈ່າຍດ່ວນ · ລໍຖ້າໂອນເງິນ')); });
    if (fresh && d.type === 'income' && !isQuote(d)) later('push', async () => { const us = await users();
      await pushTo(us.filter(u => u.id !== me.id && !presOnly(u) && (u.perms || {}).rcvBill).map(u => u.id), docMsg(d, 'ໃບເກັບເງິນອະນຸມັດແລ້ວ · ລໍຖ້າວາງບິນ')); });
    return d;
  },
  // ລົງເລກບັນຊີ / ບັນຊີເງິນ ຂອງແຕ່ລະງວດ / ແກ້ໄຂ / ຍົກເລີກ (ສະເພາະ ກວດສອບ ຫຼື admin)
  async acctPost(r) {
    const me = await auth(r); if (!(isChk(me) || (me.perms || {}).manageUsers)) throw new Error('ບໍ່ມີສິດລົງເລກບັນຊີ');
    const d = await getDoc(r.id); if (!d) throw new Error('ບໍ່ພົບເອກະສານ'); if (isQuote(d) && !moneyMoved(d)) throw new Error('ໃບສະເໜີລາຄາ ລົງເລກບັນຊີບໍ່ໄດ້'); if ((r.acct || (r.lines || []).length) && !d.acct && !acctReady(d)) throw new Error('ໃບນີ້ຍັງບໍ່ຮອດຂັ້ນລົງເລກບັນຊີ');
    const accs = {}; for (const [k, v] of Object.entries(r.accs || {})) { if (!v) continue; if (!(await q('select 1 from cash_accs where id=$1', [String(v)])).length) throw new Error('ບໍ່ພົບບັນຊີເງິນ'); accs[k] = String(v); }
    const mv = (await q("select id, data from cash_moves where data->>'link' like $1", ['d' + d.id + '-%'])).map(x => x.data), links = {}; mv.forEach(m => links[String(m.link).slice(('d' + d.id + '-').length)] = m.to || m.from);
    const n = acctApply(d, { undo: !!r.undo, acct: r.undo ? '' : String(r.acct || ''), lines: r.undo ? null : r.lines, ctl: r.ctl, accs, reason: r.reason, names: r.names, base: r.base }, me.id, new Date().toISOString(), +(d.tf || {}).total || +r.total || 0, links); if (!n) return { doc: d, moves: [] };
    await putDoc(n); const moves = []; for (const m of mv) { const v = accs[String(m.link).slice(('d' + d.id + '-').length)]; if (!v) continue; const x = { ...m, ...(d.type === 'income' ? { to: v } : { from: v }) }; await q('update cash_moves set data=$2 where id=$1', [String(m.id), JSON.stringify(x)]); moves.push(x); }
    return { doc: n, moves };
  },
  // ແກ້ຍອດໃຫ້ຕົງສະລິບ: ສະເພາະ admin
  async fixAmt(r) {
    const me = await auth(r); if (!(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດ: ສະເພາະ admin');
    const d = await getDoc(r.id); if (!d) throw new Error('ບໍ່ພົບເອກະສານ');
    const n = amtFix(d, { part: r.part, item: r.item, amt: r.amt, reason: r.reason, line: r.line, base: r.base }, me.id, new Date().toISOString()), h = n.history[n.history.length - 1]; await putDoc(n);
    return { doc: n, moves: await amtAfter(n, [[h.part, h.to]]) };
  },
  // ປິດຍອດຕາມທີ່ໂອນຈິງ: ສະເພາະ admin
  async closeAmt(r) {
    const me = await auth(r); if (!(me.perms || {}).manageUsers) throw new Error('ບໍ່ມີສິດ: ສະເພາະ admin');
    const d = await getDoc(r.id); if (!d) throw new Error('ບໍ່ພົບເອກະສານ'); const no = String(r.restNo || '').trim().toUpperCase(); let rest = null;
    if (no) { rest = (await q('select id, no from docs where upper(no)=$1 limit 1', [no]))[0]; if (!rest) throw new Error('ບໍ່ພົບເລກໃບ ' + no); if (String(rest.id) === String(d.id)) throw new Error('ເລກໃບສ່ວນທີ່ເຫຼືອ ຕ້ອງເປັນໃບອື່ນ'); }
    const n = closeFix(d, { amts: r.amts, item: r.item, reason: r.reason, base: r.base }, me.id, new Date().toISOString(), rest); await putDoc(n);
    return { doc: n, moves: await amtAfter(n, n.tf.parts.map(x => [x.id, x.amt])) };
  },
  // ໄຟລ໌ແນບທີ່ອັບໂຫຼດສຳເລັດພາຍຫຼັງ: ຕື່ມສະເພາະໄຟລ໌ ບໍ່ແຕະຂັ້ນຕອນຂອງໃບ
  async addAtt(r) {
    const me = await auth(r), d = await getDoc(r.id); if (!d) throw new Error('ບໍ່ພົບເອກະສານ');
    if (!(d.createdBy === me.id || canApprove(me, d) || (me.perms || {}).manageUsers)) throw new Error('ບໍ່ມີສິດແນບໄຟລ໌');
    if (d.status === 'approved' && !canApprove(me, d)) throw new Error('ເອກະສານອະນຸມັດແລ້ວ ແກ້ໄຂບໍ່ໄດ້');
    const x = r.att || {}; if (!x.fileId || !x.url) throw new Error('ໄຟລ໌ບໍ່ຖືກຕ້ອງ');
    const att = { name: String(x.name || ''), img: !!x.img, fileId: x.fileId, url: x.url, thumbUrl: x.thumbUrl || x.url, ...(x.s3 ? { s3: true } : {}) };
    const put = l => (l || []).some(y => y.fileId === att.fileId) ? l : [...(l || []), att];
    if (r.main || !(r.bills || []).length) d.atts = put(d.atts);
    (r.bills || []).forEach(i => { if ((d.bills || [])[i]) d.bills[i] = { ...d.bills[i], atts: put(d.bills[i].atts) }; });
    await putDoc(d); return true;
  },
  async deleteDoc(r) {
    const me = await auth(r), d = await getDoc(r.id);
    if (!d) return true;
    const ok = fastOpen(d) ? isPres(me) : ['draft', 'returned'].includes(d.status) && (me.perms.edit || d.createdBy === me.id);
    if (!ok) throw new Error('ລຶບໄດ້ສະເພາະເອກະສານ ຮ່າງ ຫຼື ສົ່ງກັບແກ້ໄຂ');
    await q('delete from docs where id=$1', [String(d.id)]); dropPdf(String(d.id)); return true;
  },
  async setTransfer(r) {
    const me = await auth(r), p = me.perms || {}, d = await getDoc(r.id);
    if (!d) throw new Error('ບໍ່ພົບເອກະສານ');
    if (d.status !== 'approved') throw new Error('ເອກະສານຍັງບໍ່ອະນຸມັດ');
    const tf0 = d.tf || {}, st = r.tf && r.tf.status, now = new Date().toISOString();
    if (st === 'created' && me.pos !== 'ບັນຊີ' && !p.tfCreate && !p.manageUsers) throw new Error('ບໍ່ມີສິດສ້າງໃບໂອນ');
    // ວາງບິນ ແລະ ຮັບເງິນ (income): the accountant both bills and confirms the money arrived.
    if (st === 'done' && !(d.type === 'income' ? (me.pos === 'ບັນຊີ' || p.tfCreate || p.tfDone || p.manageUsers) : (me.pos === 'ຜູ້ຈັດການ' || p.tfDone || p.manageUsers))) throw new Error('ບໍ່ມີສິດ');
    if (st && !['created','done','new','billed','paid','return','note'].includes(st)) throw new Error('ສະຖານະບໍ່ຖືກ');
    // ໝາຍເຫດ ຮັບເງິນ: ອະທິບາຍ ເຊັ່ນ ເກັບເປັນກີບ ແຕ່ລູກຄ້າຈ່າຍເປັນໂດລາ
    const rcvNote = v => ({ text: String(v || '').trim().slice(0, 1000), by: me.id, at: now });
    if (st === 'note') { if (d.type !== 'income' || !tf0.billed) throw new Error('ສະຖານະບໍ່ຖືກ'); if (!(p.manageUsers || p.rcvPaid)) throw new Error('ບໍ່ມີສິດ');
      d.tf = { ...tf0, rcvNote: rcvNote(r.tf.note) }; await putDoc(d); return d.tf; }
    if (st === 'return' && (d.type === 'income' || !(me.pos === 'ຜູ້ຈັດການ' || p.tfDone || p.manageUsers))) throw new Error('ບໍ່ມີສິດ');
    // ວາງບິນ ແລະ ຮັບເງິນ: 'billed' = bill handed to the customer; 'paid' = one receipt (slip + amount), several allowed until 100%.
    if (st === 'billed' || st === 'paid') {
      if (d.type !== 'income') throw new Error('ສະຖານະບໍ່ຖືກ');
      if (isQuote(d)) throw new Error('ໃບສະເໜີລາຄາ ວາງບິນ / ຮັບເງິນ ບໍ່ໄດ້ — ກະລຸນາສ້າງໃບເກັບເງິນ');
      if (!(p.manageUsers || (st === 'billed' ? p.rcvBill : p.rcvPaid))) throw new Error('ບໍ່ມີສິດ');
      const T1 = +r.tf.total || +tf0.total || 0;
      if (st === 'billed') { if (tf0.billed) return tf0; d.tf = { ...tf0, billed: { by: me.id, at: now }, total: T1 }; }
      else {
        const parts1 = tfParts(tf0, T1); if (parts1.some(x => x.id === r.tf.pid)) return tf0;
        const img = r.tf.img === undefined ? tf0.img : r.tf.img, amt = +r.tf.amt, left = T1 - parts1.reduce((x, y) => x + (+y.amt || 0), 0);
        if (!img) throw new Error('ກະລຸນາແນບຮູບສະລິບກ່ອນ');
        if (!(amt > 0)) throw new Error('ກະລຸນາໃສ່ຈຳນວນເງິນ');
        if (T1 > 0 && amt > left + EPS) throw new Error('ຈຳນວນເງິນເກີນຍອດທີ່ເຫຼືອ');
        d.tf = applyTf({ ...tf0, billed: tf0.billed || { by: me.id, at: now } }, T1, { status: 'paid', amt, img, pid: r.tf.pid, acc: String(r.tf.acc || ''), day: String(r.tf.day || '') }, me.id, now);
        if (r.tf.note !== undefined) d.tf.rcvNote = rcvNote(r.tf.note);
      }
      await putDoc(d);
      later('push', async () => {
        const us = await users(), ids = f => us.filter(u => u.id !== me.id && !presOnly(u) && f(u)).map(u => u.id), cr = d.createdBy;
        if (st === 'billed') { await pushTo(ids(u => (u.perms || {}).rcvPaid), docMsg(d, 'ວາງບິນແລ້ວ · ລໍຖ້າຮັບເງິນ')); if (!d.acct) await pushTo(ids(u => isChk(u)), docMsg(d, 'ວາງບິນແລ້ວ · ລໍຖ້າລົງເລກບັນຊີ')); }
        else if (d.tf.status === 'done') { await pushTo(ids(u => (u.perms || {}).rcvDownload || u.id === cr), docMsg(d, 'ຮັບເງິນຄົບແລ້ວ')); if (!d.acct) await pushTo(ids(u => isChk(u)), docMsg(d, 'ຮັບເງິນຄົບແລ້ວ · ຍັງບໍ່ໄດ້ລົງເລກບັນຊີ')); }
        else { const paid = tfParts(d.tf, T1).filter(x => x.status === 'done').reduce((a, x) => a + (+x.amt || 0), 0);
          await pushTo(ids(u => u.id === cr), docMsg(d, 'ຮັບເງິນງວດນີ້ແລ້ວ · ຍັງເຫຼືອ ' + Math.round((T1 - paid) * 100) / 100 + ' ' + (d.currency || 'ກີບ'))); }
      });
      return d.tf;
    }
    if (!st && me.pos !== 'ບັນຊີ' && !p.tfCreate && !p.manageUsers) throw new Error('ບໍ່ມີສິດແນບຮູບ');
    const T = +r.tf.total || +tf0.total || 0, parts0 = tfParts(tf0, T);
    if (!st || st === 'new') { d.tf = { ...tf0, img: r.tf.img === undefined ? tf0.img : r.tf.img }; await putDoc(d); return d.tf; }
    if (st === 'created') {
      if (parts0.some(x => x.id === r.tf.pid)) return tf0;
      const img = r.tf.img === undefined ? tf0.img : r.tf.img, amt = +r.tf.amt || T - parts0.reduce((x, y) => x + (+y.amt || 0), 0);
      if (!img) throw new Error('ກະລຸນາແນບຮູບໃບໂອນກ່ອນ');
      const left = T - parts0.reduce((x, y) => x + (+y.amt || 0), 0);
      if (!(amt > 0)) throw new Error('ກະລຸນາໃສ່ຈຳນວນເງິນ');
      if (T > 0 && amt > left + EPS) throw new Error('ຈຳນວນເງິນເກີນຍອດທີ່ເຫຼືອ');
      d.tf = applyTf(tf0, T, { status: 'created', amt, img, pid: r.tf.pid, acc: String(r.tf.acc || '') }, me.id, now);
    } else if (st === 'return') {
      if (!parts0.some(x => x.status === 'created' && (!r.tf.partId || x.id === r.tf.partId))) return tf0;
      d.tf = applyTf(tf0, T, { status: 'return', partId: r.tf.partId, reason: String(r.tf.reason || '').slice(0, 500) }, me.id, now);
    } else {
      if (!parts0.some(x => x.status === 'created' && (!r.tf.partId || x.id === r.tf.partId))) return tf0;
      d.tf = applyTf(tf0, T, { status: 'done', partId: r.tf.partId, acc: String(r.tf.acc || ''), day: String(r.tf.day || '') }, me.id, now);
    }
    await putDoc(d);
    if (d.type !== 'income') later('push', async () => {
      const us = await users(), ids = f => us.filter(u => u.id !== me.id && f(u)).map(u => u.id);
      if (st === 'return') await pushTo(ids(u => !presOnly(u) && canTfCreate(u)), docMsg(d, 'ຜູ້ຈັດການສົ່ງກັບໃຫ້ແກ້ໄຂ: ' + String(r.tf.reason || '')));
      if (st === 'created') { await pushTo(ids(u => !presOnly(u) && canTfDone(u)), docMsg(d, 'ລໍຖ້າໂອນເງິນ')); if (!d.acct) await pushTo(ids(u => !presOnly(u) && isChk(u)), docMsg(d, 'ສ້າງໃບໂອນແລ້ວ · ລໍຖ້າລົງເລກບັນຊີ')); }
      if (st === 'done' && d.tf.status === 'done') await pushTo(ids(u => !presOnly(u) && (u.perms || {}).tfDownload), docMsg(d, 'ໂອນເງິນສຳເລັດ · ລໍຖ້າດາວໂຫຼດ PDF'));
      if (st === 'done' && d.tf.status === 'done' && !d.acct) await pushTo(ids(u => !presOnly(u) && isChk(u)), docMsg(d, 'ໂອນເງິນສຳເລັດ · ຍັງບໍ່ໄດ້ລົງເລກບັນຊີ'));
      if (st === 'done' && d.tf.status === 'done') await pushTo(ids(u => !presOnly(u) && u.id === d.createdBy), docMsg(d, 'ໂອນເງິນສຳເລັດແລ້ວ'));
      if (st === 'done' && d.tf.status !== 'done') await pushTo(ids(u => !presOnly(u) && canTfCreate(u)), docMsg(d, 'ໂອນງວດນີ້ແລ້ວ · ຍັງເຫຼືອ'));
    });
    return d.tf;
  },
  async markDownloaded(r) {
    const me = await auth(r), d = await getDoc(r.id);
    if (!d) throw new Error('ບໍ່ພົບເອກະສານ');
    if (!(me.perms.manageUsers || (d.type === 'income' ? me.perms.rcvDownload : (me.pos === 'ບັນຊີ' || me.perms.tfDownload)))) throw new Error('ບໍ່ມີສິດດາວໂຫຼດ PDF');
    if (!d.tf || d.tf.status !== 'done') throw new Error('ຍັງໂອນບໍ່ສຳເລັດ');
    d.tf = { ...d.tf, dl: { by: me.id, at: new Date().toISOString() } }; await putDoc(d); return d.tf;
  },
  async savePdf(r) { await auth(r); return savePdfVia(r, 'docs'); },
  async listNoPdf(r) {
    await auth(r);
    const it = (await q(`select i.data from intl i left join pdfs p on p.doc_id = 'intl-' || i.id where i.status = 'done' and p.doc_id is null`)).map(({ data: x }) => ({ id: 'intl-' + x.id, no: x.no, type: 'intl', title: [x.bank, x.acct].filter(Boolean).join(' · '), project: 'ໂອນເງິນໄປຕ່າງປະເທດ', at: x.createAt || x.doneAt || x.createdAt }));
    const rows = await q(`select d.data from docs d left join pdfs p on p.doc_id = d.id where d.status = 'approved' and p.doc_id is null`);
    const fx = (await q(`select f.data from fx f left join pdfs p on p.doc_id = 'fx-' || f.id where coalesce(f.data->>'status','approved') = 'approved' and p.doc_id is null`)).map(({ data: x }) => ({ id: 'fx-' + x.id, no: x.no, type: 'fx', title: x.subject || [x.from, x.to].filter(Boolean).join(' › '), project: 'ແລກປ່ຽນເງິນ', at: x.date || x.createdAt }));
    return [...it, ...fx, ...rows.map(({ data: d }) => ({ id: d.id, no: d.no, type: d.type, title: (d.type === 'quote' ? (d.fields || {}).customer : (d.fields || {}).purpose) || '', project: (d.fields || {}).project || '', at: lastAt(d) }))];
  },
  async makePdf(r) {
    await auth(r); const d = await getDoc(r.id);
    if (!d) throw new Error('ບໍ່ພົບເອກະສານ'); if (d.status !== 'approved') throw new Error('ເອກະສານຍັງບໍ່ອະນຸມັດ');
    const res = await relay('relayMakePdf', { doc: d, names: await names() });
    if (res && res.fileId) await q('insert into pdfs values ($1,$2) on conflict (doc_id) do update set file_id=excluded.file_id', [String(d.id), res.fileId]);
    return res;
  },

  // ---- ສ້າງໃບແລກປ່ຽນເງີນ ----
  async loadFx(r) {
    const me = await auth(r), from = r.from || '';
    const drafts = (await q('select data from fx_drafts where user_id=$1', [me.id]))[0];
    return { fx: (await fxList()).filter(x => !from || String(x.date || day(x.createdAt)) >= from), fxDrafts: drafts ? drafts.data : [] };
  },
  async listFx(r) { await auth(r); return fxList(); },
  // ຂົນສົ່ງ / ຕູ້: BL and ຊຸດແຈ້ງພາສີ. A ຊຸດ gets its number (e.g. 1126N14 = ເດືອນ 11 ປີ 26 ລຳດັບ 14) when it is marked done; a container sits in one ຊຸດ only.
  async listShip(r) { const me = await auth(r); if (!shipAny(me)) return [];
    return (await q('select data from ship order by sort')).map(x => x.data); },
  async saveShip(r) {
    const me = await auth(r), x = r.rec || {};
    if (!x.id || !['lot', 'bl', 'set', 'log', 'tco'].includes(x.kind)) throw new Error('ຂໍ້ມູນບໍ່ຄົບ');
    const o = ((await q('select data from ship where id=$1', [String(x.id)]))[0] || {}).data;
    if (x.kind === 'log') {   // ປະຫວັດ: add-only, stamped by the server
      if (o || !shipAny(me)) throw new Error('ບໍ່ມີສິດ');
      const rec = { id: String(x.id), kind:'log', ref: String(x.ref || ''), text: String(x.text || '').slice(0, 2000), by: me.id, at: new Date().toISOString() };
      await q('insert into ship (id,kind,data) values ($1,$2,$3)', [rec.id, 'log', JSON.stringify(rec)]); return rec; }
    const need = k => { if (!shipCan(me, k)) throw new Error('ບໍ່ມີສິດ'); };
    if (x.kind === 'tco') need('shipTruck');
    else if (x.kind !== 'set') need('shipLot');
    else { if (!o || canon(o.items) !== canon(x.items)) need('shipSet');
      if (x.status === 'done' && (!o || o.status !== 'done')) need('shipDone');
      if (o && o.status === 'done' && x.status !== 'done') {   // ຖອນເລກ: ຜູ້ມີສິດ ແຈ້ງສຳເລັດ (ຫຼື ຜູ້ດູແລ) ແລະ ຊຸດທີ່ຍັງບໍ່ຖືກໃຊ້ຕໍ່
        if (!shipCan(me, 'shipDone')) throw new Error('ຖອນເລກ ໄດ້ສະເພາະຜູ້ມີສິດ ແຈ້ງສຳເລັດ');
        const why = []; if (o.cost) why.push('ກອກຄ່າໃຊ້ຈ່າຍແລ້ວ');
        if (Object.values(o.trucks || {}).some(v => v && (typeof v === 'string' ? v.trim() : (v.head || v.tail || v.drop || +v.price))) || o.truckOk || o.truckPaid) why.push('ຈັບຄູ່ ລົດ ກັບ ຕູ້ ແລ້ວ');
        const keys = new Set((o.items || []).map(it => it.bl + '|' + it.c)), ds = (await q("select no, data from docs where coalesce(status,'') <> 'rejected'")).filter(d => { const f = (d.data || {}).fields || {}; return (f.shipSets || []).includes(o.id) || (f.shipConts || []).some(k => keys.has(k)); });
        if (ds.length) why.push('ມີໃບ ' + ds.map(d => d.no || 'ຮ່າງ').join(', ') + ' ຜູກກັບຊຸດນີ້');
        if (why.length) throw new Error('ຖອນເລກບໍ່ໄດ້: ' + why.join(' · '));
        delete x.doneAt; delete x.doneBy; delete x.cdocOk; }
      if (canon((o || {}).cost || null) !== canon(x.cost || null)) need('shipCost');
      if (canon((o || {}).cdocs || []) !== canon(x.cdocs || []) || canon((o || {}).cdocOk || null) !== canon(x.cdocOk || null)) { need('shipDone'); if (!o || o.status !== 'done') throw new Error('ອັບໂຫຼດເອກະສານແຈ້ງພາສີ ໄດ້ສະເພາະຊຸດທີ່ມີເລກແລ້ວ'); }
      if (canon((o || {}).truckPaid || null) !== canon(x.truckPaid || null) || canon((o || {}).truckOk || null) !== canon(x.truckOk || null) || !!(o || {}).truckReopen !== !!x.truckReopen) need('shipTruck');
      if (canon((o || {}).trucks || {}) !== canon(x.trucks || {})) { need('shipTruck'); if (!o || o.status !== 'done') throw new Error('ຈັດລົດລາກໄດ້ສະເພາະຊຸດທີ່ມີເລກແລ້ວ'); } }
    if (x.kind === 'set') {
      if (o && o.no) x.no = o.no;
      else if (x.status === 'done' && x.no && (!o || o.status !== 'done')) {   // ກອກເລກອິນວອຍເອງ ຕອນອອກເລກ
        x.no = String(x.no).trim().toUpperCase(); if (!/^[A-Z0-9\-_/.]{1,30}$/.test(x.no)) throw new Error('ເລກອິນວອຍ ບໍ່ຖືກຮູບແບບ');
        if ((await q("select 1 from ship where kind='set' and id<>$1 and upper(data->>'no')=$2", [String(x.id), x.no])).length) throw new Error('ເລກ ' + x.no + ' ມີແລ້ວ (ຊຸດອື່ນໃຊ້ຢູ່)'); x.noManual = true; }
      else x.no = '';
      { const taken = new Set((await q("select data from ship where kind='set' and id<>$1", [String(x.id)])).flatMap(y => (y.data.items || []).map(it => it.bl + '|' + it.c)));
        if (!(x.items || []).length || (x.items || []).some(it => taken.has(it.bl + '|' + it.c))) throw new Error('ມີຕູ້ທີ່ຖືກຈັດຊຸດແລ້ວ ກະລຸນາໂຫຼດໃໝ່'); }
      if (o && o.status === 'done' && canon(o.items) !== canon(x.items)) throw new Error('ຊຸດທີ່ມີເລກແລ້ວ ເພີ່ມ/ລຶບຕູ້ບໍ່ໄດ້');
      if (x.status === 'done' && !x.no) { const p = parts(new Date()), pre = String(+p.month) + p.year.slice(2) + 'N';   // e.g. 1126N14
        const n = (await q("select data->>'no' as no from ship where kind='set' and data->>'no' like $1", [pre + '%'])).reduce((m, y) => Math.max(m, +String(y.no).slice(pre.length) || 0), 0) + 1;
        x.no = pre + n; }
    }
    if (x.kind === 'lot') {   // a container number may sit in one ຊຸດຮັບເຂົ້າ only
      const norm = v => String(v || '').trim().toUpperCase(), mine = (x.bls || []).flatMap(b => (b.conts || []).map(c => norm(c.no))).filter(Boolean), taken = new Map();
      // ຕູ້ເຊົ່າ ອາດກັບມາໃຊ້ເລກເດີມ — ຫ້າມສະເພາະເມື່ອ ຮອບກ່ອນ ຍັງບໍ່ທັນຈັດຊຸດສຳເລັດ
      const doneKeys = new Set((await q("select data from ship where kind='set'")).map(r => r.data).filter(s => s.status === 'done').flatMap(s => (s.items || []).map(it => it.bl + '|' + it.c)));
      for (const y of (await q("select data from ship where kind in ('lot','bl') and id<>$1", [String(x.id)])).map(r => r.data))
        for (const b of (y.kind === 'lot' ? (y.bls || []) : [y])) for (const c of (b.conts || [])) if (norm(c.no) && !doneKeys.has(b.id + '|' + c.id)) taken.set(norm(c.no), y.no || '');
      const clash = [...new Set(mine.filter(n => taken.has(n)))];
      if (clash.length) throw new Error('ເລກຕູ້ຊ້ຳກັບຊຸດຮັບເຂົ້າອື່ນ ທີ່ຍັງບໍ່ສຳເລັດ: ' + clash.map(n => n + (taken.get(n) ? ' (' + taken.get(n) + ')' : '')).join(', ')); }
    if (x.kind === 'lot') { x.no = (o && o.no) || x.no || '';
      if (!x.no) { const p = parts(new Date()), pre = String(+p.month) + p.year.slice(2) + 'L';
        const n = (await q("select data->>'no' as no from ship where kind in ('lot','bl') and data->>'no' like $1", [pre + '%'])).reduce((m, y) => Math.max(m, +String(y.no).slice(pre.length) || 0), 0) + 1;
        x.no = pre + String(n).padStart(3, '0'); } }
    if (!o) x.by = me.id;
    await q('insert into ship (id,kind,data) values ($1,$2,$3) on conflict (id) do update set kind=excluded.kind, data=excluded.data', [String(x.id), x.kind, JSON.stringify(x)]);
    return x;
  },
  // ລາຍງານປະຈຳວັນ: msg (ແຊັດ, ແກ້ບໍ່ໄດ້) · task (ວຽກ, ເຈົ້າຂອງແກ້ສະຖານະ) · att (ລົງເວລາ, ເວລາຈາກ server) · cfg (ຕັ້ງຄ່າ KPI, ຜູ້ດູແລ)
  async listTeam(r) { await auth(r); const since = new Date(Date.now() - 400 * 864e5).toISOString();
    return (await q("select data from team where kind='cfg' or coalesce(data->>'at', data->>'date', '') >= $1 or (kind='task' and data->>'status' <> 'done') order by sort", [since.slice(0, 10)])).map(x => x.data); },
  async saveTeam(r) {
    const me = await auth(r), x = r.rec || {}, now = new Date().toISOString(), boss = !!(me.perms || {}).manageUsers;
    if (!x.id || !['msg', 'task', 'att', 'cfg'].includes(x.kind)) throw new Error('ຂໍ້ມູນບໍ່ຄົບ');
    const o = ((await q('select data from team where id=$1', [String(x.id)]))[0] || {}).data;
    const day = d => new Intl.DateTimeFormat('en-CA', { timeZone: TZ, year:'numeric', month:'2-digit', day:'2-digit' }).format(d);
    let rec;
    if (x.kind === 'msg') { if (o) throw new Error('ແກ້ຂໍ້ຄວາມບໍ່ໄດ້');
      rec = { id: String(x.id), kind:'msg', by: me.id, at: now, text: String(x.text || '').slice(0, 8000), nTask: +x.nTask || 0 }; }
    else if (x.kind === 'task') {
      if (o && o.by !== me.id && !boss) throw new Error('ແກ້ໄດ້ສະເພາະວຽກຂອງຕົນເອງ');
      const st = ['doing', 'done', 'blocked'].includes(x.status) ? x.status : 'doing';
      rec = o ? { ...o, status: st, note: String(x.note || '').slice(0, 1000), doneAt: st === 'done' ? (o.status === 'done' ? o.doneAt : now) : '', statusAt: now }
        : { id: String(x.id), kind:'task', by: me.id, at: now, date: day(new Date()), text: String(x.text || '').slice(0, 1000), grp: String(x.grp || '').slice(0, 300), status:'doing', note:'', msgId: String(x.msgId || '') }; }
    else if (x.kind === 'att') {   // ເວລາເຂົ້າ / ອອກ ໃຊ້ເວລາ server ສະເໝີ
      const d = day(new Date()), id = 'att-' + me.id + '-' + d, a = ((await q('select data from team where id=$1', [id]))[0] || {}).data;
      const cfg = ((await q("select data from team where id='cfg-kpi'"))[0] || {}).data || {}, sites = Array.isArray(cfg.sites) ? cfg.sites : []; let geo;
      if (cfg.gps && sites.length && (!a || (x.out && !a.out))) {   // ກວດ GPS ຢູ່ server
        const lat = +x.lat, lng = +x.lng, acc = Math.max(0, +x.acc || 0); if (!isFinite(lat) || !isFinite(lng) || (!lat && !lng)) throw new Error('📍 ຕ້ອງເປີດ GPS / ອະນຸຍາດຕຳແໜ່ງ ຈຶ່ງລົງເວລາໄດ້');
        const R = 6371000, rd = v => v * Math.PI / 180, dist = s => { const h = Math.sin(rd(s.lat - lat) / 2) ** 2 + Math.cos(rd(lat)) * Math.cos(rd(s.lat)) * Math.sin(rd(s.lng - lng) / 2) ** 2; return Math.round(2 * R * Math.asin(Math.sqrt(h))); };
        const near = sites.map(s => ({ s, d: dist(s) })).sort((p, q2) => p.d - q2.d)[0];
        if (near.d - Math.min(acc, 50) > (+near.s.r || 200)) throw new Error('📍 ທ່ານຢູ່ໄກຈາກ ' + near.s.name + ' ' + near.d + ' ແມັດ — ຕ້ອງຢູ່ພາຍໃນ ' + (+near.s.r || 200) + ' ແມັດ');
        geo = { site: String(near.s.name), dist: near.d, lat, lng, acc }; }
      if (!a) rec = { id, kind:'att', by: me.id, date: d, in: now, ...(geo ? { geoIn: geo } : {}) };
      else if (x.out && !a.out) rec = { ...a, out: now, ...(geo ? { geoOut: geo } : {}) };
      else return a; }
    else { if (!boss) throw new Error('ບໍ່ມີສິດ');
      rec = { id:'cfg-kpi', kind:'cfg', start: String(x.start || '08:00'), end: String(x.end || '17:00'), grace: Math.max(0, +x.grace || 0), days: (Array.isArray(x.days) ? x.days : [1, 2, 3, 4, 5, 6]).map(Number).filter(n => n >= 0 && n <= 6), gps: !!x.gps,
        sites: (Array.isArray(x.sites) ? x.sites : []).slice(0, 20).map(s => ({ name: String(s.name || '').slice(0, 80), lat: +s.lat, lng: +s.lng, r: Math.max(30, Math.min(5000, +s.r || 200)) })).filter(s => s.name && isFinite(s.lat) && isFinite(s.lng) && Math.abs(s.lat) <= 90 && Math.abs(s.lng) <= 180), by: me.id, at: now }; }
    await q('insert into team (id,kind,data) values ($1,$2,$3) on conflict (id) do update set data=excluded.data', [rec.id, rec.kind, JSON.stringify(rec)]);
    return rec;
  },
  // AI ຂຽນລາຍງານ: ຕ້ອງຕັ້ງ ANTHROPIC_API_KEY (ແລະ AI_MODEL ຖ້າຕ້ອງການ) ໃນ App Platform
  async aiSummary(r) {
    const me = await auth(r); if (!((me.perms || {}).manageUsers || (me.perms || {}).presidentOnly || (me.perms || {}).teamAll)) throw new Error('ບໍ່ມີສິດ');
    if (!ENV.ANTHROPIC_API_KEY) throw new Error('ຍັງບໍ່ໄດ້ຕັ້ງ ANTHROPIC_API_KEY ໃນ server');
    const res = await fetch('https://api.anthropic.com/v1/messages', { method:'POST', headers: { 'content-type':'application/json', 'x-api-key': ENV.ANTHROPIC_API_KEY, 'anthropic-version':'2023-06-01' },
      body: JSON.stringify({ model: ENV.AI_MODEL || 'claude-sonnet-4-5', max_tokens: 2000, messages: [{ role:'user', content: String(r.prompt || '').slice(0, 30000) }] }) });
    const j = await res.json().catch(() => ({}));
    if (!res.ok) throw new Error('AI: ' + ((j.error && j.error.message) || res.status));
    return { text: (j.content || []).filter(c => c.type === 'text').map(c => c.text).join('\n').trim() };
  },
  async deleteShip(r) {
    const me = await auth(r); const o = ((await q('select data from ship where id=$1', [String(r.id)]))[0] || {}).data;
    if (o && o.kind === 'log') throw new Error('ລຶບປະຫວັດບໍ່ໄດ້');
    if (o && !shipCan(me, o.kind === 'set' ? 'shipSet' : o.kind === 'tco' ? 'shipTruck' : 'shipLot')) throw new Error('ບໍ່ມີສິດ');
    if (o && o.kind === 'set' && o.status === 'done') throw new Error('ຊຸດທີ່ມີເລກແລ້ວລຶບບໍ່ໄດ້');
    if (o && (o.kind === 'bl' || o.kind === 'lot')) { const ids = new Set(o.kind === 'lot' ? (o.bls || []).map(b => b.id) : [o.id]);
      if ((await q("select data from ship where kind='set'")).some(y => (y.data.items || []).some(it => ids.has(it.bl)))) throw new Error('ມີຕູ້ຢູ່ໃນຊຸດແຈ້ງພາສີແລ້ວ ລຶບບໍ່ໄດ້'); }
    await q('delete from ship where id=$1', [String(r.id)]); return true;
  },
  async saveFx(r) {
    const me = await auth(r), x = r.rec; try { await offload(x); } catch (e) { console.warn('saveFx image', e.message); }
    const old = (await q('select data from fx where id=$1', [String(x.id)]))[0];
    if (old && (old.data.status || 'approved') === 'approved' && x.status && x.status !== 'approved') dropPdf('fx-' + x.id);
    // ຜູ້ກົດໂອນ of the source account decides ສ້າງ ແລະ ໂອນ ປະທານ (fixed when the transfer step opens); only ໄອດີປະທານ may press ໂອນ there.
    if (x.tf) { const ot = old && old.data.tf;
      if (ot) x.tf.pres = !!ot.pres;
      else { const froms = [x, ...(x.extra || [])].map(y => y.cashFrom).filter(Boolean).map(String);
        x.tf.pres = (x.kind || 'exchange') === 'move' && froms.length > 0 && (await q('select data from cash_accs where id = any($1)', [froms])).some(a => a.data.tfBy === 'president'); }
      if (x.tf.pres && ot && ot.status !== 'done' && x.tf.status === 'done' && !presOnly(me)) throw new Error('ໃບນີ້ໃຫ້ປະທານເປັນຜູ້ກົດໂອນ'); }
    if (!old) {
      const n = (await q('select no from fx')).reduce((m, y) => Math.max(m, parseInt(String(y.no), 10) || 0), 0);
      x.no = String(n + 1).padStart(3, '0') + '/IN'; x.byId = me.id; x.by = me.name;
    }
    await q(`insert into fx (id,no,date,by_id,data) values ($1,$2,$3,$4,$5) on conflict (id) do update set no=excluded.no, date=excluded.date, by_id=excluded.by_id, data=excluded.data`,
      [String(x.id), x.no, x.date || '', x.byId || me.id, JSON.stringify(x)]);
    notifyFx(old ? old.data : null, x, me);
    return x;
  },
  async deleteFx(r) { await auth(r); await q('delete from fx where id=$1', [String(r.id)]); dropPdf('fx-' + r.id); return true; },
  async saveFxDrafts(r) {
    const me = await auth(r), l = (r.drafts || []).slice(0, 10);
    await q('insert into fx_drafts values ($1,$2) on conflict (user_id) do update set data=excluded.data', [me.id, JSON.stringify(l)]); return true;
  },
  async savePdfFx(r) { await auth(r); return savePdfVia(r, 'fx'); },
  async saveIntl(r) {
    const me = await auth(r), p = me.perms || {}, x = r.rec || {}, row = (await q('select data from intl where id=$1', [String(x.id)]))[0], old = row ? row.data : null;
    const from = old ? old.status : 'new', to = x.status;
    const own = old && old.byId === me.id;
    const ok = { 'returned>sched': p.intlRecv || own, 'returned>returned': p.intlRecv || own,
      'sched>returned': p.intlSchedule || presOnly(me) || (own && x.recalled), 'sched>rejected': p.intlSchedule || presOnly(me), 'create>returned': p.intlCreate || (own && x.recalled), 'create>rejected': p.intlCreate,
      'transfer>returned': p.intlCreate || (own && x.recalled), 'transfer>rejected': p.intlCreate,
      'rejected>returned': presOnly(me) && x.recalled,
      'new>sched': p.intlRecv, 'sched>sched': p.intlSchedule || presOnly(me), 'sched>create': p.intlSchedule || presOnly(me),
      'create>create': p.intlCreate, 'create>done': p.intlCreate, 'transfer>done': p.intlCreate || p.intlDone, 'done>done': p.intlDownload || p.print }[from + '>' + to];
    if (!ok) throw new Error('ບໍ່ມີສິດ');
    if (from === 'create' && to === 'done' && (x.sends || []).length && !x.sends.every(y => y.doneAt)) throw new Error('ກະລຸນາຕິກ ໂອນແລ້ວ ໃຫ້ຄົບທຸກຄັ້ງກ່ອນ');
    if (from === 'sched' && to === 'create') {
      const C = x.sendCur || 'ໂດລາ', sl = (x.sends && x.sends.length ? x.sends : [{ amt: x.sendAmt, cur: C }]);
      if (sl.some(y => (y.cur || C) !== C) || Math.abs(sl.reduce((t, y) => t + (+y.amt || 0), 0) - (+x.sendAmt || 0)) > 0.005) throw new Error('ລວມທຸກຄັ້ງ ຕ້ອງເທົ່າກັບ ຈຳນວນທີ່ຕ້ອງໂອນ');
    }
    if ((to === 'returned' || to === 'rejected') && from !== to && !x.recalled && !String(x.backNote || '').trim() && !x.backVoice && !(x.backImgs || []).length) throw new Error('ກະລຸນາພິມ, ອັດສຽງ ຫຼື ແນບຮູບ');
    if (!old) { const pp = parts(new Date()), pre = String(+pp.month) + pp.year.slice(2) + 'IT';
      const n = (await q('select no from intl where no like $1', [pre + '%'])).reduce((m, y) => Math.max(m, +String(y.no).slice(pre.length) || 0), 0);
      x.no = pre + String(n + 1).padStart(4, '0'); x.byId = me.id; x.createdAt = new Date().toISOString(); }
    else { x.no = old.no; x.byId = old.byId; x.createdAt = old.createdAt; }
    await q('insert into intl (id,no,status,data) values ($1,$2,$3,$4) on conflict (id) do update set no=excluded.no, status=excluded.status, data=excluded.data', [String(x.id), x.no, to, JSON.stringify(x)]);
    if (from !== to) notifyIntl(x, me);
    return x;
  },
  async saveIntlBanks(r) {
    const me = await auth(r), p = me.perms || {};
    if (!(p.intlSchedule || p.manageUsers || presOnly(me))) throw new Error('ບໍ່ມີສິດເພີ່ມຊື່ທະນາຄານ');
    const l = [...new Set((r.list || []).map(x => String(x).trim()).filter(Boolean))]; await kvSet('intlBanks', l); return l;
  },
  // ຊັບສິນ › ບັນຊີເງິນ
  async saveCashAcc(r) {
    const me = await auth(r), p = me.perms || {}; if (!(p.cashEdit || p.manageUsers)) throw new Error('ບໍ່ມີສິດຈັດການບັນຊີເງິນ');
    const x = r.rec || {}; if (!x.id || !String(x.name || '').trim()) throw new Error('ຂໍ້ມູນບັນຊີບໍ່ຄົບ');
    const old = (await q('select data from cash_accs where id=$1', [String(x.id)]))[0];
    if (old && old.data.cur !== x.cur && (await q("select 1 from cash_moves where data->>'from'=$1 or data->>'to'=$1 limit 1", [String(x.id)])).length) throw new Error('ປ່ຽນສະກຸນເງິນບໍ່ໄດ້ ເພາະມີລາຍການແລ້ວ');
    x.open = +x.open || 0; x.by = old ? old.data.by : me.id;
    await q('insert into cash_accs (id,data) values ($1,$2) on conflict (id) do update set data=excluded.data', [String(x.id), JSON.stringify(x)]); return x;
  },
  async deleteCashAcc(r) {
    const me = await auth(r), p = me.perms || {}; if (!(p.cashEdit || p.manageUsers)) throw new Error('ບໍ່ມີສິດຈັດການບັນຊີເງິນ');
    if ((await q("select 1 from cash_moves where data->>'from'=$1 or data->>'to'=$1 limit 1", [String(r.id)])).length) throw new Error('ລຶບບໍ່ໄດ້ ເພາະບັນຊີນີ້ມີລາຍການແລ້ວ');
    await q('delete from cash_accs where id=$1', [String(r.id)]); return true;
  },
  async saveCashMove(r) {
    const me = await auth(r), p = me.perms || {}; if (!(p.cashEdit || p.manageUsers)) throw new Error('ບໍ່ມີສິດບັນທຶກການໂອນ');
    const x = r.rec || {}; if (!x.id || !['in','out','tf'].includes(x.kind) || !(+x.amt > 0) || !x.date) throw new Error('ຂໍ້ມູນບໍ່ຄົບ');
    const ids = [x.from, x.to].filter(Boolean); for (const id of ids) if (!(await q('select 1 from cash_accs where id=$1', [String(id)])).length) throw new Error('ບໍ່ພົບບັນຊີ');
    if (x.kind === 'tf' && (!x.from || !x.to || x.from === x.to)) throw new Error('ບັນຊີໂອນບໍ່ຖືກ');
    x.by = me.id; x.byName = me.name; x.at = new Date().toISOString(); x.link = x.link ? String(x.link) : '';
    if (x.link && (await q("select 1 from cash_moves where data->>'link'=$1 limit 1", [x.link])).length) throw new Error('ລາຍການນີ້ລະບຸບັນຊີແລ້ວ');
    await q('insert into cash_moves (id,data) values ($1,$2) on conflict (id) do nothing', [String(x.id), JSON.stringify(x)]); return x;
  },
  async deleteCashMove(r) {
    const me = await auth(r), p = me.perms || {}; if (!(p.cashEdit || p.manageUsers)) throw new Error('ບໍ່ມີສິດລຶບ');
    await q('delete from cash_moves where id=$1', [String(r.id)]); return true;
  },
  async deleteIntl(r) {
    const me = await auth(r), p = me.perms || {}, row = (await q('select data from intl where id=$1', [String(r.id)]))[0];
    if (!row) return true;
    if (!['sched','returned'].includes(row.data.status) || !(p.intlRecv || row.data.byId === me.id)) throw new Error('ລຶບໄດ້ສະເພາະລາຍການທີ່ຍັງບໍ່ກຳນົດວັນ');
    await q('delete from intl where id=$1', [String(r.id)]); return true;
  }
};

// Writes run one at a time (like the old script lock) so numbers never collide.
const READS = new Set(['ver', 'fxFixList', 'pushKey', 'pushUnsubscribe', 'me', 'load', 'listDocs', 'listUsers', 'getFile', 'listNoPdf', 'loadFx', 'listFx', 'listShip', 'listTeam', 'login', 'logout', 'upload',
  'savePdf', 'savePdfFx', 'makePdf', 'aiSummary']);   // ລໍຖ້າ Google / AI ດົນ: ຫ້າມໃຫ້ກັນຄິວບັນທຶກຂອງຄົນອື່ນ
// ເວີຊັນຂອງໜ້າທີ່ເຊີບເວີນີ້ສົ່ງອອກ. ໜ້າເກົ່າກວ່າ ບັນທຶກບໍ່ໄດ້ ຈົນກວ່າຈະໂຫຼດໃໝ່ (ໜ້າເວັບເຮັດໃຫ້ເອງ)
const PAGE_VER = (() => { try { return (/PAGE_VER = '([^']+)'/.exec(fs.readFileSync(path.join(__dirname, 'public', 'index.html'), 'utf8')) || [])[1] || ''; } catch (e) { return ''; } })();
const ANY_VER = new Set([...READS, 'changePassword', 'pushSubscribe', 'pushTest', 'addAtt']);
const OLD_MSG = 'ລະບົບມີເວີຊັນໃໝ່ — ກະລຸນາປິດເວັບ ແລ້ວເປີດໃໝ່ ແລ້ວລອງອີກຄັ້ງ';
let chain = Promise.resolve();
// ອັດຕາແລກປ່ຽນ ຕາມວັນທີ: ແຖວ { d, rates } ໃນ fx.hist
const FX_MIN = '2026-10-07', FX_CUR = ['ບາດ','ໂດລາ','ຢວນ'], FX_BASE = { 'ບາດ':650, 'ໂດລາ':21500, 'ຢວນ':3000 };
// ອັດຕາໃນຕາຕະລາງ ຂອງວັນນັ້ນ ຫຼື ວັນຫຼ້າສຸດກ່ອນໜ້າ · ບໍ່ມີ = null (ບໍ່ໃຊ້ຄ່າຕັ້ງຕົ້ນ)
const fxTbl = (hist, cur, date) => { let b = null; for (const x of hist || []) { const v = +String((x.rates || {})[cur] ?? '').replace(/,/g, ''); if (v > 0 && x.d <= date && (!b || x.d > b.d)) b = { d: x.d, r: v }; } return b; };
const fxR = n => (+n || 0).toLocaleString('en-US', { maximumFractionDigits: 4 });
const fxClean = o => { const x = {}; FX_CUR.forEach(c => { const v = +String((o || {})[c] ?? '').replace(/,/g, ''); if (v > 0 && isFinite(v)) x[c] = v; }); return x; };
const fxMerge = (fx, r, today, now) => { const old = fx || {}, del = new Set(r.del || []), set = new Map(); (r.set || []).forEach(x => set.set(x.d, fxClean(x.rates)));
  let hist = (old.hist || []).filter(x => !del.has(x.d) && !set.has(x.d)), rates = { ...FX_BASE, ...(old.rates || {}) }, rateAt = old.rateAt ?? old.at ?? '';
  set.forEach((v, d) => hist.push({ d, rates: v })); if (set.has(today)) { rates = { ...rates, ...set.get(today) }; rateAt = now; }
  if (r.cur) { rates = { ...rates, ...fxClean(r.cur) }; rateAt = now; hist = [...hist.filter(x => x.d !== today), { d: today, rates: fxClean(rates) }]; }
  hist.sort((a, b) => a.d.localeCompare(b.d)); return { ...old, rates, hist, at: now, rateAt }; };
// ໃບເກົ່າທີ່ປັບໄດ້: ອະນຸມັດແລ້ວ · ບໍ່ແມ່ນກີບ · fxRate ວ່າງ ຫຼື ເທົ່າຄ່າຕັ້ງຕົ້ນ
const fxFixOf = (d, hist, day) => { const cur = d.currency; if (d.status !== 'approved' || !['income','payment','expense'].includes(d.type) || !FX_CUR.includes(cur) || (d.type === 'income' && (d.fields || {}).kind === 'quote')) return null;
  const old = +d.fxRate > 0 ? +d.fxRate : 0; if (old && old !== FX_BASE[cur]) return null;
  const h = [...(d.history || [])].reverse(), a = h.find(x => x.action === 'approved') || h.find(x => x.action === 'sentTransfer'), ad = day((a && a.at) || d.createdAt), n = fxTbl(hist, cur, ad);
  return { id: d.id, no: d.no || '', type: d.type, title: (d.fields || {}).purpose || '', cur, ad, old, neu: n ? n.r : 0, nd: n ? n.d : '' }; };
const fxNote = (c, a, b, w) => { const f = n => n ? n.toLocaleString('en-US', { maximumFractionDigits: 4 }) : 'ຫວ່າງ'; return (({ 'ບາດ':'THB', 'ໂດລາ':'USD', 'ຢວນ':'CNY' })[c] || c) + ' ' + f(a) + ' → ' + f(b) + w; };
const serial = fn => { const p = chain.then(fn, fn); chain = p.catch(() => {}); return p; };

// ---------- http ----------
const app = express();
app.disable('x-powered-by');
app.use('/api', (req, res, next) => { res.set('Access-Control-Allow-Origin', '*'); res.set('Access-Control-Allow-Headers', 'content-type'); if (req.method === 'OPTIONS') return res.sendStatus(204); next(); });
app.post('/api', express.text({ type: '*/*', limit: '40mb' }), async (req, res) => {
  let out;
  try {
    const r = JSON.parse(req.body || '{}'), fn = API[r.action];
    if (!fn) throw new Error('unknown action');
    if (PAGE_VER && r.ver !== PAGE_VER && !ANY_VER.has(r.action)) return res.json({ ok: false, old: true, ver: PAGE_VER, error: OLD_MSG });
    out = { ok: true, data: await (READS.has(r.action) ? fn(r) : serial(() => fn(r))) };
  } catch (e) {
    const msg = String((e && e.message) || e);
    if (msg !== 'SESSION_EXPIRED') console.warn('api', msg);
    out = { ok: false, error: msg };
  }
  if (PAGE_VER) out.ver = PAGE_VER;
  res.json(out);
});
app.get('/health', async (req, res) => {
  const c = { database: false, spaces: !!(bucket && ENV.SPACES_KEY && ENV.SPACES_SECRET), google: !!(ENV.GAS_URL && ENV.RELAY_KEY) };
  try { await q('select 1'); c.database = true; } catch (e) { c.databaseError = e.message; }
  res.json(c);
});
const pubDir = path.join(__dirname, 'public');
app.use(express.static(pubDir, { setHeaders: (res, f) => { if (/\.(html|js|json)$/.test(f)) res.set('Cache-Control', 'no-cache'); } }));
app.get('*', (req, res) => res.sendFile(path.join(pubDir, 'index.html')));

// Overdue ໃບເກັບເງິນ: once a day (from 08:00 Vientiane) remind everyone with ສິດຮັບແຈ້ງເຕືອນ ບິນກາຍກຳນົດ until paid in full.
async function overdueCheck() {
  const p = parts(new Date()), today = `${p.year}-${p.month}-${p.day}`, hour = +new Intl.DateTimeFormat('en-GB', { timeZone: TZ, hour: '2-digit', hour12: false }).format(new Date());
  if (hour < 8 || (await kvGet('overdueDay')) === today) return;
  await kvSet('overdueDay', today);
  const rows = (await q(`select data from docs where status='approved' and type='income' and coalesce(data->'fields'->>'dueDate','') <> '' and data->'fields'->>'dueDate' < $1 and coalesce(data->'tf'->>'status','') <> 'done' and coalesce(data->'fields'->>'kind','') <> 'quote'`, [today])).map(r => r.data);
  if (!rows.length) return;
  const ids = (await users()).filter(u => (u.perms || {}).rcvOverdue || presOnly(u)).map(u => u.id);
  for (const d of rows) await pushTo(ids, docMsg(d, 'ບິນກາຍກຳນົດ · ຄົບກຳນົດ ' + d.fields.dueDate.split('-').reverse().join('/')));
}
// From 07:00 Vientiane: remind whoever may transfer — the day before (ມື້ອື່ນ) and on the day (ວັນນີ້). Rows already ticked ໂອນແລ້ວ are skipped.
async function intlDayCheck() {
  const p = parts(new Date()), today = `${p.year}-${p.month}-${p.day}`, hour = +new Intl.DateTimeFormat('en-GB', { timeZone: TZ, hour: '2-digit', hour12: false }).format(new Date());
  if (hour < 7 || (await kvGet('intlDay')) === today) return;
  await kvSet('intlDay', today);
  const t2 = parts(new Date(Date.now() + 864e5)), tomorrow = `${t2.year}-${t2.month}-${t2.day}`;
  const rows = (await q("select data from intl where status in ('sched','create','transfer')")).map(r => r.data);
  const ids = (await users()).filter(u => !presOnly(u) && (u.perms || {}).intlCreate).map(u => u.id);
  const dmy = d => d.split('-').reverse().join('/');
  for (const x of rows) {
    const all = (x.sends && x.sends.length ? x.sends : [{ date: x.schedDate, amt: x.sendAmt, cur: x.sendCur, acc: x.srcAcc }]).map((y, i) => ({ ...y, n: i + 1 })).filter(y => !y.doneAt);
    const many = (x.sends || []).length > 1;
    for (const [day, word] of [[tomorrow, 'ມື້ອື່ນ'], [today, 'ວັນນີ້']]) {
      if (x.status === 'sched' && word === 'ວັນນີ້') continue;
      for (const y of all.filter(z => z.date === day)) await pushTo(ids, { ...intlMsg(x, word + 'ຕ້ອງໂອນເງິນໄປຕ່າງປະເທດ' + (many ? ' · ຄັ້ງ ' + y.n : '')),
        body: 'ໂອນເງິນໄປຕ່າງປະເທດ ' + (x.no || '') + ' · ' + dmy(day) + ' · ' + (+y.amt || 0).toLocaleString('en-US', { maximumFractionDigits: 2 }) + ' ' + (y.cur || '') + (y.acc ? ' · ຈາກ ' + y.acc : ''),
        tag: 'intl-' + x.id + '-' + y.n + '-' + (word === 'ມື້ອື່ນ' ? 'd1' : 'd0') });
    }
  }
}
setInterval(() => overdueCheck().catch(e => console.warn('overdue', e.message)), 15 * 60 * 1000);
setInterval(() => intlDayCheck().catch(e => console.warn('intlDay', e.message)), 15 * 60 * 1000);
migrate().then(() => app.listen(ENV.PORT || 8080, () => { console.log('INBOX server on', ENV.PORT || 8080, PAGE_VER); setTimeout(() => fxImages().catch(e => console.warn('fxImages', e.message)), 3000); }))
  .catch(e => { console.error('startup failed:', e); process.exit(1); });
