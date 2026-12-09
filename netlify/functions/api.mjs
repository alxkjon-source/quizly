// Quizly backend — Netlify Function (v2) + Netlify Blobs
// © 2026 Asquare Studio · Creator: Alex K John
//
// One endpoint: POST /api  with JSON {action, ...}
// Security model
//  - The answer key never leaves the server until the quiz master publishes results.
//  - Participants get one question at a time; the server marks each answer and measures time.
//  - Quiz masters / superadmin sign in with ID + password (scrypt hashed); sessions are random tokens.
//  - The very first superadmin can only be created with the SETUP_CODE environment variable.

import { getStore } from "@netlify/blobs";
import crypto from "node:crypto";

export const config = { path: "/api" };

const MAX_PLAYERS = 100;
const PTS = [0, 10, 15, 20];
const SESSION_DAYS = 7;
const GRACE_MS = 3000; // network grace after the per-question timer

/* ---------------- storage ---------------- */
function store() {
  if (globalThis.__QUIZLY_STORE) return globalThis.__QUIZLY_STORE; // local tests
  return getStore({ name: "quizly", consistency: "strong" });
}
const get = (k) => store().get(k, { type: "json" });
const put = (k, v) => store().setJSON(k, v);
const del = (k) => store().delete(k);
async function listKeys(prefix) {
  const out = [];
  const r = await store().list({ prefix });
  for (const b of r.blobs || []) out.push(b.key);
  return out;
}

/* ---------------- helpers ---------------- */
class HttpError extends Error { constructor(status, msg) { super(msg); this.status = status; } }
const fail = (status, msg) => { throw new HttpError(status, msg); };
const str = (v, n) => String(v ?? "").slice(0, n);
const now = () => Date.now();
const rid = (n = 18) => crypto.randomBytes(n).toString("base64url");
const sha = (s) => crypto.createHash("sha256").update(String(s)).digest("hex");
function scrypt(pw, salt) { return crypto.scryptSync(String(pw), salt, 32, { N: 16384, r: 8, p: 1 }).toString("hex"); }
function mkCred(pw) { const salt = rid(16); return { salt, hash: scrypt(pw, salt) }; }
function sameStr(a, b) {
  const x = Buffer.from(String(a)), y = Buffer.from(String(b));
  return x.length === y.length && crypto.timingSafeEqual(x, y);
}
function checkPw(c, pw) { return !!(c && c.salt && c.hash) && sameStr(scrypt(pw, c.salt), c.hash); }
const bi = (v) => v == null ? { en: "", ml: "" } : typeof v === "string" ? { en: str(v, 300), ml: str(v, 300) }
  : Array.isArray(v) ? { en: str(v[0], 300), ml: str(v[1], 300) } : { en: str(v.en, 300), ml: str(v.ml, 300) };
function validId(id) { return typeof id === "string" && /^[\w.@\- ]{2,40}$/.test(id) && !/^(__proto__|constructor|prototype)$/.test(id); }
function validPw(pw) { return typeof pw === "string" && pw.length >= 6 && pw.length <= 200; }
function seeded(seed) {
  let h = crypto.createHash("sha256").update(seed).digest();
  let i = 0;
  return () => { if (i + 4 > h.length) { h = crypto.createHash("sha256").update(h).digest(); i = 0; } const v = h.readUInt32BE(i); i += 4; return v / 4294967296; };
}
function shuffle(a, r) { a = a.slice(); for (let i = a.length - 1; i > 0; i--) { const j = Math.floor(r() * (i + 1)); [a[i], a[j]] = [a[j], a[i]]; } return a; }
function cleanQ(q) {
  if (!q || !Array.isArray(q.o) || q.o.length !== 4) return null;
  const a = +q.a; if (!(a >= 0 && a < 4)) return null;
  return {
    id: str(q.id, 40) || rid(6), c: str(q.c || "gk", 20), l: [1, 2, 3].includes(+q.l) ? +q.l : 1,
    g: (str(q.g || "kys", 3).replace(/[^kys]/g, "") || "kys"), q: bi(q.q), o: q.o.map(bi), a,
    book: str(q.book, 40), ch: Math.max(0, Math.min(200, +q.ch || 0)), les: str(q.les, 60),
    vs: str(q.vs, 12).replace(/[^0-9:–-]/g, ""),
  };
}

/* ---------------- sessions ---------------- */
async function session(token, needSa) {
  if (typeof token !== "string" || token.length < 20) fail(401, "Please sign in again.");
  const s = await get("sess/" + sha(token));
  if (!s || s.exp < now()) fail(401, "Please sign in again.");
  if (s.role === "m") { // removed masters lose access immediately
    const m = await get("admin/masters");
    if (!m || !m.list || !Object.prototype.hasOwnProperty.call(m.list, s.id)) fail(401, "This quiz master account was removed.");
  }
  if (needSa && s.role !== "sa") fail(403, "Only the superadmin can do this.");
  return s;
}
async function newSession(role, id) {
  const token = rid(32);
  await put("sess/" + sha(token), { role, id, exp: now() + SESSION_DAYS * 864e5 });
  return { token, role, id };
}
async function rateCheck(ip) {
  const k = "rl/" + sha(ip || "x"), r = (await get(k)) || { n: 0, until: 0 };
  if (r.until > now()) fail(429, "Too many attempts. Try again in " + Math.ceil((r.until - now()) / 1000) + " s.");
  return { k, r };
}
async function rateFail({ k, r }) { r.n++; if (r.n >= 5) r.until = now() + Math.min(3600e3, 60e3 * 2 ** (r.n - 5)); await put(k, r); }

/* ---------------- participants ---------------- */
async function participant(pid, tok) {
  if (typeof pid !== "string" || typeof tok !== "string") fail(401, "Please join again.");
  const p = await get("players/" + pid);
  if (!p || !sameStr(p.tokh, sha(tok))) fail(401, "Please join again.");
  return p;
}

/* ---------------- quiz state ---------------- */
const eff = (L) => !L ? "idle" : (L.status === "scheduled" && L.qs && L.startAt && now() >= L.startAt) ? "running" : L.status;
function publicLive(L) {
  if (!L) return { status: "idle" };
  return {
    status: eff(L), runId: L.runId || "", name: L.name || "", venue: L.venue || "", date: L.date || "", time: L.time || "",
    startAt: L.startAt || 0, qsec: L.qsec || 0, title: L.title || "", total: L.qs ? L.qs.length : 0, published: !!L.published,
  };
}
function info(b) {
  return {
    name: str(b.name, 80).trim(), venue: str(b.venue, 80).trim(),
    date: /^\d{4}-\d{2}-\d{2}$/.test(b.date) ? b.date : "", time: /^\d{2}:\d{2}$/.test(b.time) ? b.time : "",
  };
}
async function runPlayers(runId) {
  const keys = await listKeys("runs/" + runId + "/p/");
  const docs = await Promise.all(keys.map((k) => get(k)));
  return docs.filter(Boolean);
}
const rankSort = (l) => l.slice().sort((a, b) => b.score - a.score || b.correct - a.correct || a.tms - b.tms);
const row = (p) => ({ name: p.name, score: p.score, correct: p.correct, answered: Object.keys(p.ans || {}).length, total: p.order.length, tms: p.tms, done: Object.keys(p.ans || {}).length >= p.order.length, pid: p.pid });

/* ---------------- actions ---------------- */
const A = {};

// Public state, polled every ~2 s by every screen
A.state = async (b) => {
  const L = await get("live"), out = { now: now(), live: publicLive(L) };
  if (L && L.published) { const R = await get("results"); if (R && R.runId === L.runId) out.results = R.rows.map(({ pid, ...r }) => r); }
  if (b.pid && b.tok && L && L.runId) {
    try {
      await participant(b.pid, b.tok);
      const rp = await get("runs/" + L.runId + "/p/" + b.pid);
      if (rp) out.me = { answered: Object.keys(rp.ans).length, total: rp.order.length, done: Object.keys(rp.ans).length >= rp.order.length };
    } catch { /* not joined */ }
  }
  out.setup = !(await get("admin/cred"));
  return out;
};

A.join = async (b) => {
  const name = str(b.name, 40).replace(/[\u0000-\u001f<>]/g, "").trim();
  if (b.pid && b.tok) {
    try { const p = await participant(b.pid, b.tok); if (name) p.name = name; p.at = now(); await put("players/" + b.pid, p); await put("lobby/" + b.pid, { name: p.name, at: now() }); return { pid: b.pid, tok: b.tok, name: p.name }; } catch { /* make new */ }
  }
  if (!name) fail(400, "Please type your name.");
  const pid = rid(12), tok = rid(24);
  await put("players/" + pid, { name, tokh: sha(tok), at: now() });
  await put("lobby/" + pid, { name, at: now() });
  return { pid, tok, name };
};

// Serve the participant's current / next question (one at a time, shuffled per person)
A.next = async (b) => {
  const p = await participant(b.pid, b.tok), L = await get("live");
  if (!L || eff(L) !== "running" || !L.qs) return { wait: true, live: publicLive(L) };
  const key = "runs/" + L.runId + "/p/" + b.pid;
  let rp = await get(key);
  if (!rp) {
    const n = (await listKeys("runs/" + L.runId + "/p/")).length;
    if (n >= MAX_PLAYERS) return { full: true };
    const r = seeded(L.runId + "|" + b.pid);
    const order = shuffle(L.qs.map((q) => q.id), r), ords = {};
    for (const id of order) ords[id] = shuffle([0, 1, 2, 3], r);
    rp = { pid: b.pid, name: p.name, order, ords, ans: {}, cur: null, score: 0, correct: 0, tms: 0, joined: now() };
    await put(key, rp);
  }
  const answered = Object.keys(rp.ans).length;
  if (answered >= rp.order.length) return { done: true, answered, total: rp.order.length };
  if (!rp.cur || rp.ans[rp.cur.qid]) {
    const qid = rp.order.find((id) => !rp.ans[id]);
    rp.cur = { qid, servedAt: now() };
    await put(key, rp);
  }
  const q = L.qs.find((x) => x.id === rp.cur.qid), ord = rp.ords[q.id];
  const qsec = L.qsec || 0, used = now() - rp.cur.servedAt;
  return {
    q: { id: q.id, l: q.l, q: q.q, o: ord.map((i) => q.o[i]), book: q.book, ch: q.ch, vs: q.vs },
    index: answered, total: rp.order.length, qsec, left: qsec ? Math.max(0, Math.ceil((qsec * 1000 - used) / 1000)) : 0,
    name: L.name, venue: L.venue,
  };
};

A.answer = async (b) => {
  await participant(b.pid, b.tok);
  const L = await get("live");
  if (!L || eff(L) !== "running") fail(409, "The quiz is not running.");
  const key = "runs/" + L.runId + "/p/" + b.pid, rp = await get(key);
  if (!rp || !rp.cur || rp.cur.qid !== b.qid) fail(409, "That question is not active.");
  if (rp.ans[b.qid]) return { correct: !!rp.ans[b.qid].c, done: Object.keys(rp.ans).length >= rp.order.length };
  const q = L.qs.find((x) => x.id === b.qid), K = await get("keys/" + L.runId);
  if (!q || !K) fail(500, "Quiz data missing.");
  const qsec = L.qsec || 0, ms0 = now() - rp.cur.servedAt;
  let pick = Number.isInteger(b.pick) ? b.pick : -1;
  const late = qsec && ms0 > qsec * 1000 + GRACE_MS;
  if (late) pick = -1;
  const ms = qsec ? Math.min(ms0, qsec * 1000) : ms0;
  const orig = pick >= 0 && pick < 4 ? rp.ords[q.id][pick] : pick; // -1 timeout, -2 skip
  const correct = orig >= 0 && orig === K.a[q.id];
  if (correct) { rp.correct++; rp.score += (PTS[q.l] || 10) + (qsec ? Math.round(Math.max(0, 1 - ms / (qsec * 1000)) * 5) : 0); }
  rp.tms += ms; rp.ans[q.id] = { p: orig, ms, c: correct ? 1 : 0 }; rp.cur = null;
  await put(key, rp);
  return { correct, timeout: !!late, done: Object.keys(rp.ans).length >= rp.order.length };
};

// After results are published: the participant's own review + rank
A.review = async (b) => {
  await participant(b.pid, b.tok);
  const L = await get("live"), R = await get("results");
  if (!L || !L.published || !R || R.runId !== L.runId) return { pending: true };
  const rp = await get("runs/" + L.runId + "/p/" + b.pid), K = await get("keys/" + L.runId);
  const rows = R.rows.map(({ pid, ...r }) => r);
  if (!rp) return { rows };
  const rank = R.rows.findIndex((r) => r.pid === b.pid) + 1;
  const items = rp.order.map((id) => { const q = L.qs.find((x) => x.id === id), a = rp.ans[id]; return { q: q.q, o: q.o, a: K ? K.a[id] : -1, p: a ? a.p : -1, ms: a ? a.ms : 0 }; });
  return { rows, me: { rank, of: R.rows.length, score: rp.score, correct: rp.correct, tms: rp.tms, total: rp.order.length }, items };
};

/* ---- accounts ---- */
A.login = async (b, ctx) => {
  const rl = await rateCheck(ctx.ip);
  const sa = await get("admin/cred");
  if (!sa) return { setup: true };
  const id = str(b.id, 40), pw = str(b.pw, 200);
  if (sa.id === id && checkPw(sa, pw)) { rl.r.n = 0; await put(rl.k, rl.r); return newSession("sa", id); }
  const m = await get("admin/masters"), c = m && m.list && Object.prototype.hasOwnProperty.call(m.list, id) ? m.list[id] : null;
  if (c && checkPw(c, pw)) { rl.r.n = 0; await put(rl.k, rl.r); return newSession("m", id); }
  await rateFail(rl); fail(401, "Wrong ID or password.");
};
A.setup = async (b, ctx) => {
  const rl = await rateCheck(ctx.ip);
  if (await get("admin/cred")) fail(409, "The superadmin already exists.");
  const code = process.env.SETUP_CODE;
  if (!code) fail(500, "SETUP_CODE is not set in Netlify environment variables.");
  if (!sameStr(sha(b.code || ""), sha(code))) { await rateFail(rl); fail(401, "Wrong setup code."); }
  if (!validId(b.id) || !validPw(b.pw)) fail(400, "ID: 2–40 letters/digits. Password: at least 6 characters.");
  await put("admin/cred", { id: b.id, ...mkCred(b.pw), at: now() });
  return newSession("sa", b.id);
};
A.me = async (b) => { const s = await session(b.token); return { role: s.role, id: s.id }; };
A.logout = async (b) => { if (typeof b.token === "string") await del("sess/" + sha(b.token)); return { ok: true }; };
A["cred.change"] = async (b) => {
  await session(b.token, true);
  if (!validId(b.id) || !validPw(b.pw)) fail(400, "ID: 2–40 letters/digits. Password: at least 6 characters.");
  const m = await get("admin/masters");
  if (m && m.list && Object.prototype.hasOwnProperty.call(m.list, b.id)) fail(409, "That ID is already used.");
  await put("admin/cred", { id: b.id, ...mkCred(b.pw), at: now() });
  return newSession("sa", b.id);
};
A["masters.list"] = async (b) => { await session(b.token, true); const m = (await get("admin/masters")) || { list: {} }; return { masters: Object.entries(m.list).map(([id, v]) => ({ id, at: v.at || 0 })) }; };
A["masters.add"] = async (b) => {
  const s = await session(b.token, true);
  if (!validId(b.mid) || !validPw(b.pw)) fail(400, "ID: 2–40 letters/digits. Password: at least 6 characters.");
  const m = (await get("admin/masters")) || { list: {} }, sa = await get("admin/cred");
  if (Object.prototype.hasOwnProperty.call(m.list, b.mid) || (sa && sa.id === b.mid)) fail(409, "That ID is already used.");
  m.list[b.mid] = { ...mkCred(b.pw), at: now(), by: s.id }; await put("admin/masters", m); return { ok: true };
};
A["masters.remove"] = async (b) => { await session(b.token, true); const m = (await get("admin/masters")) || { list: {} }; delete m.list[b.mid]; await put("admin/masters", m); return { ok: true }; };
A["masters.reset"] = async (b) => {
  await session(b.token, true); if (!validPw(b.pw)) fail(400, "Password: at least 6 characters.");
  const m = (await get("admin/masters")) || { list: {} };
  if (!Object.prototype.hasOwnProperty.call(m.list, b.mid)) fail(404, "Not found.");
  m.list[b.mid] = { ...m.list[b.mid], ...mkCred(b.pw) }; await put("admin/masters", m); return { ok: true };
};

/* ---- question bank (quiz masters only; answers never public) ---- */
A["bank.list"] = async (b) => { await session(b.token); return { items: ((await get("bank")) || { items: [] }).items }; };
A["bank.save"] = async (b) => {
  await session(b.token); const q = cleanQ(b.q); if (!q) fail(400, "Question needs four options and a correct answer.");
  const bk = (await get("bank")) || { items: [] };
  if (b.q.id && bk.items.some((x) => x.id === b.q.id)) { q.id = b.q.id; bk.items = bk.items.map((x) => x.id === q.id ? q : x); }
  else { if (bk.items.length >= 3000) fail(400, "Question bank is full (3000)."); q.id = "c" + rid(8); bk.items.push(q); }
  await put("bank", bk); return { ok: true, id: q.id };
};
A["bank.import"] = async (b) => {
  await session(b.token); const bk = (await get("bank")) || { items: [] }; let n = 0;
  for (const x of (Array.isArray(b.items) ? b.items : []).slice(0, 500)) { const q = cleanQ(x); if (q && bk.items.length < 3000) { q.id = "c" + rid(8); bk.items.push(q); n++; } }
  await put("bank", bk); return { ok: true, added: n };
};
A["bank.delete"] = async (b) => { await session(b.token); const bk = (await get("bank")) || { items: [] }; bk.items = bk.items.filter((x) => x.id !== b.id); await put("bank", bk); return { ok: true }; };

/* ---- quiz control (quiz masters) ---- */
A["quiz.start"] = async (b) => {
  await session(b.token);
  const qs = (Array.isArray(b.qs) ? b.qs : []).slice(0, 100).map(cleanQ).filter(Boolean);
  if (!qs.length) fail(400, "No questions selected.");
  const ids = new Set(); qs.forEach((q, i) => { if (ids.has(q.id)) q.id += "_" + i; ids.add(q.id); });
  const I = info(b); if (!I.name) fail(400, "Enter a quiz name.");
  let startAt = now(), status = "running";
  if (b.schedule) { startAt = +b.startAt; if (!(startAt > now())) fail(400, "Choose a start time in the future."); status = "scheduled"; }
  const runId = Date.now().toString(36) + rid(4).replace(/[^a-zA-Z0-9]/g, "x");
  const a = {}; qs.forEach((q) => { a[q.id] = q.a; });
  await put("keys/" + runId, { a });
  await put("live", { status, runId, qs: qs.map(({ a, c, g, les, ...r }) => r), qsec: Math.max(0, Math.min(600, +b.qsec || 0)), title: str(b.title, 300), ...I, startAt, published: false });
  return { ok: true, runId };
};
A["quiz.announce"] = async (b) => { await session(b.token); const I = info(b); if (!I.name) fail(400, "Enter a quiz name."); await put("live", { status: "scheduled", ...I, startAt: 0, published: false }); return { ok: true }; };
A["quiz.startNow"] = async (b) => { await session(b.token); const L = await get("live"); if (!L || !L.qs) fail(409, "Nothing scheduled."); L.status = "running"; L.startAt = now(); await put("live", L); return { ok: true }; };
A["quiz.cancel"] = async (b) => { await session(b.token); await put("live", { status: "idle" }); return { ok: true }; };
A["quiz.resched"] = async (b) => {
  await session(b.token); const L = await get("live"); if (!L || L.status !== "scheduled") fail(409, "Nothing scheduled.");
  const I = info(b); L.date = I.date; L.time = I.time;
  if (L.qs) { const t = +b.startAt; if (!(t > now())) fail(400, "Choose a start time in the future."); L.startAt = t; }
  await put("live", L); return { ok: true };
};
A["quiz.end"] = async (b) => { await session(b.token); const L = await get("live"); if (!L) fail(409, "No quiz."); L.status = "ended"; L.published = false; await put("live", L); return { ok: true }; };
A["quiz.publish"] = async (b) => {
  await session(b.token); const L = await get("live"); if (!L || L.status !== "ended") fail(409, "End the quiz first.");
  const rows = rankSort((await runPlayers(L.runId)).map(row)).slice(0, 200);
  await put("results", { runId: L.runId, rows, at: now() });
  L.published = true; await put("live", L); return { ok: true };
};
A["quiz.unpublish"] = async (b) => { await session(b.token); const L = await get("live"); if (!L) fail(409, "No quiz."); L.published = false; await put("live", L); return { ok: true }; };
A.board = async (b) => {
  await session(b.token); const L = await get("live");
  const players = L && L.runId ? rankSort((await runPlayers(L.runId)).map(row)).map(({ pid, ...r }) => r) : [];
  // lobby: participants seen in the last 6 hours who have not started this run; prune old entries
  const lk = await listKeys("lobby/"), lob = await Promise.all(lk.map((k) => get(k))), cut = now() - 6 * 3600e3;
  let lobby = 0; await Promise.all(lk.map((k, i) => { const v = lob[i]; if (!v || v.at < cut) return del(k); lobby++; }));
  return { live: publicLive(L), players, lobby: Math.max(0, lobby - players.length) };
};

/* ---------------- handler ---------------- */
export default async (req, context) => {
  const headers = { "content-type": "application/json", "cache-control": "no-store" };
  try {
    if (req.method !== "POST") fail(405, "POST only.");
    const len = +(req.headers.get("content-length") || 0); if (len > 512 * 1024) fail(413, "Too large.");
    const body = await req.json().catch(() => fail(400, "Bad JSON."));
    const fn = A[body && body.action];
    if (!fn || !Object.prototype.hasOwnProperty.call(A, body.action)) fail(400, "Unknown action.");
    const ip = (context && context.ip) || req.headers.get("x-nf-client-connection-ip") || "";
    const out = await fn(body, { ip });
    return new Response(JSON.stringify(out ?? {}), { status: 200, headers });
  } catch (e) {
    const status = e instanceof HttpError ? e.status : 500;
    if (status === 500) console.error(e);
    return new Response(JSON.stringify({ error: e instanceof HttpError ? e.message : "Server error." }), { status, headers });
  }
};
