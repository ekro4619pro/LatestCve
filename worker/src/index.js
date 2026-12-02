// LatestCve API v3 — Cloudflare Workers + D1
// Anonim hesaplar (e-posta yok), Cloudflare Turnstile captcha, sözleşme onayı, roller (user/moderator/admin),
// resmi yazılar (haber/makale), kullanıcı makaleleri (onaylı), exploit/PoC arşivi (yalnızca admin), forum,
// moderasyon, kullanıcı yönetimi (izin/şifre/rol/engel), site ayarları, API anahtarları.

const enc = new TextEncoder();
const PBKDF2_ITERATIONS = 100000;
const SESSION_DAYS = 30;
const WRITE_LIMIT_PER_MIN = 10;
const API_LIMIT_PER_MIN = 60;
const CATEGORIES = ["general", "vulnerabilities", "defense", "tools"];
const RESERVED_ANY = /(admin|latestcve|moderator|yonetici|official|resmi|r34l4dmin)/i;
const RESERVED_EXACT = /^(root|system|support|staff|mod|owner)$/i;
const ARTICLE_KINDS = ["news", "article", "community"]; // news/article: yalnızca staff; community: her yazar, onay bekler
const ARTICLE_STATUSES = ["pending", "published", "rejected"];

const TV = (env) => String(env.TERMS_VERSION || "1");

// ---------- yardımcılar ----------
const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8", "x-content-type-options": "nosniff" },
  });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const randomHex = (n = 32) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" }, key, 256);
  return hex(bits);
}
async function makePasswordHash(password) {
  const salt = randomHex(16);
  return `${salt}:${await hashPassword(password, salt)}`;
}
async function verifyPassword(password, stored) {
  const [salt, expected] = stored.split(":");
  const actual = await hashPassword(password, salt);
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

async function withinLimit(env, key, max) {
  const win = Math.floor(Date.now() / 60000);
  const row = await env.DB.prepare(
    "INSERT INTO rate_limits (key, window, count) VALUES (?, ?, 1) " +
    "ON CONFLICT(key, window) DO UPDATE SET count = count + 1 RETURNING count"
  ).bind(key, win).first();
  return row.count <= max;
}

const cors = (env) => ({
  "access-control-allow-origin": env.ALLOWED_ORIGIN || "*",
  "access-control-allow-headers": "content-type, authorization, x-api-key",
  "access-control-allow-methods": "GET, POST, PUT, DELETE, OPTIONS",
  "access-control-max-age": "86400",
});
function withCors(res, env) {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors(env))) headers.set(k, v);
  return new Response(res.body, { status: res.status, headers });
}

function text(value, min, max) {
  if (typeof value !== "string") return null;
  const v = value.trim();
  return v.length >= min && v.length <= max ? v : null;
}
const httpUrl = (u) => {
  if (typeof u !== "string" || !u.trim()) return "";
  try { const x = new URL(u.trim()); return /^https?:$/.test(x.protocol) && u.length <= 500 ? x.href : null; } catch { return null; }
};

// ---------- captcha (Cloudflare Turnstile). IP gönderilmez: anonimlik korunur ----------
async function needCaptcha(env, body) {
  if (!env.TURNSTILE_SECRET) return json({ error: "captcha_not_configured" }, 503);
  const token = body?.captcha;
  if (typeof token !== "string" || !token || token.length > 2048) return json({ error: "captcha_failed" }, 400);
  const f = new FormData();
  f.append("secret", env.TURNSTILE_SECRET);
  f.append("response", token);
  const r = await fetch("https://challenges.cloudflare.com/turnstile/v0/siteverify", { method: "POST", body: f });
  const j = await r.json().catch(() => ({}));
  return j.success === true ? null : json({ error: "captcha_failed" }, 400);
}

// ---------- kimlik / roller ----------
const isStaff = (u) => !!u && (u.role === "admin" || u.role === "moderator");

async function currentUser(req, env) {
  const auth = req.headers.get("authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7);
  if (token.startsWith("lc_")) return null;
  return env.DB.prepare(
    "SELECT u.id, u.username, u.role, u.banned, u.terms_version, u.can_article, u.can_forum FROM sessions s JOIN users u ON u.id = s.user_id " +
    "WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), Date.now()).first();
}
async function authUser(req, env) {
  const u = await currentUser(req, env);
  return u && !u.banned ? u : null;
}
// Yazma işlemleri: oturum + engelli değil + güncel sözleşmeyi onaylamış
async function writer(req, env) {
  const u = await authUser(req, env);
  if (!u) return { err: json({ error: "unauthorized" }, 401) };
  if (u.terms_version !== TV(env)) return { err: json({ error: "terms_outdated" }, 403) };
  return { user: u };
}
async function staffOnly(req, env) {
  const w = await writer(req, env);
  if (w.err) return w;
  if (!isStaff(w.user)) return { err: json({ error: "forbidden" }, 403) };
  return w;
}
async function adminOnly(req, env) {
  const w = await writer(req, env);
  if (w.err) return w;
  if (w.user.role !== "admin") return { err: json({ error: "forbidden" }, 403) };
  return w;
}
const modLog = (env, actor, action, target) =>
  env.DB.prepare("INSERT INTO mod_log (actor_id, action, target, created_at) VALUES (?, ?, ?, ?)")
    .bind(actor, action, String(target).slice(0, 200), Date.now()).run();

async function createSession(env, userId) {
  const token = randomHex(32);
  const expires = Date.now() + SESSION_DAYS * 86400000;
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256(token), userId, expires).run();
  return { token, expires_at: expires };
}
async function recordTerms(env, userId, version) {
  const now = Date.now();
  await env.DB.prepare("UPDATE users SET terms_version = ?, terms_accepted_at = ? WHERE id = ?").bind(version, now, userId).run();
  await env.DB.prepare("INSERT INTO terms_acceptances (user_id, version, accepted_at) VALUES (?, ?, ?)").bind(userId, version, now).run();
}

async function register(req, env) {
  if ((await getSettings(env)).registration_open === "0") return json({ error: "registration_closed" }, 403);
  const body = await req.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  if (body?.age_ok !== true) return json({ error: "age_required" }, 400);
  if (body?.accept_terms !== TV(env)) return json({ error: "terms_required" }, 400);
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return json({ error: "invalid_username" }, 400);
  if (RESERVED_ANY.test(username) || RESERVED_EXACT.test(username)) return json({ error: "reserved_username" }, 400);
  if (password.length < 8 || password.length > 200) return json({ error: "invalid_password" }, 400);
  const cf = await needCaptcha(env, body);
  if (cf) return cf;

  const exists = await env.DB.prepare("SELECT 1 AS x FROM users WHERE lower(username) = lower(?)").bind(username).first();
  if (exists) return json({ error: "username_taken" }, 409);
  const hash = await makePasswordHash(password);
  try {
    const row = await env.DB.prepare(
      "INSERT INTO users (username, password_hash, created_at, role, terms_version, terms_accepted_at) VALUES (?, ?, ?, 'user', ?, ?) RETURNING id, username, role"
    ).bind(username, hash, Date.now(), TV(env), Date.now()).first();
    await recordTerms(env, row.id, TV(env));
    return json({ user: row, ...(await createSession(env, row.id)) }, 201);
  } catch {
    return json({ error: "username_taken" }, 409);
  }
}

async function login(req, env) {
  const body = await req.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  if (!username || !password) return json({ error: "invalid_credentials" }, 401);
  const cf = await needCaptcha(env, body);
  if (cf) return cf;
  if (!(await withinLimit(env, "login:" + username.toLowerCase(), 10))) return json({ error: "too_many_attempts" }, 429);

  const user = await env.DB.prepare("SELECT id, username, role, banned, password_hash FROM users WHERE lower(username) = lower(?)")
    .bind(username).first();
  if (!user || !(await verifyPassword(password, user.password_hash))) return json({ error: "invalid_credentials" }, 401);
  if (user.banned) return json({ error: "banned" }, 403);
  return json({ user: { id: user.id, username: user.username, role: user.role }, ...(await createSession(env, user.id)) });
}

async function logout(req, env) {
  const auth = req.headers.get("authorization") || "";
  if (auth.startsWith("Bearer "))
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(auth.slice(7))).run();
  return json({ ok: true });
}

async function me(req, env) {
  const u = await authUser(req, env);
  return u ? json({ id: u.id, username: u.username, role: u.role, terms_ok: u.terms_version === TV(env), terms_version: TV(env),
                    can_article: !!u.can_article, can_forum: !!u.can_forum })
           : json({ error: "unauthorized" }, 401);
}

async function acceptTerms(req, env) {
  const u = await authUser(req, env);
  if (!u) return json({ error: "unauthorized" }, 401);
  const body = await req.json().catch(() => null);
  if (body?.version !== TV(env) || body?.age_ok !== true) return json({ error: "terms_required" }, 400);
  await recordTerms(env, u.id, TV(env));
  return json({ ok: true });
}

// ---------- API anahtarları ----------
async function listKeys(req, env) {
  const user = await authUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  const { results } = await env.DB.prepare(
    "SELECT id, name, prefix, created_at, last_used_at FROM api_keys WHERE user_id = ? ORDER BY id DESC").bind(user.id).all();
  return json({ keys: results });
}
async function createKey(req, env) {
  const w = await writer(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  const name = text(body?.name, 1, 60) || "default";
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM api_keys WHERE user_id = ?").bind(w.user.id).first();
  if (count.n >= 10) return json({ error: "key_limit_reached" }, 400);
  const key = "lc_" + randomHex(24);
  await env.DB.prepare("INSERT INTO api_keys (user_id, name, key_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)")
    .bind(w.user.id, name, await sha256(key), key.slice(0, 11), Date.now()).run();
  return json({ key, name, prefix: key.slice(0, 11) }, 201);
}
async function deleteKey(req, env, id) {
  const user = await authUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  await env.DB.prepare("DELETE FROM api_keys WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  return json({ ok: true });
}
async function authApiKey(req, env) {
  const key = req.headers.get("x-api-key") || (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  if (!key.startsWith("lc_")) return { status: 401 };
  const row = await env.DB.prepare(
    "SELECT k.id FROM api_keys k JOIN users u ON u.id = k.user_id WHERE k.key_hash = ? AND u.banned = 0").bind(await sha256(key)).first();
  if (!row) return { status: 401 };
  if (!(await withinLimit(env, "k:" + row.id, API_LIMIT_PER_MIN))) return { status: 429 };
  await env.DB.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(Date.now(), row.id).run();
  return { status: 200 };
}

// ---------- anahtarlı CVE API'si ----------
async function loadCves(env) {
  const res = await fetch(env.DATA_URL, { cf: { cacheTtl: 300, cacheEverything: true } });
  if (!res.ok) throw new Error("data_unavailable");
  return (await res.json()).cves || [];
}
async function apiCves(req, env, url) {
  const auth = await authApiKey(req, env);
  if (auth.status === 401) return json({ error: "invalid_api_key" }, 401);
  if (auth.status === 429) return json({ error: "rate_limited" }, 429);
  const q = (url.searchParams.get("q") || "").toLowerCase();
  const sev = (url.searchParams.get("severity") || "").toUpperCase();
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "50", 10) || 50, 100);
  const cves = (await loadCves(env))
    .filter((c) => (!sev || c.severity === sev) && (!q || c.id.toLowerCase().includes(q) || (c.description || "").toLowerCase().includes(q)))
    .slice(0, limit);
  return json({ count: cves.length, cves });
}
async function apiCve(req, env, id) {
  const auth = await authApiKey(req, env);
  if (auth.status === 401) return json({ error: "invalid_api_key" }, 401);
  if (auth.status === 429) return json({ error: "rate_limited" }, 429);
  const cve = (await loadCves(env)).find((c) => c.id === id);
  return cve ? json(cve) : json({ error: "not_found" }, 404);
}

// ---------- yazılar: resmi haber/makale (yalnızca admin+moderatör) ve kullanıcı makaleleri (onay bekler) ----------
// kind=news|article -> yazar staff olmalı, durum her zaman published.
// kind=community     -> herhangi bir yazar (writer) gönderebilir, durum 'pending' olarak başlar; admin/moderatör onaylar/reddeder.
async function listArticles(req, env, url) {
  const kind = url.searchParams.get("kind");
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "30", 10) || 30, 100);
  const kindOk = ARTICLE_KINDS.includes(kind);
  const statusParam = url.searchParams.get("status");
  const u = await authUser(req, env);
  const parts = [], binds = [];
  parts.push(kindOk ? "a.kind = ?" : "? IS NOT NULL");
  binds.push(kindOk ? kind : "x");
  if (url.searchParams.get("mine") === "true") {
    // Yazarın kendi gönderileri: durumu ne olursa olsun yalnızca kendisine gösterilir.
    if (!u) return json({ error: "unauthorized" }, 401);
    parts.push("a.user_id = ?");
    binds.push(u.id);
  } else {
    // Herkese açık: yalnızca yayındaki yazılar. Staff, status= ile bekleyen/reddedilenleri de görebilir.
    let statusFilter = "published";
    if (isStaff(u) && ARTICLE_STATUSES.includes(statusParam)) statusFilter = statusParam;
    else if (isStaff(u) && statusParam === "all") statusFilter = null;
    if (statusFilter) { parts.push("a.status = ?"); binds.push(statusFilter); }
  }
  binds.push(limit);
  const { results } = await env.DB.prepare(
    `SELECT a.id, a.kind, a.status, a.title_tr, a.title_en, a.body_tr, a.body_en, a.url, a.created_at, a.updated_at, u.username, u.role
     FROM articles a JOIN users u ON u.id = a.user_id WHERE ${parts.join(" AND ")} ORDER BY a.created_at DESC LIMIT ?`
  ).bind(...binds).all();
  return json({ items: results });
}
function parseArticle(body, allowCommunity) {
  const kind = body?.kind === "news" ? "news" : body?.kind === "article" ? "article"
             : (allowCommunity && body?.kind === "community") ? "community" : null;
  const title_tr = text(body?.title_tr, 3, 150), body_tr = text(body?.body_tr, 1, 20000);
  const title_en = text(body?.title_en, 0, 150) || "", body_en = text(body?.body_en, 0, 20000) || "";
  const url = httpUrl(body?.url);
  if (!kind || !title_tr || !body_tr || url === null) return null;
  return { kind, title_tr, body_tr, title_en, body_en, url };
}
async function createArticle(req, env) {
  const body = await req.json().catch(() => null);
  const isCommunity = body?.kind === "community";
  const w = isCommunity ? await writer(req, env) : await staffOnly(req, env);
  if (w.err) return w.err;
  const a = parseArticle(body, true);
  if (!a) return json({ error: "invalid_input" }, 400);
  if (!isCommunity && !isStaff(w.user)) return json({ error: "forbidden" }, 403); // ek güvence
  if (isCommunity) {
    if (!isStaff(w.user) && !w.user.can_article) return json({ error: "forbidden" }, 403);
    const cf = await needCaptcha(env, body);
    if (cf) return cf;
    if (!(await withinLimit(env, "w:" + w.user.id, WRITE_LIMIT_PER_MIN))) return json({ error: "rate_limited" }, 429);
  }
  const status = isCommunity && !isStaff(w.user) ? "pending" : "published";
  const now = Date.now();
  const row = await env.DB.prepare(
    "INSERT INTO articles (user_id, kind, status, title_tr, title_en, body_tr, body_en, url, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id"
  ).bind(w.user.id, a.kind, status, a.title_tr, a.title_en, a.body_tr, a.body_en, a.url, now, now).first();
  if (!isCommunity) await modLog(env, w.user.id, "article_create", row.id);
  return json({ id: row.id, status }, 201);
}
async function myArticles(req, env) {
  const u = await authUser(req, env);
  if (!u) return json({ error: "unauthorized" }, 401);
  const { results } = await env.DB.prepare(
    "SELECT id, kind, status, title_tr, title_en, body_tr, body_en, url, created_at, updated_at FROM articles WHERE user_id = ? ORDER BY created_at DESC LIMIT 100"
  ).bind(u.id).all();
  return json({ items: results });
}
async function articleRow(env, id) {
  return env.DB.prepare("SELECT id, user_id, kind, status FROM articles WHERE id = ?").bind(id).first();
}
// Sahip (yalnızca kendi 'community' yazısı, onaylanmadan önce) ya da staff düzenleyebilir/silebilir.
async function articleCanEdit(w, art) {
  if (!art) return false;
  if (isStaff(w.user)) return true;
  return art.kind === "community" && art.user_id === w.user.id && art.status !== "published";
}
async function updateArticle(req, env, id) {
  const w = await writer(req, env);
  if (w.err) return w.err;
  const art = await articleRow(env, id);
  if (!art) return json({ error: "not_found" }, 404);
  if (!(await articleCanEdit(w, art))) return json({ error: "forbidden" }, 403);
  const body = await req.json().catch(() => null);
  const a = parseArticle(body, art.kind === "community");
  if (!a || a.kind !== art.kind) return json({ error: "invalid_input" }, 400);
  // Sahip kendi bekleyen yazısını düzenlerse tekrar onaya düşer; staff düzenlerse durum aynı kalır.
  const nextStatus = isStaff(w.user) ? art.status : "pending";
  await env.DB.prepare("UPDATE articles SET title_tr=?, title_en=?, body_tr=?, body_en=?, url=?, status=?, updated_at=? WHERE id=?")
    .bind(a.title_tr, a.title_en, a.body_tr, a.body_en, a.url, nextStatus, Date.now(), id).run();
  if (isStaff(w.user)) await modLog(env, w.user.id, "article_update", id);
  return json({ ok: true });
}
async function deleteArticle(req, env, id) {
  const w = await writer(req, env);
  if (w.err) return w.err;
  const art = await articleRow(env, id);
  if (!art) return json({ error: "not_found" }, 404);
  const owner = art.user_id === w.user.id;
  if (!isStaff(w.user) && !owner) return json({ error: "forbidden" }, 403);
  await env.DB.prepare("DELETE FROM articles WHERE id = ?").bind(id).run();
  if (isStaff(w.user) && !owner) await modLog(env, w.user.id, "article_delete", id);
  return json({ ok: true });
}
// Yalnızca admin/moderatör: kullanıcı makalesini onayla/reddet.
async function setArticleStatus(req, env, id) {
  const w = await staffOnly(req, env);
  if (w.err) return w.err;
  const art = await articleRow(env, id);
  if (!art || art.kind !== "community") return json({ error: "not_found" }, 404);
  const body = await req.json().catch(() => null);
  const status = ARTICLE_STATUSES.includes(body?.status) ? body.status : null;
  if (!status) return json({ error: "invalid_input" }, 400);
  await env.DB.prepare("UPDATE articles SET status=?, updated_at=? WHERE id=?").bind(status, Date.now(), id).run();
  await modLog(env, w.user.id, "article_" + status, id);
  return json({ ok: true });
}

// ---------- forum ----------
async function listThreads(env, url) {
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "30", 10) || 30, 100);
  const cat = url.searchParams.get("category");
  const where = CATEGORIES.includes(cat) ? "AND t.category = ?" : "AND ? IS NOT NULL";
  const { results } = await env.DB.prepare(
    `SELECT t.id, t.title, t.category, t.created_at, t.last_post_at, t.locked, u.username, u.role,
            (SELECT COUNT(*) FROM posts p WHERE p.thread_id = t.id AND p.hidden = 0) AS posts
     FROM threads t JOIN users u ON u.id = t.user_id WHERE t.hidden = 0 ${where}
     ORDER BY t.last_post_at DESC LIMIT ?`
  ).bind(CATEGORIES.includes(cat) ? cat : "x", limit).all();
  return json({ threads: results });
}
async function createThread(req, env) {
  const w = await writer(req, env);
  if (w.err) return w.err;
  if (!isStaff(w.user) && !w.user.can_forum) return json({ error: "forbidden" }, 403);
  const body = await req.json().catch(() => null);
  const title = text(body?.title, 5, 150), content = text(body?.body, 1, 10000);
  const category = CATEGORIES.includes(body?.category) ? body.category : "general";
  if (!title || !content) return json({ error: "invalid_input" }, 400);
  const cf = await needCaptcha(env, body);
  if (cf) return cf;
  if (!(await withinLimit(env, "w:" + w.user.id, WRITE_LIMIT_PER_MIN))) return json({ error: "rate_limited" }, 429);
  const now = Date.now();
  const thread = await env.DB.prepare(
    "INSERT INTO threads (user_id, category, title, created_at, last_post_at) VALUES (?, ?, ?, ?, ?) RETURNING id"
  ).bind(w.user.id, category, title, now, now).first();
  await env.DB.prepare("INSERT INTO posts (thread_id, user_id, body, created_at) VALUES (?, ?, ?, ?)")
    .bind(thread.id, w.user.id, content, now).run();
  return json({ id: thread.id }, 201);
}
async function getThread(env, id) {
  const thread = await env.DB.prepare(
    "SELECT t.id, t.title, t.category, t.created_at, t.locked, u.username, u.role FROM threads t " +
    "JOIN users u ON u.id = t.user_id WHERE t.id = ? AND t.hidden = 0").bind(id).first();
  if (!thread) return json({ error: "not_found" }, 404);
  const { results } = await env.DB.prepare(
    "SELECT p.id, p.body, p.created_at, u.username, u.role FROM posts p JOIN users u ON u.id = p.user_id " +
    "WHERE p.thread_id = ? AND p.hidden = 0 ORDER BY p.created_at ASC").bind(id).all();
  return json({ thread, posts: results });
}
async function createPost(req, env, threadId) {
  const w = await writer(req, env);
  if (w.err) return w.err;
  if (!isStaff(w.user) && !w.user.can_forum) return json({ error: "forbidden" }, 403);
  const thread = await env.DB.prepare("SELECT id, locked FROM threads WHERE id = ? AND hidden = 0").bind(threadId).first();
  if (!thread) return json({ error: "not_found" }, 404);
  if (thread.locked) return json({ error: "thread_locked" }, 403);
  const body = await req.json().catch(() => null);
  const content = text(body?.body, 1, 10000);
  if (!content) return json({ error: "invalid_input" }, 400);
  const cf = await needCaptcha(env, body);
  if (cf) return cf;
  if (!(await withinLimit(env, "w:" + w.user.id, WRITE_LIMIT_PER_MIN))) return json({ error: "rate_limited" }, 429);
  const now = Date.now();
  await env.DB.prepare("INSERT INTO posts (thread_id, user_id, body, created_at) VALUES (?, ?, ?, ?)").bind(threadId, w.user.id, content, now).run();
  await env.DB.prepare("UPDATE threads SET last_post_at = ? WHERE id = ?").bind(now, threadId).run();
  return json({ ok: true }, 201);
}
async function deletePost(req, env, postId) {
  const u = await authUser(req, env);
  if (!u) return json({ error: "unauthorized" }, 401);
  const post = await env.DB.prepare("SELECT id, user_id FROM posts WHERE id = ?").bind(postId).first();
  if (!post) return json({ error: "not_found" }, 404);
  if (post.user_id !== u.id && !isStaff(u)) return json({ error: "forbidden" }, 403);
  await env.DB.prepare("UPDATE posts SET hidden = 1 WHERE id = ?").bind(postId).run();
  if (isStaff(u) && post.user_id !== u.id) await modLog(env, u.id, "post_hide", postId);
  return json({ ok: true });
}
async function reportPost(req, env, postId) {
  const u = await authUser(req, env);
  if (!u) return json({ error: "unauthorized" }, 401);
  const body = await req.json().catch(() => null);
  const reason = text(body?.reason, 0, 500) || "";
  try {
    await env.DB.prepare("INSERT INTO reports (post_id, user_id, reason, created_at) VALUES (?, ?, ?, ?)").bind(postId, u.id, reason, Date.now()).run();
  } catch { /* aynı kullanıcı aynı gönderiyi ikinci kez bildiremez */ }
  return json({ ok: true });
}

// ---------- moderasyon ----------
async function modReports(req, env) {
  const w = await staffOnly(req, env);
  if (w.err) return w.err;
  const { results } = await env.DB.prepare(
    `SELECT r.id, r.post_id, r.reason, r.created_at, p.body, p.hidden, p.thread_id, u.username AS author
     FROM reports r JOIN posts p ON p.id = r.post_id JOIN users u ON u.id = p.user_id
     WHERE r.resolved = 0 ORDER BY r.created_at DESC LIMIT 100`).all();
  return json({ reports: results });
}
async function modHidePost(req, env, postId) {
  const w = await staffOnly(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  const hidden = body?.hidden === false ? 0 : 1;
  await env.DB.prepare("UPDATE posts SET hidden = ? WHERE id = ?").bind(hidden, postId).run();
  if (hidden) await env.DB.prepare("UPDATE reports SET resolved = 1 WHERE post_id = ?").bind(postId).run();
  await modLog(env, w.user.id, hidden ? "post_hide" : "post_unhide", postId);
  return json({ ok: true });
}
async function modResolve(req, env, reportId) {
  const w = await staffOnly(req, env);
  if (w.err) return w.err;
  await env.DB.prepare("UPDATE reports SET resolved = 1 WHERE id = ?").bind(reportId).run();
  await modLog(env, w.user.id, "report_dismiss", reportId);
  return json({ ok: true });
}
async function modThread(req, env, threadId, field) {
  const w = await staffOnly(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  const val = body?.value === false ? 0 : 1;
  await env.DB.prepare(`UPDATE threads SET ${field} = ? WHERE id = ?`).bind(val, threadId).run();
  await modLog(env, w.user.id, `thread_${field}_${val}`, threadId);
  return json({ ok: true });
}
async function modBan(req, env) {
  const w = await staffOnly(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  const target = await env.DB.prepare("SELECT id, role FROM users WHERE lower(username) = lower(?)").bind(String(body?.username || "")).first();
  if (!target) return json({ error: "not_found" }, 404);
  if (target.id === w.user.id || target.role === "admin") return json({ error: "forbidden" }, 403);
  if (target.role === "moderator" && w.user.role !== "admin") return json({ error: "forbidden" }, 403);
  const banned = body?.banned === false ? 0 : 1;
  await env.DB.prepare("UPDATE users SET banned = ? WHERE id = ?").bind(banned, target.id).run();
  if (banned) await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(target.id).run();
  await modLog(env, w.user.id, banned ? "user_ban" : "user_unban", target.id);
  return json({ ok: true });
}
async function adminSetRole(req, env) {
  const w = await writer(req, env);
  if (w.err) return w.err;
  if (w.user.role !== "admin") return json({ error: "forbidden" }, 403);
  const body = await req.json().catch(() => null);
  const role = body?.role === "moderator" ? "moderator" : body?.role === "user" ? "user" : null;
  if (!role) return json({ error: "invalid_input" }, 400);
  const target = await env.DB.prepare("SELECT id, role FROM users WHERE lower(username) = lower(?)").bind(String(body?.username || "")).first();
  if (!target) return json({ error: "not_found" }, 404);
  if (target.role === "admin") return json({ error: "forbidden" }, 403);
  await env.DB.prepare("UPDATE users SET role = ? WHERE id = ?").bind(role, target.id).run();
  await modLog(env, w.user.id, "role_" + role, target.id);
  return json({ ok: true });
}

// ---------- yönetim: kullanıcı hesapları (yalnızca admin) ----------
// Liste, arama ve sayfalama. Parola özeti asla döndürülmez.
async function adminListUsers(req, env, url) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const q = (url.searchParams.get("q") || "").trim();
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "50", 10) || 50, 200);
  const where = q ? "WHERE instr(lower(username), lower(?)) > 0" : "WHERE 1=1";
  const { results } = await env.DB.prepare(
    `SELECT id, username, role, banned, can_article, can_forum, created_at FROM users ${where} ORDER BY id DESC LIMIT ?`
  ).bind(...(q ? [q, limit] : [limit])).all();
  return json({ users: results });
}
// Admin, bir kullanıcının makale/forum yazma iznini açıp kapatabilir (rolü veya engelini değiştirmez).
async function adminSetPermissions(req, env, id) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const target = await env.DB.prepare("SELECT id, role FROM users WHERE id = ?").bind(id).first();
  if (!target) return json({ error: "not_found" }, 404);
  const body = await req.json().catch(() => null);
  const can_article = body?.can_article === false ? 0 : body?.can_article === true ? 1 : null;
  const can_forum = body?.can_forum === false ? 0 : body?.can_forum === true ? 1 : null;
  if (can_article === null && can_forum === null) return json({ error: "invalid_input" }, 400);
  const sets = [], binds = [];
  if (can_article !== null) { sets.push("can_article = ?"); binds.push(can_article); }
  if (can_forum !== null) { sets.push("can_forum = ?"); binds.push(can_forum); }
  binds.push(id);
  await env.DB.prepare(`UPDATE users SET ${sets.join(", ")} WHERE id = ?`).bind(...binds).run();
  await modLog(env, w.user.id, "permissions", id);
  return json({ ok: true });
}
// Admin, bir kullanıcının parolasını doğrudan değiştirebilir (parola kurtarma yoktur; bu tek yoldur).
// Hesaplar anonim olduğundan kullanıcıya bildirim gönderilmez; yalnızca destek talebi üzerine kullanılmalıdır.
async function adminSetPassword(req, env, id) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const target = await env.DB.prepare("SELECT id, role FROM users WHERE id = ?").bind(id).first();
  if (!target) return json({ error: "not_found" }, 404);
  if (target.role === "admin" && target.id !== w.user.id) return json({ error: "forbidden" }, 403);
  const body = await req.json().catch(() => null);
  const password = typeof body?.password === "string" ? body.password : "";
  if (password.length < 8 || password.length > 200) return json({ error: "invalid_password" }, 400);
  const hash = await makePasswordHash(password);
  await env.DB.prepare("UPDATE users SET password_hash = ? WHERE id = ?").bind(hash, id).run();
  await env.DB.prepare("DELETE FROM sessions WHERE user_id = ?").bind(id).run(); // mevcut oturumları kapat
  await modLog(env, w.user.id, "password_reset", id);
  return json({ ok: true });
}

async function adminLog(req, env) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const { results } = await env.DB.prepare(
    `SELECT l.id, l.action, l.target, l.created_at, u.username AS actor FROM mod_log l LEFT JOIN users u ON u.id = l.actor_id ORDER BY l.id DESC LIMIT 100`
  ).all();
  return json({ log: results });
}

// ---------- exploits/PoC arşivi: yalnızca admin yükler, herkes okur ----------
async function listExploits(env, url) {
  const q = (url.searchParams.get("q") || "").trim().toLowerCase();
  const cve = (url.searchParams.get("cve") || "").trim().toUpperCase();
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "30", 10) || 30, 100);
  const { results } = await env.DB.prepare(
    `SELECT e.id, e.cve_id, e.title, e.summary, e.language, e.url, e.created_at, e.updated_at, u.username
     FROM exploits e JOIN users u ON u.id = e.user_id WHERE e.published = 1 ORDER BY e.created_at DESC LIMIT ?`
  ).bind(Math.min(limit * 3, 300)).all();
  const filtered = results.filter((r) =>
    (!cve || r.cve_id.toUpperCase() === cve) &&
    (!q || r.title.toLowerCase().includes(q) || r.cve_id.toLowerCase().includes(q) || (r.summary || "").toLowerCase().includes(q))
  ).slice(0, limit);
  return json({ items: filtered });
}
// Yönetim paneli: yayında olmayanlar ve kod dahil tam liste (yalnızca admin)
async function adminListExploits(req, env) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const { results } = await env.DB.prepare(
    "SELECT id, cve_id, title, summary, language, code, url, published, created_at, updated_at FROM exploits ORDER BY created_at DESC LIMIT 200"
  ).all();
  return json({ items: results });
}
async function getExploit(env, id) {
  const row = await env.DB.prepare(
    `SELECT e.id, e.cve_id, e.title, e.summary, e.language, e.code, e.url, e.created_at, e.updated_at, u.username
     FROM exploits e JOIN users u ON u.id = e.user_id WHERE e.id = ? AND e.published = 1`).bind(id).first();
  return row ? json(row) : json({ error: "not_found" }, 404);
}
function parseExploit(body) {
  const title = text(body?.title, 3, 150);
  const cve_id = /^CVE-\d{4}-\d{4,}$/i.test(String(body?.cve_id || "").trim()) ? body.cve_id.trim().toUpperCase() : "";
  const summary = text(body?.summary, 0, 2000) || "";
  const language = text(body?.language, 0, 40) || "";
  const code = text(body?.code, 1, 100000);
  const url = httpUrl(body?.url);
  if (!title || !code || url === null) return null;
  return { title, cve_id, summary, language, code, url };
}
async function createExploit(req, env) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  const e = parseExploit(body);
  if (!e) return json({ error: "invalid_input" }, 400);
  const now = Date.now();
  const row = await env.DB.prepare(
    "INSERT INTO exploits (user_id, cve_id, title, summary, language, code, url, published, created_at, updated_at) VALUES (?,?,?,?,?,?,?,?,?,?) RETURNING id"
  ).bind(w.user.id, e.cve_id, e.title, e.summary, e.language, e.code, e.url, body?.published === false ? 0 : 1, now, now).first();
  await modLog(env, w.user.id, "exploit_create", row.id);
  return json({ id: row.id }, 201);
}
async function updateExploit(req, env, id) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  const e = parseExploit(body);
  if (!e) return json({ error: "invalid_input" }, 400);
  const published = body?.published === false ? 0 : 1;
  const r = await env.DB.prepare("SELECT id FROM exploits WHERE id = ?").bind(id).first();
  if (!r) return json({ error: "not_found" }, 404);
  await env.DB.prepare("UPDATE exploits SET cve_id=?, title=?, summary=?, language=?, code=?, url=?, published=?, updated_at=? WHERE id=?")
    .bind(e.cve_id, e.title, e.summary, e.language, e.code, e.url, published, Date.now(), id).run();
  await modLog(env, w.user.id, "exploit_update", id);
  return json({ ok: true });
}
async function deleteExploit(req, env, id) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  await env.DB.prepare("DELETE FROM exploits WHERE id = ?").bind(id).run();
  await modLog(env, w.user.id, "exploit_delete", id);
  return json({ ok: true });
}

// ---------- site ayarları: herkese açık okuma, yalnızca admin yazar ----------
const DEFAULT_SETTINGS = {
  site_title: "LatestCve", site_announcement: "", default_theme: "system",   // system | light | dark
  accent: "", accent_dark: "",                                              // #rrggbb (boş = varsayılan)
  footer_text: "", registration_open: "1",                                  // "1" | "0"
};
const SETTING_RULES = {
  site_title: (v) => v.length >= 1 && v.length <= 60,
  site_announcement: (v) => v.length <= 300,
  default_theme: (v) => ["system", "light", "dark"].includes(v),
  accent: (v) => v === "" || /^#[0-9a-fA-F]{6}$/.test(v),
  accent_dark: (v) => v === "" || /^#[0-9a-fA-F]{6}$/.test(v),
  footer_text: (v) => v.length <= 200,
  registration_open: (v) => v === "0" || v === "1",
};
async function getSettings(env) {
  const { results } = await env.DB.prepare("SELECT key, value FROM settings").all();
  const out = { ...DEFAULT_SETTINGS };
  for (const r of results) if (r.key in DEFAULT_SETTINGS) out[r.key] = r.value;
  return out;
}
async function settingsGet(env) {
  const res = json({ settings: await getSettings(env) });
  res.headers.set("cache-control", "public, max-age=60");
  return res;
}
async function settingsSet(req, env) {
  const w = await adminOnly(req, env);
  if (w.err) return w.err;
  const body = await req.json().catch(() => null);
  if (!body || typeof body !== "object") return json({ error: "invalid_input" }, 400);
  for (const k of Object.keys(DEFAULT_SETTINGS)) {
    if (!(k in body)) continue;
    const v = typeof body[k] === "string" ? body[k].trim() : null;
    if (v === null || !SETTING_RULES[k](v)) return json({ error: "invalid_input", field: k }, 400);
    await env.DB.prepare("INSERT INTO settings (key, value) VALUES (?, ?) ON CONFLICT(key) DO UPDATE SET value = excluded.value")
      .bind(k, v).run();
  }
  await modLog(env, w.user.id, "settings_update", "site");
  return json({ settings: await getSettings(env) });
}

// ---------- yönlendirme ----------
async function route(req, env, url) {
  const p = url.pathname.replace(/\/+$/, "");
  const m = req.method;
  let k;

  if (p === "/api/auth/register" && m === "POST") return register(req, env);
  if (p === "/api/auth/login" && m === "POST") return login(req, env);
  if (p === "/api/auth/logout" && m === "POST") return logout(req, env);
  if (p === "/api/auth/me" && m === "GET") return me(req, env);
  if (p === "/api/auth/accept-terms" && m === "POST") return acceptTerms(req, env);

  if (p === "/api/keys" && m === "GET") return listKeys(req, env);
  if (p === "/api/keys" && m === "POST") return createKey(req, env);
  if ((k = p.match(/^\/api\/keys\/(\d+)$/)) && m === "DELETE") return deleteKey(req, env, Number(k[1]));

  if (p === "/api/v1/cves" && m === "GET") return apiCves(req, env, url);
  if ((k = p.match(/^\/api\/v1\/cves\/(CVE-\d{4}-\d{4,})$/i)) && m === "GET") return apiCve(req, env, k[1].toUpperCase());

  if (p === "/api/articles" && m === "GET") return listArticles(req, env, url);
  if (p === "/api/articles/mine" && m === "GET") return myArticles(req, env);
  if (p === "/api/articles" && m === "POST") return createArticle(req, env);
  if ((k = p.match(/^\/api\/articles\/(\d+)$/)) && m === "PUT") return updateArticle(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/articles\/(\d+)$/)) && m === "DELETE") return deleteArticle(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/articles\/(\d+)\/status$/)) && m === "POST") return setArticleStatus(req, env, Number(k[1]));

  if (p === "/api/exploits" && m === "GET") return listExploits(env, url);
  if (p === "/api/exploits" && m === "POST") return createExploit(req, env);
  if (p === "/api/admin/exploits" && m === "GET") return adminListExploits(req, env);
  if ((k = p.match(/^\/api\/exploits\/(\d+)$/)) && m === "GET") return getExploit(env, Number(k[1]));
  if ((k = p.match(/^\/api\/exploits\/(\d+)$/)) && m === "PUT") return updateExploit(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/exploits\/(\d+)$/)) && m === "DELETE") return deleteExploit(req, env, Number(k[1]));

  if (p === "/api/settings" && m === "GET") return settingsGet(env);
  if (p === "/api/settings" && m === "PUT") return settingsSet(req, env);

  if (p === "/api/forum/threads" && m === "GET") return listThreads(env, url);
  if (p === "/api/forum/threads" && m === "POST") return createThread(req, env);
  if ((k = p.match(/^\/api\/forum\/threads\/(\d+)$/)) && m === "GET") return getThread(env, Number(k[1]));
  if ((k = p.match(/^\/api\/forum\/threads\/(\d+)\/posts$/)) && m === "POST") return createPost(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/forum\/posts\/(\d+)$/)) && m === "DELETE") return deletePost(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/forum\/posts\/(\d+)\/report$/)) && m === "POST") return reportPost(req, env, Number(k[1]));

  if (p === "/api/mod/reports" && m === "GET") return modReports(req, env);
  if ((k = p.match(/^\/api\/mod\/reports\/(\d+)\/resolve$/)) && m === "POST") return modResolve(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/mod\/posts\/(\d+)\/hide$/)) && m === "POST") return modHidePost(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/mod\/threads\/(\d+)\/lock$/)) && m === "POST") return modThread(req, env, Number(k[1]), "locked");
  if ((k = p.match(/^\/api\/mod\/threads\/(\d+)\/hide$/)) && m === "POST") return modThread(req, env, Number(k[1]), "hidden");
  if (p === "/api/mod/ban" && m === "POST") return modBan(req, env);
  if (p === "/api/admin/role" && m === "POST") return adminSetRole(req, env);

  if (p === "/api/admin/log" && m === "GET") return adminLog(req, env);
  if (p === "/api/admin/users" && m === "GET") return adminListUsers(req, env, url);
  if ((k = p.match(/^\/api\/admin\/users\/(\d+)\/permissions$/)) && m === "POST") return adminSetPermissions(req, env, Number(k[1]));
  if ((k = p.match(/^\/api\/admin\/users\/(\d+)\/password$/)) && m === "POST") return adminSetPassword(req, env, Number(k[1]));

  return json({ error: "not_found" }, 404);
}

export default {
  async fetch(req, env) {
    if (req.method === "OPTIONS") return new Response(null, { status: 204, headers: cors(env) });
    const url = new URL(req.url);
    try {
      return withCors(await route(req, env, url), env);
    } catch (e) {
      console.error(e);
      return withCors(json({ error: "internal" }, 500), env);
    }
  },
};
