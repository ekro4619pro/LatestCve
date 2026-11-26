// LatestCve API — Cloudflare Workers + D1
// Uç noktalar:
//   Auth:        POST /api/auth/register | /api/auth/login | /api/auth/logout, GET /api/auth/me
//   API anahtarı: GET|POST /api/keys, DELETE /api/keys/:id
//   Genel API:   GET /api/v1/cves?q=&severity=&limit=, GET /api/v1/cves/:id   (X-API-Key veya Bearer lc_...)
//   Forum:       GET|POST /api/forum/threads, GET /api/forum/threads/:id,
//                POST /api/forum/threads/:id/posts, POST /api/forum/posts/:id/report

const enc = new TextEncoder();
const PBKDF2_ITERATIONS = 100000;      // Workers üst sınırı
const SESSION_DAYS = 30;
const WRITE_LIMIT_PER_MIN = 10;        // kullanıcı başına yazma sınırı
const API_LIMIT_PER_MIN = 60;          // API anahtarı başına istek sınırı
const CATEGORIES = ["general", "vulnerabilities", "defense", "tools"];

// ---------- yardımcılar ----------

const json = (data, status = 200) =>
  new Response(JSON.stringify(data), {
    status,
    headers: { "content-type": "application/json; charset=utf-8" },
  });

const hex = (buf) => [...new Uint8Array(buf)].map((b) => b.toString(16).padStart(2, "0")).join("");
const randomHex = (n = 32) => hex(crypto.getRandomValues(new Uint8Array(n)));
const sha256 = async (s) => hex(await crypto.subtle.digest("SHA-256", enc.encode(s)));

async function hashPassword(password, salt) {
  const key = await crypto.subtle.importKey("raw", enc.encode(password), "PBKDF2", false, ["deriveBits"]);
  const bits = await crypto.subtle.deriveBits(
    { name: "PBKDF2", salt: enc.encode(salt), iterations: PBKDF2_ITERATIONS, hash: "SHA-256" },
    key,
    256
  );
  return hex(bits);
}

async function makePasswordHash(password) {
  const salt = randomHex(16);
  return `${salt}:${await hashPassword(password, salt)}`;
}

async function verifyPassword(password, stored) {
  const [salt, expected] = stored.split(":");
  const actual = await hashPassword(password, salt);
  // Sabit zamanlı karşılaştırma
  if (actual.length !== expected.length) return false;
  let diff = 0;
  for (let i = 0; i < actual.length; i++) diff |= actual.charCodeAt(i) ^ expected.charCodeAt(i);
  return diff === 0;
}

// Dakika penceresinde sayaç artırır; limit aşılırsa false döner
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
  "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
  "access-control-max-age": "86400",
});

function withCors(res, env) {
  const headers = new Headers(res.headers);
  for (const [k, v] of Object.entries(cors(env))) headers.set(k, v);
  return new Response(res.body, { status: res.status, headers });
}

// Metin doğrulama: başta/sonda boşlukları keser, uzunluğu kontrol eder
function text(value, min, max) {
  if (typeof value !== "string") return null;
  const v = value.trim();
  return v.length >= min && v.length <= max ? v : null;
}

// ---------- oturum (web kullanıcıları) ----------

async function currentUser(req, env) {
  const auth = req.headers.get("authorization") || "";
  if (!auth.startsWith("Bearer ")) return null;
  const token = auth.slice(7);
  if (token.startsWith("lc_")) return null; // API anahtarı, oturum değil
  return env.DB.prepare(
    "SELECT u.id, u.username FROM sessions s JOIN users u ON u.id = s.user_id " +
    "WHERE s.token_hash = ? AND s.expires_at > ?"
  ).bind(await sha256(token), Date.now()).first();
}

async function createSession(env, userId) {
  const token = randomHex(32);
  const expires = Date.now() + SESSION_DAYS * 86400000;
  await env.DB.prepare("INSERT INTO sessions (token_hash, user_id, expires_at) VALUES (?, ?, ?)")
    .bind(await sha256(token), userId, expires).run();
  return { token, expires_at: expires };
}

async function register(req, env) {
  const body = await req.json().catch(() => null);
  const username = typeof body?.username === "string" ? body.username.trim() : "";
  const password = typeof body?.password === "string" ? body.password : "";
  if (!/^[a-zA-Z0-9_]{3,20}$/.test(username)) return json({ error: "invalid_username" }, 400);
  if (password.length < 8 || password.length > 200) return json({ error: "invalid_password" }, 400);

  const hash = await makePasswordHash(password);
  try {
    const row = await env.DB.prepare(
      "INSERT INTO users (username, password_hash, created_at) VALUES (?, ?, ?) RETURNING id, username"
    ).bind(username, hash, Date.now()).first();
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
  if (!(await withinLimit(env, "login:" + username.toLowerCase(), 10)))
    return json({ error: "too_many_attempts" }, 429);

  const user = await env.DB.prepare("SELECT id, username, password_hash FROM users WHERE username = ?")
    .bind(username).first();
  if (!user || !(await verifyPassword(password, user.password_hash)))
    return json({ error: "invalid_credentials" }, 401);

  return json({ user: { id: user.id, username: user.username }, ...(await createSession(env, user.id)) });
}

async function logout(req, env) {
  const auth = req.headers.get("authorization") || "";
  if (auth.startsWith("Bearer ")) {
    await env.DB.prepare("DELETE FROM sessions WHERE token_hash = ?").bind(await sha256(auth.slice(7))).run();
  }
  return json({ ok: true });
}

// ---------- API anahtarları ----------

async function requireUser(req, env) {
  const user = await currentUser(req, env);
  return user || null;
}

async function listKeys(req, env) {
  const user = await requireUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  const { results } = await env.DB.prepare(
    "SELECT id, name, prefix, created_at, last_used_at FROM api_keys WHERE user_id = ? ORDER BY id DESC"
  ).bind(user.id).all();
  return json({ keys: results });
}

async function createKey(req, env) {
  const user = await requireUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  const body = await req.json().catch(() => null);
  const name = text(body?.name, 1, 60) || "default";
  const count = await env.DB.prepare("SELECT COUNT(*) AS n FROM api_keys WHERE user_id = ?").bind(user.id).first();
  if (count.n >= 10) return json({ error: "key_limit_reached" }, 400);

  const key = "lc_" + randomHex(24);
  await env.DB.prepare(
    "INSERT INTO api_keys (user_id, name, key_hash, prefix, created_at) VALUES (?, ?, ?, ?, ?)"
  ).bind(user.id, name, await sha256(key), key.slice(0, 11), Date.now()).run();
  // Ham anahtar yalnızca bu yanıtta gösterilir; sunucuda hash'i tutulur.
  return json({ key, name, prefix: key.slice(0, 11) }, 201);
}

async function deleteKey(req, env, id) {
  const user = await requireUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  await env.DB.prepare("DELETE FROM api_keys WHERE id = ? AND user_id = ?").bind(id, user.id).run();
  return json({ ok: true });
}

// API anahtarını doğrular, dakika başı sınırını uygular
async function authApiKey(req, env) {
  const key = req.headers.get("x-api-key") ||
    (req.headers.get("authorization") || "").replace(/^Bearer /, "");
  if (!key.startsWith("lc_")) return { status: 401 };
  const row = await env.DB.prepare("SELECT id FROM api_keys WHERE key_hash = ?")
    .bind(await sha256(key)).first();
  if (!row) return { status: 401 };
  if (!(await withinLimit(env, "k:" + row.id, API_LIMIT_PER_MIN))) return { status: 429 };
  await env.DB.prepare("UPDATE api_keys SET last_used_at = ? WHERE id = ?").bind(Date.now(), row.id).run();
  return { status: 200 };
}

// ---------- genel CVE API'si (statik veriden) ----------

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
    .filter((c) => (!sev || c.severity === sev) &&
      (!q || c.id.toLowerCase().includes(q) || (c.description || "").toLowerCase().includes(q)))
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

// ---------- forum ----------

async function listThreads(env, url) {
  const limit = Math.min(parseInt(url.searchParams.get("limit") || "30", 10) || 30, 100);
  const { results } = await env.DB.prepare(
    `SELECT t.id, t.title, t.category, t.created_at, t.last_post_at, t.locked, u.username,
            (SELECT COUNT(*) FROM posts p WHERE p.thread_id = t.id AND p.hidden = 0) AS posts
     FROM threads t JOIN users u ON u.id = t.user_id
     ORDER BY t.last_post_at DESC LIMIT ?`
  ).bind(limit).all();
  return json({ threads: results });
}

async function createThread(req, env) {
  const user = await requireUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!(await withinLimit(env, "w:" + user.id, WRITE_LIMIT_PER_MIN))) return json({ error: "rate_limited" }, 429);

  const body = await req.json().catch(() => null);
  const title = text(body?.title, 5, 150);
  const content = text(body?.body, 1, 10000);
  const category = CATEGORIES.includes(body?.category) ? body.category : "general";
  if (!title || !content) return json({ error: "invalid_input" }, 400);

  const now = Date.now();
  const thread = await env.DB.prepare(
    "INSERT INTO threads (user_id, category, title, created_at, last_post_at) VALUES (?, ?, ?, ?, ?) RETURNING id"
  ).bind(user.id, category, title, now, now).first();
  await env.DB.prepare("INSERT INTO posts (thread_id, user_id, body, created_at) VALUES (?, ?, ?, ?)")
    .bind(thread.id, user.id, content, now).run();
  return json({ id: thread.id }, 201);
}

async function getThread(env, id) {
  const thread = await env.DB.prepare(
    "SELECT t.id, t.title, t.category, t.created_at, t.locked, u.username FROM threads t " +
    "JOIN users u ON u.id = t.user_id WHERE t.id = ?"
  ).bind(id).first();
  if (!thread) return json({ error: "not_found" }, 404);
  const { results } = await env.DB.prepare(
    "SELECT p.id, p.body, p.created_at, u.username FROM posts p JOIN users u ON u.id = p.user_id " +
    "WHERE p.thread_id = ? AND p.hidden = 0 ORDER BY p.created_at ASC"
  ).bind(id).all();
  return json({ thread, posts: results });
}

async function createPost(req, env, threadId) {
  const user = await requireUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  if (!(await withinLimit(env, "w:" + user.id, WRITE_LIMIT_PER_MIN))) return json({ error: "rate_limited" }, 429);

  const thread = await env.DB.prepare("SELECT id, locked FROM threads WHERE id = ?").bind(threadId).first();
  if (!thread) return json({ error: "not_found" }, 404);
  if (thread.locked) return json({ error: "thread_locked" }, 403);

  const body = await req.json().catch(() => null);
  const content = text(body?.body, 1, 10000);
  if (!content) return json({ error: "invalid_input" }, 400);

  const now = Date.now();
  await env.DB.prepare("INSERT INTO posts (thread_id, user_id, body, created_at) VALUES (?, ?, ?, ?)")
    .bind(threadId, user.id, content, now).run();
  await env.DB.prepare("UPDATE threads SET last_post_at = ? WHERE id = ?").bind(now, threadId).run();
  return json({ ok: true }, 201);
}

async function reportPost(req, env, postId) {
  const user = await requireUser(req, env);
  if (!user) return json({ error: "unauthorized" }, 401);
  const body = await req.json().catch(() => null);
  const reason = text(body?.reason, 0, 500) || "";
  try {
    await env.DB.prepare("INSERT INTO reports (post_id, user_id, reason, created_at) VALUES (?, ?, ?, ?)")
      .bind(postId, user.id, reason, Date.now()).run();
  } catch {
    // Aynı kullanıcı aynı gönderiyi ikinci kez raporlayamaz
  }
  return json({ ok: true });
}

// ---------- yönlendirme ----------

async function route(req, env, url) {
  const p = url.pathname.replace(/\/+$/, "");
  const m = req.method;
  let match;

  if (p === "/api/auth/register" && m === "POST") return register(req, env);
  if (p === "/api/auth/login" && m === "POST") return login(req, env);
  if (p === "/api/auth/logout" && m === "POST") return logout(req, env);
  if (p === "/api/auth/me" && m === "GET") {
    const user = await requireUser(req, env);
    return user ? json(user) : json({ error: "unauthorized" }, 401);
  }

  if (p === "/api/keys" && m === "GET") return listKeys(req, env);
  if (p === "/api/keys" && m === "POST") return createKey(req, env);
  if ((match = p.match(/^\/api\/keys\/(\d+)$/)) && m === "DELETE") return deleteKey(req, env, Number(match[1]));

  if (p === "/api/v1/cves" && m === "GET") return apiCves(req, env, url);
  if ((match = p.match(/^\/api\/v1\/cves\/(CVE-\d{4}-\d{4,})$/i)) && m === "GET")
    return apiCve(req, env, match[1].toUpperCase());

  if (p === "/api/forum/threads" && m === "GET") return listThreads(env, url);
  if (p === "/api/forum/threads" && m === "POST") return createThread(req, env);
  if ((match = p.match(/^\/api\/forum\/threads\/(\d+)$/)) && m === "GET") return getThread(env, Number(match[1]));
  if ((match = p.match(/^\/api\/forum\/threads\/(\d+)\/posts$/)) && m === "POST")
    return createPost(req, env, Number(match[1]));
  if ((match = p.match(/^\/api\/forum\/posts\/(\d+)\/report$/)) && m === "POST")
    return reportPost(req, env, Number(match[1]));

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
