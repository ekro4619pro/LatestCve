-- LatestCve D1 şeması (v3). Sıfırdan kurulum içindir.
-- Eski (v1) veritabanınız varsa bunun yerine migrate_v2.sql dosyasını çalıştırın.
CREATE TABLE IF NOT EXISTS users (
  id                INTEGER PRIMARY KEY,
  username          TEXT NOT NULL,
  password_hash     TEXT NOT NULL,                 -- "salt:pbkdf2hex"
  created_at        INTEGER NOT NULL,
  role              TEXT NOT NULL DEFAULT 'user',  -- user | moderator | admin
  banned            INTEGER NOT NULL DEFAULT 0,
  terms_version     TEXT,
  terms_accepted_at INTEGER
);
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lower ON users(lower(username));

CREATE TABLE IF NOT EXISTS terms_acceptances (   -- sözleşme onay kaydı (IP tutulmaz)
  id          INTEGER PRIMARY KEY,
  user_id     INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  version     TEXT NOT NULL,
  accepted_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  expires_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS api_keys (
  id           INTEGER PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name         TEXT NOT NULL,
  key_hash     TEXT UNIQUE NOT NULL,
  prefix       TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  last_used_at INTEGER
);

CREATE TABLE IF NOT EXISTS rate_limits (
  key TEXT NOT NULL, window INTEGER NOT NULL, count INTEGER NOT NULL,
  PRIMARY KEY (key, window)
);

CREATE TABLE IF NOT EXISTS articles (            -- resmi haber ve makaleler (yalnızca admin/moderatör)
  id         INTEGER PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  kind       TEXT NOT NULL,                      -- news | article
  title_tr   TEXT NOT NULL,
  title_en   TEXT NOT NULL DEFAULT '',
  body_tr    TEXT NOT NULL,
  body_en    TEXT NOT NULL DEFAULT '',
  url        TEXT NOT NULL DEFAULT '',
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);

CREATE TABLE IF NOT EXISTS threads (
  id           INTEGER PRIMARY KEY,
  user_id      INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  category     TEXT NOT NULL,
  title        TEXT NOT NULL,
  created_at   INTEGER NOT NULL,
  last_post_at INTEGER NOT NULL,
  locked       INTEGER NOT NULL DEFAULT 0,
  hidden       INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS posts (
  id         INTEGER PRIMARY KEY,
  thread_id  INTEGER NOT NULL REFERENCES threads(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  body       TEXT NOT NULL,
  created_at INTEGER NOT NULL,
  hidden     INTEGER NOT NULL DEFAULT 0
);

CREATE TABLE IF NOT EXISTS reports (
  id         INTEGER PRIMARY KEY,
  post_id    INTEGER NOT NULL REFERENCES posts(id) ON DELETE CASCADE,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  reason     TEXT,
  created_at INTEGER NOT NULL,
  resolved   INTEGER NOT NULL DEFAULT 0,
  UNIQUE (post_id, user_id)
);

CREATE TABLE IF NOT EXISTS mod_log (             -- moderasyon denetim kaydı
  id         INTEGER PRIMARY KEY,
  actor_id   INTEGER NOT NULL,
  action     TEXT NOT NULL,
  target     TEXT,
  created_at INTEGER NOT NULL
);

CREATE INDEX IF NOT EXISTS idx_threads_last ON threads(last_post_at);
CREATE INDEX IF NOT EXISTS idx_posts_thread ON posts(thread_id);
CREATE INDEX IF NOT EXISTS idx_articles_kind ON articles(kind, created_at);

-- ===== v3: yönetim paneli, exploits, site ayarları, kullanıcı makaleleri =====
-- (Sıfırdan kurulumda users/articles tabloları aşağıdaki ek sütunlarla ALTER edilir.)
ALTER TABLE users ADD COLUMN can_article INTEGER NOT NULL DEFAULT 1;   -- makale gönderebilir
ALTER TABLE users ADD COLUMN can_forum   INTEGER NOT NULL DEFAULT 1;   -- forumda yazabilir
ALTER TABLE articles ADD COLUMN status TEXT NOT NULL DEFAULT 'published'; -- published | pending | rejected

CREATE TABLE IF NOT EXISTS exploits (            -- yalnızca yönetici yükler
  id         INTEGER PRIMARY KEY,
  user_id    INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  cve_id     TEXT NOT NULL DEFAULT '',
  title      TEXT NOT NULL,
  summary    TEXT NOT NULL DEFAULT '',
  language   TEXT NOT NULL DEFAULT '',
  code       TEXT NOT NULL,
  url        TEXT NOT NULL DEFAULT '',
  published  INTEGER NOT NULL DEFAULT 1,
  created_at INTEGER NOT NULL,
  updated_at INTEGER NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_exploits_cve ON exploits(cve_id);

CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
