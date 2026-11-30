-- Eski (v1) veritabanını v2'ye yükseltir. Yalnızca BİR KEZ çalıştırın:
--   wrangler d1 execute latestcve --remote --file=migrate_v2.sql
ALTER TABLE users ADD COLUMN role TEXT NOT NULL DEFAULT 'user';
ALTER TABLE users ADD COLUMN banned INTEGER NOT NULL DEFAULT 0;
ALTER TABLE users ADD COLUMN terms_version TEXT;
ALTER TABLE users ADD COLUMN terms_accepted_at INTEGER;
ALTER TABLE threads ADD COLUMN hidden INTEGER NOT NULL DEFAULT 0;
ALTER TABLE reports ADD COLUMN resolved INTEGER NOT NULL DEFAULT 0;
CREATE UNIQUE INDEX IF NOT EXISTS idx_users_lower ON users(lower(username));
CREATE TABLE IF NOT EXISTS terms_acceptances (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, version TEXT NOT NULL, accepted_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS articles (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, kind TEXT NOT NULL, title_tr TEXT NOT NULL, title_en TEXT NOT NULL DEFAULT '', body_tr TEXT NOT NULL, body_en TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE TABLE IF NOT EXISTS mod_log (id INTEGER PRIMARY KEY, actor_id INTEGER NOT NULL, action TEXT NOT NULL, target TEXT, created_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_articles_kind ON articles(kind, created_at);
