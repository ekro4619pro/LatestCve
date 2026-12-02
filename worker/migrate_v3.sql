-- v2 veritabanını v3'e yükseltir. Yalnızca BİR KEZ çalıştırın:
--   npx wrangler d1 execute latestcve --remote --file=migrate_v3.sql
ALTER TABLE users ADD COLUMN can_article INTEGER NOT NULL DEFAULT 1;
ALTER TABLE users ADD COLUMN can_forum   INTEGER NOT NULL DEFAULT 1;
ALTER TABLE articles ADD COLUMN status TEXT NOT NULL DEFAULT 'published';
CREATE TABLE IF NOT EXISTS exploits (id INTEGER PRIMARY KEY, user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE, cve_id TEXT NOT NULL DEFAULT '', title TEXT NOT NULL, summary TEXT NOT NULL DEFAULT '', language TEXT NOT NULL DEFAULT '', code TEXT NOT NULL, url TEXT NOT NULL DEFAULT '', published INTEGER NOT NULL DEFAULT 1, created_at INTEGER NOT NULL, updated_at INTEGER NOT NULL);
CREATE INDEX IF NOT EXISTS idx_exploits_cve ON exploits(cve_id);
CREATE TABLE IF NOT EXISTS settings (key TEXT PRIMARY KEY, value TEXT NOT NULL);
