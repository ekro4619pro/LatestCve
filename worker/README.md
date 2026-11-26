# LatestCve API ve Forum (Cloudflare Workers + D1)

Bu klasör, statik siteye (GitHub Pages) bağlanan backend'i içerir: kullanıcı hesapları, API anahtarları, anahtarlı CVE API'si ve forum.

## Kurulum

Gereksinimler: Node.js 18+ ve bir Cloudflare hesabı.

```bash
cd worker
npm install -g wrangler          # veya: npx wrangler ...
wrangler login

# 1) D1 veritabanı oluştur
wrangler d1 create latestcve
#  Çıktıdaki database_id değerini wrangler.toml içindeki REPLACE_WITH_D1_DATABASE_ID yerine yazın.

# 2) Şemayı uygula
wrangler d1 execute latestcve --remote --file=schema.sql

# 3) wrangler.toml içinde ALLOWED_ORIGIN ve DATA_URL'yi kendi GitHub Pages adresinizle değiştirin

# 4) Yayınla
wrangler deploy
```

Yerelde denemek için: `wrangler dev` ve `wrangler d1 execute latestcve --local --file=schema.sql`.

## Uç noktalar

| Yöntem | Yol | Açıklama |
|---|---|---|
| POST | `/api/auth/register` | `{username, password}` → kullanıcı ve oturum token'ı |
| POST | `/api/auth/login` | `{username, password}` → oturum token'ı |
| GET | `/api/auth/me` | Bearer oturum token'ı ile kullanıcı bilgisi |
| GET / POST | `/api/keys` | API anahtarlarını listele / yeni oluştur (ham anahtar yalnızca bir kez gösterilir) |
| DELETE | `/api/keys/:id` | API anahtarını sil |
| GET | `/api/v1/cves?q=&severity=&limit=` | Anahtarlı CVE listesi (`X-API-Key: lc_...`) |
| GET | `/api/v1/cves/CVE-2026-1234` | Tek CVE kaydı (anahtarlı) |
| GET | `/api/forum/threads` | Konu listesi (herkese açık) |
| POST | `/api/forum/threads` | Konu aç `{title, body, category}` (oturum gerekir) |
| GET | `/api/forum/threads/:id` | Konu ve gönderileri (herkese açık) |
| POST | `/api/forum/threads/:id/posts` | Gönderi ekle `{body}` (oturum gerekir) |
| POST | `/api/forum/posts/:id/report` | Gönderiyi bildir `{reason}` (oturum gerekir) |

Forum kategorileri: `general`, `vulnerabilities`, `defense`, `tools`.

## Güvenlik notları

- Parolalar PBKDF2-SHA256 (100.000 iterasyon) ile tuzlanarak saklanır. Oturum ve API anahtarları yalnızca SHA-256 hash'i olarak tutulur.
- API anahtarları `lc_` ile başlar, kullanıcı başına en fazla 10 adet olabilir. Her anahtar dakikada 60 istekle sınırlıdır.
- Kullanıcı başına yazma işlemleri dakikada 10 ile sınırlıdır. Giriş denemesi kullanıcı adı başına dakikada 10 ile sınırlıdır.
- Forum, PoC kodu barındırmak için tasarlanmamıştır. Gönderilerde exploit kodu ya da payload paylaşımı kuralları dışında tutulmalıdır. Kurallar ve moderasyon için bir "Kullanım kuralları" sayfası eklemenizi öneririm.
- Raporlanan gönderiler şu an yalnızca `reports` tablosuna yazılır; görüntüleyip gizlemek (`hidden = 1`) için bir moderatör ekranı gerekir.
- `rate_limits` tablosu zamanla büyür. Eski pencereleri periyodik olarak silmek için bir D1 zamanlanmış işi ekleyebilirsiniz.

## Örnek kullanım

```bash
# Kayıt
curl -s -X POST https://<worker>/api/auth/register \
  -H 'content-type: application/json' \
  -d '{"username":"ornek_user","password":"en-az-8-karakter"}'

# API anahtarı oluştur (token'ı yukarıdaki yanıttan alın)
curl -s -X POST https://<worker>/api/keys -H "authorization: Bearer <TOKEN>" \
  -H 'content-type: application/json' -d '{"name":"laptop"}'

# CVE listesi
curl -s "https://<worker>/api/v1/cves?severity=CRITICAL&limit=20" -H "x-api-key: lc_..."
```

## Sonraki adım

Statik siteye forum ve giriş ekranlarını bağlamak için `index.html` içine bu Worker'ın adresini (`API_BASE`) ekleyip Geliştiriciler sekmesine kayıt/giriş formu koymak gerekir. Bu adımı Worker adresinizi bana verdiğinizde yapabilirim.
