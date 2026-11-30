# LatestCve API (Cloudflare Workers + D1)

Hesaplar, resmi yazılar (haber/makale), forum, moderasyon ve API anahtarları. Hesaplar anonimdir: e-posta, ad, telefon istenmez.

## Kurulum

```bash
cd worker
npx wrangler login
npx wrangler d1 create latestcve                       # çıkan database_id'yi wrangler.toml'a yazın
npx wrangler d1 execute latestcve --remote --file=schema.sql
#   Eski (v1) veritabanınız varsa bunun yerine:  --file=migrate_v2.sql
```

### Captcha (Cloudflare Turnstile, ücretsiz)
1. Cloudflare panel → Turnstile → Add site. Alan adı olarak `KULLANICI.github.io` yazın, "Managed" seçin.
2. **Site key** → `../config.js` içindeki `TURNSTILE_SITEKEY`.
3. **Secret key** → `npx wrangler secret put TURNSTILE_SECRET`
   (Deneme için: site key `1x00000000000000000000AA`, secret `1x0000000000000000000000000000000AA` her zaman geçer. Yayına almadan önce gerçek anahtarlarla değiştirin.)

### Ayarlar
`wrangler.toml` içinde `ALLOWED_ORIGIN`, `DATA_URL`, `TERMS_VERSION`. Sonra:

```bash
npx wrangler deploy
```
Çıkan adresi `../config.js` içindeki `API_BASE` değerine yazın.

### İlk yönetici
Sitede normal bir hesap açın, sonra:
```bash
npx wrangler d1 execute latestcve --remote --command "UPDATE users SET role='admin' WHERE username='KULLANICI_ADINIZ'"
```
Yöneticiler Yönetim sekmesinden başkalarını **moderatör** yapabilir. Admin rolü yalnızca bu komutla verilir.

## Roller
| Rol | Yapabildikleri |
|---|---|
| user | Forum konusu/yanıtı, rapor, kendi gönderisini silme, API anahtarı |
| moderator | + resmi haber/makale yayınlama (kendi yazıları), gönderi gizleme, konu kilitleme/gizleme, kullanıcı engelleme (yalnız `user`), rapor kuyruğu |
| admin | + tüm yazıları düzenleme/silme, moderatör atama, moderatörleri engelleme |

## Sözleşme sürümü
`terms.html` metnini değiştirdiğinizde `TERMS_VERSION`'ı artırın (hem `wrangler.toml` hem `config.js`), `wrangler deploy` yapın. Mevcut kullanıcılar yeniden onay verene kadar yazamaz. Onaylar `terms_acceptances` tablosunda (sürüm + zaman, IP yok) saklanır.

## Uç noktalar
Auth: `POST /api/auth/register|login|logout|accept-terms`, `GET /api/auth/me`
Anahtar: `GET|POST /api/keys`, `DELETE /api/keys/:id`; `GET /api/v1/cves`, `/api/v1/cves/:id` (`x-api-key`)
Yazılar: `GET /api/articles?kind=news|article`; `POST|PUT|DELETE /api/articles[/:id]` (moderatör/admin)
Forum: `GET|POST /api/forum/threads`, `GET /api/forum/threads/:id`, `POST .../posts`, `DELETE /api/forum/posts/:id`, `POST /api/forum/posts/:id/report`
Moderasyon: `GET /api/mod/reports`, `POST /api/mod/reports/:id/resolve`, `POST /api/mod/posts/:id/hide`, `POST /api/mod/threads/:id/lock|hide`, `POST /api/mod/ban`
Admin: `POST /api/admin/role`

Kayıt, giriş, konu ve yanıt isteklerinde gövdeye `captcha` (Turnstile token'ı) eklenir. Kayıtta ayrıca `accept_terms` (sözleşme sürümü) ve `age_ok: true` zorunludur.

## Anonimlik ve kayıtlar
Worker IP adresini veritabanına yazmaz ve Turnstile doğrulamasına IP göndermez. Altyapı sağlayıcıları (Cloudflare, GitHub) kendi günlüklerini tutabilir. Yasal saklama yükümlülükleriniz için bir hukukçuya danışın (bkz. terms.html notları).
