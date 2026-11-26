# LatestCve

NIST NVD'deki son güncellenen CVE kayıtlarını listeleyen, TR/EN dilli statik bir web sitesi. Her kayıt için savunma talimatı, GitHub referansları ve kaynaklar gösterilir.

## Yapı

```
index.html                    Site (TR/EN, Zafiyetler / Haberler / Makaleler / Geliştiriciler sekmeleri)
data/latest.json              Zafiyet verisi (bot günceller)
data/news.json                Haberler (elle düzenlenir)
data/articles.json            Makaleler (elle düzenlenir)
scripts/update.py             NVD + GitHub + OpenRouter ile veri üretir
.github/workflows/update.yml  30 dakikada bir update.py'yi çalıştırır ve değişikliği commit'ler
```

## Veri akışı

1. **NVD:** Son değişen kayıtlar (watermark ile, sadece yenileri) çekilir.
2. **GitHub:** Her CVE ID için depo araması yapılır. Sonuç olarak yalnızca depo adı, bağlantı, açıklama ve yıldız sayısı saklanır. Hiçbir kod indirilmez veya sitede barındırılmaz.
3. **OpenRouter:** Ücretsiz bir model, her CVE için yalnızca savunma talimatı üretir (yama, sürüm kontrolü, yapılandırma önlemi). Prompt, exploit veya saldırı adımı istemez. Sonuç bir kez üretilip önbelleğe alınır.

## Gerekli secret'lar (GitHub → Settings → Secrets → Actions)

| Ad | Zorunlu | Açıklama |
|---|---|---|
| `NVD_API_KEY` | Hayır | NVD istek limitini artırır. https://nvd.nist.gov/developers/request-an-api-key |
| `OPENROUTER_API_KEY` | Hayır | AI talimatları için. Yoksa talimat bölümü "henüz üretilmedi" gösterir. |
| `GITHUB_TOKEN` | Hayır | Workflow'da otomatik gelir; GitHub arama limitini yükseltir. |

Ücretsiz OpenRouter modellerinin adları ve limitleri değişebilir. Model adını `OPENROUTER_MODEL` ortam değişkeniyle değiştirebilirsiniz. Günlük çalıştırmada AI talimatı sayısı `AI_PER_RUN` ile sınırlıdır.

## Yayına alma

1. Klasörü bir GitHub deposuna push edin.
2. Settings → Pages: ana dalı (root) kaynak olarak seçin.
3. Yukarıdaki secret'ları ekleyin.
4. Actions → "LatestCve veri güncelleme" iş akışını bir kez elle çalıştırın.

Yerelde denemek için:

```bash
python3 scripts/update.py
python3 -m http.server 8000   # http://localhost:8000
```

## Herkese açık veri API'si

Veri `data/latest.json` olarak yayınlanır ve kimlik doğrulama gerektirmez:

```bash
curl -s https://<kullanici>.github.io/LatestCve/data/latest.json | jq '.cves[0]'
```

## Henüz yapılmayanlar

- **Forum ve kullanıcı hesapları:** Cloudflare Workers + D1 gerektirir. Statik sitede çalışmaz.
- **Anahtarlı API:** Kullanıcı başına anahtar ve hız sınırı için aynı Worker'ın üzerine kurulacak.
- **PoC politikası:** Exploit kodu sitede barındırılmaz; yalnızca GitHub referansları gösterilir.

## Notlar

- NVD bazen kayıtları gecikmeli analiz eder; bu yüzden bir zafiyetin burada görünmesi, CVE.org'da yayımlanmasından saatler sonra olabilir.
- GitHub referansları topluluk tarafından paylaşılmıştır ve doğrulanmamıştır.
