// Site ayarları. Worker'ı yayınladıktan sonra doldurun.
window.LATESTCVE_CONFIG = {
  API_BASE: "",            // örn: "https://latestcve-api.KULLANICI.workers.dev"  (boşsa forum/hesap kapalı kalır)
  TURNSTILE_SITEKEY: "",   // Cloudflare Turnstile "site key" (herkese açık)
  TERMS_VERSION: "1"       // worker/wrangler.toml içindeki TERMS_VERSION ile aynı olmalı
};
