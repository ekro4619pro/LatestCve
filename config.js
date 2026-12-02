// Site ayarları. Worker'ı yayınladıktan sonra doldurun.
window.LATESTCVE_CONFIG = {
  API_BASE: "https://latestcve-api.antoranimations.workers.dev",
  TURNSTILE_SITEKEY: "0x4AAAAAAGZqQYpxB0oIN35v",   // Cloudflare Turnstile "site key" (herkese açık) — birazdan dolduracağız
  TERMS_VERSION: "2"       // worker/wrangler.toml içindeki TERMS_VERSION ile aynı
};
