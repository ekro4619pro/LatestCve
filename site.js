/* LatestCve site ayarları (yönetim panelinden yönetilir): başlık, duyuru, tema rengi, varsayılan tema, altbilgi.
   Tüm sayfalarda config.js'ten sonra yüklenir. Ayarlar localStorage'a önbelleklenir (ilk boyamada titreme olmasın). */
(function () {
  const CFG = window.LATESTCVE_CONFIG || {};
  const API = (CFG.API_BASE || '').replace(/\/+$/, '');
  const hexOk = v => /^#[0-9a-fA-F]{6}$/.test(v || '');
  const inkFor = h => { const n = parseInt(h.slice(1), 16), r = n >> 16, g = (n >> 8) & 255, b = n & 255;
    return (0.299 * r + 0.587 * g + 0.114 * b) > 150 ? '#0c1424' : '#ffffff'; };

  function apply(s) {
    if (!s) return;
    window.SITE_SETTINGS = s;
    // renk
    let css = '';
    if (hexOk(s.accent)) css += `:root{--accent:${s.accent};--accent-ink:${inkFor(s.accent)}}`;
    if (hexOk(s.accent_dark)) {
      const d = `--accent:${s.accent_dark};--accent-ink:${inkFor(s.accent_dark)}`;
      css += `:root[data-theme="dark"]{${d}}@media (prefers-color-scheme:dark){:root:not([data-theme="light"]){${d}}}`;
    }
    let st = document.getElementById('siteTheme');
    if (!st) { st = document.createElement('style'); st.id = 'siteTheme'; document.head.appendChild(st); }
    st.textContent = css;
    // varsayılan tema (kullanıcı kendi seçimini yaptıysa dokunma)
    let own = null; try { own = localStorage.getItem('theme'); } catch (e) {}
    if (!own && (s.default_theme === 'light' || s.default_theme === 'dark')) document.documentElement.dataset.theme = s.default_theme;
    // başlık / altbilgi
    if (s.site_title && s.site_title !== 'LatestCve') document.querySelectorAll('[data-site-title]').forEach(el => { el.textContent = s.site_title; });
    document.querySelectorAll('[data-site-footer]').forEach(el => { el.textContent = s.footer_text || ''; });
    // duyuru
    let bar = document.getElementById('siteAnnounce');
    if (s.site_announcement) {
      if (!bar) {
        bar = document.createElement('div'); bar.id = 'siteAnnounce'; bar.setAttribute('role', 'status');
        bar.style.cssText = 'background:var(--accent);color:var(--accent-ink);text-align:center;padding:.45rem 1rem;font-size:.9rem';
        document.body.prepend(bar);
      }
      bar.textContent = s.site_announcement; // textContent: HTML enjekte edilemez
    } else if (bar) bar.remove();
    if (window.applyStatic) try { applyStatic(); } catch (e) {}
  }

  function boot() {
    try { const c = localStorage.getItem('lc_settings'); if (c) apply(JSON.parse(c)); } catch (e) {}
    if (!API) return;
    fetch(API + '/api/settings').then(r => r.ok ? r.json() : null).then(j => {
      if (!j || !j.settings) return;
      try { localStorage.setItem('lc_settings', JSON.stringify(j.settings)); } catch (e) {}
      apply(j.settings);
    }).catch(() => {});
  }
  window.SiteSettings = { apply, boot };
  if (document.body) boot(); else document.addEventListener('DOMContentLoaded', boot);
})();
