/* LatestCve topluluk arayüzü: Haberler, Makaleler, Geliştiriciler (API, Forum, Hesap) ve Yönetim.
   index.html'deki esc(), lang, pick(), getJson(), safeUrl() ve $() işlevlerini kullanır. */
window.Community = (function () {
  const CFG = window.LATESTCVE_CONFIG || {};
  const API = (CFG.API_BASE || '').replace(/\/+$/, '');
  const TERMS = String(CFG.TERMS_VERSION || '1');
  const ST = { me: null, news: [], articles: [], raw: {}, postsFromApi: false, view: 'api', cat: '', threads: [], thread: null,
               keys: [], newKey: null, reports: [], editing: null, authMode: 'login', flash: '' };
  let token = null;
  try { token = localStorage.getItem('lc_token'); } catch (e) {}

  const X = {
    tr: {
      newsTitle: 'Haberler', articlesTitle: 'Resmi makaleler', official: 'Resmi', admin: 'Yönetici', moderator: 'Moderatör', readMore: 'Kaynak',
      noPosts: 'Henüz yazı yok.', adminTab: 'Yönetim', vApi: 'API', vForum: 'Forum', vAcc: 'Hesap',
      noBackend: 'Forum ve hesaplar henüz etkin değil (yönetici API adresini tanımlamalı).',
      apiTitle: 'Herkese açık veri', apiNote: 'Statik JSON dosyaları, kimlik doğrulama yok:',
      apiKeyTitle: 'Anahtarlı API', apiKeyNote: 'Arama ve filtreleme için hesabınızdan API anahtarı oluşturun (dakikada 60 istek).',
      noPoc: 'Bu sitede exploit/PoC kodu barındırılmaz; yalnızca savunma bilgisi ve bağlantılar yer alır.',
      cat: { '': 'Tüm kategoriler', general: 'Genel', vulnerabilities: 'Zafiyetler', defense: 'Savunma', tools: 'Araçlar' },
      threads: 'Konular', newThread: 'Yeni konu', title: 'Başlık', body: 'İçerik', send: 'Gönder', reply: 'Yanıtla', back: '← Konular',
      posts: 'yanıt', locked: 'Bu konu kilitli.', report: 'Bildir', del: 'Sil', reportDone: 'Bildirildi. Teşekkürler.', reportReason: 'Bildirme nedeni (isteğe bağlı)',
      loginToPost: 'Yazmak için Hesap sekmesinden giriş yapın.', rules: 'Kurallar: exploit/PoC, kişisel veri ve yasa dışı içerik paylaşmayın. Paylaşımdan yalnızca siz sorumlusunuz.',
      login: 'Giriş yap', register: 'Kayıt ol', username: 'Kullanıcı adı', password: 'Parola (en az 8 karakter)', logout: 'Çıkış',
      anon: 'Hesaplar anonimdir: e-posta istemiyoruz. Parolanızı unutursanız hesap kurtarılamaz.',
      cTerms: 'Kullanım Sözleşmesi\'ni ve Gizlilik Bildirimi\'ni okudum, kabul ediyorum.', cAge: '18 yaşından büyüğüm.',
      cLaw: 'Paylaştığım içeriklerin sorumluluğunun yalnızca bana ait olduğunu, yasa dışı içerik ve exploit/PoC paylaşmayacağımı kabul ediyorum.',
      termsLink: 'Sözleşmeyi oku', loggedAs: 'Giriş yapıldı:', role: 'Rol', termsOutdated: 'Sözleşme güncellendi. Devam etmek için yeniden onaylayın.', accept: 'Onaylıyorum',
      keys: 'API anahtarlarım', keyName: 'Anahtar adı', createKey: 'Anahtar oluştur', keyOnce: 'Anahtarınız (bir daha gösterilmez, şimdi kopyalayın):', noKeys: 'Henüz anahtar yok.',
      last: 'son kullanım', never: 'hiç',
      mustAccept: 'Kayıt için üç onay kutusunun da işaretlenmesi gerekir.', needCaptcha: 'Lütfen captcha\'yı tamamlayın.',
      noCaptcha: 'Captcha yapılandırılmamış (yönetici TURNSTILE_SITEKEY tanımlamalı).',
      adminTitle: 'Resmi yazı yayınla', kind: 'Tür', news: 'Haber', article: 'Makale', titleTr: 'Başlık (TR)', titleEn: 'Başlık (EN, isteğe bağlı)',
      bodyTr: 'İçerik (TR)', bodyEn: 'İçerik (EN, isteğe bağlı)', srcUrl: 'Kaynak bağlantısı (isteğe bağlı)', publish: 'Yayınla', update: 'Güncelle', cancel: 'Vazgeç',
      edit: 'Düzenle', posts2: 'Yayınlanmış yazılar', reports: 'Bekleyen bildirimler', noReports: 'Bekleyen bildirim yok.', hide: 'Gizle', dismiss: 'Reddet', ban: 'Yazarı engelle',
      roleTitle: 'Moderatör ata (yalnızca yönetici)', setMod: 'Moderatör yap', setUser: 'Normale döndür', saved: 'Kaydedildi.',
      confirm: 'Emin misiniz?',
      err: { invalid_username: 'Kullanıcı adı 3-20 karakter; harf, rakam, alt çizgi.', username_taken: 'Bu kullanıcı adı alınmış.', reserved_username: 'Bu kullanıcı adı ayrılmış.',
             invalid_password: 'Parola 8-200 karakter olmalı.', captcha_failed: 'Captcha doğrulanamadı, tekrar deneyin.', captcha_not_configured: 'Sunucuda captcha ayarlı değil.',
             terms_required: 'Sözleşme onayı gerekli.', age_required: 'Yaş onayı gerekli.', terms_outdated: 'Sözleşme güncellendi; Hesap sekmesinden yeniden onaylayın.',
             invalid_credentials: 'Kullanıcı adı veya parola hatalı.', too_many_attempts: 'Çok fazla deneme, biraz bekleyin.', banned: 'Hesap engellenmiş.',
             rate_limited: 'Çok hızlı gönderiyorsunuz, biraz bekleyin.', unauthorized: 'Giriş yapmalısınız.', forbidden: 'Bu işlem için yetkiniz yok.',
             thread_locked: 'Konu kilitli.', invalid_input: 'Alanları kontrol edin.', not_found: 'Bulunamadı.', network: 'Sunucuya ulaşılamadı.', no_backend: 'Sunucu tanımlı değil.',
             key_limit_reached: 'En fazla 10 anahtar.' }
    },
    en: {
      newsTitle: 'News', articlesTitle: 'Official articles', official: 'Official', admin: 'Admin', moderator: 'Moderator', readMore: 'Source',
      noPosts: 'No posts yet.', adminTab: 'Admin', vApi: 'API', vForum: 'Forum', vAcc: 'Account',
      noBackend: 'Forum and accounts are not enabled yet (the admin must configure the API address).',
      apiTitle: 'Public data', apiNote: 'Static JSON files, no authentication:',
      apiKeyTitle: 'Keyed API', apiKeyNote: 'Create an API key in your account for search and filtering (60 requests/minute).',
      noPoc: 'No exploit/PoC code is hosted here; only defensive information and links.',
      cat: { '': 'All categories', general: 'General', vulnerabilities: 'Vulnerabilities', defense: 'Defense', tools: 'Tools' },
      threads: 'Threads', newThread: 'New thread', title: 'Title', body: 'Body', send: 'Post', reply: 'Reply', back: '← Threads',
      posts: 'replies', locked: 'This thread is locked.', report: 'Report', del: 'Delete', reportDone: 'Reported. Thank you.', reportReason: 'Reason (optional)',
      loginToPost: 'Log in from the Account tab to post.', rules: 'Rules: no exploits/PoC, personal data or illegal content. You alone are responsible for what you post.',
      login: 'Log in', register: 'Register', username: 'Username', password: 'Password (min. 8 characters)', logout: 'Log out',
      anon: 'Accounts are anonymous: no e-mail. If you forget your password the account cannot be recovered.',
      cTerms: 'I have read and accept the Terms of Use and Privacy Notice.', cAge: 'I am over 18.',
      cLaw: 'I accept that I alone am responsible for my content and that I will not post illegal content or exploits/PoC.',
      termsLink: 'Read the terms', loggedAs: 'Logged in as', role: 'Role', termsOutdated: 'The terms were updated. Re-accept to continue.', accept: 'I accept',
      keys: 'My API keys', keyName: 'Key name', createKey: 'Create key', keyOnce: 'Your key (shown once, copy it now):', noKeys: 'No keys yet.',
      last: 'last used', never: 'never',
      mustAccept: 'All three checkboxes are required to register.', needCaptcha: 'Please complete the captcha.',
      noCaptcha: 'Captcha is not configured (admin must set TURNSTILE_SITEKEY).',
      adminTitle: 'Publish an official post', kind: 'Type', news: 'News', article: 'Article', titleTr: 'Title (TR)', titleEn: 'Title (EN, optional)',
      bodyTr: 'Body (TR)', bodyEn: 'Body (EN, optional)', srcUrl: 'Source link (optional)', publish: 'Publish', update: 'Update', cancel: 'Cancel',
      edit: 'Edit', posts2: 'Published posts', reports: 'Pending reports', noReports: 'No pending reports.', hide: 'Hide', dismiss: 'Dismiss', ban: 'Ban author',
      roleTitle: 'Assign moderator (admin only)', setMod: 'Make moderator', setUser: 'Revert to user', saved: 'Saved.',
      confirm: 'Are you sure?',
      err: { invalid_username: 'Username: 3-20 chars; letters, digits, underscore.', username_taken: 'Username taken.', reserved_username: 'This username is reserved.',
             invalid_password: 'Password must be 8-200 characters.', captcha_failed: 'Captcha failed, try again.', captcha_not_configured: 'Captcha is not set up on the server.',
             terms_required: 'Terms acceptance required.', age_required: 'Age confirmation required.', terms_outdated: 'Terms updated; re-accept in the Account tab.',
             invalid_credentials: 'Wrong username or password.', too_many_attempts: 'Too many attempts, wait a bit.', banned: 'Account banned.',
             rate_limited: 'Posting too fast, wait a bit.', unauthorized: 'Please log in.', forbidden: 'You are not allowed to do this.',
             thread_locked: 'Thread is locked.', invalid_input: 'Check the fields.', not_found: 'Not found.', network: 'Could not reach the server.', no_backend: 'No server configured.',
             key_limit_reached: 'Maximum 10 keys.' }
    }
  };
  const x = k => X[lang][k];
  const errText = c => X[lang].err[c] || c || '';
  const staff = () => ST.me && (ST.me.role === 'admin' || ST.me.role === 'moderator');
  const dt = ms => new Date(ms).toLocaleString(lang === 'tr' ? 'tr-TR' : 'en-US', { dateStyle: 'medium', timeStyle: 'short' });
  const roleTag = r => r === 'admin' ? `<span class="tag ok">${x('admin')}</span>` : r === 'moderator' ? `<span class="tag ok">${x('moderator')}</span>` : '';

  async function api(path, method = 'GET', body) {
    if (!API) return { ok: false, status: 0, data: { error: 'no_backend' } };
    const h = {};
    if (body) h['content-type'] = 'application/json';
    if (token) h.authorization = 'Bearer ' + token;
    try {
      const r = await fetch(API + path, { method, headers: h, body: body ? JSON.stringify(body) : undefined });
      return { ok: r.ok, status: r.status, data: await r.json().catch(() => ({})) };
    } catch (e) { return { ok: false, status: 0, data: { error: 'network' } }; }
  }

  /* ---------- captcha (Cloudflare Turnstile) ---------- */
  let tsPromise = null;
  const loadTs = () => tsPromise || (tsPromise = new Promise(res => {
    if (window.turnstile) return res();
    const s = document.createElement('script');
    s.src = 'https://challenges.cloudflare.com/turnstile/v0/api.js?render=explicit'; s.async = true; s.onload = res; document.head.appendChild(s);
  }));
  async function mountCaptchas(root) {
    const els = [...root.querySelectorAll('[data-cf]')].filter(e => !e.dataset.wid);
    if (!els.length) return;
    if (!CFG.TURNSTILE_SITEKEY) { els.forEach(e => e.textContent = x('noCaptcha')); return; }
    await loadTs();
    els.forEach(e => { if (e.isConnected && !e.dataset.wid) e.dataset.wid = turnstile.render(e, { sitekey: CFG.TURNSTILE_SITEKEY, theme: 'auto' }); });
  }
  const cfToken = f => { const e = f.querySelector('[data-cf]'); return e && e.dataset.wid ? turnstile.getResponse(e.dataset.wid) : ''; };
  const cfReset = f => { const e = f.querySelector('[data-cf]'); if (e && e.dataset.wid) turnstile.reset(e.dataset.wid); };

  /* ---------- yazılar (haber / makale) ---------- */
  const norm = a => ({ id: a.id, kind: a.kind, title: { tr: a.title_tr, en: a.title_en || a.title_tr }, body: { tr: a.body_tr, en: a.body_en || a.body_tr },
    date: new Date(a.created_at).toISOString().slice(0, 10), author: a.username, role: a.role, url: a.url, official: true });
  async function loadPosts() {
    if (API) {
      const r = await api('/api/articles?limit=100');
      if (r.ok) {
        ST.raw = {}; (r.data.items || []).forEach(a => ST.raw[a.id] = a);
        const all = (r.data.items || []).map(norm);
        ST.news = all.filter(a => a.kind === 'news'); ST.articles = all.filter(a => a.kind === 'article'); ST.postsFromApi = true;
      }
    }
    if (!ST.postsFromApi) { // API yoksa statik JSON'a düş
      try { ST.news = (await getJson('data/news.json')).items || []; } catch (e) {}
      try { ST.articles = (await getJson('data/articles.json')).items || []; } catch (e) {}
    }
  }
  const postCard = p => `<div class="card"><h2>${esc(pick(p.title))}</h2>
    <div class="meta">${p.official ? `<span class="tag ok">${x('official')}</span> ` : ''}${esc(p.author || '')} · ${esc(p.date)}</div>
    <p class="txt">${esc(pick(p.body))}</p>${p.url ? `<p><a href="${esc(safeUrl(p.url))}" target="_blank" rel="noopener nofollow">${x('readMore')}</a></p>` : ''}</div>`;
  function renderPosts() {
    $('#newsList').innerHTML = `<h2>${x('newsTitle')}</h2>` + (ST.news.map(postCard).join('') || `<p class="meta">${x('noPosts')}</p>`);
    $('#articlesList').innerHTML = `<h2>${x('articlesTitle')}</h2>` + (ST.articles.map(postCard).join('') || `<p class="meta">${x('noPosts')}</p>`);
  }

  /* ---------- Geliştiriciler ---------- */
  const flash = () => ST.flash ? `<p class="tag warn" style="display:inline-block">${esc(ST.flash)}</p>` : '';
  function devBase() { return location.origin + location.pathname.replace(/[^/]*$/, ''); }
  function viewApi() {
    const b = devBase();
    return `<div class="card"><h2>${x('apiTitle')}</h2><p class="meta">${x('apiNote')}</p>
      <pre>curl -s ${esc(b)}data/latest.json | jq '.cves[0]'\ncurl -s ${esc(b)}data/kev.json | jq '.items[0]'\ncurl -s ${esc(b)}data/archive/2025-01.json | jq '.count'</pre></div>
      <div class="card"><h2>${x('apiKeyTitle')}</h2><p class="meta">${x('apiKeyNote')}</p>
      <pre>curl -s "${esc(API || 'https://&lt;worker&gt;')}/api/v1/cves?severity=CRITICAL&amp;limit=20" -H "x-api-key: lc_..."</pre>
      <p class="meta">${x('noPoc')}</p></div>`;
  }
  async function loadThreads() { const r = await api('/api/forum/threads' + (ST.cat ? '?category=' + ST.cat : '')); ST.threads = r.ok ? r.data.threads : []; }
  async function openThread(id) { const r = await api('/api/forum/threads/' + id); ST.thread = r.ok ? r.data : null; renderDevs(); }
  const canWrite = () => ST.me && ST.me.terms_ok;
  function writeForm(kind, extra = '') {
    if (!ST.me) return `<p class="meta">${x('loginToPost')}</p>`;
    if (!ST.me.terms_ok) return `<p class="meta">${x('termsOutdated')}</p>`;
    return `<form data-form="${kind}" class="card">${extra}<textarea name="body" required maxlength="10000" rows="5" placeholder="${x('body')}"></textarea>
      <p class="meta">${x('rules')}</p><div data-cf></div><button class="btn">${x('send')}</button></form>`;
  }
  function viewForum() {
    if (!API) return `<p class="meta">${x('noBackend')}</p>`;
    if (ST.thread) {
      const t = ST.thread.thread;
      return `<p><a href="#" data-x="back">${x('back')}</a></p><div class="card"><h2>${esc(t.title)}</h2><div class="meta">${esc(x('cat')[t.category] || t.category)} · ${esc(t.username)} ${roleTag(t.role)} · ${dt(t.created_at)}
        ${staff() ? ` · <a href="#" data-x="lock" data-id="${t.id}" data-v="${t.locked ? 0 : 1}">${lang === 'tr' ? (t.locked ? 'Kilidi aç' : 'Kilitle') : (t.locked ? 'Unlock' : 'Lock')}</a> · <a href="#" data-x="hidethread" data-id="${t.id}">${x('hide')}</a>` : ''}</div></div>
        ${ST.thread.posts.map(p => `<div class="card"><div class="meta">${esc(p.username)} ${roleTag(p.role)} · ${dt(p.created_at)}</div><p class="txt">${esc(p.body)}</p>
          <div class="meta">${ST.me ? `<a href="#" data-x="report" data-id="${p.id}">${x('report')}</a>` : ''}
          ${ST.me && (ST.me.username === p.username || staff()) ? ` · <a href="#" data-x="delpost" data-id="${p.id}">${x('del')}</a>` : ''}</div></div>`).join('')}
        ${t.locked ? `<p class="meta">${x('locked')}</p>` : writeForm('reply')}`;
    }
    const opts = Object.entries(x('cat')).map(([k, v]) => `<option value="${k}" ${k === ST.cat ? 'selected' : ''}>${esc(v)}</option>`).join('');
    return `<div class="tools"><select data-x="cat">${opts}</select></div>
      <div class="list">${ST.threads.map(t => `<a class="item s-NONE" href="#" data-x="open" data-id="${t.id}"><span class="rail"></span><span class="body">
        <span class="line1"><strong>${esc(t.title)}</strong><span class="meta">${esc(x('cat')[t.category] || t.category)} · ${esc(t.username)} ${roleTag(t.role)} · ${t.posts} ${x('posts')} · ${dt(t.last_post_at)}</span></span></span></a>`).join('')
        || `<div class="empty">${x('noPosts')}</div>`}</div>
      <h3>${x('newThread')}</h3>${writeForm('thread', `<p><input name="title" required minlength="5" maxlength="150" placeholder="${x('title')}"> <select name="category">${opts.replace(/<option value="">[^<]*<\/option>/, '')}</select></p>`)}`;
  }
  function viewAccount() {
    if (!API) return `<p class="meta">${x('noBackend')}</p>`;
    if (!ST.me) {
      const reg = ST.authMode === 'register';
      return `<div class="tools"><button class="btn ${reg ? 'ghost' : ''}" data-x="mode" data-v="login">${x('login')}</button><button class="btn ${reg ? '' : 'ghost'}" data-x="mode" data-v="register">${x('register')}</button></div>
        <form data-form="${reg ? 'register' : 'login'}" class="card">
          <p><input name="u" required maxlength="20" autocomplete="username" placeholder="${x('username')}"></p>
          <p><input name="p" type="password" required minlength="${reg ? 8 : 1}" maxlength="200" autocomplete="${reg ? 'new-password' : 'current-password'}" placeholder="${x('password')}"></p>
          ${reg ? `<p class="meta">${x('anon')}</p>
            <label class="chk"><input type="checkbox" name="terms"><span>${x('cTerms')} <a href="terms.html" target="_blank" rel="noopener">${x('termsLink')}</a></span></label>
            <label class="chk"><input type="checkbox" name="age"><span>${x('cAge')}</span></label>
            <label class="chk"><input type="checkbox" name="law"><span>${x('cLaw')}</span></label>` : ''}
          <div data-cf></div><p><button class="btn">${reg ? x('register') : x('login')}</button></p></form>`;
    }
    return `<div class="card"><p>${x('loggedAs')} <strong>${esc(ST.me.username)}</strong> ${roleTag(ST.me.role)} <button class="btn ghost" data-x="logout">${x('logout')}</button></p>
      ${ST.me.terms_ok ? '' : `<form data-form="accept" class="card"><p class="tag warn">${x('termsOutdated')}</p>
        <label class="chk"><input type="checkbox" name="terms"><span>${x('cTerms')} <a href="terms.html" target="_blank" rel="noopener">${x('termsLink')}</a></span></label>
        <label class="chk"><input type="checkbox" name="age"><span>${x('cAge')}</span></label><button class="btn">${x('accept')}</button></form>`}</div>
      <div class="card"><h2>${x('keys')}</h2>
        ${ST.newKey ? `<p>${x('keyOnce')}</p><pre>${esc(ST.newKey)}</pre>` : ''}
        <ul>${ST.keys.map(k => `<li>${esc(k.name)} <code>${esc(k.prefix)}…</code> <span class="meta">${x('last')}: ${k.last_used_at ? dt(k.last_used_at) : x('never')}</span>
          <a href="#" data-x="delkey" data-id="${k.id}">${x('del')}</a></li>`).join('') || `<li class="meta">${x('noKeys')}</li>`}</ul>
        ${canWrite() ? `<form data-form="key" class="tools"><input name="name" maxlength="60" placeholder="${x('keyName')}"><button class="btn">${x('createKey')}</button></form>` : ''}</div>`;
  }
  function renderDevs() {
    const tabs = ['api', 'forum', 'acc'].map(v => `<button class="btn ${ST.view === v ? '' : 'ghost'}" data-x="view" data-v="${v}">${x('v' + v[0].toUpperCase() + v.slice(1))}</button>`).join(' ');
    const body = ST.view === 'api' ? viewApi() : ST.view === 'forum' ? viewForum() : viewAccount();
    $('#devsRoot').innerHTML = `<div class="tools">${tabs}</div>${flash()}${body}`;
    mountCaptchas($('#devsRoot'));
  }

  /* ---------- Yönetim ---------- */
  function renderAdmin() {
    const el = $('#adminRoot'); if (!el) return;
    if (!staff()) { el.innerHTML = ''; return; }
    const e = ST.editing && ST.raw[ST.editing] || {};
    const list = Object.values(ST.raw).sort((a, b) => b.created_at - a.created_at);
    el.innerHTML = `${flash()}<div class="card"><h2>${x('adminTitle')}</h2>
      <form data-form="article"><p><select name="kind"><option value="news" ${e.kind === 'news' ? 'selected' : ''}>${x('news')}</option><option value="article" ${e.kind === 'article' ? 'selected' : ''}>${x('article')}</option></select></p>
        <p><input name="title_tr" required minlength="3" maxlength="150" placeholder="${x('titleTr')}" value="${esc(e.title_tr || '')}" style="width:100%"></p>
        <p><textarea name="body_tr" required maxlength="20000" rows="6" placeholder="${x('bodyTr')}">${esc(e.body_tr || '')}</textarea></p>
        <p><input name="title_en" maxlength="150" placeholder="${x('titleEn')}" value="${esc(e.title_en || '')}" style="width:100%"></p>
        <p><textarea name="body_en" maxlength="20000" rows="4" placeholder="${x('bodyEn')}">${esc(e.body_en || '')}</textarea></p>
        <p><input name="url" maxlength="500" placeholder="${x('srcUrl')}" value="${esc(e.url || '')}" style="width:100%"></p>
        <button class="btn">${ST.editing ? x('update') : x('publish')}</button>
        ${ST.editing ? `<button type="button" class="btn ghost" data-x="canceledit">${x('cancel')}</button>` : ''}</form></div>
      <div class="card"><h2>${x('posts2')}</h2><ul>${list.map(a => `<li><span class="tag n">${x(a.kind)}</span> ${esc(a.title_tr)} <span class="meta">${esc(a.username)} · ${dt(a.created_at)}</span>
        <a href="#" data-x="editart" data-id="${a.id}">${x('edit')}</a> · <a href="#" data-x="delart" data-id="${a.id}">${x('del')}</a></li>`).join('') || `<li class="meta">${x('noPosts')}</li>`}</ul></div>
      <div class="card"><h2>${x('reports')}</h2>${ST.reports.map(r => `<div class="card"><div class="meta">#${r.post_id} · ${esc(r.author)} · ${dt(r.created_at)} ${r.hidden ? '· hidden' : ''}</div>
        <p class="txt">${esc(r.body.slice(0, 600))}</p><p class="meta">${esc(r.reason || '')}</p>
        <a href="#" data-x="modhide" data-id="${r.post_id}">${x('hide')}</a> · <a href="#" data-x="dismiss" data-id="${r.id}">${x('dismiss')}</a> · <a href="#" data-x="ban" data-u="${esc(r.author)}">${x('ban')}</a></div>`).join('') || `<p class="meta">${x('noReports')}</p>`}</div>
      ${ST.me.role === 'admin' ? `<div class="card"><h2>${x('roleTitle')}</h2><form data-form="role" class="tools"><input name="u" required placeholder="${x('username')}">
        <button class="btn" name="r" value="moderator">${x('setMod')}</button><button class="btn ghost" name="r" value="user">${x('setUser')}</button></form></div>` : ''}`;
  }

  /* ---------- olaylar ---------- */
  function render() { renderPosts(); renderDevs(); renderAdmin(); }
  async function refreshMe() {
    ST.me = null;
    if (token) { const r = await api('/api/auth/me'); if (r.ok) ST.me = r.data; else if (r.status === 401) { token = null; try { localStorage.removeItem('lc_token'); } catch (e) {} } }
    if (ST.me) { const k = await api('/api/keys'); ST.keys = k.ok ? k.data.keys : []; if (staff()) { const r = await api('/api/mod/reports'); ST.reports = r.ok ? r.data.reports : []; } }
    if (window.applyStatic) applyStatic();
  }
  const setFlash = m => { ST.flash = m || ''; };
  function setToken(t) { token = t; try { localStorage.setItem('lc_token', t); } catch (e) {} }

  async function onSubmit(f, submitter) {
    const kind = f.dataset.form, v = n => f.elements[n]?.value?.trim() ?? '';
    setFlash('');
    const needCf = ['login', 'register', 'thread', 'reply'].includes(kind);
    const cf = needCf ? cfToken(f) : '';
    if (needCf && !cf) { setFlash(x('needCaptcha')); return renderDevs(); }
    let r;
    if (kind === 'register') {
      if (!f.elements.terms.checked || !f.elements.age.checked || !f.elements.law.checked) { setFlash(x('mustAccept')); return renderDevs(); }
      r = await api('/api/auth/register', 'POST', { username: v('u'), password: f.elements.p.value, accept_terms: TERMS, age_ok: true, captcha: cf });
      if (r.ok) setToken(r.data.token);
    } else if (kind === 'login') {
      r = await api('/api/auth/login', 'POST', { username: v('u'), password: f.elements.p.value, captcha: cf });
      if (r.ok) setToken(r.data.token);
    } else if (kind === 'accept') {
      if (!f.elements.terms.checked || !f.elements.age.checked) { setFlash(x('mustAccept')); return renderDevs(); }
      r = await api('/api/auth/accept-terms', 'POST', { version: TERMS, age_ok: true });
    } else if (kind === 'thread') {
      r = await api('/api/forum/threads', 'POST', { title: v('title'), body: v('body'), category: v('category'), captcha: cf });
      if (r.ok) { await loadThreads(); await openThread(r.data.id); setFlash(''); return; }
    } else if (kind === 'reply') {
      r = await api(`/api/forum/threads/${ST.thread.thread.id}/posts`, 'POST', { body: v('body'), captcha: cf });
      if (r.ok) { await openThread(ST.thread.thread.id); return; }
    } else if (kind === 'key') {
      r = await api('/api/keys', 'POST', { name: v('name') || 'default' });
      if (r.ok) ST.newKey = r.data.key;
    } else if (kind === 'article') {
      const body = { kind: v('kind'), title_tr: v('title_tr'), body_tr: f.elements.body_tr.value.trim(), title_en: v('title_en'), body_en: f.elements.body_en.value.trim(), url: v('url') };
      r = ST.editing ? await api('/api/articles/' + ST.editing, 'PUT', body) : await api('/api/articles', 'POST', body);
      if (r.ok) { ST.editing = null; ST.postsFromApi = false; await loadPosts(); setFlash(x('saved')); }
    } else if (kind === 'role') {
      r = await api('/api/admin/role', 'POST', { username: v('u'), role: submitter?.value || 'moderator' });
      if (r.ok) setFlash(x('saved'));
    }
    if (!r.ok) { setFlash(errText(r.data.error)); cfReset(f); }
    else if (['register', 'login', 'accept'].includes(kind)) { await refreshMe(); ST.view = 'acc'; if (['register', 'login'].includes(kind)) await loadThreads(); }
    render();
  }

  async function onClick(a, ev) {
    const act = a.dataset.x, id = a.dataset.id;
    ev.preventDefault();
    setFlash('');
    const adminCall = async (path, method, body) => { const r = await api(path, method, body); if (!r.ok) setFlash(errText(r.data.error)); await refreshMe(); render(); return r; };
    if (act === 'view') { ST.view = a.dataset.v; ST.thread = null; if (ST.view === 'forum') await loadThreads(); }
    else if (act === 'mode') ST.authMode = a.dataset.v;
    else if (act === 'open') return openThread(id);
    else if (act === 'back') { ST.thread = null; await loadThreads(); }
    else if (act === 'logout') { await api('/api/auth/logout', 'POST'); token = null; try { localStorage.removeItem('lc_token'); } catch (e) {} ST.me = null; ST.keys = []; ST.newKey = null; if (window.applyStatic) applyStatic(); if (window.goTab) goTab('devs'); }
    else if (act === 'delkey') { await api('/api/keys/' + id, 'DELETE'); ST.newKey = null; await refreshMe(); }
    else if (act === 'report') { const reason = prompt(x('reportReason')); if (reason !== null) { await api(`/api/forum/posts/${id}/report`, 'POST', { reason }); setFlash(x('reportDone')); } }
    else if (act === 'delpost') { if (confirm(x('confirm'))) { await api('/api/forum/posts/' + id, 'DELETE'); await openThread(ST.thread.thread.id); return; } }
    else if (act === 'lock') { await api(`/api/mod/threads/${id}/lock`, 'POST', { value: a.dataset.v === '1' }); await openThread(id); return; }
    else if (act === 'hidethread') { if (confirm(x('confirm'))) { await api(`/api/mod/threads/${id}/hide`, 'POST', { value: true }); ST.thread = null; await loadThreads(); } }
    else if (act === 'editart') { ST.editing = Number(id); }
    else if (act === 'canceledit') { ST.editing = null; }
    else if (act === 'delart') { if (confirm(x('confirm'))) { const r = await api('/api/articles/' + id, 'DELETE'); if (!r.ok) setFlash(errText(r.data.error)); ST.postsFromApi = false; await loadPosts(); } }
    else if (act === 'modhide') { await adminCall(`/api/mod/posts/${id}/hide`, 'POST', { hidden: true }); return; }
    else if (act === 'dismiss') { await adminCall(`/api/mod/reports/${id}/resolve`, 'POST'); return; }
    else if (act === 'ban') { if (confirm(x('confirm'))) { await adminCall('/api/mod/ban', 'POST', { username: a.dataset.u, banned: true }); } return; }
    render();
  }

  document.addEventListener('submit', e => { const f = e.target.closest('form[data-form]'); if (f) { e.preventDefault(); onSubmit(f, e.submitter); } });
  document.addEventListener('click', e => { const a = e.target.closest('[data-x]'); if (a && a.tagName !== 'SELECT') onClick(a, e); });
  document.addEventListener('change', async e => { if (e.target.matches('select[data-x="cat"]')) { ST.cat = e.target.value; await loadThreads(); renderDevs(); } });

  async function init() {
    await Promise.all([loadPosts(), refreshMe()]);
    if (API) await loadThreads();
    render();
  }
  setTimeout(init, 0);
  return { init, render, isStaff: staff, t: x };
})();
