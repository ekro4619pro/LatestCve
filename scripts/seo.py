#!/usr/bin/env python3
"""SEO çıktıları: her CVE için kalıcı statik sayfa (cve/CVE-YYYY-N.html) + sitemap.xml.

Kaynak: data/kev.json (hepsi), data/latest.json (son kayıtlar), data/all.json (yalnızca CRITICAL).
Sadece içeriği değişen sayfalar yeniden yazılır (commit'ler küçük kalır). Eski sayfalar silinmez (URL'ler kalıcı).
Ortam değişkenleri: SITE_URL (varsayılan https://currentcve.dpdns.org), SITE_NAME (varsayılan LatestCve), MAX_NEW_PER_RUN.
"""
import html, json, os, re, datetime as dt

BASE = os.path.dirname(os.path.abspath(__file__))
ROOT = os.path.normpath(os.path.join(BASE, ".."))
DATA = os.path.join(ROOT, "data")
PAGES = os.path.join(ROOT, "cve")
SITE = os.environ.get("SITE_URL", "https://currentcve.dpdns.org").rstrip("/")
NAME = os.environ.get("SITE_NAME", "LatestCve")
MAX_PAGES = 6000                                        # depo şişmesin: toplam statik sayfa üst sınırı
MAX_NEW = int(os.environ.get("MAX_NEW_PER_RUN", "1500"))  # tek çalışmada en fazla yeni sayfa
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$")


def load(name, default):
    try:
        with open(os.path.join(DATA, name), encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def e(s):
    return html.escape(str(s if s is not None else ""), quote=True)


def clip(s, n):
    s = re.sub(r"\s+", " ", s or "").strip()
    return s if len(s) <= n else s[: n - 1].rstrip() + "…"


def gather():
    """CVE kayıtlarını (KEV zenginleştirmesiyle) birleştirir; en yeni önce."""
    recs, kev = {}, {k["id"]: k for k in load("kev.json", {}).get("items", []) if CVE_RE.match(k.get("id", ""))}
    for c in load("latest.json", {}).get("cves", []):
        if CVE_RE.match(c.get("id", "")):
            recs[c["id"]] = c
    # all.json büyük olabilir: yalnızca kritikleri al
    for c in load("all.json", {}).get("cves", []):
        if CVE_RE.match(c.get("id", "")) and c["id"] not in recs and c.get("severity") == "CRITICAL":
            recs[c["id"]] = c
    for cid, k in kev.items():
        r = recs.setdefault(cid, {"id": cid, "published": k.get("added"), "modified": k.get("added"),
                                  "description": f'{k.get("vendor","")} {k.get("product","")}: {k.get("name","")}. {k.get("desc","")}'})
    out = []
    for cid, r in recs.items():
        r = dict(r)
        r["_kev"] = kev.get(cid)
        out.append(r)
    out.sort(key=lambda r: r.get("modified") or r.get("published") or "", reverse=True)
    return out


def render(r):
    cid = r["id"]
    k = r.get("_kev")
    score = r.get("score") if r.get("score") is not None else r.get("cvss")
    sev = r.get("severity") if r.get("severity") not in (None, "UNKNOWN") else ""
    desc = (r.get("description") or "").strip()
    if k and not desc:
        desc = f'{k.get("vendor","")} {k.get("product","")}: {k.get("name","")}. {k.get("desc","")}'
    short = clip(k.get("name") if k and k.get("name") else desc, 70) or "Zafiyet"
    title = f"{cid} – {short} | {NAME}"
    meta_desc = clip(
        f"{cid}" + (f" ({sev}" + (f" {score}" if score is not None else "") + ")" if sev else "") +
        (" – CISA KEV: aktif olarak sömürülüyor. " if k else ": ") + desc, 158)
    url = f"{SITE}/cve/{cid}.html"
    pub = (r.get("published") or "")[:19]
    mod = (r.get("modified") or r.get("published") or "")[:19]
    ld = {"@context": "https://schema.org", "@type": "Article", "headline": clip(f"{cid} – {short}", 110),
          "description": meta_desc, "datePublished": pub or None, "dateModified": mod or None,
          "mainEntityOfPage": url, "publisher": {"@type": "Organization", "name": NAME}}
    ld = json.dumps({a: b for a, b in ld.items() if b}, ensure_ascii=False).replace("</", "<\\/")
    rows = []
    if sev or score is not None:
        rows.append(("CVSS", f"{score if score is not None else '-'} {sev}".strip()))
    if isinstance(r.get("epss"), (int, float)):
        rows.append(("EPSS", f"{r['epss'] * 100:.1f}%"))
    if pub:
        rows.append(("Yayın / Published", pub.replace("T", " ")))
    if mod:
        rows.append(("Güncelleme / Modified", mod.replace("T", " ")))
    facts = "".join(f"<div><span>{e(a)}</span><strong>{e(b)}</strong></div>" for a, b in rows)
    kevbox = ""
    if k:
        kevbox = (f'<h2>CISA KEV – aktif sömürü kaydı</h2><div class="box"><strong>{e(k.get("vendor"))} {e(k.get("product"))}</strong>'
                  f' · {e(k.get("name"))}<p>{e(k.get("desc"))}</p>'
                  + (f'Yama son tarihi / Due: <strong>{e(k["due"])}</strong><br>' if k.get("due") else "")
                  + (f'Gerekli aksiyon / Action: {e(k["action"])}<br>' if k.get("action") else "")
                  + (f'Fidye yazılımı / Ransomware: {e(k["ransomware"])}' if k.get("ransomware") else "") + "</div>")
    return f"""<!doctype html>
<html lang="tr">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>{e(title)}</title>
<meta name="description" content="{e(meta_desc)}">
<link rel="canonical" href="{e(url)}">
<meta property="og:type" content="article"><meta property="og:site_name" content="{e(NAME)}">
<meta property="og:title" content="{e(title)}"><meta property="og:description" content="{e(meta_desc)}"><meta property="og:url" content="{e(url)}">
<meta name="twitter:card" content="summary">
<meta property="article:published_time" content="{e(pub)}"><meta property="article:modified_time" content="{e(mod)}">
<script type="application/ld+json">{ld}</script>
<style>
:root{{--bg:#f2f4f7;--panel:#fff;--ink:#14213a;--muted:#5d6b82;--line:#dde2ea;--accent:#2450d6;--kev:#6a2fb0}}
@media (prefers-color-scheme:dark){{:root{{--bg:#0c1424;--panel:#121c31;--ink:#e6ebf5;--muted:#8d9bb5;--line:#22304d;--accent:#7aa2ff;--kev:#c4a0ff}}}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--ink);font:400 15px/1.6 system-ui,-apple-system,"Segoe UI",sans-serif}}
a{{color:var(--accent)}}main{{max-width:760px;margin:0 auto;padding:1.25rem}}
header a{{font-weight:600;text-decoration:none}}header b{{color:var(--accent)}}
article{{background:var(--panel);border:1px solid var(--line);border-radius:8px;padding:1rem 1.25rem;margin-top:1rem}}
h1{{font:600 1.3rem ui-monospace,monospace;margin:.2rem 0 .6rem;overflow-wrap:anywhere}}h2{{font-size:.95rem;color:var(--muted);margin:1.3rem 0 .3rem}}
.facts{{display:flex;gap:1.5rem;flex-wrap:wrap}}.facts span{{display:block;color:var(--muted);font-size:.8rem}}
.box{{border:1px solid var(--line);border-radius:6px;padding:.7rem .9rem;background:color-mix(in srgb,var(--kev) 8%,transparent)}}
p{{overflow-wrap:anywhere}}footer{{color:var(--muted);font-size:.85rem;margin-top:1.2rem}}
</style>
</head>
<body>
<main>
<header><a href="{e(SITE)}/"><b>Latest</b>Cve</a></header>
<article>
<h1>{e(cid)}</h1>
<div class="facts">{facts}</div>
<h2>Açıklama / Description</h2>
<p>{e(desc)}</p>
{kevbox}
<h2>Ayrıntılar / Details</h2>
<p><a href="{e(SITE)}/cve.html?id={e(cid)}">Savunma talimatı, referanslar ve canlı veriler için tam sayfa →</a><br>
<a href="https://nvd.nist.gov/vuln/detail/{e(cid)}" rel="noopener nofollow" target="_blank">NIST NVD</a> ·
<a href="https://www.cve.org/CVERecord?id={e(cid)}" rel="noopener nofollow" target="_blank">CVE.org</a></p>
</article>
<footer>Veriler NVD, CISA KEV ve FIRST EPSS kaynaklıdır; resmî karar için kaynaklara bakın. <a href="{e(SITE)}/">{e(NAME)}</a> · <a href="{e(SITE)}/terms.html">Terms</a></footer>
</main>
</body>
</html>
"""


def page_mod(path):
    """Mevcut sayfanın article:modified_time değeri (sitemap lastmod için)."""
    try:
        with open(path, encoding="utf-8") as f:
            m = re.search(r'article:modified_time" content="([^"]*)"', f.read(4000))
        return m.group(1)[:10] if m and m.group(1) else ""
    except Exception:
        return ""


def main():
    os.makedirs(PAGES, exist_ok=True)
    existing = {f[:-5] for f in os.listdir(PAGES) if f.endswith(".html")}
    wrote = new = 0
    for r in gather():
        cid = r["id"]
        path = os.path.join(PAGES, cid + ".html")
        is_new = cid not in existing
        if is_new and (new >= MAX_NEW or len(existing) + new >= MAX_PAGES):
            continue
        content = render(r)
        try:
            with open(path, encoding="utf-8") as f:
                if f.read() == content:
                    continue
        except FileNotFoundError:
            pass
        with open(path, "w", encoding="utf-8") as f:
            f.write(content)
        wrote += 1
        new += is_new
    ids = sorted(f[:-5] for f in os.listdir(PAGES) if f.endswith(".html"))
    today = dt.date.today().isoformat()
    urls = [f"  <url><loc>{SITE}/</loc><lastmod>{today}</lastmod><changefreq>hourly</changefreq><priority>1.0</priority></url>"]
    for cid in ids[:49990]:
        lm = page_mod(os.path.join(PAGES, cid + ".html")) or today
        urls.append(f"  <url><loc>{SITE}/cve/{cid}.html</loc><lastmod>{lm}</lastmod></url>")
    with open(os.path.join(ROOT, "sitemap.xml"), "w", encoding="utf-8") as f:
        f.write('<?xml version="1.0" encoding="UTF-8"?>\n<urlset xmlns="http://www.sitemaps.org/schemas/sitemap/0.9">\n'
                + "\n".join(urls) + "\n</urlset>\n")
    print(f"SEO: {wrote} sayfa yazıldı ({new} yeni), toplam {len(ids)}, sitemap hazır.")


if __name__ == "__main__":
    main()
