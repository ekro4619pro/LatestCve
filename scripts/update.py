#!/usr/bin/env python3
"""LatestCve güncelleme (artımlı).

Normal çalışma: yalnızca son çalışmadan beri DEĞİŞEN/YENİ kayıtları NVD'den çeker (lastMod penceresi, 1 sayfa),
data/all.json'a işler; latest.json, meta.json ve yalnızca değişen aylık arşiv dosyalarını yazar.
İlk çalışma veya uzun aradan sonra (watermark yok/çok eski): son 119 günün yayınlanan kayıtlarını çeker.
NVD hata verirse hiçbir dosya yazılmaz (eski veri bozulmadan kalır).
"""
import json, os, re, time, datetime as dt
import urllib.request, urllib.parse

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BASE, "..", "data")
ARCHIVE = os.path.join(OUT, "archive")
LATEST_CAP = 500
NVD_KEY = os.environ.get("NVD_API_KEY", "")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)
RATE_SLEEP = 0.6 if NVD_KEY else 6.0
WINDOW = dt.timedelta(days=119)          # NVD en fazla 120 günlük aralığı kabul eder; sınırın altında kal
OVERLAP = dt.timedelta(minutes=30)       # artımlı çalışmada pencereyi biraz geriden başlat (kaçan kayıt olmasın)
MAX_INCREMENTAL = dt.timedelta(days=100) # watermark bundan eskiyse tam çekime dön


def nvd_get(params, tries=3):
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "LatestCve/2.0"})
    if NVD_KEY:
        req.add_header("apiKey", NVD_KEY)
    for i in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)
        except Exception as e:
            wait = 8 * (i + 1)
            print(f"NVD hatası ({e}), {wait}s bekleniyor...", flush=True)
            time.sleep(wait)
    raise RuntimeError("NVD erişilemedi")


def _score(metrics):
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2", "cvssMetricV40"):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            if d.get("baseScore") is not None:
                sev = d.get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN"
                return round(d["baseScore"], 1), str(sev).upper()
    return None, "UNKNOWN"


def normalize(item, kev_set):
    """NVD öğesini site şemasına çevir: score, modified, epss, poc alanları dahil."""
    c = item["cve"]
    cve_id = c["id"].upper()
    if not CVE_RE.match(cve_id):
        return None
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    score, severity = _score(c.get("metrics", {}))
    refs = [r["url"] for r in c.get("references", []) if "github.com" in r.get("url", "")]
    return {
        "id": cve_id,
        "cvss": score,                 # backfill uyumu
        "score": score,                # index.html uyumu
        "severity": severity,
        "kev": cve_id in kev_set,
        "github_refs": len(refs),
        "refs": refs[:5],
        "published": c.get("published"),
        "modified": c.get("lastModified") or c.get("published"),
        "description": desc,
        "epss": None,                  # EPSS ayrı çekilirse doldurulur
        "poc": [],                     # GitHub ayrı doldurulur
    }


KEV_URLS = (
    "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
    "https://raw.githubusercontent.com/cisagov/kev-data/develop/known_exploited_vulnerabilities.json",
)


def fetch_kev_items():
    """CISA KEV kataloğunu site şemasına çevirir (en yeni eklenen başta). Resmi adres olmazsa GitHub yansısı denenir."""
    for url in KEV_URLS:
        try:
            req = urllib.request.Request(url, headers={"User-Agent": "LatestCve/2.0"})
            with urllib.request.urlopen(req, timeout=60) as r:
                vulns = json.load(r)["vulnerabilities"]
            items = [{
                "id": x["cveID"].upper(),
                "vendor": x.get("vendorProject", ""),
                "product": x.get("product", ""),
                "name": x.get("vulnerabilityName", ""),
                "desc": x.get("shortDescription", ""),
                "added": x.get("dateAdded", ""),
                "due": x.get("dueDate", ""),
                "action": x.get("requiredAction", ""),
                "ransomware": x.get("knownRansomwareCampaignUse", ""),
            } for x in vulns if CVE_RE.match(x.get("cveID", ""))]
            items.sort(key=lambda i: (i["added"], i["id"]), reverse=True)
            return items
        except Exception as e:
            print("KEV hatası:", url, e)
    return []


def fetch_kev():
    return {i["id"] for i in fetch_kev_items()}


def load_json(path, default):
    try:
        with open(path, encoding="utf-8") as f:
            return json.load(f)
    except Exception:
        return default


def save_json(path, obj):
    os.makedirs(os.path.dirname(path), exist_ok=True)
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)


def write_archive(cves, now_ms, touched=None):
    """Aylık dosyalar ({"count","cves"}) + archive/index.json üretir.
    touched verilirse yalnızca o aylar yeniden yazılır (büyük dosyalar gereksiz yere değişmez)."""
    months = {}
    for c in cves:
        ym = (c.get("published") or "")[:7]
        if not re.match(r"^\d{4}-\d{2}$", ym):
            continue
        months.setdefault(ym, []).append(c)
    for ym, items in months.items():
        if touched is not None and ym not in touched:
            continue
        save_json(os.path.join(ARCHIVE, f"{ym}.json"),
                  {"count": len(items), "cves": items})
    save_json(os.path.join(ARCHIVE, "index.json"), {
        "updated": now_ms,
        "months": [
            {"month": ym, "count": len(items)}
            for ym, items in sorted(months.items(), reverse=True)
        ],
    })
    return months


def newest_key(c):
    return c.get("modified") or c.get("published") or ""


def write_outputs(store, now, changed_ids, mode):
    """latest.json + meta.json her zaman; all.json ve arşiv yalnızca değişiklik varsa."""
    now_ms = int(now.timestamp() * 1000)
    by_pub = sorted(store.values(), key=lambda c: c.get("published") or "", reverse=True)
    latest = sorted(store.values(), key=newest_key, reverse=True)[:LATEST_CAP]
    months = None
    if changed_ids or mode == "full":
        save_json(os.path.join(OUT, "all.json"), {"updated": now_ms, "cves": by_pub})
        touched = None if mode == "full" else {
            (store[i].get("published") or "")[:7] for i in changed_ids if i in store}
        months = write_archive(by_pub, now_ms, touched)
    save_json(os.path.join(OUT, "latest.json"),
              {"updated": now_ms, "total": len(by_pub), "cves": latest})
    # Küçük dosya: site her dakika buna bakar, değişince latest.json'u indirir.
    save_json(os.path.join(OUT, "meta.json"), {
        "updated": now_ms, "mode": mode, "changed": len(changed_ids),
        "newest": newest_key(latest[0]) if latest else "", "total": len(by_pub)})
    return by_pub, months


def pull(kind, start, end):
    """NVD'den [start, end] aralığını sayfa sayfa getirir. kind: 'pub' (yayın tarihi) | 'mod' (son değişiklik)."""
    pre = "pub" if kind == "pub" else "lastMod"
    fmt = "%Y-%m-%dT%H:%M:%S.000"
    idx = 0
    while True:
        res = nvd_get({
            f"{pre}StartDate": start.strftime(fmt), f"{pre}EndDate": end.strftime(fmt),
            "resultsPerPage": 2000, "startIndex": idx,
        })
        total = res.get("totalResults", 0)
        for it in res.get("vulnerabilities", []):
            yield it
        idx += res.get("resultsPerPage", 0)
        print(f"  {min(idx, total)}/{total}", flush=True)
        if idx >= total or res.get("resultsPerPage", 0) == 0:
            return
        time.sleep(RATE_SLEEP)


def main():
    os.makedirs(ARCHIVE, exist_ok=True)
    all_path = os.path.join(OUT, "all.json")
    prev = load_json(all_path, {"updated": 0, "cves": []})
    store = {c["id"]: c for c in prev.get("cves", [])}
    print(f"Mevcut kayıt: {len(store)}", flush=True)

    kev_items = fetch_kev_items()
    kev = {i["id"] for i in kev_items}
    if kev_items:                       # boş/başarısız çekimde eski kev.json bozulmasın
        save_json(os.path.join(OUT, "kev.json"), {"updated": int(time.time() * 1000), "count": len(kev_items), "items": kev_items})
    now = dt.datetime.now(dt.timezone.utc)
    last = dt.datetime.fromtimestamp(prev.get("updated", 0) / 1000, dt.timezone.utc) if prev.get("updated") else None
    if store and last and now - last < MAX_INCREMENTAL:
        mode, start = "mod", last - OVERLAP
    else:
        mode, start = "full", now - WINDOW
    print(f"Mod: {mode} | başlangıç: {start.isoformat()}", flush=True)

    window_floor = (now - WINDOW).strftime("%Y-%m-%dT%H:%M:%S")
    changed = set()
    for it in pull("mod" if mode == "mod" else "pub", start, now):
        n = normalize(it, kev)
        if not n:
            continue
        old = store.get(n["id"])
        # Artımlı modda eski (pencere dışı) yayınlanmış kayıtları, zaten tutmuyorsak alma
        if mode == "mod" and not old and (n.get("published") or "") < window_floor:
            continue
        if old:
            # Eski zenginleştirmeyi (EPSS, PoC, AI) koru
            if n.get("epss") is None and old.get("epss") is not None:
                n["epss"] = old["epss"]
            if (not n.get("poc")) and old.get("poc"):
                n["poc"] = old["poc"]
            if not n.get("rem") and old.get("rem"):
                n["rem"] = old["rem"]
            if n.get("cvss") is None and old.get("cvss") is not None:
                n["cvss"] = old["cvss"]
                n["score"] = old.get("score", old["cvss"])
                n["severity"] = old.get("severity", "UNKNOWN")
            if old.get("modified") == n.get("modified") and old.get("severity") == n.get("severity"):
                continue                      # aslında değişmemiş
        store[n["id"]] = n
        changed.add(n["id"])

    cves, months = write_outputs(store, now, changed, mode)
    print(f"Bitti. Toplam: {len(cves)} | değişen: {len(changed)} | mod: {mode}", flush=True)


if __name__ == "__main__":
    main()
