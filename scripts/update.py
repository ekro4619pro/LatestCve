#!/usr/bin/env python3
"""LatestCve güncelleme: son 120 günün CVE'lerini NVD'den çeker,
data/all.json'a ekler, latest.json + archive/ yeniden yazar.
30 dakikada bir GitHub Actions tarafından çalıştırılır.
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
WINDOW = dt.timedelta(days=120)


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


def fetch_kev():
    try:
        with urllib.request.urlopen(
                "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json",
                timeout=60) as r:
            return {x["cveID"].upper() for x in json.load(r)["vulnerabilities"]}
    except Exception as e:
        print("KEV hatası:", e)
        return set()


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


def write_archive(cves, now_ms):
    """Aylık dosyalar ({"count","cves"}) + archive/index.json üretir.
    backfill.py ile aynı yapıyı korur — index.html her ikisini de okur."""
    months = {}
    for c in cves:
        ym = (c.get("published") or "")[:7]
        if not re.match(r"^\d{4}-\d{2}$", ym):
            continue
        months.setdefault(ym, []).append(c)
    for ym, items in months.items():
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


def write_outputs(store, now):
    """all.json, latest.json, archive/*.json hepsini tek yerden yaz."""
    now_ms = int(now.timestamp() * 1000)
    cves = sorted(store.values(), key=lambda c: c.get("published") or "", reverse=True)
    save_json(os.path.join(OUT, "all.json"),
              {"updated": now_ms, "cves": cves})
    save_json(os.path.join(OUT, "latest.json"),
              {"updated": now_ms, "total": len(cves),
               "cves": cves[:LATEST_CAP]})
    months = write_archive(cves, now_ms)
    return cves, months


def load_store():
    """Mevcut tüm kayıtları yükle. all.json yoksa arşiv aylarından kur:
    böylece bir çalıştırma geçmişi asla silemez."""
    all_path = os.path.join(OUT, "all.json")
    prev = load_json(all_path, None)
    if prev is None:
        prev = {"updated": 0, "cves": []}
        for name in sorted(os.listdir(ARCHIVE)) if os.path.isdir(ARCHIVE) else []:
            if re.match(r"^\d{4}-\d{2}\.json$", name):
                prev["cves"].extend(load_json(os.path.join(ARCHIVE, name), {"cves": []}).get("cves", []))
        print("all.json yok; arşiv aylarından kuruldu", flush=True)
    store = {c["id"]: c for c in prev.get("cves", []) if c.get("id")}
    return store


def main():
    os.makedirs(ARCHIVE, exist_ok=True)
    store = load_store()
    print(f"Mevcut kayıt: {len(store)}", flush=True)

    kev = fetch_kev()
    now = dt.datetime.now(dt.timezone.utc)
    start = now - WINDOW
    end = now

    start_idx, total = 0, None
    while True:
        res = nvd_get({
            "pubStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "pubEndDate":   end.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": 2000, "startIndex": start_idx,
        })
        total = res.get("totalResults", 0)
        for it in res.get("vulnerabilities", []):
            n = normalize(it, kev)
            if n:
                old = store.get(n["id"])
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
                store[n["id"]] = n
        start_idx += res.get("resultsPerPage", 0)
        print(f"  {min(start_idx, total)}/{total}", flush=True)
        if start_idx >= total or res.get("resultsPerPage", 0) == 0:
            break
        time.sleep(RATE_SLEEP)

    cves, months = write_outputs(store, now)
    print(f"Bitti. Toplam: {len(cves)} | ay sayısı: {len(months)}", flush=True)


if __name__ == "__main__":
    main()
