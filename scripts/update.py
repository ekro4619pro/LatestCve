#!/usr/bin/env python3
"""LatestCve veri güncelleyici.
latest.json  : published'e göre AZALAN sıralı, en fazla LATEST_CAP kayıt.
all.json     : birikmiş tüm kayıtlar (silinmez, id'ye göre merge edilir).
archive/YYYY-MM.json : yayın ayına göre bölünmüş arşiv.
"""
import json, os, re, time, datetime as dt
import urllib.request, urllib.parse

OUT = os.path.join(os.path.dirname(__file__), "..", "data")
LATEST_CAP = 500
NVD_KEY = os.environ.get("NVD_API_KEY", "")  # opsiyonel; GitHub Secret olarak ekle
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)

def nvd_get(params, tries=5):
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "LatestCve/2.0"})
    if NVD_KEY:
        req.add_header("apiKey", NVD_KEY)
    for i in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=60) as r:
                return json.load(r)
        except Exception as e:
            wait = 6 * (i + 1)
            print(f"NVD hatası ({e}), {wait}s bekleniyor...", flush=True)
            time.sleep(wait)
    raise RuntimeError("NVD erişilemedi")

def _score(metrics):
    """CVSS skoru + severity. cvssV3_1 > v3_0 > v2 > v4 önceliği; yoksa UNKNOWN."""
    for key, sev_default in (("cvssMetricV31", "UNKNOWN"), ("cvssMetricV30", "UNKNOWN"),
                             ("cvssMetricV2", "UNKNOWN"), ("cvssMetricV40", "UNKNOWN")):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            if d.get("baseScore") is not None:
                return round(d["baseScore"], 1), (d.get("baseSeverity") or sev_default).upper()
    return None, "UNKNOWN"

def normalize(item, epss_map, kev_set):
    c = item["cve"]
    cve_id = c["id"].upper()
    if not CVE_RE.match(cve_id):
        return None  # bozuk/şüpheli ID'leri ele
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    score, severity = _score(c.get("metrics", {}))
    refs = [r["url"] for r in c.get("references", []) if "github.com" in r.get("url", "")]
    published = dt.datetime.fromisoformat(c["published"].replace("Z", "+00:00"))
    return {
        "id": cve_id,
        "cvss": score,                      # float veya None
        "severity": severity,               # CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN
        "epss": epss_map.get(cve_id),       # 0..1 float veya None
        "kev": cve_id in kev_set,           # CISA KEV
        "github_refs": len(refs),           # UI'da "GitHub referansı olanlar" filtresi
        "refs": refs[:5],
        "published": c["published"],        # ISO8601 — index.html'in beklediği alan ADI BURADA ÖNEMLİ
        "description": desc,
    }

def fetch_epss(ids):
    """FIRST EPSS — 100'lük paketler halinde."""
    out = {}
    ids = list(ids)
    for i in range(0, len(ids), 100):
        chunk = ids[i:i+100]
        url = "https://api.first.org/data/v1/epss?" + urllib.parse.urlencode({"cve": ",".join(chunk)})
        try:
            with urllib.request.urlopen(urllib.request.Request(
                    url, headers={"User-Agent": "LatestCve/2.0"}), timeout=30) as r:
                out.update({k: float(v["epss"]) for k, v in json.load(r).get("data", {}).items()})
        except Exception as e:
            print("EPSS hatası:", e)
        time.sleep(1)
    return out

def fetch_kev():
    try:
        with urllib.request.urlopen("https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json", timeout=60) as r:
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
    tmp = path + ".tmp"
    with open(tmp, "w", encoding="utf-8") as f:
        json.dump(obj, f, ensure_ascii=False, separators=(",", ":"))
    os.replace(tmp, path)

def main():
    os.makedirs(OUT, exist_ok=True)
    all_path = os.path.join(OUT, "all.json")
    store = {c["id"]: c for c in load_json(all_path, {"updated": 0, "cves": []})["cves"]}
    last_run = load_json(all_path, {"updated": 0, "cves": []})["updated"]

    now = dt.datetime.now(dt.timezone.utc)
    # İlk çalıştırmada 30 günü tek pencerede çek; sonrasında son çalıştırmadan bugüne.
    start = dt.datetime.fromtimestamp(last_run / 1000, dt.timezone.utc) if last_run else now - dt.timedelta(days=30)
    start = max(start - dt.timedelta(minutes=35), now - dt.timedelta(days=120))  # 35 dk örtüşme = kayıp yok

    kev = fetch_kev()
    raw_items, start_idx = [], 0
    while True:
        res = nvd_get({
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate":   now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": 2000, "startIndex": start_idx,
        })
        vulns = res.get("vulnerabilities", [])
        raw_items.extend(vulns)
        start_idx += res.get("resultsPerPage", 0)
        if start_idx >= res.get("totalResults", 0) or not vulns:
            break
        time.sleep(6 if not NVD_KEY else 0.6)

    new = [n for it in raw_items if (n := normalize(it["cve"], {}, kev))]
    new_ids = [c["id"] for c in new]
    epss = fetch_epss(new_ids)
    for c in new:
        c["epss"] = epss.get(c["id"])
        old = store.get(c["id"])
        # Eski kayıtta skor var, yenide yoksa (NVD gecikmesi) eski bilgiyi koru
        if old and old.get("cvss") is not None and c["cvss"] is None:
            c["cvss"], c["severity"] = old["cvss"], old["severity"]
        store[c["id"]] = c

    cves = sorted(store.values(), key=lambda c: c["published"], reverse=True)

    # latest.json: en yeni LATEST_CAP kayıt (eskiler SİLİNMEZ, all.json'da kalır)
    save_json(os.path.join(OUT, "latest.json"),
              {"updated": int(now.timestamp() * 1000), "total": len(cves),
               "cves": cves[:LATEST_CAP]})

    # archive/YYYY-MM.json: tüm kayıtlar yayın ayına göre
    months = {}
    for c in cves:
        months.setdefault(c["published"][:7], []).append(c)
    for ym, items in months.items():
        save_json(os.path.join(OUT, "archive", f"{ym}.json"),
                  {"count": len(items), "items": items})

    save_json(all_path, {"updated": int(now.timestamp() * 1000), "cves": list(cves)})
    print(f"Toplam: {len(cves)} | yeni/güncel: {len(new)} | latest: {min(LATEST_CAP, len(cves))} | ay sayısı: {len(months)}")

if __name__ == "__main__":
    main()
