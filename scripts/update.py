#!/usr/bin/env python3
"""LatestCve veri güncelleyici.

data/all.json          : birikmiş tüm kayıtlar — gerçek kaynak, silinmez, id'ye göre merge.
data/latest.json       : published'e göre AZALAN sıralı, en fazla LATEST_CAP kayıt.
                         Yeni kayıtlar üste eklenir; eskiler silinmez, alta kayar.
data/archive/YYYY-MM.json : tüm kayıtlar yayın ayına göre bölünür.
"""
import json, os, re, time, datetime as dt
import urllib.request, urllib.parse

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BASE, "..", "data")
ARCHIVE = os.path.join(OUT, "archive")
LATEST_CAP = 500
NVD_KEY = os.environ.get("NVD_API_KEY", "")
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
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2", "cvssMetricV40"):
        for m in metrics.get(key, []):
            d = m.get("cvssData", {})
            if d.get("baseScore") is not None:
                sev = d.get("baseSeverity") or m.get("baseSeverity") or "UNKNOWN"
                return round(d["baseScore"], 1), str(sev).upper()
    return None, "UNKNOWN"


def normalize(item, kev_set):
    c = item["cve"]
    cve_id = c["id"].upper()
    if not CVE_RE.match(cve_id):
        return None
    desc = next((d["value"] for d in c.get("descriptions", []) if d["lang"] == "en"), "")
    score, severity = _score(c.get("metrics", {}))
    refs = [r["url"] for r in c.get("references", []) if "github.com" in r.get("url", "")]
    return {
        "id": cve_id,
        "cvss": score,                # None olabilir (NVD skoru yayınlamadıysa)
        "severity": severity,         # CRITICAL/HIGH/MEDIUM/LOW/UNKNOWN
        "kev": cve_id in kev_set,
        "github_refs": len(refs),
        "refs": refs[:5],
        "published": c["published"],  # ISO8601 string
        "description": desc,
    }


def fetch_epss(ids):
    out = {}
    ids = list(ids)
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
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


def main():
    os.makedirs(OUT, exist_ok=True)
    os.makedirs(ARCHIVE, exist_ok=True)
    all_path = os.path.join(OUT, "all.json")

    prev = load_json(all_path, {"updated": 0, "cves": []})
    store = {c["id"]: c for c in prev.get("cves", [])}
    last_run = prev.get("updated", 0)

    now = dt.datetime.now(dt.timezone.utc)
    start = (dt.datetime.fromtimestamp(last_run / 1000, dt.timezone.utc)
             if last_run else now - dt.timedelta(days=30))
    # 35 dk örtüşme = kayıp yok; ilk açılışta en fazla 120 gün
    start = max(start - dt.timedelta(minutes=35), now - dt.timedelta(days=120))

    print(f"Pencere: {start.isoformat()} -> {now.isoformat()}", flush=True)

    kev = fetch_kev()
    raw_items, start_idx = [], 0
    while True:
        res = nvd_get({
            "lastModStartDate": start.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "lastModEndDate":   now.strftime("%Y-%m-%dT%H:%M:%S.000"),
            "resultsPerPage": 2000,
            "startIndex": start_idx,
        })
        vulns = res.get("vulnerabilities", [])
        raw_items.extend(vulns)
        start_idx += res.get("resultsPerPage", 0)
        if start_idx >= res.get("totalResults", 0) or not vulns:
            break
        time.sleep(0.6 if NVD_KEY else 6)

    new = [n for it in raw_items if (n := normalize(it, kev))]
    epss = fetch_epss([c["id"] for c in new])
    for c in new:
        c["epss"] = epss.get(c["id"])
        old = store.get(c["id"])
        # NVD gecikmesi: eski kayıtta skor var, yenide yoksa eskisini koru
        if old and old.get("cvss") is not None and c["cvss"] is None:
            c["cvss"], c["severity"] = old["cvss"], old["severity"]
        store[c["id"]] = c

    cves = sorted(store.values(), key=lambda c: c["published"], reverse=True)

    # latest.json: en yeni 500 — eskiler SİLİNMEZ (all.json'da + archive'da yaşamaya devam eder)
    save_json(os.path.join(OUT, "latest.json"),
              {"updated": int(now.timestamp() * 1000), "total": len(cves),
               "cves": cves[:LATEST_CAP]})

    # archive/YYYY-MM.json: TÜM kayıtlar yayın ayına göre
    months = {}
    for c in cves:
        months.setdefault(c["published"][:7], []).append(c)
    for ym, items in months.items():
        save_json(os.path.join(ARCHIVE, f"{ym}.json"),
                  {"count": len(items), "items": items})

    save_json(all_path, {"updated": int(now.timestamp() * 1000), "cves": cves})
    print(f"Toplam: {len(cves)} | pencerede yeni/güncel: {len(new)} | "
          f"latest: {min(LATEST_CAP, len(cves))} | ay sayısı: {len(months)}", flush=True)


if __name__ == "__main__":
    main()
