#!/usr/bin/env python3
"""LatestCve geri doldurma: NVD'deki TÜM CVE'leri (1999'dan bugüne)
120 günlük pencereler halinde çeker, data/all.json'a birleştirir,
latest.json ve archive/'ı yeniden yazar. Bir kez çalıştır:
    python3 scripts/backfill.py
"""
import argparse, json, os, re, time, datetime as dt
import urllib.request, urllib.parse

BASE = os.path.dirname(os.path.abspath(__file__))
OUT = os.path.join(BASE, "..", "data")
ARCHIVE = os.path.join(OUT, "archive")
LATEST_CAP = 500
NVD_KEY = os.environ.get("NVD_API_KEY", "")
CVE_RE = re.compile(r"^CVE-\d{4}-\d{4,7}$", re.I)

FIRST = dt.datetime(1999, 1, 1, tzinfo=dt.timezone.utc)
WINDOW = dt.timedelta(days=120)
RATE_SLEEP = 0.6 if NVD_KEY else 6.0


def nvd_get(params, tries=5):
    url = "https://services.nvd.nist.gov/rest/json/cves/2.0?" + urllib.parse.urlencode(params)
    req = urllib.request.Request(url, headers={"User-Agent": "LatestCve/2.0"})
    if NVD_KEY:
        req.add_header("apiKey", NVD_KEY)
    for i in range(tries):
        try:
            with urllib.request.urlopen(req, timeout=120) as r:
                return json.load(r)
        except Exception as e:
            wait = 10 * (i + 1)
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
        "id": cve_id, "cvss": score, "severity": severity,
        "kev": cve_id in kev_set, "github_refs": len(refs), "refs": refs[:5],
        "published": c["published"], "description": desc,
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
    """Ay dosyalarını (index.html ile uyumlu: {"count","cves"}) ve
    data/archive/index.json'ı yazar."""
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


def parse_args():
    p = argparse.ArgumentParser(description="NVD geri doldurma")
    p.add_argument("--from", dest="from_month", default="", help="Başlangıç ayı YYYY-MM")
    p.add_argument("--to", dest="to_month", default="", help="Bitiş ayı YYYY-MM")
    p.add_argument("--min-score", type=float, default=0.0, help="Yalnızca bu CVSS ve üstü yeni kayıtlar")
    return p.parse_args()


def month_start(ym, default):
    if not ym:
        return default
    y, m = map(int, ym.split("-"))
    return dt.datetime(y, m, 1, tzinfo=dt.timezone.utc)


def main():
    args = parse_args()
    os.makedirs(ARCHIVE, exist_ok=True)
    all_path = os.path.join(OUT, "all.json")
    prev = load_json(all_path, None)
    if prev is None:
        prev = {"updated": 0, "cves": []}
        for name in sorted(os.listdir(ARCHIVE)) if os.path.isdir(ARCHIVE) else []:
            if re.match(r"^\d{4}-\d{2}\.json$", name):
                prev["cves"].extend(load_json(os.path.join(ARCHIVE, name), {"cves": []}).get("cves", []))
    store = {c["id"]: c for c in prev.get("cves", []) if c.get("id")}
    print(f"Mevcut kayıt: {len(store)}", flush=True)

    kev = fetch_kev()
    now = dt.datetime.now(dt.timezone.utc)
    start = month_start(args.from_month, FIRST)
    run_end = now
    if args.to_month:
        y, m = map(int, args.to_month.split("-"))
        run_end = min(now, dt.datetime(y + (m // 12), m % 12 + 1, 1, tzinfo=dt.timezone.utc))
    window_no = 0

    while start < run_end:
        end = min(start + WINDOW, run_end)
        window_no += 1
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
                if n and (n["cvss"] or 0) < args.min_score and n["id"] not in store:
                    n = None
                if n:
                    old = store.get(n["id"])
                    if old and old.get("cvss") is not None and n["cvss"] is None:
                        n["cvss"], n["severity"] = old["cvss"], old["severity"]
                    store[n["id"]] = n
            start_idx += res.get("resultsPerPage", 0)
            print(f"  pencere {window_no} [{start:%Y-%m-%d}..{end:%Y-%m-%d}] "
                  f"{min(start_idx, total)}/{total}", flush=True)
            if start_idx >= total or res.get("resultsPerPage", 0) == 0:
                break
            time.sleep(RATE_SLEEP)
        start = end
        # Her pencereden sonra ara durum — yarıda kesilirse baştan başlamaz
        cves = sorted(store.values(), key=lambda c: c.get("published") or "", reverse=True)
        save_json(all_path, {"updated": prev.get("updated", 0), "cves": cves})

    cves = sorted(store.values(), key=lambda c: c.get("published") or "", reverse=True)
    now_ms = int(now.timestamp() * 1000)
    save_json(os.path.join(OUT, "latest.json"),
              {"updated": now_ms, "total": len(cves),
               "cves": cves[:LATEST_CAP]})
    months = write_archive(cves, now_ms)
    save_json(all_path, {"updated": now_ms, "cves": cves})
    print(f"Bitti. Toplam: {len(cves)} | ay sayısı: {len(months)}", flush=True)


if __name__ == "__main__":
    main()
