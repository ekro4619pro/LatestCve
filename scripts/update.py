#!/usr/bin/env python3
"""LatestCve veri güncelleyici.

1. NVD'den son değişen kayıtları çeker.
2. CISA KEV listesini data/kev.json olarak yazar (eski ama aktif sömürülen CVE'ler).
3. FIRST EPSS ile sömürülme olasılığını ekler.
4. GitHub referansları + OpenRouter ile savunma talimatı (önbellekli).
Ortam değişkenleri (opsiyonel): NVD_API_KEY, GITHUB_TOKEN, OPENROUTER_API_KEY, OPENROUTER_MODEL
"""
import json, os, time, urllib.parse, urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GH_SEARCH_URL = "https://api.github.com/search/repositories"
OR_URL = "https://openrouter.ai/api/v1/chat/completions"
KEV_URL = "https://www.cisa.gov/sites/default/files/feeds/known_exploited_vulnerabilities.json"
EPSS_URL = "https://api.first.org/data/v1/epss"

NVD_API_KEY = os.getenv("NVD_API_KEY")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free")

DATA_DIR = Path(__file__).resolve().parent.parent / "data"
DATA_FILE = DATA_DIR / "latest.json"
KEV_FILE = DATA_DIR / "kev.json"
KEEP = 500
FIRST_RUN_HOURS = 24
AI_PER_RUN = 5
GH_PER_RUN = 10
UA = "LatestCve/3.0"


def fmt(dt):
    return dt.strftime("%Y-%m-%dT%H:%M:%S.000")


def http_json(url, headers=None, body=None, timeout=60):
    h = {"User-Agent": UA}
    h.update(headers or {})
    data = json.dumps(body).encode("utf-8") if body is not None else None
    if data:
        h["Content-Type"] = "application/json"
    req = urllib.request.Request(url, headers=h, data=data, method="POST" if data else "GET")
    with urllib.request.urlopen(req, timeout=timeout) as r:
        return json.load(r)


def nvd_fetch(start, end, mode="lastMod"):
    """mode: 'lastMod' (son değişenler) veya 'pub' (yayın tarihi). Aralık en fazla 120 gün olmalı."""
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    idx, per_page = 0, 2000
    while True:
        q = urllib.parse.urlencode({
            f"{mode}StartDate": fmt(start), f"{mode}EndDate": fmt(end),
            "startIndex": idx, "resultsPerPage": per_page,
        })
        for attempt in range(4):  # 403/503/429 durumunda bekleyip tekrar dene
            try:
                data = http_json(f"{NVD_URL}?{q}", headers=headers, timeout=120)
                break
            except Exception as e:
                print(f"[NVD] deneme {attempt+1} başarısız: {e}")
                time.sleep(15 * (attempt + 1))
        else:
            raise RuntimeError("NVD erişilemedi")
        for v in data.get("vulnerabilities", []):
            yield v["cve"]
        idx += per_page
        if idx >= data.get("totalResults", 0):
            break
        time.sleep(0.7 if NVD_API_KEY else 6.5)


def summarize(cve):
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, sev = None, None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV40", "cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            m = metrics[key][0]
            cd = m["cvssData"]
            score = cd.get("baseScore")
            sev = cd.get("baseSeverity") or m.get("baseSeverity")
            break
    refs = [{"url": r["url"], "tags": r.get("tags", [])} for r in cve.get("references", [])[:15]]
    return {
        "id": cve["id"], "published": cve.get("published"), "modified": cve.get("lastModified"),
        "score": score, "severity": sev, "description": desc, "references": refs,
        "epss": None, "poc": None, "remediation": None,
    }


# ---------- CISA KEV ----------
def update_kev():
    try:
        data = http_json(KEV_URL, timeout=60)
    except Exception as e:
        print(f"[KEV] alınamadı: {e}")
        return
    items = [{
        "id": v["cveID"], "vendor": v.get("vendorProject"), "product": v.get("product"),
        "name": v.get("vulnerabilityName"), "desc": v.get("shortDescription"),
        "added": v.get("dateAdded"), "due": v.get("dueDate"),
        "action": v.get("requiredAction"), "ransomware": v.get("knownRansomwareCampaignUse"),
    } for v in data.get("vulnerabilities", [])]
    items.sort(key=lambda i: i["added"] or "", reverse=True)
    KEV_FILE.write_text(json.dumps({"updated": datetime.now(timezone.utc).isoformat(timespec="seconds"),
                                    "count": len(items), "items": items}, ensure_ascii=False), encoding="utf-8")
    print(f"[KEV] {len(items)} kayıt")


# ---------- EPSS ----------
def add_epss(cves):
    ids = [c["id"] for c in cves]
    for i in range(0, len(ids), 100):
        chunk = ids[i:i + 100]
        try:
            data = http_json(f"{EPSS_URL}?cve={','.join(chunk)}", timeout=30).get("data", [])
        except Exception as e:
            print(f"[EPSS] alınamadı: {e}")
            continue
        m = {d["cve"]: float(d["epss"]) for d in data}
        for c in cves:
            if c["id"] in m:
                c["epss"] = round(m[c["id"]], 5)


# ---------- GitHub ----------
def github_refs(cve_id):
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    q = urllib.parse.urlencode({"q": cve_id, "sort": "updated", "per_page": 5})
    items = http_json(f"{GH_SEARCH_URL}?{q}", headers=headers, timeout=30).get("items", [])
    return [{"name": i["full_name"], "url": i["html_url"], "description": i.get("description") or "",
             "stars": i.get("stargazers_count", 0), "updated": i.get("updated_at")} for i in items]


# ---------- AI ----------
REMEDIATION_PROMPT = """You are a defensive security assistant for system administrators and developers.
Vulnerability: {cve_id} (CVSS {score}, {severity})
Description: {desc}

Write REMEDIATION guidance only: affected versions to check, vendor patch or upgrade to apply,
configuration workarounds, detection/monitoring tips, and verification steps.
Do NOT include exploit code, payloads, proof-of-concept code or step-by-step attack instructions.
Reply with a single JSON object and nothing else: {{"tr": "<Turkish guidance>", "en": "<English guidance>"}}.
Keep each under 180 words."""


def ai_remediation(cve):
    if not OPENROUTER_API_KEY:
        return None
    prompt = REMEDIATION_PROMPT.format(cve_id=cve["id"], score=cve.get("score"),
                                       severity=cve.get("severity"), desc=cve.get("description", "")[:1500])
    body = {"model": OPENROUTER_MODEL, "messages": [{"role": "user", "content": prompt}]}
    try:
        data = http_json(OR_URL, headers={"Authorization": f"Bearer {OPENROUTER_API_KEY}"}, body=body, timeout=120)
        text = data["choices"][0]["message"]["content"]
        parsed = json.loads(text[text.index("{"): text.rindex("}") + 1])
        return {"tr": parsed.get("tr", ""), "en": parsed.get("en", "")}
    except Exception as e:
        print(f"[AI] {cve['id']}: {e}")
        return None


def main():
    DATA_DIR.mkdir(exist_ok=True)
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    state = json.loads(DATA_FILE.read_text(encoding="utf-8")) if DATA_FILE.exists() else {}
    start = (datetime.fromisoformat(state["watermark"]) - timedelta(minutes=5)
             if state.get("watermark") else now - timedelta(hours=FIRST_RUN_HOURS))

    old = {c["id"]: c for c in state.get("cves", [])}
    update_kev()  # NVD başarısız olsa bile KEV dosyası üretilsin
    by_id, new = dict(old), 0
    try:
        for cve in nvd_fetch(start, now):
            rec = summarize(cve)
            prev = old.get(rec["id"])
            if prev:
                rec["poc"], rec["remediation"] = prev.get("poc"), prev.get("remediation")
            by_id[rec["id"]] = rec
            new += 1
    except Exception as e:
        print(f"[NVD] hata, mevcut veriyle devam: {e}")
        now = start + timedelta(minutes=5)  # watermark ilerlemesin, bir sonraki çalışmada tekrar denensin

    cves = sorted(by_id.values(), key=lambda c: c.get("modified") or "", reverse=True)[:KEEP]
    add_epss(cves)

    ai_todo = sorted((c for c in cves if c.get("remediation") is None),
                     key=lambda c: c.get("score") or 0, reverse=True)[:AI_PER_RUN] if OPENROUTER_API_KEY else []
    for c in ai_todo:
        c["remediation"] = ai_remediation(c)

    gh_todo = [c for c in cves if c.get("poc") is None][:GH_PER_RUN]
    for c in gh_todo:
        try:
            c["poc"] = github_refs(c["id"])
        except Exception as e:
            print(f"[GitHub] {c['id']}: {e}")
            c["poc"] = []
        time.sleep(2 if GITHUB_TOKEN else 7)

    out = {"updated": now.isoformat(timespec="seconds") + "Z", "watermark": now.isoformat(timespec="seconds"),
           "count": len(cves), "cves": cves}
    DATA_FILE.write_text(json.dumps(out, ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
    print(f"LatestCve: {new} kayıt işlendi, {len(ai_todo)} AI, {len(gh_todo)} GitHub, toplam {len(cves)}.")


if __name__ == "__main__":
    main()
