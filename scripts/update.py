#!/usr/bin/env python3
"""LatestCve veri güncelleyici.

1. NVD CVE API 2.0'dan son değişen kayıtları çeker (referanslar dahil).
2. Her CVE için GitHub'da ilgili depoları ARAR ve yalnızca bağlantı + meta veri saklar (exploit kodu indirilmez/barındırılmaz).
3. OpenRouter üzerinden ücretsiz bir model ile SAVUNMA (yama/azaltım) talimatı üretir. Talimat prompt'u exploit içermemesini ister.
4. data/latest.json dosyasını yazar.

Ortam değişkenleri (hepsi opsiyonel):
  NVD_API_KEY, GITHUB_TOKEN, OPENROUTER_API_KEY, OPENROUTER_MODEL
"""
import json
import os
import time
import urllib.parse
import urllib.request
from datetime import datetime, timedelta, timezone
from pathlib import Path

NVD_URL = "https://services.nvd.nist.gov/rest/json/cves/2.0"
GH_SEARCH_URL = "https://api.github.com/search/repositories"
OR_URL = "https://openrouter.ai/api/v1/chat/completions"

NVD_API_KEY = os.getenv("NVD_API_KEY")
GITHUB_TOKEN = os.getenv("GITHUB_TOKEN")
OPENROUTER_API_KEY = os.getenv("OPENROUTER_API_KEY")
# Ücretsiz model adı OpenRouter tarafında değişebilir; ortam değişkeniyle geçersiz kılabilirsiniz.
OPENROUTER_MODEL = os.getenv("OPENROUTER_MODEL", "meta-llama/llama-3.3-70b-instruct:free")

DATA_FILE = Path(__file__).resolve().parent.parent / "data" / "latest.json"
KEEP = 300              # sitede tutulacak en fazla kayıt
FIRST_RUN_HOURS = 24
AI_PER_RUN = 5          # bir çalışmada en fazla kaç CVE için AI talimatı üretilsin (ücretsiz limitler için)
GH_PER_RUN = 10         # bir çalışmada en fazla kaç CVE için GitHub araması yapılsın
UA = "LatestCve/2.0"


def fmt(dt):
    # NVD tarih formatı: yyyy-MM-ddTHH:mm:ss.SSS (UTC, offsetsiz)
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


# ---------- 1) NVD ----------

def nvd_fetch(start, end):
    # [start, end] aralığında değişen CVE kayıtlarını sayfa sayfa üretir
    headers = {"apiKey": NVD_API_KEY} if NVD_API_KEY else {}
    idx, per_page = 0, 2000
    while True:
        q = urllib.parse.urlencode({
            "lastModStartDate": fmt(start),
            "lastModEndDate": fmt(end),
            "startIndex": idx,
            "resultsPerPage": per_page,
        })
        data = http_json(f"{NVD_URL}?{q}", headers=headers)
        for v in data.get("vulnerabilities", []):
            yield v["cve"]
        idx += per_page
        if idx >= data.get("totalResults", 0):
            break
        time.sleep(0.7 if NVD_API_KEY else 6.5)  # NVD oran sınırına uy


def summarize(cve):
    # Ham NVD kaydını sitenin kullandığı yapıya çevirir
    desc = next((d["value"] for d in cve.get("descriptions", []) if d.get("lang") == "en"), "")
    score, sev = None, None
    metrics = cve.get("metrics", {})
    for key in ("cvssMetricV31", "cvssMetricV30", "cvssMetricV2"):
        if metrics.get(key):
            cd = metrics[key][0]["cvssData"]
            score, sev = cd.get("baseScore"), cd.get("baseSeverity")
            break
    refs = [
        {"url": r["url"], "tags": r.get("tags", [])}
        for r in cve.get("references", [])[:15]
    ]
    return {
        "id": cve["id"],
        "published": cve.get("published"),
        "modified": cve.get("lastModified"),
        "score": score,
        "severity": sev,
        "description": desc,
        "references": refs,
        "poc": None,           # None = henüz aranmadı
        "remediation": None,   # None = henüz üretilmedi
    }


# ---------- 2) GitHub: PoC REFERANSLARI (sadece bağlantı + meta veri) ----------

def github_refs(cve_id):
    headers = {"Accept": "application/vnd.github+json"}
    if GITHUB_TOKEN:
        headers["Authorization"] = f"Bearer {GITHUB_TOKEN}"
    q = urllib.parse.urlencode({"q": cve_id, "sort": "updated", "per_page": 5})
    items = http_json(f"{GH_SEARCH_URL}?{q}", headers=headers, timeout=30).get("items", [])
    # Yalnızca depo adı, bağlantı ve açıklama; hiçbir kod indirilmez.
    return [
        {
            "name": i["full_name"],
            "url": i["html_url"],
            "description": i.get("description") or "",
            "stars": i.get("stargazers_count", 0),
            "updated": i.get("updated_at"),
        }
        for i in items
    ]


# ---------- 3) AI: SAVUNMA TALİMATI (yama / azaltım) ----------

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
    prompt = REMEDIATION_PROMPT.format(
        cve_id=cve["id"], score=cve.get("score"), severity=cve.get("severity"),
        desc=cve.get("description", "")[:1500],
    )
    body = {"model": OPENROUTER_MODEL, "messages": [{"role": "user", "content": prompt}]}
    try:
        data = http_json(OR_URL, headers={"Authorization": f"Bearer {OPENROUTER_API_KEY}"}, body=body, timeout=120)
        text = data["choices"][0]["message"]["content"]
        parsed = json.loads(text[text.index("{"): text.rindex("}") + 1])
        return {"tr": parsed.get("tr", ""), "en": parsed.get("en", "")}
    except Exception as e:
        print(f"[AI] {cve['id']} için talimat üretilemedi: {e}")
        return None


# ---------- ana akış ----------

def main():
    now = datetime.now(timezone.utc).replace(tzinfo=None)
    state = json.loads(DATA_FILE.read_text(encoding="utf-8"))
    if state.get("watermark"):
        start = datetime.fromisoformat(state["watermark"]) - timedelta(minutes=5)  # örtüşme
    else:
        start = now - timedelta(hours=FIRST_RUN_HOURS)

    old = {c["id"]: c for c in state.get("cves", [])}
    by_id = dict(old)
    new = 0
    for cve in nvd_fetch(start, now):
        rec = summarize(cve)
        prev = old.get(rec["id"])
        if prev:  # önceden üretilmiş PoC/talimat önbelleğini koru
            rec["poc"] = prev.get("poc")
            rec["remediation"] = prev.get("remediation")
        by_id[rec["id"]] = rec
        new += 1

    cves = sorted(by_id.values(), key=lambda c: c.get("modified") or "", reverse=True)[:KEEP]

    # AI talimatı: önbelleği olmayan, en yüksek skorlu kayıtlar
    ai_todo = sorted((c for c in cves if c.get("remediation") is None),
                     key=lambda c: c.get("score") or 0, reverse=True)[:AI_PER_RUN] if OPENROUTER_API_KEY else []
    for c in ai_todo:
        c["remediation"] = ai_remediation(c)

    # GitHub referansları: henüz aranmamış kayıtlar
    gh_todo = [c for c in cves if c.get("poc") is None][:GH_PER_RUN]
    for c in gh_todo:
        try:
            c["poc"] = github_refs(c["id"])
        except Exception as e:
            print(f"[GitHub] {c['id']} aranamadı: {e}")
            c["poc"] = []
        time.sleep(2 if GITHUB_TOKEN else 7)  # arama oran sınırı

    out = {
        "updated": now.isoformat(timespec="seconds") + "Z",
        "watermark": now.isoformat(timespec="seconds"),
        "count": len(cves),
        "cves": cves,
    }
    DATA_FILE.write_text(json.dumps(out, ensure_ascii=False, indent=1), encoding="utf-8")
    print(f"LatestCve: {new} kayıt işlendi, {len(ai_todo)} AI talimatı, {len(gh_todo)} GitHub araması, toplam {len(cves)} kayıt.")


if __name__ == "__main__":
    main()
