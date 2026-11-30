#!/usr/bin/env python3
"""Eski CVE'leri ay ay arşivler: data/archive/YYYY-MM.json + data/archive/index.json

Kullanım:
  python3 scripts/backfill.py                       # son 2 ay
  python3 scripts/backfill.py --from 2024-01 --to 2024-12
  python3 scripts/backfill.py --from 2023-01 --min-score 7   # sadece HIGH/CRITICAL (dosya boyutunu küçültür)

Not: Ay başına yaklaşık 2000-4000 CVE vardır (~1 MB). Tüm geçmişi (1999-) tutmak GitHub Pages için çok büyüktür;
eski kayıtlar için sitedeki "CVE ara" sekmesi NVD'yi canlı sorgular.
"""
import argparse, json, time
from datetime import datetime, timedelta
from pathlib import Path
from update import nvd_fetch, summarize, DATA_DIR

ARCHIVE = DATA_DIR / "archive"


def months(start, end):
    y, m = start
    while (y, m) <= end:
        yield y, m
        y, m = (y + 1, 1) if m == 12 else (y, m + 1)


def parse_ym(s):
    y, m = s.split("-")
    return int(y), int(m)


def compact(rec):
    return {"id": rec["id"], "published": rec["published"], "modified": rec["modified"],
            "score": rec["score"], "severity": rec["severity"], "description": rec["description"][:400]}


def main():
    now = datetime.utcnow()
    prev = (now.year, now.month - 1) if now.month > 1 else (now.year - 1, 12)
    ap = argparse.ArgumentParser()
    ap.add_argument("--from", dest="frm", default=f"{prev[0]}-{prev[1]:02d}")
    ap.add_argument("--to", dest="to", default=f"{now.year}-{now.month:02d}")
    ap.add_argument("--min-score", type=float, default=0)
    a = ap.parse_args()

    ARCHIVE.mkdir(parents=True, exist_ok=True)
    for y, m in months(parse_ym(a.frm), parse_ym(a.to)):
        start = datetime(y, m, 1)
        nxt = datetime(y + (m == 12), 1 if m == 12 else m + 1, 1)
        end = min(nxt - timedelta(seconds=1), now)
        recs = [compact(summarize(c)) for c in nvd_fetch(start, end, mode="pub")]
        recs = [r for r in recs if (r["score"] or 0) >= a.min_score]
        recs.sort(key=lambda r: r["score"] or 0, reverse=True)
        (ARCHIVE / f"{y}-{m:02d}.json").write_text(
            json.dumps({"month": f"{y}-{m:02d}", "count": len(recs), "cves": recs},
                       ensure_ascii=False, separators=(",", ":")), encoding="utf-8")
        print(f"{y}-{m:02d}: {len(recs)} kayıt")
        time.sleep(1)

    idx = []
    for f in sorted(ARCHIVE.glob("????-??.json"), reverse=True):
        idx.append({"month": f.stem, "count": json.loads(f.read_text(encoding="utf-8"))["count"]})
    (ARCHIVE / "index.json").write_text(json.dumps({"months": idx}), encoding="utf-8")


if __name__ == "__main__":
    main()
