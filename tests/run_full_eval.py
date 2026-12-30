#!/usr/bin/env python3
"""全流程联调脚本：对清单里每条跑 analyze()（联网），记录 verdict、各源状态与耗时。

用法:
    python3 tests/run_full_eval.py --in tests/eval_links_20261229.csv --out tests/full_eval_20261229.csv
    python3 tests/run_full_eval.py --date 20261229
"""

import argparse
import csv
import sys
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import check_link  # noqa: E402

FIELDS = [
    "id", "url", "final_url", "verdict", "elapsed_sec",
    "intel_google_safe_browsing", "intel_virustotal",
    "feeds_status", "feeds_exact_hit", "feeds_host_hit",
    "domain_age_status", "tls_status", "tls_via_proxy",
    "redirects_count", "reasons", "error",
]


def _resolve(args):
    if args.in_csv:
        in_path = Path(args.in_csv)
    elif args.date:
        in_path = TESTS_DIR / ("eval_links_%s.csv" % args.date)
    else:
        cands = sorted(TESTS_DIR.glob("eval_links_*.csv"))
        if not cands:
            raise SystemExit("找不到任何 eval_links_*.csv，请用 --in <csv> 指定清单。")
        in_path = cands[-1]
    if not in_path.is_absolute() and not in_path.exists():
        in_path = TESTS_DIR / in_path
    if not in_path.exists():
        raise SystemExit("输入清单不存在：%s" % in_path)

    if args.out_csv:
        out_path = Path(args.out_csv)
        if not out_path.is_absolute():
            out_path = (Path.cwd() / out_path).resolve()
    elif args.date:
        out_path = TESTS_DIR / ("full_eval_%s.csv" % args.date)
    else:
        name = in_path.name
        if name.startswith("eval_links_"):
            name = "full_eval_" + name[len("eval_links_"):]
        else:
            name = in_path.stem + "_full_eval.csv"
        out_path = in_path.parent / name
    return in_path, out_path


def _status(obj):
    if isinstance(obj, dict):
        return obj.get("status", "")
    return ""


def main(argv=None):
    parser = argparse.ArgumentParser(description="全流程联调：逐条 analyze()（联网）并记录各源状态/耗时")
    parser.add_argument("--in", dest="in_csv", help="输入清单 csv（id,url）")
    parser.add_argument("--out", dest="out_csv", help="输出结果 csv")
    parser.add_argument("--date", help="题库日期（如 20261229）")
    args = parser.parse_args(argv)
    in_path, out_path = _resolve(args)

    with in_path.open("r", encoding="utf-8-sig", newline="") as f:
        rows = list(csv.DictReader(f))

    out_rows = []
    for idx, row in enumerate(rows, 1):
        rid = row.get("id", "R%d" % idx)
        url = (row.get("url") or "").strip()
        started = time.monotonic()
        try:
            res = check_link.analyze(url)
            checks = res.get("checks") or {}
            feeds = checks.get("feeds") or {}
            tls = checks.get("tls") or {}
            out_rows.append({
                "id": rid,
                "url": url,
                "final_url": res.get("final_url", ""),
                "verdict": res.get("verdict", "unknown"),
                "elapsed_sec": "%.2f" % (time.monotonic() - started),
                "intel_google_safe_browsing": _status((checks.get("intel") or {}).get("google_safe_browsing")),
                "intel_virustotal": _status((checks.get("intel") or {}).get("virustotal")),
                "feeds_status": _status(feeds),
                "feeds_exact_hit": str(bool(feeds.get("exact_hit"))).lower() if feeds.get("status") == "ok" else "",
                "feeds_host_hit": str(bool(feeds.get("host_hit"))).lower() if feeds.get("status") == "ok" else "",
                "domain_age_status": _status(checks.get("domain_age")),
                "tls_status": _status(tls),
                "tls_via_proxy": str(bool(tls.get("via_proxy"))).lower() if tls.get("status") == "ok" else "",
                "redirects_count": len(checks.get("redirects") or []),
                "reasons": " | ".join(res.get("reasons") or []),
                "error": "",
            })
        except Exception as e:
            out_rows.append({
                "id": rid, "url": url, "final_url": "", "verdict": "error",
                "elapsed_sec": "%.2f" % (time.monotonic() - started),
                "intel_google_safe_browsing": "", "intel_virustotal": "",
                "feeds_status": "", "feeds_exact_hit": "", "feeds_host_hit": "",
                "domain_age_status": "", "tls_status": "", "tls_via_proxy": "",
                "redirects_count": "", "reasons": "",
                "error": "%s: %s" % (type(e).__name__, str(e)[:200]),
            })
        print("[%d/%d] %s -> %s (%ss)" % (
            idx, len(rows), rid, out_rows[-1]["verdict"], out_rows[-1]["elapsed_sec"]), flush=True)

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=FIELDS)
        w.writeheader()
        w.writerows(out_rows)
    print("total rows: %d -> %s" % (len(out_rows), out_path))


if __name__ == "__main__":
    main()
