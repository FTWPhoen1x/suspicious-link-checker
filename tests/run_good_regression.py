#!/usr/bin/env python3
"""good 回归用例（静态）：确认正常中文域名 xn--fsqu00a.xn--fiqs8s 等不被误加分。"""
import csv, sys
from pathlib import Path
TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))
import check_link

rows = list(csv.DictReader((TESTS_DIR / "good_regression_cases.csv").open(encoding="utf-8-sig")))
failed = 0
for q in rows:
    r = check_link.evaluate_static(q["url"])
    ok = (r["verdict"] == q["expected_verdict"] and r["score"] == int(q["expected_score"]))
    print("%s %s verdict=%s score=%s expected=%s/%s" % (
        "PASS" if ok else "FAIL", q["id"], r["verdict"], r["score"],
        q["expected_verdict"], q["expected_score"]))
    if not ok:
        failed += 1
sys.exit(1 if failed else 0)
