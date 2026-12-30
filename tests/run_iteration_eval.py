#!/usr/bin/env python3
"""迭代评测脚本（bot2 用）：读取 tests/roundN_questions.csv，逐条只跑静态判定，输出明细与误差档位。

用法:
    python3 run_iteration_eval.py <round_no> [--regression]

- 只调用 check_link.evaluate_static()（规范化 + check_static），不联网、不跳转、不查情报。
- 输出 tests/roundN_result.csv 与 tests/roundN_stats.json；
  --regression 时把 1..N 轮全部题目合并明细，写入 roundN_regression.csv / stats。
"""

import csv
import json
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import check_link  # noqa: E402

GRADE = {"safe": "A", "info": "B", "suspicious": "C", "dangerous": "D", "unknown": "U"}
RESULT_FIELDS = ["id", "round", "category", "url", "expected", "verdict", "score",
                 "hits", "references", "error_tier", "violation"]


def classify(expected: str, actual: str):
    if expected == actual:
        return "正确", ""
    if expected in ("suspicious", "dangerous") and actual == "safe":
        return "违规:%s→A" % GRADE[expected], "风险判成safe"
    if expected == "safe" and actual == "dangerous":
        return "违规:A→D", "safe判成dangerous"
    return "%s→%s" % (GRADE[expected], GRADE[actual]), ""


def eval_round(round_no: int):
    qpath = TESTS_DIR / ("round%d_questions.csv" % round_no)
    rows = []
    with qpath.open("r", encoding="utf-8-sig", newline="") as f:
        for q in csv.DictReader(f):
            r = check_link.evaluate_static(q["url"])
            tier, violation = classify(q["expected"], r["verdict"])
            rows.append({
                "id": q["id"], "round": round_no, "category": q["category"], "url": q["url"],
                "expected": q["expected"], "verdict": r["verdict"], "score": r["score"],
                "hits": ";".join(r["hits"]), "references": ";".join(r["references"]),
                "error_tier": tier, "violation": violation,
            })
    return rows


def summarize(rows, label):
    n = len(rows)
    safe_rows = [x for x in rows if x["expected"] == "safe"]
    a_total = len(safe_rows)
    a_to_b = sum(1 for x in safe_rows if x["verdict"] == "info")
    a_to_c = sum(1 for x in safe_rows if x["verdict"] == "suspicious")
    a_to_d = sum(1 for x in safe_rows if x["verdict"] == "dangerous")
    a_to_u = sum(1 for x in safe_rows if x["verdict"] == "unknown")
    risk_to_safe = sum(1 for x in rows if x["expected"] in ("suspicious", "dangerous") and x["verdict"] == "safe")
    violations = [x for x in rows if x["violation"]]
    mismatches = [x for x in rows if x["error_tier"] != "正确"]
    def pct(v):
        return round(100.0 * v / a_total, 1) if a_total else 0.0
    stats = {
        "label": label, "total": n,
        "A_total": a_total,
        "A_to_B": a_to_b, "A_to_B_pct": pct(a_to_b),
        "A_to_C": a_to_c, "A_to_C_pct": pct(a_to_c),
        "A_to_D": a_to_d, "A_to_D_pct": pct(a_to_d),
        "A_to_U": a_to_u,
        "risk_to_safe": risk_to_safe,
        "violations": len(violations),
        "correct": n - len(mismatches),
        "mismatch_count": len(mismatches),
        "mismatches": [{"id": x["id"], "url": x["url"], "category": x["category"],
                        "expected": x["expected"], "verdict": x["verdict"],
                        "score": x["score"], "hits": x["hits"], "tier": x["error_tier"]}
                       for x in mismatches],
    }
    return stats


def write_csv(path, rows):
    with path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=RESULT_FIELDS)
        w.writeheader()
        w.writerows(rows)


def main():
    if len(sys.argv) < 2:
        print("用法: python3 run_iteration_eval.py <round_no> [--regression]")
        sys.exit(2)
    round_no = int(sys.argv[1])
    regression = "--regression" in sys.argv

    rows = eval_round(round_no)
    write_csv(TESTS_DIR / ("round%d_result.csv" % round_no), rows)
    stats = summarize(rows, "round%d" % round_no)
    (TESTS_DIR / ("round%d_stats.json" % round_no)).write_text(
        json.dumps(stats, ensure_ascii=False, indent=2), encoding="utf-8")
    print("round%d: total=%d correct=%d mismatch=%d A→B=%d(%.1f%%) A→C=%d(%.1f%%) A→D=%d risk→safe=%d" % (
        round_no, stats["total"], stats["correct"], stats["mismatch_count"],
        stats["A_to_B"], stats["A_to_B_pct"], stats["A_to_C"], stats["A_to_C_pct"],
        stats["A_to_D"], stats["risk_to_safe"]))
    for m in stats["mismatches"]:
        print("  MISMATCH [%s] exp=%s got=%s score=%s | %s | %s" % (
            m["id"], m["expected"], m["verdict"], m["score"], m["url"], m["hits"]))
    if regression:
        all_rows = []
        for r in range(1, round_no + 1):
            all_rows.extend(eval_round(r))
        write_csv(TESTS_DIR / ("round%d_regression.csv" % round_no), all_rows)
        rst = summarize(all_rows, "regression_1_to_%d" % round_no)
        per_round = {}
        for r in range(1, round_no + 1):
            rr = [x for x in all_rows if x["round"] == r]
            per_round["round%d" % r] = summarize(rr, "round%d" % r)
        (TESTS_DIR / ("round%d_regression_stats.json" % round_no)).write_text(
            json.dumps({"cumulative": rst, "per_round": per_round}, ensure_ascii=False, indent=2),
            encoding="utf-8")
        print("regression 1..%d: total=%d correct=%d violations=%d" % (
            round_no, rst["total"], rst["correct"], rst["violations"]))


if __name__ == "__main__":
    main()