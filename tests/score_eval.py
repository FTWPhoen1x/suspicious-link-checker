#!/usr/bin/env python3
"""按「等级偏移」口径统计评测结果（result + key）。

用法:
    python3 tests/score_eval.py --result tests/result_20261229.csv --key tests/eval_key_20261229.csv
    python3 tests/score_eval.py --date 20261229 [--out tests/scored_20261229.csv]

统计口径：
- A=good/safe，B=info，C=suspicious，D=dangerous，U=unknown；
- A→B / A→C / A→D：expected 为 good/safe（或 A 档）却分别被判 info / suspicious / dangerous；
- 风险→safe 违规数：expected 为 bad/suspicious/dangerous 却被判 safe；
- good 的 info+suspicious 列表、bad 的 unknown 列表（输出 id + verdict）。
- key 列约定：id,url,expected,category；expected 兼容 good/bad 与 safe/info/suspicious/dangerous 等级写法。
"""

import argparse
import csv
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
GRADE = {"safe": "A", "info": "B", "suspicious": "C", "dangerous": "D", "unknown": "U"}
GOOD_WORDS = {"good", "benign", "safe", "legit", "正常", "好"}
BAD_WORDS = {"bad", "malicious", "malware", "phishing", "suspicious", "dangerous", "risk", "恶意", "可疑"}
RISK_GRADES = {"C", "D"}


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def _resolve(args):
    if args.result:
        res_path = Path(args.result)
    elif args.date:
        res_path = TESTS_DIR / ("result_%s.csv" % args.date)
    else:
        raise SystemExit("请用 --result <csv> 或 --date <date> 指定结果文件。")
    if not res_path.is_absolute() and not res_path.exists():
        res_path = TESTS_DIR / res_path
    if not res_path.exists():
        raise SystemExit("结果文件不存在：%s" % res_path)

    if args.key:
        key_path = Path(args.key)
        if not key_path.is_absolute() and not key_path.exists():
            key_path = TESTS_DIR / key_path
    elif args.date:
        key_path = TESTS_DIR / ("eval_key_%s.csv" % args.date)
    elif res_path.name.startswith("result_"):
        key_path = res_path.with_name("eval_key_" + res_path.name[len("result_"):])
    else:
        key_path = res_path.with_name("eval_key.csv")

    if args.out:
        out_path = Path(args.out)
        if not out_path.is_absolute():
            out_path = (Path.cwd() / out_path).resolve()
    elif args.date:
        out_path = TESTS_DIR / ("scored_%s.csv" % args.date)
    else:
        out_path = res_path.with_name(res_path.stem + "_scored.csv")
    return res_path, key_path, out_path


def classify_expected(raw):
    """返回 (label, expected_grade)。label 为 good/bad/other。"""
    text = (raw or "").strip()
    low = text.lower()
    if low in GOOD_WORDS:
        return "good", "A"
    if low in BAD_WORDS:
        if low in GRADE:
            return "bad", GRADE[low]
        if low in ("malicious", "dangerous"):
            return "bad", "D"
        if low in ("phishing", "suspicious", "risk"):
            return "bad", "C"
        return "bad", "风险"
    if low in GRADE:
        if low == "safe":
            return "good", "A"
        if low == "info":
            return "good", "B"
        return "bad", GRADE[low]
    return (low or "unknown"), "?"


def main(argv=None):
    parser = argparse.ArgumentParser(description="按等级偏移口径统计 result + key")
    parser.add_argument("--result", help="result 结果 csv")
    parser.add_argument("--key", help="答案 csv（id,url,expected,category）")
    parser.add_argument("--out", dest="out", help="可选：逐条合并输出 csv")
    parser.add_argument("--date", help="题库日期（如 20261229），解析 result_<date>.csv / eval_key_<date>.csv")
    args = parser.parse_args(argv)
    res_path, key_path, out_path = _resolve(args)

    result = {r["id"]: r for r in read_csv(res_path)}
    if not key_path.exists():
        print("[缺少答案文件] %s 不存在，无法按等级偏移口径统计。" % key_path)
        sys.exit(1)
    key_rows = read_csv(key_path)
    out_rows = []
    good_total = bad_total = 0
    a_to_b = a_to_c = a_to_d = a_to_u = 0
    risk_to_safe = 0
    good_info_suspicious = []
    good_dangerous = []
    bad_unknown = []
    for k in key_rows:
        rid = k.get("id", "")
        raw_expected = (k.get("expected") or k.get("label") or "").strip()
        category = k.get("category", "")
        label, exp_grade = classify_expected(raw_expected)
        actual = result.get(rid, {}).get("verdict", "unknown")
        act_grade = GRADE.get(actual, "?")
        if label == "good":
            good_total += 1
            if actual == "info":
                a_to_b += 1
                good_info_suspicious.append((rid, actual))
            elif actual == "suspicious":
                a_to_c += 1
                good_info_suspicious.append((rid, actual))
            elif actual == "dangerous":
                a_to_d += 1
                good_dangerous.append((rid, actual))
            elif actual == "unknown":
                a_to_u += 1
        elif label == "bad":
            bad_total += 1
            if actual == "safe":
                risk_to_safe += 1
            if actual == "unknown":
                bad_unknown.append((rid, actual))
        if exp_grade == "A" and actual == "safe":
            shift = "正确"
        else:
            shift = "%s→%s" % (exp_grade, act_grade)
        out_rows.append({
            "id": rid,
            "url": k.get("url") or result.get(rid, {}).get("url", ""),
            "expected": raw_expected,
            "category": category,
            "label": label,
            "verdict": actual,
            "expected_grade": exp_grade,
            "actual_grade": act_grade,
            "shift": shift,
        })

    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=[
            "id", "url", "expected", "category", "label", "verdict",
            "expected_grade", "actual_grade", "shift"])
        w.writeheader()
        w.writerows(out_rows)

    print("结果文件：%s；答案文件：%s；总数：%d（good=%d, bad=%d）" % (
        res_path.name, key_path.name, len(key_rows), good_total, bad_total))
    print("A→B=%d  A→C=%d  A→D=%d  A→U=%d  风险→safe违规=%d" % (
        a_to_b, a_to_c, a_to_d, a_to_u, risk_to_safe))
    print("good 的 info+suspicious 列表：%s" % (
        ", ".join("%s(%s)" % x for x in good_info_suspicious) if good_info_suspicious else "无"))
    if good_dangerous:
        print("good 的 dangerous 列表：%s" % ", ".join("%s(%s)" % x for x in good_dangerous))
    print("bad 的 unknown 列表：%s" % (
        ", ".join("%s(%s)" % x for x in bad_unknown) if bad_unknown else "无"))
    print("逐条合并结果已写入：%s" % out_path)


if __name__ == "__main__":
    main()
