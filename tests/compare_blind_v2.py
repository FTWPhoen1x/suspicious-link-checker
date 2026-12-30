#!/usr/bin/env python3
"""盲测对账（通用版）：合并 result 与 key，输出逐条对照 CSV 与误报/漏报统计。

用法:
    python3 tests/compare_blind_v2.py --in tests/result_20261229.csv --key tests/eval_key_20261229.csv --out tests/blind_compare.csv
    python3 tests/compare_blind_v2.py --date 20261229 [--old tests/result_20261229_v1.csv]

- 输出列: id, url, expected, verdict, score, hits, references
- 不写死文件名；key 文件缺失时 expected 留空并给出中文提示，不猜测标签。
- 全程不联网，只读磁盘文件。
"""

import argparse
import csv
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
OUT_FIELDS = ["id", "url", "expected", "verdict", "score", "hits", "references"]


def read_csv(path):
    with path.open("r", encoding="utf-8-sig", newline="") as f:
        return list(csv.DictReader(f))


def load_key(path):
    """读取答案列，返回 {id: 'good'|'bad'}；列名兼容常见写法。"""
    rows = read_csv(path)
    if not rows:
        return {}
    cols = list(rows[0].keys())
    id_col = next((c for c in cols if c.lower() == "id"), cols[0])
    label_col = None
    for cand in ("expected", "label", "good_bad", "class", "category", "tag", "is_bad", "good"):
        for c in cols:
            if c.lower() == cand:
                label_col = c
                break
        if label_col:
            break
    if label_col is None and len(cols) >= 2:
        label_col = cols[1]
    key = {}
    for r in rows:
        raw = (r.get(label_col) or "").strip().lower() if label_col else ""
        if raw in ("good", "benign", "safe", "legit", "0", "false"):
            key[r[id_col]] = "good"
        elif raw in ("bad", "malicious", "malware", "phishing", "suspicious", "dangerous", "1", "true"):
            key[r[id_col]] = "bad"
        elif raw:
            key[r[id_col]] = raw
    return key


def _resolve(args):
    if args.in_csv:
        in_path = Path(args.in_csv)
    elif args.date:
        in_path = TESTS_DIR / ("result_%s.csv" % args.date)
    else:
        raise SystemExit("请用 --in <result.csv> 或 --date <date> 指定结果文件。")
    if not in_path.is_absolute() and not in_path.exists():
        in_path = TESTS_DIR / in_path
    if not in_path.exists():
        raise SystemExit("结果文件不存在：%s" % in_path)

    if args.key_csv:
        key_path = Path(args.key_csv)
        if not key_path.is_absolute() and not key_path.exists():
            key_path = TESTS_DIR / key_path
    elif args.date:
        key_path = TESTS_DIR / ("eval_key_%s.csv" % args.date)
    elif in_path.name.startswith("result_"):
        key_path = in_path.with_name("eval_key_" + in_path.name[len("result_"):])
    else:
        key_path = in_path.with_name("eval_key.csv")

    if args.out_csv:
        out_path = Path(args.out_csv)
        if not out_path.is_absolute():
            out_path = (Path.cwd() / out_path).resolve()
    elif args.date:
        out_path = TESTS_DIR / ("blind_compare_%s.csv" % args.date)
    else:
        out_path = in_path.with_name(in_path.stem + "_compare.csv")

    old_path = Path(args.old_csv) if args.old_csv else None
    if old_path and not old_path.is_absolute() and not old_path.exists():
        old_path = TESTS_DIR / old_path
    return in_path, key_path, out_path, old_path


def main(argv=None):
    parser = argparse.ArgumentParser(description="盲测对账：result + key → compare CSV / 误报漏报统计")
    parser.add_argument("--in", dest="in_csv", help="result 结果 csv")
    parser.add_argument("--out", dest="out_csv", help="输出对照 csv")
    parser.add_argument("--key", dest="key_csv", help="答案 csv（id,url,expected,category）")
    parser.add_argument("--old", dest="old_csv", help="可选旧版 result csv，用于逐条 diff")
    parser.add_argument("--date", help="题库日期（如 20261229），解析 result_<date>.csv / eval_key_<date>.csv")
    args = parser.parse_args(argv)
    in_path, key_path, out_path, old_path = _resolve(args)

    rows = read_csv(in_path)
    by_id = {r["id"]: r for r in rows}
    key_exists = key_path.exists()
    key = load_key(key_path) if key_exists else {}
    if not key_exists:
        print("[缺少对账文件] %s 不存在：无法计算 expected / good-bad 误报漏报；不猜测标签，expected 列留空。" % key_path.name)

    out_rows = []
    for r in rows:
        rid = r["id"]
        out_rows.append({
            "id": rid, "url": r["url"], "expected": key.get(rid, ""),
            "verdict": r["verdict"], "score": r["score"],
            "hits": r["hits"], "references": r["references"],
        })
    out_path.parent.mkdir(parents=True, exist_ok=True)
    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        w = csv.DictWriter(f, fieldnames=OUT_FIELDS)
        w.writeheader()
        w.writerows(out_rows)
    print("written %s (%d rows)" % (out_path, len(out_rows)))

    if key_exists and key:
        good_total = sum(1 for v in key.values() if v == "good")
        bad_total = sum(1 for v in key.values() if v == "bad")
        fp = [rid for rid, lab in key.items() if lab == "good" and by_id.get(rid, {}).get("verdict") in ("suspicious", "dangerous")]
        fn = [rid for rid, lab in key.items() if lab == "bad" and by_id.get(rid, {}).get("verdict") == "unknown"]
        bad_dist = {"info": 0, "suspicious": 0, "dangerous": 0, "safe": 0, "unknown": 0}
        for rid, lab in key.items():
            if lab == "bad":
                v = by_id.get(rid, {}).get("verdict", "unknown")
                bad_dist[v] = bad_dist.get(v, 0) + 1
        print("good 总数=%d，误报（suspicious/dangerous）=%d：%s" % (
            good_total, len(fp), ", ".join(fp) if fp else "无"))
        print("bad 总数=%d，漏报（unknown）=%d：%s" % (
            bad_total, len(fn), ", ".join(fn) if fn else "无"))
        print("bad 判级分布：info=%d, suspicious=%d, dangerous=%d, safe=%d, unknown=%d" % (
            bad_dist["info"], bad_dist["suspicious"], bad_dist["dangerous"],
            bad_dist["safe"], bad_dist["unknown"]))
    else:
        print("（答案文件缺失，以上误报/漏报统计未执行）")

    if old_path:
        old = {r["id"]: r for r in read_csv(old_path)}
        print("\n与旧版 %s 逐条 diff（id | 旧 verdict -> 新 verdict | score 旧->新）：" % old_path.name)
        for r in rows:
            rid = r["id"]
            o = old.get(rid)
            if not o:
                print("  %s | （旧版无此条） | -> %s | %s" % (rid, r["verdict"], r["score"]))
                continue
            if o["verdict"] != r["verdict"] or o["score"] != r["score"]:
                print("  %s | %s -> %s | %s -> %s" % (rid, o["verdict"], r["verdict"], o["score"], r["score"]))


if __name__ == "__main__":
    main()
