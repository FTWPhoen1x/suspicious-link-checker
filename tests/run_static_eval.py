#!/usr/bin/env python3
"""盲测脚本：读取任意清单 csv，逐条只跑 规范化 + check_static（离线，不联网）。

用法:
    python3 tests/run_static_eval.py --in tests/eval_links_20261229.csv --out tests/result_20261229.csv
    python3 tests/run_static_eval.py --date 20261229

- --in 缺省时可用 --date 拼 tests/eval_links_<date>.csv；都没给则取 tests/ 下最新的 eval_links_*.csv。
- --out 缺省时由清单名推导为 result_<date>.csv（替换 eval_links_ 前缀）。
- 不联网：只调用 check_link.evaluate_static()（规范化 + check_static + static_verdict）。
- 输出编码 UTF-8 带 BOM，列：id, url, verdict, score, hits, references。
"""

import argparse
import csv
import sys
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
SKILL_DIR = TESTS_DIR.parent
sys.path.insert(0, str(SKILL_DIR / "scripts"))

import check_link  # noqa: E402

FIELDNAMES = ["id", "url", "verdict", "score", "hits", "references"]


def _resolve_paths(in_arg, out_arg, date_arg):
    in_path = Path(in_arg) if in_arg else None
    if in_path is None:
        if date_arg:
            in_path = TESTS_DIR / ("eval_links_%s.csv" % date_arg)
        else:
            cands = sorted(TESTS_DIR.glob("eval_links_*.csv"))
            if not cands:
                raise SystemExit("找不到任何 eval_links_*.csv，请用 --in <csv> 指定清单。")
            in_path = cands[-1]
    if not in_path.is_absolute():
        in_path = (Path.cwd() / in_path).resolve() if in_path.exists() else (TESTS_DIR / in_path)
    if not in_path.exists():
        raise SystemExit("输入清单不存在：%s" % in_path)
    if out_arg:
        out_path = Path(out_arg)
        if not out_path.is_absolute():
            out_path = (Path.cwd() / out_path).resolve()
    elif date_arg:
        out_path = TESTS_DIR / ("result_%s.csv" % date_arg)
    else:
        name = in_path.name
        if name.startswith("eval_links_"):
            name = "result_" + name[len("eval_links_"):]
        else:
            name = in_path.stem + "_result.csv"
        out_path = in_path.parent / name
    return in_path, out_path


def eval_one(url: str):
    """只跑规范化 + check_static（5 档判定统一走 check_link.evaluate_static）。"""
    r = check_link.evaluate_static(url)
    return r["verdict"], r["score"], r["hits"], r["references"]


def main(argv=None):
    parser = argparse.ArgumentParser(description="离线静态盲测：逐条只跑规范化 + check_static")
    parser.add_argument("--in", dest="in_csv", help="输入清单 csv（id,url）")
    parser.add_argument("--out", dest="out_csv", help="输出结果 csv")
    parser.add_argument("--date", help="题库日期（如 20261229），拼 eval_links_<date>.csv / result_<date>.csv")
    args = parser.parse_args(argv)
    in_path, out_path = _resolve_paths(args.in_csv, args.out_csv, args.date)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    rows = []
    with in_path.open("r", encoding="utf-8-sig", newline="") as f:
        reader = csv.DictReader(f)
        for row in reader:
            url = (row.get("url") or "").strip()
            verdict, score, hits, references = eval_one(url)
            rows.append({
                "id": row["id"],
                "url": url,
                "verdict": verdict,
                "score": score,
                "hits": ";".join(hits),
                "references": ";".join(references),
            })

    with out_path.open("w", encoding="utf-8-sig", newline="") as f:
        writer = csv.DictWriter(f, fieldnames=FIELDNAMES)
        writer.writeheader()
        writer.writerows(rows)

    print("total rows: %d -> %s" % (len(rows), out_path))


if __name__ == "__main__":
    main()
