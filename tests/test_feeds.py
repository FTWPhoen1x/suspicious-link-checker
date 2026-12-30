#!/usr/bin/env python3
"""断言测试：OpenPhish 本地黑名单缓存三态、exact/host 判分、更新失败保留旧缓存。"""
import os
import sys
import tempfile
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))
import check_link as c


def main():
    orig_home = os.environ.get("HOME")
    orig = (c.follow_redirects, c.query_intel, c.query_domain_age, c.query_tls, c.urllib.request.urlopen)
    orig_feed_cache_path = c._feed_cache_path
    tmp = tempfile.mkdtemp(prefix="slc_feed_test_")
    feed_path = Path(tmp) / "feed_openphish.txt"
    c._feed_cache_path = lambda: feed_path
    os.environ["HOME"] = tmp
    try:
        c.follow_redirects = lambda u, deadline=None: (u, [u], None)
        c.query_intel = lambda u, deadline=None: {
            "google_safe_browsing": {"status": "skipped"}, "virustotal": {"status": "skipped"}}
        c.query_domain_age = lambda u, deadline=None: {"status": "skipped"}
        c.query_tls = lambda u, deadline=None: {"status": "skipped"}

        # 1) 缓存缺失 → skipped + reasons 说明
        r = c.analyze("https://example.com/")
        assert r["checks"]["feeds"] == {"status": "skipped"}, r["checks"]["feeds"]
        assert any("本地黑名单缓存缺失" in x for x in r["reasons"]), r["reasons"]
        print("PASS 1 缓存缺失 → skipped，reasons 有说明")

        # 2) 缓存过期 >24h → skipped + reasons 说明
        p = c._feed_cache_path()
        p.parent.mkdir(parents=True, exist_ok=True)
        p.write_text("https://www.barnestruck-portal.vercel.app/\n", encoding="utf-8")
        old = time.time() - 25 * 3600
        os.utime(p, (old, old))
        r = c.analyze("https://www.barnestruck-portal.vercel.app/")
        assert r["checks"]["feeds"] == {"status": "skipped"}, r["checks"]["feeds"]
        assert any("本地黑名单缓存已过期" in x for x in r["reasons"]), r["reasons"]
        print("PASS 2 缓存过期 → skipped，reasons 有说明")

        # 3) 更新失败保留旧缓存
        old_text = p.read_text(encoding="utf-8")
        def boom(*a, **k):
            raise OSError("network down")
        c.urllib.request.urlopen = boom
        ok, msg, count, _path = c.update_feeds()
        assert ok is False and "失败" in msg and "保留旧缓存" in msg, (ok, msg)
        assert p.read_text(encoding="utf-8") == old_text
        print("PASS 3 --update-feeds 失败保留旧缓存：", msg[:40], "...")

        # 4) 有效缓存：exact → dangerous（理由最前）；同 host 换路径 → 中(2)
        now = time.time()
        os.utime(p, (now, now))
        r = c.analyze("https://www.barnestruck-portal.vercel.app/")
        feeds = r["checks"]["feeds"]
        assert feeds["status"] == "ok" and feeds["exact_hit"] and feeds["host_hit"], feeds
        assert r["verdict"] == "dangerous" and r["reasons"][0].startswith("OpenPhish"), r["reasons"]
        assert r["checks"]["static"]["命中的可疑特征"] == []
        print("PASS 4 exact 命中 → dangerous，reasons[0] =", r["reasons"][0])

        r = c.analyze("https://www.barnestruck-portal.vercel.app/some/other/path")
        feeds = r["checks"]["feeds"]
        assert feeds["status"] == "ok" and not feeds["exact_hit"] and feeds["host_hit"], feeds
        assert r["checks"]["static"]["命中的可疑特征"] == []
        assert any("综合特征总分 2 分" in x for x in r["reasons"]), r["reasons"]
        assert any("OpenPhish 本地黑名单主机名命中" in x for x in r["reasons"]), r["reasons"]
        print("PASS 4 同 host 不同路径 → host 命中记中(2)：", r["verdict"])
    finally:
        c.follow_redirects, c.query_intel, c.query_domain_age, c.query_tls, c.urllib.request.urlopen = orig
        c._feed_cache_path = orig_feed_cache_path
        if orig_home is None:
            os.environ.pop("HOME", None)
        else:
            os.environ["HOME"] = orig_home
    print("ALL ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
