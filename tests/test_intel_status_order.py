#!/usr/bin/env python3
"""断言测试：情报三态（skipped/error/ok）文案 与 reasons 固定顺序（结论/情报命中永不被截断）。

只把网络入口 urlopen / follow_redirects 替换为 mock，不发任何真实请求。
"""
import json
import os
import sys
import urllib.error
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))
import check_link as c


class Resp:
    status = 200
    def __init__(self, obj):
        self._b = json.dumps(obj).encode("utf-8")
    def read(self):
        return self._b
    def __enter__(self):
        return self
    def __exit__(self, *a):
        return False


def reset_env():
    os.environ.pop("GOOGLE_SAFE_BROWSING_API_KEY", None)
    os.environ.pop("VIRUSTOTAL_API_KEY", None)


def main():
    orig_urlopen = c.urllib.request.urlopen
    orig_follow = c.follow_redirects
    orig_tls = c.query_tls
    orig_load_config = c._load_config
    c._load_config = lambda: {}  # 隔离本机 config.json 中的真实 key
    c.query_tls = lambda u, deadline=None: {"status": "skipped"}  # 隔离真实 TLS 连接

    # ---- 1) 聚合断言：短链 + 明文 http + https 降级 + 情报命中 ----
    reset_env()
    os.environ["GOOGLE_SAFE_BROWSING_API_KEY"] = "MOCK_GSB_KEY"
    os.environ["VIRUSTOTAL_API_KEY"] = "MOCK_VT_KEY"

    def fake_hit(req, timeout=0):
        if req.full_url.startswith("https://safebrowsing.googleapis.com"):
            assert "MOCK_GSB_KEY" not in req.full_url
            return Resp({"matches": [{"threatType": "MALWARE"}]})
        assert "MOCK_VT_KEY" not in req.full_url
        return Resp({"data": {"attributes": {"last_analysis_stats": {
            "malicious": 5, "suspicious": 0, "harmless": 80, "undetected": 7, "timeout": 0}}}})

    c.urllib.request.urlopen = fake_hit
    short = "https://bit.ly/abcXYZ"
    final = "http://paypal-secure.top/login"
    c.follow_redirects = lambda u, deadline=None: (final, [short, final], None)
    r = c.analyze(short)
    assert r["verdict"] == "dangerous", r["verdict"]
    assert r["reasons"][0].startswith("Google Safe Browsing 命中"), r["reasons"]
    assert any("判定为危险（dangerous）" in x for x in r["reasons"][:5]), r["reasons"]
    assert len(r["reasons"]) <= 5
    # 场景要素确实同时存在：短链 + 明文 http（第1跳）+ HTTPS→HTTP 降级
    assert r["checks"]["redirects"] == [short, final]
    print("PASS 1 reasons 顺序断言（短链+明文+降级+情报命中）")
    print("     reasons[0] =", r["reasons"][0])
    print("     reasons[:5] =", r["reasons"])

    # ---- 2) skipped：没配 key 绝不写任何情报句子 ----
    reset_env()
    def boom(req, timeout=0):
        raise AssertionError("没配 key 不应发任何请求")
    c.urllib.request.urlopen = boom
    c.follow_redirects = lambda u, deadline=None: (u, [u], None)
    intel = c.query_intel("https://example.com/")
    assert intel == {"google_safe_browsing": {"status": "skipped"}, "virustotal": {"status": "skipped"}}, intel
    r = c.analyze("https://example.com/")
    assert r["checks"]["intel"] == intel
    forbidden = ("未查到记录", "查询失败", "未收录", "Google Safe Browsing", "VirusTotal")
    assert not any(any(k in x for k in forbidden) for x in r["reasons"]), r["reasons"]
    print("PASS 2 skipped：未发请求，reasons 无任何情报句子；intel =", r["checks"]["intel"])

    # ---- 3) error：404 / 429 / 超时 → 写“查询失败或未收录记录（不代表安全）” ----
    os.environ["GOOGLE_SAFE_BROWSING_API_KEY"] = "K1"
    os.environ["VIRUSTOTAL_API_KEY"] = "K2"
    for label, exc in (
        ("404", lambda req: urllib.error.HTTPError(req.full_url, 404, "Not Found", {}, None)),
        ("429", lambda req: urllib.error.HTTPError(req.full_url, 429, "Too Many Requests", {}, None)),
        ("timeout", lambda req: TimeoutError("timed out")),
    ):
        def fake_err(req, timeout=0, _exc=exc):
            raise _exc(req)
        c.urllib.request.urlopen = fake_err
        intel = c.query_intel("https://example.com/")
        assert intel["google_safe_browsing"] == {"status": "error"}, (label, intel)
        assert intel["virustotal"] == {"status": "error"}, (label, intel)
        r = c.analyze("https://example.com/")
        joined = " ".join(r["reasons"])
        assert "Google Safe Browsing 查询失败或未收录记录（不代表安全）" in joined, r["reasons"]
        assert "VirusTotal 查询失败或未收录记录（不代表安全）" in joined, r["reasons"]
        assert "未查到记录" not in joined
        print("PASS 3 error(%s)：%s" % (label, [x for x in r["reasons"] if "查询失败" in x]))

    # ---- 4) ok 且未命中：写“未命中（不代表一定安全）”，不写“未查到记录” ----
    def fake_ok_empty(req, timeout=0):
        if req.full_url.startswith("https://safebrowsing.googleapis.com"):
            return Resp({"matches": []})
        return Resp({"data": {"attributes": {"last_analysis_stats": {
            "malicious": 0, "suspicious": 0, "harmless": 70, "undetected": 22, "timeout": 0}}}})

    c.urllib.request.urlopen = fake_ok_empty
    intel = c.query_intel("https://example.com/")
    assert intel["google_safe_browsing"] == {"status": "ok", "matched": False, "threats": []}, intel
    assert intel["virustotal"]["status"] == "ok" and intel["virustotal"]["malicious"] == 0, intel
    r = c.analyze("https://example.com/")
    joined = " ".join(r["reasons"])
    assert "Google Safe Browsing 未命中（不代表一定安全）" in joined, r["reasons"]
    assert "VirusTotal 未命中（不代表一定安全）" in joined, r["reasons"]
    assert "未查到记录" not in joined and "查询失败" not in joined
    print("PASS 4 ok未命中：", [x for x in r["reasons"] if "未命中" in x])

    # ---- 5) VT 命中阈值 ----
    def fake_vt(mal, sus):
        def f(req, timeout=0):
            if req.full_url.startswith("https://safebrowsing.googleapis.com"):
                return Resp({"matches": []})
            return Resp({"data": {"attributes": {"last_analysis_stats": {
                "malicious": mal, "suspicious": sus, "harmless": 80, "undetected": 10}}}})
        return f

    c.urllib.request.urlopen = fake_vt(2, 0)
    r = c.analyze("https://example.com/")
    assert r["verdict"] == "suspicious" and "2/92" in r["reasons"][0], (r["verdict"], r["reasons"])
    print("PASS 5 VT malicious=2 → suspicious：", r["reasons"][0])

    c.urllib.request.urlopen = fake_vt(0, 2)
    r = c.analyze("https://example.com/")
    assert r["verdict"] == "suspicious" and "suspicious 2/92" in r["reasons"][0], (r["verdict"], r["reasons"])
    print("PASS 5 VT suspicious=2 → suspicious：", r["reasons"][0])

    c.urllib.request.urlopen = fake_vt(3, 0)
    r = c.analyze("https://example.com/")
    assert r["verdict"] == "dangerous" and "VirusTotal 3/" in r["reasons"][0], (r["verdict"], r["reasons"])
    print("PASS 5 VT malicious=3 → dangerous：", r["reasons"][0])

    c.urllib.request.urlopen = orig_urlopen
    c.follow_redirects = orig_follow
    c.query_tls = orig_tls
    c._load_config = orig_load_config
    reset_env()
    print("ALL ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
