#!/usr/bin/env python3
"""断言测试：reasons 按权重排序、联网证据不混入 checks.static、TLS 判分、全局预算跳过。"""
import sys
import time
from pathlib import Path

TESTS_DIR = Path(__file__).resolve().parent
sys.path.insert(0, str(TESTS_DIR.parent / "scripts"))
import check_link as c


def stub_net(final=None, age=None, tls=None):
    c.follow_redirects = lambda u, deadline=None: (
        (final or u), ([u, final] if final and final != u else [u]), None)
    c.query_intel = lambda u, deadline=None: {
        "google_safe_browsing": {"status": "skipped"},
        "virustotal": {"status": "skipped"},
    }
    c.query_domain_age = lambda u, deadline=None: age or {"status": "skipped"}
    c.query_tls = lambda u, deadline=None: tls or {"status": "skipped"}


def main():
    orig = (c.follow_redirects, c.query_intel, c.query_domain_age, c.query_tls)
    try:
        # ---- 1) 品牌词(2) + 两个诱骗词(4)：高权重理由排在品牌理由前 ----
        stub_net()
        url = "https://paypal-secure.com/login/verify"
        r = c.analyze(url)
        assert r["verdict"] == "suspicious", r["verdict"]
        reasons = r["reasons"]
        high_i = next(i for i, x in enumerate(reasons) if "多个诱骗词" in x)
        brand_i = next(i for i, x in enumerate(reasons) if "含品牌词 paypal" in x)
        assert high_i < brand_i, reasons
        assert reasons[0].startswith("静态特征总分"), reasons
        print("PASS 1 高权重诱骗词理由排在品牌词理由前:", high_i, "<", brand_i)
        print("     reasons =", reasons)

        # ---- 2) 联网证据（年龄/TLS）参与打分但不进入 checks.static ----
        age = {"status": "ok", "registration_date": "2026-12-23", "age_days": 6}
        tls = {"status": "ok", "not_before": "2025-01-01T00:00:00Z",
               "not_after": "2026-12-27T00:00:00Z", "days_left": -2,
               "issuer": "commonName=Local Test CA",
               "subject_alt_names": ["fresh-new-site.com"],
               "self_signed": False, "hostname_match": True}
        stub_net(age=age, tls=tls)
        r = c.analyze("https://fresh-new-site.com/")
        static_hits = r["checks"]["static"]["命中的可疑特征"]
        assert not any(("新注册" in h) or ("TLS" in h) or ("证书" in h) for h in static_hits), static_hits
        assert r["checks"]["domain_age"] == age and r["checks"]["tls"] == tls
        joined = " ".join(r["reasons"])
        assert "仅 6 天，新注册域名风险较高" in joined and "TLS 证书已过期" in joined, r["reasons"]
        assert r["verdict"] == "suspicious", r["verdict"]
        print("PASS 2 联网证据不混入 static，但参与打分：", r["verdict"], static_hits)

        # ---- 3) TLS 权重：过期高(3)/自签中(2)/域名不匹配高(3)/网络错误不加分 ----
        base_tls = {"status": "ok", "not_before": "2025-01-01T00:00:00Z",
                    "not_after": "2027-01-01T00:00:00Z", "days_left": 364,
                    "issuer": "commonName=CA", "subject_alt_names": [],
                    "self_signed": False, "hostname_match": True}
        cases = [
            ("过期", dict(base_tls, days_left=-2), "https://expired.badssl.com/",
             "TLS 证书已过期", "综合特征总分 3 分"),
            ("自签", dict(base_tls, self_signed=True), "https://self-signed.badssl.com/",
             "TLS 使用自签证书", "综合特征总分 2 分"),
            ("域名不匹配", dict(base_tls, hostname_match=False), "https://wrong.host.badssl.com/",
             "域名与目标主机不匹配", "综合特征总分 3 分"),
        ]
        for label, tls_obj, u, needle, score_needle in cases:
            stub_net(tls=tls_obj)
            r = c.analyze(u)
            joined = " ".join(r["reasons"])
            assert needle in joined, (label, r["reasons"])
            assert score_needle in joined, (label, r["reasons"])
            assert r["checks"]["static"]["命中的可疑特征"] == [], r["checks"]["static"]
            print("PASS 3 %s：%s | %s" % (label, r["verdict"], needle))

        # ---- 3b) TLS 剩余有效期阈值 30→7：20 天不再加分；5 天记低(1)且官方域名仍 safe ----
        stub_net(tls=dict(base_tls, days_left=20))
        r = c.analyze("https://www.microsoft.com/")
        joined = " ".join(r["reasons"])
        assert "剩余有效期不足" not in joined, r["reasons"]
        assert r["verdict"] == "safe", (r["verdict"], r["reasons"])
        print("PASS 3b 剩余 20 天不再加分，官方域名 safe：", r["verdict"])

        stub_net(tls=dict(base_tls, days_left=5))
        r = c.analyze("https://www.microsoft.com/")
        joined = " ".join(r["reasons"])
        assert "TLS 证书剩余有效期不足 7 天（剩余 5 天）" in joined, r["reasons"]
        assert r["verdict"] == "safe", (r["verdict"], r["reasons"])
        print("PASS 3b 官方域名 + 仅低权重 1 分 → 仍 safe：", r["verdict"], "|", joined)

        stub_net(tls={"status": "error", "reason": "连接被拒绝"})
        r = c.analyze("https://example.com/")
        joined = " ".join(r["reasons"])
        assert "TLS 握手失败" in joined and "不加分" in joined, r["reasons"]
        assert "TLS" not in " ".join(r["checks"]["static"]["命中的可疑特征"])
        print("PASS 3 握手失败仅说明不加分：", r["verdict"])

        stub_net()
        r = c.analyze("http://example.com/")
        assert not any("TLS" in x for x in r["reasons"]), r["reasons"]
        print("PASS 3 http → tls skipped，reasons 无 TLS 句子")

        # ---- 5) 跳转 15 秒子预算：传给 follow_redirects 的 deadline 是 now+15，后续仍用 30 秒全局预算 ----
        captured = {}
        def fake_follow(u, deadline=None):
            captured["redirect_deadline"] = deadline
            return u, [u], "检测总耗时超过 30 秒预算，已停止"
        def fake_intel(u, deadline=None):
            captured["intel_deadline"] = deadline
            return {"google_safe_browsing": {"status": "skipped"}, "virustotal": {"status": "skipped"}}
        c.follow_redirects = fake_follow
        c.query_intel = fake_intel
        t0 = time.monotonic()
        r = c.analyze("https://www.microsoft.com/")
        assert 14.0 <= captured["redirect_deadline"] - t0 <= 16.0, captured
        assert captured["intel_deadline"] - captured["redirect_deadline"] >= 10.0, captured
        joined = " ".join(r["reasons"])
        assert "跳转阶段超过 15 秒子预算，已停止（后续步骤仍会继续）" in joined, r["reasons"]
        print("PASS 5 跳转 15 秒子预算生效且后续步骤继续：", r["reasons"])

        # 恢复真实函数，验证全局预算逻辑
        c.follow_redirects, c.query_intel, c.query_domain_age, c.query_tls = orig

        # ---- 4) 全局预算：剩余 <=1 秒各步骤返回 skipped 且不发请求 ----
        def boom(*a, **k):
            raise AssertionError("预算不足不应发请求")
        orig_urlopen = c.urllib.request.urlopen
        c.urllib.request.urlopen = boom
        try:
            dl = time.monotonic() + 0.5
            assert c.query_intel("https://example.com/", deadline=dl) == {
                "google_safe_browsing": {"status": "skipped"},
                "virustotal": {"status": "skipped"}}, "intel 预算跳过失败"
            assert c.query_domain_age("https://example.com/", deadline=dl) == {"status": "skipped"}
            assert c.query_tls("https://example.com/", deadline=dl) == {"status": "skipped"}
            final, chain, err = c.follow_redirects("https://example.com/", deadline=time.monotonic() - 1)
            assert final == "https://example.com/" and "预算" in err, (final, err)
        finally:
            c.urllib.request.urlopen = orig_urlopen
        print("PASS 4 全局预算不足时各步骤 skipped、不发请求")
    finally:
        c.follow_redirects, c.query_intel, c.query_domain_age, c.query_tls = orig
    print("ALL ASSERTIONS PASSED")


if __name__ == "__main__":
    main()
