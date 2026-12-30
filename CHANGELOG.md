# Changelog

## v0.1.0 (2026-12-30)

### Added

- `SKILL.md`：Agent 使用说明与固定 JSON 输出契约。
- `scripts/check_link.py`：URL 规范化、手动跟随 3xx 跳转、30 秒全局预算、内网拦截、静态特征评分与 5 档判定。
- 诱骗词规则：强诱骗词（主机名 token + 路径 + 查询，1 词 2 分 / ≥2 词 4 分）与弱诱骗词（命中只记低 1 分一条）；官方域名整条跳过诱骗词判定。
- 联网检查：Google Safe Browsing / VirusTotal 三态情报（可选 key，仅请求头传递）、RDAP 域名年龄、TLS 证书检查（含代理降级）、OpenPhish 本地黑名单缓存（`--update-feeds`）。
- HTTPS→HTTP 跳转降级改为中(2) 分联网证据参与 `risk_score`，不再直接短路判 suspicious；IP 直连跳过跳转跟随并在内网拦截原因中带上解析到的 IP。
- `scripts/setup.py`：交互式配置 GSB/VT key。
- `scripts/deep_scan.py` 与 `check_link.py --deep`：Playwright Chromium 可选深度档，120 秒硬上限，不填表、不点击、不提交。
- 评测与断言测试：`run_static_eval.py`、`compare_blind_v2.py`、`score_eval.py`、`run_full_eval.py`、`test_intel_status_order.py`、`test_tls_budget_order.py`、`test_feeds.py`、`test_deep_scan.py`、`test_deep_entry.py`。

### Evaluation baselines

- 52 条静态题库（`tests/eval_links_20261229.csv`）：`safe 26 / info 1 / suspicious 18 / unknown 7`。
- 190 条全流程题库：good 89 条中 `safe 59 / unknown 30`，0 条误判为 info/suspicious/dangerous；bad 101 条中 `suspicious 87 / info 1 / unknown 13`。

### Known limitations

- OpenPhish 本地缓存目前只有 300 条。
- Google Safe Browsing / VirusTotal 尚未使用真实 key 做完整联调。
- 企业 MITM 环境下的自签证书可能触发 TLS 误报。