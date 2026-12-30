# suspicious-link-checker

可疑链接检测 Agent Skill 与命令行工具：输入一个 URL，输出固定结构的 JSON（5 档 `verdict` + 最多 5 条中文理由 + 各检查项结果）。

## 检测什么

- URL 规范化、手动跟随 3xx 跳转（最多 5 跳、30 秒全局预算、协议白名单、内网地址拦截）。
- 纯离线静态特征：IP 直连、userinfo 混淆、品牌词伪装/形近字与 punycode、疑似随机生成域名、高风险/中风险 TLD、主机名异常、强/弱诱骗词（仅非官方域名）、非标准端口、路径/参数异常等。
- 联网与本地证据：HTTPS→HTTP 降级计分、RDAP 域名年龄、TLS 证书检查（直连失败后可走 `HTTPS_PROXY`/`HTTP_PROXY` 重试）、OpenPhish 本地黑名单缓存。
- 可选情报源：Google Safe Browsing、VirusTotal（分别可配 key，只用请求头传递）。
- 可选深度档：Playwright 无头渲染，检查密码/敏感字段、跨注册域表单 action、第三方脚本域名；不填表、不点击、不提交。

## 不检测什么

- 默认不下载网页正文、不截图、不做页面内容语义判断。
- 静态特征不能给出 `dangerous`；没有正向证据时不会为了“看起来没问题”而给 `safe`。
- 未发现异常不等于安全；情报源 `skipped` 或 `error` 也不代表安全。
- 深度档不会提交表单或输入凭据，也不替代人工判断。

## 快速开始

无需配置 key 即可运行（静态特征、跳转、RDAP、TLS、本地黑名单缓存按可用状态工作）：

```bash
python3 scripts/check_link.py "https://example.com/"
```

更新 OpenPhish 本地缓存（`analyze()` 本身只读缓存，不联网刷新）：

```bash
python3 scripts/check_link.py --update-feeds
```

示例 JSON 输出（示意；联网检查项的状态会随实际运行变化）：

```json
{
  "url": "https://example.com/",
  "final_url": "https://example.com/",
  "verdict": "unknown",
  "reasons": [
    "未发现明显风险特征，但也没有足够的正向证据，无法判定安全。"
  ],
  "checks": {
    "redirects": ["https://example.com/"],
    "intel": {
      "google_safe_browsing": {"status": "skipped"},
      "virustotal": {"status": "skipped"}
    },
    "feeds": {"status": "skipped"},
    "static": {"命中的可疑特征": []},
    "tls": {"status": "skipped"},
    "domain_age": {"status": "skipped"},
    "references": []
  }
}
```

## 可选 key 配置

- Google Safe Browsing：免费额度每天 1 万次，申请地址 `https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com`。
- VirusTotal：免费额度每天 500 次、每分钟 4 次，申请地址 `https://www.virustotal.com/gui/my-apikey`。
- 推荐交互式配置（输入不回显，不写入 shell history）：

```bash
python3 scripts/setup.py
```

配置写入 `~/.config/suspicious-link-checker/config.json`（权限 600），也可用环境变量 `GOOGLE_SAFE_BROWSING_API_KEY` 与 `VIRUSTOTAL_API_KEY` 覆盖（环境变量优先）。

```bash
python3 scripts/check_link.py --show-config
python3 scripts/check_link.py --reset
```

仓库中不包含任何 key 或配置文件。

## 深度档（可选，默认不调用）

需要额外安装 Playwright 与 Chromium：

```bash
pip install playwright
playwright install chromium
```

使用方式：

```bash
python3 scripts/deep_scan.py "https://example.com/"
python3 scripts/check_link.py "https://example.com/" --deep
```

深度档默认先打印安全确认句，需确认后才继续；加 `--yes` 可跳过确认。整体硬上限 120 秒，不填表、不点击、不提交；缺少 playwright 时退出码 3，不影响普通快档使用。

## 评测集与基线

- 52 条静态题库（`tests/eval_links_20261229.csv`）：`safe 26 / info 1 / suspicious 18 / unknown 7`。
- 190 条全流程题库（`tests/eval_links_20261230.csv` + `tests/eval_key_20261230.csv`）：good 89 条为 `safe 59 / unknown 30`，0 条误判为 info/suspicious/dangerous；bad 101 条为 `suspicious 87 / info 1 / unknown 13`。

运行示例：

```bash
python3 tests/run_static_eval.py --in tests/eval_links_20261229.csv --out /tmp/r.csv
python3 tests/score_eval.py --result /tmp/r.csv --key tests/eval_key_20261230.csv
python3 tests/test_intel_status_order.py
python3 tests/test_tls_budget_order.py
python3 tests/test_feeds.py
python3 tests/test_deep_scan.py
python3 tests/test_deep_entry.py
```

## 已知限制

- OpenPhish 本地缓存目前只有 300 条，覆盖率有限。
- Google Safe Browsing / VirusTotal 尚未使用真实 key 做完整联调，仅完成了三态与无 key 流程验证。
- 企业 MITM / 自签证书环境下 TLS 检查可能产生自签或域名不匹配误报。
- RDAP、TLS、情报源均受 30 秒全局预算约束；超时或失败时会降级为 `error`/`skipped`，不会编造结论。

## 关于评测集

`tests/eval_key_*.csv` 是公开答案，用于复现基线；如果需要盲测，请另建一套不可见的题库。