---
name: suspicious-link-checker
display_name: "可疑链接检测"
description: "检查单个 URL 是否可疑或危险（钓鱼、诈骗、短链跳转、假域名、IP 直连、品牌伪装等）。当用户发来一个链接问“这个链接安全吗/能不能点/是不是假的/帮我查一下这个网址”，或要求展开短链、识别风险链接时使用。输出固定结构的 JSON，包含 5 档 verdict（safe/info/suspicious/dangerous/unknown）、中文理由和各项检查结果；已实现 URL 规范化、手动跟随跳转、静态特征评分与 static_verdict() 5 档判定、Google Safe Browsing + VirusTotal 两个情报源（可选 key，均走请求头）、RDAP 域名年龄检查（联网、无 key）；safe 必须有正向证据，dangerous 只由情报源或硬证据给出。"
---

# 可疑链接检测

输入一个 URL 字符串，输出固定结构的 JSON。核心原则：**拿不到结果就写 `unknown`，不编造任何检测结论；情报源、域名年龄、TLS 等检查项各自用三态对象表示：`{"status": "skipped"}`（未查询，如缺 key / 预算不足 / 不适用）/ `{"status": "error"}`（查了但失败/超时/无记录）/ `{"status": "ok", ...}`（成功有数据），其余步骤照常输出。**

## 当前实现阶段

阶段 12 已实现：**步骤 1 URL 规范化 + 步骤 2 手动跟随跳转（含协议白名单） + 步骤 3 Google Safe Browsing / VirusTotal 情报查询（三态） + 步骤 4 静态可疑特征 + 参考信号 + 5 档判级 `static_verdict()` + 步骤 5 RDAP 域名年龄检查 + 步骤 6 TLS 证书检查（含代理降级） + 步骤 7 本地黑名单源 OpenPhish（只读缓存） + 固定输出结构**；另有独立可选的**深度档渲染脚本 `scripts/deep_scan.py`**（不进默认 `analyze()` 流程）。
- **全流程统一预算 30 秒（含跳转、情报、RDAP、TLS）**：`analyze()` 入口设全局 `deadline`（`GLOBAL_BUDGET_SEC = 30`），其中跳转阶段单独设子预算 `REDIRECT_SUBBUDGET_SEC = 15` 秒（`min(全局 deadline, now + 15s)`）；后续步骤共享全局剩余时间；各请求 timeout = `min(单步上限, 剩余预算)`；剩余 ≤1 秒时该步骤直接返回 `{"status": "skipped"}`，`reasons` 不写该步骤的任何结论。
- `checks.static.命中的可疑特征` **只保留纯离线规则**（可复现、不联网）；域名年龄、TLS 证书等联网证据分别放在 `checks.domain_age` / `checks.tls`，但仍参与打分和 verdict（内部 `risk_score`）。
`checks.domain_age` 为三态对象：`{"status": "skipped"}`（没查，例如主机名是 IP 或解析不出注册域）/ `{"status": "error"}`（查了但失败/404/429/超时/该后缀无 RDAP）/ `{"status": "ok", "registration_date": "YYYY-MM-DD", "age_days": N}`。
`checks.intel` 同时包含 `google_safe_browsing` 与 `virustotal` 两项，每项为三态对象：`{"status": "skipped"}`（未配 key、未发请求）/ `{"status": "error"}`（请求了但失败/404/429/超时）/ `{"status": "ok", ...}`（请求成功有数据）。

## API key 配置（可选增强）

- **默认无 key 也能用**：静态特征 + 跳转跟随照样运行，`checks.intel` 两个源均为 `{"status": "skipped"}`；key 只是可选增强（Google Safe Browsing / VirusTotal）。
- 配置文件：`~/.config/suspicious-link-checker/config.json`（目录不存在自动创建，写入后 `chmod 600`；已在 `.gitignore` 中加入 `config.json`、`.config/`、`*.key` 等条目，仓库中不放任何 key 样例明文）。
- 读取优先级：**环境变量 > 配置文件**；变量名不变：`GOOGLE_SAFE_BROWSING_API_KEY`、`VIRUSTOTAL_API_KEY`。同时存在且不同时以环境变量为准，不报错。所有 key 读取统一走 `_get_api_key(name)`。
- 推荐在自己终端运行交互式配置（输入用 `getpass`，不回显、不落 shell history；**不要把 key 贴进对话记录**）：`python3 scripts/setup.py`。
  - 开场白一次说明：不配置也能用（静态特征、跳转、域名年龄、TLS 照常跑），配置后多一层黑名单情报；输入不回显；直接回车=跳过（保留原值），输入 `-`=清空。
  - 分 `[1/2] Google Safe Browsing`（免费，每天 1 万次，申请：`https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com`）与 `[2/2] VirusTotal`（免费，每天 500 次 / 每分钟 4 次，申请：`https://www.virustotal.com/gui/my-apikey`）两节，提示只有 `key: `。
  - 验证中先打印 `… 正在验证（最多 5 秒）`，再打结果：通过 `✓ 验证通过 · 已保存 AIza...9f2`；失败 `✗ 验证失败：<原因> · 未保存`（人话原因，如 HTTP 401 → “key 无效，多半是没复制全”）；回车跳过打印 `—  已跳过（保留原值）`，`-` 打印 `—  已清空`。
  - 结尾打印当前配置、配置文件路径及权限（写入后 `chmod 600`）、`check_link.py --show-config` 查看提示；若同名环境变量已设置，追加“注意：检测到环境变量 <NAME>，它会覆盖上面的配置。”；若两个源都未配置，追加“没配 key 也能用；想要免费黑名单可跑 python3 scripts/check_link.py --update-feeds”。支持 `--reset`；非 tty 环境不崩。
- 命令行入口（`check_link.py`）：
  - `python3 scripts/check_link.py --set-key <gsb|virustotal> <key>`：写入配置文件并立刻验证一次，打印打码确认；加 `--no-verify` 可跳过联网验证（无网环境用）。
  - `python3 scripts/check_link.py --show-config`：打印两个源的「已配置/未配置 + 打码」，绝不打明文。
  - `python3 scripts/check_link.py --reset`（或 `python3 scripts/setup.py --reset`）：清空全部已配置 key。
  - `python3 scripts/check_link.py --update-feeds`：联网拉取 OpenPhish feed 写入本地缓存（超时 10 秒；失败保留旧缓存并给中文提示）。`analyze()` 本身只读缓存、绝不联网刷新。
  - 原用法 `python3 scripts/check_link.py "<url>"` 与输出 JSON 字段保持不变；参数不合法给中文提示。
- key 只放在请求头（GSB：`X-Goog-Api-Key`；VT：`x-apikey`），绝不出现在 URL、日志、异常信息、输出 JSON、reasons 中；异常信息若包含 key 一律脱敏为 `***`。

## 使用方法

```bash
python3 scripts/check_link.py "<url>"
```

- 脚本打印一段 JSON，**原样返回给用户**，不要增删字段、不要改写字段名，也不要自行补充脚本没给出的结论。
- 用户一次给多个链接时，对每个链接各运行一次，逐个输出 JSON。
- 脚本执行失败或超时：仍按下方结构输出，`verdict` 为 `unknown`，`reasons` 写明“检测脚本执行失败，无法完成检查”，不要臆造结果。

## 输出结构（固定）

```json
{
  "url": "原始链接（用户给的原文，不做改写）",
  "final_url": "跟随跳转后的最终地址（没有跳转就与规范化后的地址一致）",
  "verdict": "safe | info | suspicious | dangerous | unknown",
  "reasons": ["中文理由，每条一句话，最多 5 条"],
  "checks": {
    "redirects": ["跳转链"],
    "intel": {
      "google_safe_browsing": {"status": "skipped | error | ok", "matched": false, "threats": []},
      "virustotal": {"status": "skipped | error | ok", "malicious": 0, "suspicious": 0, "harmless": 0, "undetected": 0, "total": 0}
    },
    "feeds": {
      "status": "skipped | error | ok",
      "source": "openphish（仅 ok）",
      "updated_at": "YYYY-MM-DDTHH:MM:SSZ（仅 ok，取缓存文件 mtime）",
      "exact_hit": false,
      "host_hit": false
    },
    "static": { "命中的可疑特征": [] },
    "tls": {
      "status": "skipped | error | ok",
      "not_before": "YYYY-MM-DDTHH:MM:SSZ（仅 ok）",
      "not_after": "YYYY-MM-DDTHH:MM:SSZ（仅 ok）",
      "days_left": 0,
      "issuer": "签发者",
      "subject_alt_names": ["DNS 或 IP SAN"],
      "self_signed": false,
      "hostname_match": true,
      "via_proxy": false,
      "transport_note": "经代理时出现",
      "reason": "仅 error 时有"
    },
    "domain_age": {
      "status": "skipped | error | ok",
      "registration_date": "YYYY-MM-DD（仅 ok）",
      "age_days": 0
    },
    "references": ["参考信号（不计分、不影响 verdict、字符串数组）"]
  }
}
```

## 判级体系（5 档）

| verdict | 等级 | 含义 |
|---|---|---|
| `safe` | A | 必须有正向证据（官方域名名单命中、情报源明确判定干净等），**不得由“没发现异常”推出**；静态阶段只有官方域名且无异常信号（且非明文 HTTP）才可给 `safe` |
| `info` | B | 轻微异常，不足以定性（如明文 HTTP、单个弱信号、无高权重特征的 4~5 分） |
| `suspicious` | C | 多条证据或高权重证据（静态总分 ≥4，或命中至少一条高权重(≥3)且总分 ≥3） |
| `dangerous` | D | **只由情报源或硬证据给出**，静态特征不得给出 `dangerous` |
| `unknown` | U | 信息不足 / 无法解析 / 无可信正向证据（含所有总分 ≤2 的普通域名） |

误差预算（每轮迭代统计）：A→B ≤40%；A→C ≤10%；A→D 0 容忍；任何“风险判成 safe”0 容忍；所有规则修改只能朝更保守方向，不得放松到可能放行。

## 步骤 1：URL 规范化规则（已实现）

- 去掉首尾空白和全角标点（`，。、；：！？“”‘’「」『』（）【】《》` 等，位于首尾直接去掉、成对的出现成对剥除）。ASCII 字符一律先原样保留：原样解析成功就原样返回（`/`、`_`、`#`、`@`、`%`、`.`、`)` 等都可能是链接本身的一部分）；只有原样解析失败时，才从结尾逐个剥掉 ASCII 符号重试（成对括号仅当右括号数量多于左括号时才剥），剥完仍失败则返回原错误。
- 补协议：无协议补 `https://`；`//host/...` 补 `https:`；`http:host` 补成 `http://host`；`host:端口/...` 按 `https://` 处理。
- 协议与主机名转小写；中文/国际化域名转 punycode；IPv6 字面量保留方括号；去掉默认端口（http 的 80、https 的 443）；空路径补 `/`；折叠 `/./`、`/../`。
- 去掉 `#` 片段；去掉跟踪参数（`utm_*` 前缀，以及 `gclid`、`fbclid`、`msclkid`、`spm`、`scm`、`from`、`share_token` 等）、空参数和完全重复的参数；其余参数保持原顺序和原编码。
- 非 `http/https` 协议（`javascript:`、`data:`、`mailto:` 等）或解析不出有效主机名：不进入后续检查，直接输出 `verdict: unknown` 并在 `reasons` 说明原因。

## 步骤 2：跟随跳转规则（已实现）

- 用 `http.client` 手动跟随 3xx（301/302/303/307/308）的 `Location`，不用库的自动跟随，逐跳记录；`Location` 按当前地址解析为绝对地址并去掉 `#` 片段。
- 协议白名单（先检查协议、再发请求）：起始地址和每一跳的目标协议只允许 `http` / `https`。其他协议（`javascript:` `data:` `file:` `gopher:` `ftp:` 等）立即停止、不发请求，`final_url` 保持当前地址，`error` 写“跳转目标协议不受支持：<scheme>”。3xx 响应 `Location` 为空或无法解析也按停止处理（错误写明“跳转响应缺少 Location，已停止”或“跳转目标无法解析，已停止”）。
- `checks.redirects` 按顺序记录完整跳转链（含起始地址）；`final_url` 为停止时的地址。没有跳转时两者都是规范化后的起始地址。
- 全流程上限 30 秒，从 `analyze()` 入口开始计时；跳转阶段单独切出 15 秒子预算（`REDIRECT_SUBBUDGET_SEC = 15`，`redirect_deadline = min(全局 deadline, now + 15s)`），`follow_redirects()` 使用该子预算 deadline；单次请求 timeout = `min(8, 剩余子预算)`；剩余预算 ≤ 1 秒即停止。子预算耗尽时错误为“跳转阶段超过 15 秒子预算，已停止（后续步骤仍会继续）”，`redirects` / `final_url` 按当前地址记录，后续情报/RDAP/TLS/feeds/静态检查继续使用全局 deadline 剩余时间；只有全局预算耗尽才是“检测总耗时超过 30 秒预算，已停止”。
- 跳数上限 5：已跟随 5 跳后若仍要求跳转就停止，`final_url` 记当前地址，`error` 为“跳转次数超过上限”。
- 成环检测：已访问地址集合命中重复立即停止并返回错误（“检测到跳转成环，已停止”）。
- 重试只针对超时、连接被重置，每跳最多重试 1 次；域名不存在、连接被拒、证书错误等秒回错误不重试。
- 内网保护：每一跳的目标主机（含起始地址，域名先解析出的全部地址）若属于 127.0.0.0/8、10/8、172.16/12、192.168/16、169.254/16、0.0.0.0/8、::1、fc00::/7，立即停止、不发请求，错误为“目标为内网地址，已中止（解析到 <IP>）”（取不到解析 IP 时退回“目标为内网地址，已中止”）。
- IP 直连跳过跳转：规范化后主机名是 IPv4/IPv6 字面量（静态必命中高权重「IP 直连」）时不调用 `follow_redirects`，直接 `final_url = normalized`、`redirects = [normalized]`，`reasons` 记「跳转跟随已跳过：IP 直连目标」；其余情报/RDAP/TLS/feeds/静态检查照常。
- 代理降级：直连因网络错误全部失败后，读取环境变量 `HTTPS_PROXY` / `HTTP_PROXY`（含小写）再试一次；仍受跳转 15 秒子预算和以上所有规则约束。用了代理会在 `reasons` 里注明。
- 只读响应头，不下载正文：优先 `HEAD`，返回 405/501 才退回 `GET` 并在读完响应头后立即断开；User-Agent 为 `SuspiciousLinkChecker/0.1 (link-safety-check; header-only probe)`。

## 步骤 4：静态可疑特征规则（已实现，不联网/不做 DNS/不跟随跳转）

固定特征表（权重写死，命中一条记一条中文理由）：

| 权重 | 特征 | 判定条件 |
|---|---|---|
| 高(3) | IP 直连 | 主机名是 IPv4/IPv6 字面量（`http://192.168.1.1/login`） |
| 高(3) | userinfo 混淆 | URL 带 `@` 前的伪装信息（如 `https://apple.com@evil.com.xyz/`） |
| 中(2) | 品牌词伪装 | 注册域主标签含品牌词但不是官方域（如 `paypal-secure.com`、`icbc-login.com`）；品牌词按 `.`、`_`、`-` 分隔词元匹配，品牌及官方域见脚本 `_BRAND_OFFICIAL_DOMAINS`（含 bankofchina/boc/ccb/abc/cmb/alipay/weixin/taobao/jd/pinduoduo/unionpay/paypal/amazon/apple/microsoft/google/meta/facebook/instagram/whatsapp/steam 等） |
| 中(2) | 子域品牌伪装 | 注册域不含品牌词、子域含品牌词且注册域非官方（如 `microsoft.com.login-portal.top`、`www.qq.com.evil-site.xyz`） |
| 中(2) | 疑似随机生成域名 | 非官方域名的注册域主标签满足 `_looks_random_label`（无元音 / 数字占比 >50% / 连续辅音 ≥5，且不含可读词或年份）→ 记中(2) 分，hit 为「疑似随机生成域名」；官方域名不适用本项 |
| 高(3) | 形近字 / punycode 伪装 | 注册域主标签归一化后（punycode 先 IDNA 解码；`0→o 1→l 5→s rn→m vv→w` 及西里尔/希腊形近字映射）等于品牌词但非官方（如 `paypa1-secure.top`、`amaz0n-account.tk`、`xn--paypal-6qa.com`）；仅“确实命中品牌词且注册域非官方”时给分，不能因长得怪就给分。`xn--` 开头的 punycode 标签命中品牌词按本项计高权重 |
| 中(2) | 高风险 TLD | `.top .xyz .click .work .loan .tk .gq .cf .ml`（及 `.buzz .monster .quest .sbs`）计 2 分 |
| 低(1) | 中风险 TLD | `.cc .co .vip .shop .icu .cyou .bid .win .club` 计 1 分；常见 TLD（`.com .net .org .cn .jp .uk .de .gov` 等）0 分 |
| 中(2) | 主机名异常 | 连字符 ≥2 个（punycode `xn--` 标签的连字符不计，按解码后标签长度判断 >30 字符） |
| 中(2)/高(4) | 强诱骗词（仅非官方域名） | 匹配范围为**主机名 token + 路径 + 查询**：主机名按 `.` `_` `-` 分词后匹配（英文按单词边界，中文按子串）；路径/查询先对 `%XX` 做 UTF-8 解码再匹配（非法编码本身记低权重异常）。英文强词：`login verify account secure wallet refund bonus prize password passwd identity confirm reset unlock appeal`；中文强词：`实名 认证 银行卡 微信 支付宝 验证码 退款 中奖 解冻 冻结 申诉 提现 理赔 补贴 红包 支付 绑定 网银 校验`。**同一个词在多处出现只算一次；命中 1 个词计 2 分，≥2 个词计 4 分（4 分视为高权重特征）**；hit 文案标明来源（主机名 / 路径查询 / 两者）。`security / pay / update / signin` 等正常站点常用词不进入强词表。 |
| 低(1) | 弱诱骗词（仅非官方域名） | 弱词：`security pay payment billing update signin logon checkout`，匹配范围同强词（主机名 token + 路径 + 查询）。命中 1 个或多个弱词只记 **低(1) 一条**（不叠加、不升级为 4 分高权重，不参与强词计次），受「低权重合计封顶 2 分」约束；hit 文案为「弱诱骗词（弱词列表）」。 |
| 低(1) | 非标准端口 | 端口不是 80/443 |
| 低(1) | 端口与协议错配 | `http` 用 443 或 `https` 用 80 等（低权重异常） |
| 低(1) | 路径异常 | 解码后路径 >80 字符，或路径/查询含非法 `%` 编码（无法按 UTF-8 解码）；正常中文路径经 UTF-8 解码不计异常 |
| 低(1) | 参数过多 | 查询参数 >8 个 |
| 低(1) | 层级过深 | 主机名层级 >4 层 |
| 高(3) | 新注册域名（仅联网） | RDAP 查到 `age_days <= 7` → 记高(3) 分，理由“域名注册于 <日期>，仅 N 天，新注册域名风险较高。”；**仅在联网流程生效**，静态盲测不联网不触发，`status=error/skipped` 不加分也不写任何年龄结论 |
| 中(2) | 新注册域名（仅联网） | RDAP 查到 `8 <= age_days <= 30` → 记中(2) 分，理由同上；`age_days > 30` 只写参考句“域名注册于 <日期>，已存在 N 天。”不加分；`age_days > 1095`（3 年）且无其它信号时只作参考，**不得据此给 safe** |
| 提示(0) | 明文 HTTP | `http://` → 不加密传输（记为提示并进入 info 级信号，不给 safe） |
| 中(2) | 跳转降级（仅联网） | HTTPS 起步、跳转链中出现 HTTP → 作为联网证据记 中(2) 分加入 `risk_score` / combined 排序（不写入 `checks.static`，静态评测不触发）；`reasons` 保留「起始为 HTTPS 但跳转降级为 HTTP，传输可能被劫持。」；官方域名仅因此 2 分且无其它信号时归 `unknown`，不进 info/suspicious |
| 提示(0) | 短链 | 主机名为短链域名（`bit.ly t.cn url.cn tinyurl.com is.gd goo.gl` 等），只记“短链，需展开”，不算危险 |

说明：

- **低权重(1 分)特征合计最多计 2 分**（命中 4 条低权重特征总分封顶 2），其余高(3)/中(2)照常累加。
- **`checks.static` 字段 = 纯离线可复现规则**：只包含本表特征；域名年龄、TLS 证书等联网证据不写入该列表，分别放在 `checks.domain_age`、`checks.tls`，但同样按权重参与内部 `risk_score` 与 `static_verdict()` 判定（统一按 weight 降序进入 `reasons`）。
- **官方域名整条跳过诱骗词判定**：`_is_official_host` 命中的官方域名不参与主机名诱骗词、路径/查询诱骗词和弱诱骗词计分（官方域名走正向证据分支，诱骗词只用于非官方域名；避免 `paypal.com/us/signin` 等官方登录页被误伤）。
- 注册域计算内置常见多级后缀表（`.com.cn .net.cn .gov.cn .edu.cn .org.cn .gov.uk .edu.cn .co.uk .co.jp .com.au .com.hk .com.tw .nhs.uk .police.uk .sch.uk` 等 80 余项，见脚本 `_TWO_LEVEL_SUFFIXES`），先剥离开头 `www.` 再取 eTLD+1：`www.icbc.com.cn → icbc.com.cn`，`www.gov.cn → gov.cn`，`www.nhs.uk → nhs.uk`；注册域算错视为 bug。
- 随机域名判定（`_looks_random_label`）：仅“无元音 / 数字占比过高（>50%）/ 连续辅音 ≥5”才记，含可读单词或年份（如 `small-blog-2021`）不计。非官方域名命中时计 中(2) 分（hit「疑似随机生成域名」）；`checks.references` 仍保留该参考描述，不冲突；官方域名不计分。
- **`static_verdict(score, high_count, official=False, http_plain=False, https_downgrade=False, serious_count=0)` 是唯一的静态判级入口**（`analyze()` 与 `tests/run_static_eval.py` 均调用它，不允许出现两份逻辑），判定顺序固定：
  1. `official`（官方域名名单命中）分支优先：非明文 HTTP 且权重 ≥2 的命中条数 `serious_count == 0` → `safe`（低权重 1~2 分不再降级，理由照写）；否则 `info`（官方域名不进 suspicious 判定）；
  2. 高权重计数 ≥1 且总分 ≥3 → `suspicious`；
  3. 总分 ≥4 → `suspicious`；
  4. 总分 ≥3 或 `http_plain` → `info`；
  5. 其余 → `unknown`。
  - `https_downgrade` 参数保留以兼容旧调用，但**不再触发短路判 suspicious**；`analyze()` 将 HTTPS→HTTP 降级作为中(2) 分联网证据加入 `risk_score`（进入 combined 排序），是否 suspicious 仍按上述总分规则决定。
  - 官方域名仅因降级得 2 分、无其它静态/联网信号时，`analyze()` 保守归 `unknown`（不进 info/suspicious）。
  - 单条高权重 3 分现在也会进入 `suspicious`（3 分无高权重仍为 `info`）。
  - `dangerous` 不由静态特征给出（留给情报源）；没有正向证据时不得输出 `safe`（`http://` 官方站也只能 `info`）。
- `reasons` 最多 5 条，固定顺序：① 情报命中理由（dangerous/suspicious）② 结论句 ③ 按 weight 降序的静态+联网命中理由（同权重保持原顺序）④ 短链/明文/降级/跳转失败/规范化/情报状态等过程说明；保证 `reasons[:5]` 不截断情报命中与结论句。参考信号不占这 5 条限额。

### HTTP / HTTPS 审查角度

- `http://` 明文 → `info` 级信号“未使用 HTTPS，传输不加密”。
- HTTPS 起步、跳转降级到 HTTP → 记 中(2) 分联网证据（不短路），`reasons` 保留「起始为 HTTPS 但跳转降级为 HTTP，传输可能被劫持。」；需结合其它证据按 `static_verdict` 总分规则定档。
- 端口与协议错配（`http:443` / `https:80`）→ 低权重异常 1 分。
- TLS 证书检查（联网步骤，见步骤 6）：证书过期、域名不匹配、自签、剩余有效期不足 7 天分别计分，写入独立的 `checks.tls`，不进入 `checks.static`；静态评测不联网、不触发。

### 参考信号（reference signals，不计分、不影响 verdict）

只写入 `checks.references`（字符串数组），不进入 `reasons`，不参与打分和 verdict 判定；其中随机生成域名信号同时在静态特征表按非官方域名计 中(2)（`checks.references` 描述仍保留，不冲突）。当前规则：

- 注册域长度 >20 字符 → 记一条；
- 注册域使用多级后缀（`.com.cn` `.co.uk` 等）但整体不常见（不在官方域名单）→ 记一条；
- 常见后缀下主标签含可读单词/年份但长度 ≥20 或数字占比偏高 → 记一条（可读词或年份不算随机域名，不记）。

## 步骤 3：情报查询规则（Google Safe Browsing + VirusTotal，已实现）

环境变量（key 全部只放请求头，绝不拼进 URL、日志、异常信息、输出 JSON 或 reasons）：

| 环境变量 | 用途 |
|---|---|
| `GOOGLE_SAFE_BROWSING_API_KEY` | Google Safe Browsing，请求头 `X-Goog-Api-Key` |
| `VIRUSTOTAL_API_KEY` | VirusTotal，请求头 `x-apikey` |
| `HTTPS_PROXY` / `HTTP_PROXY`（非 key） | 直连失败时的代理降级（见步骤 2） |

- 每个源区分三态：没配 key → `{"status": "skipped"}` 且**绝不发请求**；请求了但失败/404/429/超时 → `{"status": "error"}`；成功有数据 → `{"status": "ok", ...}`。`reasons` 文案跟着状态走：`skipped` **不写任何情报句子**（严禁写“未查到记录”）；`error` 才写“某源查询失败或未收录记录（不代表安全）”；`ok` 且未命中写“某源未命中（不代表一定安全）”。无 key 时 `checks.intel == {"google_safe_browsing": {"status": "skipped"}, "virustotal": {"status": "skipped"}}`。
- **Google Safe Browsing**：POST `threatMatches:find`（key 在 `X-Goog-Api-Key` 请求头），查 `final_url`。命中 `MALWARE` / `SOCIAL_ENGINEERING`（钓鱼）/ `UNWANTED_SOFTWARE` / `POTENTIALLY_HARMFUL_APPLICATION` → `{"status": "ok", "matched": true, "threats": [...]}`，`verdict` 直接 `dangerous`，理由写明来源与威胁类型；未命中 → `{"status": "ok", "matched": false, "threats": []}`；超时 5 秒，失败/403/429 → `{"status": "error"}`。
- **VirusTotal（只 lookup，不提交扫描）**：GET `https://www.virustotal.com/api/v3/urls/{url_id}`，`url_id = urlsafe_base64(url)` 去掉末尾 `=`，key 在 `x-apikey` 请求头；绝不调用 `POST /urls` 提交 URL。解析 `last_analysis_stats` 的 `malicious / suspicious / harmless / undetected`（并给出 `total` 引擎数）。
  - `malicious ≥ 3` → `dangerous`；理由如“VirusTotal 5/92 引擎判定恶意（来源：virustotal）”。
  - `malicious 1~2` 或 `suspicious ≥ 2` → `suspicious`（C 档）。
  - 其余情况不因 VT 升档。
  - 结果为 `{"status": "ok", "malicious": …, "suspicious": …, "harmless": …, "undetected": …, "total": …}`；404（未被收录）/ 429 / 超时 5 秒 / 网络错误 → `{"status": "error"}`，理由写“VirusTotal 查询失败或未收录记录（不代表安全）”；`ok` 且未达阈值写“VirusTotal 未命中（不代表一定安全）”。**查无记录 ≠ 安全，绝不据此给 `safe`**；`skipped` 不写任何情报句子。
- 汇总：`checks.intel` 同时保留两个源；两源都命中时优先 `dangerous`，情报命中理由排在 `reasons` 最前，分别写明来源名与统计数（如“VirusTotal 5/92 引擎判定恶意”），随后是结论句；`dangerous` 只由情报源或硬证据给出，静态特征不得给出。
- 预算：全流程上限 30 秒（含跳转、情报、RDAP、TLS）；两个情报请求各自 timeout = `min(5 秒, 全局剩余预算)`，串行执行；任一源失败只降级为 `{"status": "error"}`，不阻塞另一源与后续步骤；剩余 ≤1 秒时该步骤返回 `{"status": "skipped"}` 且不写情报句子。
- 短链流程：`analyze()` 先 `follow_redirects` 展开，再对 `final_url` 查情报与做静态判级；`reasons` 写明“短链已展开”。
- 明文传输看整个跳转链：`redirects` 中任意一跳是 `http` 即视同明文 → 至少 `info`，`reasons` 写明“跳转链中存在明文 http（第 N 跳）”；HTTPS→HTTP 降级按 `is_https_downgrade` 作为中(2) 分联网证据参与 `risk_score`，不再直接短路判 `suspicious`。


## 步骤 5：RDAP 域名年龄检查（联网、无 key，已实现）

- 查询对象：`final_url` 的**注册域**（复用 `_static_registrable_domain`，不查子域；IP 或解析不出注册域 → `{"status": "skipped"}`）。
- 流程：`GET https://rdap.org/domain/<注册域>`（自动跟随 302 到注册局 RDAP）；失败且剩余预算内用 IANA bootstrap（`https://data.iana.org/rdap/dns.json`）取对应注册局 endpoint 重试一次；bootstrap 结果在内存缓存（`_RDAP_BOOTSTRAP_CACHE`）。
- 超时 5 秒；失败 / 404 / 429 / 无 RDAP 支持的后缀（如 `.tk`）→ `{"status": "error"}`，**绝不当作新域名、绝不写“新域名”结论**。
- 解析：从 `events` 找 `eventAction == "registration"` 的 `eventDate`（ISO 8601，支持 `Z` 后缀），算出 `registration_date` 与 `age_days`（距今天数）。
- 判级（保守，不单凭它给 safe）：
  - `age_days <= 7` → 高(3) 分“新注册域名”；
  - `8 <= age_days <= 30` → 中(2) 分“新注册域名”；
  - `age_days > 30` → 不加分，仅写“域名注册于 <日期>，已存在 N 天。”；
  - `age_days > 1095` 且其它信号都没有 → 只作参考，不给 `safe`；
  - `status=error` / `skipped` → 不加分、不写任何年龄句子。
- `checks.domain_age` 输出三态对象；`reasons` 中年龄句按权重与其它命中理由统一排序，不写入 `checks.static`。
- 预算：受全流程 30 秒上限约束；RDAP 单步 timeout = `min(5 秒, 全局剩余预算)`；剩余 ≤1 秒时返回 `{"status": "skipped"}`，不写年龄结论。
- 静态评测 `tests/run_static_eval.py` 不联网，不调用本检查，52 条静态盲测分布保持不变（safe 26 / info 10 / suspicious 9 / unknown 7）。


## 步骤 6：TLS 证书检查（联网、无 key，已实现）

- 对 `final_url` 的 `host:port` 做 TLS 握手；`http://`、IP 直连、无有效主机名或剩余预算 ≤1 秒 → `{"status": "skipped"}`，`reasons` 不写证书结论。
- 使用 `ssl.create_default_context()` 正常校验；握手失败时在剩余预算内再拉一次**未校验**证书，用于区分「已过期 / 自签 / 域名不匹配 / 纯网络错误」。
- 输出三态对象 `checks.tls`：
  - `{"status": "ok", "not_before": "...", "not_after": "...", "days_left": N, "issuer": "...", "subject_alt_names": [...], "self_signed": bool, "hostname_match": bool}`
  - `{"status": "error", "reason": "..."}`（纯网络/握手失败，未取得证书）
  - `{"status": "skipped"}`
- 判分（联网证据，不进入 `checks.static`，但参与内部 `risk_score` 与 verdict）：
  - 证书已过期（`days_left < 0`）→ 高(3)；
  - 证书域名与主机不匹配（`hostname_match == false`）→ 高(3)；
  - 自签证书（`self_signed == true`）→ 中(2)；
  - 剩余有效期 `< 7` 天且未过期 → 低(1)（文案「剩余有效期不足 7 天（剩余 N 天）」）；
  - 握手失败（非证书原因）→ 不加分，只在 `reasons` 写说明。
- 超时 5 秒（`min(5 秒, 全局剩余预算)`），受全流程 30 秒上限约束；任何失败只降级，不中断其它步骤。
- **代理策略与 `follow_redirects` 对齐**：先直连；网络类失败后读 `HTTPS_PROXY` / `HTTP_PROXY`（含小写），经 HTTP CONNECT 隧道重试一次（`http.client.HTTPSConnection` + `set_tunnel` + `ssl` context，从 `conn.sock.getpeercert()` 取证书）；仍失败则返回 `error`。证书校验类错误（过期/自签/域名不匹配）不触发代理。校验失败后的“未校验证书重拉”走同一路径（直连或代理）。
- 返回对象增加 `via_proxy`（是否经代理取得证书）；经代理尝试时带 `transport_note`，`analyze()` 会写入 `reasons` 过程说明。
- 静态评测不联网、不调用本检查，52 条静态盲测分布保持不变（safe 26 / info 10 / suspicious 9 / unknown 7）。


## 步骤 7：本地黑名单源 OpenPhish（免 key，已实现）

- 源：`GET https://openphish.com/feed.txt`（纯文本，每行一个钓鱼 URL）。
- 缓存文件：`~/.cache/suspicious-link-checker/feed_openphish.txt`，以文件 `mtime` 作为抓取时间（`updated_at`，UTC ISO 8601）。
- **`analyze()` 只读缓存，绝不联网刷新**；缓存不存在或超过 24 小时 → `checks.feeds = {"status": "skipped"}`，`reasons` 写一句「本地黑名单缓存缺失 / 已过期，未做本地黑名单匹配」。
- CLI `--update-feeds`：联网拉取写入缓存，超时 10 秒；失败保留旧缓存并给中文提示。缓存文件读一次后按 path+mtime 在进程内缓存为 set，后续查询直接复用。
- 匹配（保守）：规范化后比较，统一小写、去主机末尾点、punycode 形态与 `normalize_url` 输出一致。
  - 完整 URL 完全一致 → **高置信**：`verdict` 直接 `dangerous`，`reasons` 最前写「OpenPhish 本地黑名单精确命中该链接（来源：openphish）」。
  - 仅主机名一致（同 host 不同路径）→ **中等置信**：记 中(2) 分参与 `risk_score`，再由 `static_verdict()` 判定。
- `checks.feeds` 三态：`{"status":"ok","source":"openphish","updated_at":"...","exact_hit":bool,"host_hit":bool}` / `{"status":"skipped"}` / `{"status":"error"}`。
- 属于联网证据（本地缓存源），**不写入 `checks.static`**；exact 命中直接 dangerous，host 命中参与 `risk_score`。
- 静态评测不联网、不读 feed 缓存，52 条静态盲测分布保持不变（safe 26 / info 10 / suspicious 9 / unknown 7）。

## 评测与联调脚本（已实现）

- 题库命名约定：`tests/eval_links_<date>.csv`（`id,url`）与 `tests/eval_key_<date>.csv`（`id,url,expected,category`）。
- 静态评测（不联网）：`python3 tests/run_static_eval.py --in tests/eval_links_20261229.csv --out /tmp/result.csv`（默认自动找最新 `eval_links_*.csv`；输出列 `id,url,verdict,score,hits,references`）。
- 通用对账：`python3 tests/compare_blind_v2.py --in <result.csv> --out <compare.csv> [--key <key.csv>] [--old <baseline_v3.csv>] [--date <date>]`；缺 key 文件时 `expected` 留空并中文提示，不猜标签。
- 等级偏移统计：`python3 tests/score_eval.py --result <result.csv> --key <key.csv> [--out <scored.csv>]`，输出 A→B / A→C / A→D / A→U、风险→safe 违规数、good 的 info+suspicious 列表、bad 的 unknown 列表，并写逐条合并 CSV。
- 全流程联调（联网）：`python3 tests/run_full_eval.py --in <csv> --out <out.csv> [--date <date>]`，对每条运行 `analyze()`，输出 verdict、final_url、耗时、intel/feeds/domain_age/tls 各源状态、跳转数与 reasons。
- 固定静态盲测基线（`tests/eval_links_20261229.csv` 52 条）：safe 26 / info 10 / suspicious 9 / unknown 7；每次改动后必须保持不变。现有断言测试：`tests/test_intel_status_order.py`、`tests/test_tls_budget_order.py`、`tests/test_feeds.py`、`tests/test_deep_scan.py`。

## 深度档渲染（独立脚本，可选，默认不调用）

- 位置：`scripts/deep_scan.py`；`check_link.py` 的默认 `analyze()` **不调用**它。
- 用法：`python3 scripts/deep_scan.py "<url>" [--timeout 120] [--yes]`。依赖可选：`import playwright` 失败时打印中文提示「深度档需要 playwright：pip install playwright && playwright install chromium」，退出码 3，其他功能不受影响。
- 安全确认：启动前打印「该档会真实渲染并执行页面脚本，可能较慢（最多 120 秒），期间不会提交任何表单。」，用户显式确认后才继续；`--yes` 跳过确认。
- 浏览器：Chromium headless；只允许 http/https；对每个请求主机做与 `follow_redirects` 相同的内网地址拦截（127/8、10/8、172.16/12、192.168/16、169.254/16、0.0.0.0/8、::1、fc00::/7），命中则 abort 并中止；abort `image`/`media`/`font` 请求，保留 `script`/`document`。
- 等待：等 `DOMContentLoaded` 或 `input[type=password]` 出现，先到即可，不等 `load`，上限 15 秒，超时取当前 DOM；整体硬上限 120 秒，超时强制关闭浏览器并返回已有/错误结果。
- 输出（`checks.deep` 语义）：`{"status":"ok","rendered":true,"waited_ms":N,"title":"...","password_fields":N,"sensitive_fields":[...],"forms":[{"action":"绝对地址或空","fields":[...],"same_registrable_domain":bool}],"third_party_scripts":["域名"],"final_url":"...","note":"未填表、未点击、未提交"}`，或 `{"status":"error","reason":"..."}` / `{"status":"skipped"}`；完整结果顶层带 `"deep": true` 与 `risk: {score, high_count, hits}`。
- 判分（联网证据，不写 `checks.static`）：有密码/银行卡/身份证字段且表单 action 指向非注册域 → 高(3)；仅表单 action 非注册域（无敏感字段）→ 中(2)；存在大量第三方脚本（≥5 个域名）→ 只写 reasons 说明，不加分。
- 安全红线：不填任何表单、不点击、不提交、不下载文件、不输入凭据；只读取渲染后的 DOM。测试：`python3 tests/test_deep_scan.py`（本地假钓鱼页高(3)、普通页不误报、仅非注册域表单中(2)、内网目标零请求拦截、超时截断、未装 playwright 退出码 3）。
- **主入口接入（可选）**：`python3 scripts/check_link.py "<url>" --deep [--yes] [--timeout 120]`。先照常跑 `analyze()`（快档 30 秒预算不变），再追加 `deep_scan`（独立 120 秒硬上限，不与快档共享预算）；输出仍是原 JSON 结构，追加顶层 `"deep": true` 与 `checks.deep`。
  - verdict 合并按严重度 `safe < unknown < info < suspicious < dangerous` 取更严重一档；深度档 `error/skipped` 时保留快档 verdict。
  - reasons：深度档命中理由排最前（与情报命中同级），保留快档结论句，总长仍 ≤5（`deep_scan` 自己的结论句不重复加入）。
  - 确认：不加 `--yes` 时先打印「该档会真实渲染并执行页面脚本，可能较慢（最多 120 秒），期间不会提交任何表单。」并等 y/N；非 tty 且未给 `--yes` 时不跑深度档，`checks.deep = {"status":"skipped","reason":"需要 --yes 确认"}`，快档结果照常输出。
  - 缺 playwright：stderr 打印中文提示，`checks.deep = {"status":"error","reason":"缺少 playwright"}`，快档 JSON 照常输出、退出码 0；深度档超时、内网拦截等错误同样只降级深度档，不影响快档结果与退出码。测试：`python3 tests/test_deep_entry.py`。

## 后续步骤（待实现）

| 步骤 | 脚本函数 | 写入字段 |
|---|---|---|
| （暂无） | — | — |

扩展时只填对应函数，不改输出字段和结构；任何一步失败只降级为 `unknown` / `{"status": "error"}` / `{"status": "skipped"}`，不中断其余步骤。