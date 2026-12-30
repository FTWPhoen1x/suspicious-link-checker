#!/usr/bin/env python3
"""可疑链接检测（阶段 1：URL 规范化 + 固定输出结构）

用法:
    python3 check_link.py "<url>"

输出一段 JSON（结构固定，字段见 SKILL.md）。
阶段 1 只实现步骤 1（URL 规范化）；步骤 2~4 为占位函数，返回空结果，
verdict 固定为 unknown，不编造任何检测结论。
"""

import base64
import datetime
import http.client
import ipaddress
import json
import os
import posixpath
import re
import socket
import ssl
import sys
import tempfile
import time
import unicodedata
import urllib.error
import urllib.request
from pathlib import Path
from urllib.parse import quote, urldefrag, unquote, unquote_to_bytes, urljoin, urlsplit, urlunsplit

# ---------------------------------------------------------------------------
# 常量
# ---------------------------------------------------------------------------

# 常见跟踪/营销参数（精确匹配，小写比较）以及 utm_ 前缀
TRACKING_PARAMS = {
    "gclid", "gbraid", "wbraid", "fbclid", "msclkid", "yclid", "twclid",
    "mc_cid", "mc_eid", "igshid", "spm", "scm", "from", "share_token",
    "_ga", "_gl", "_hsenc", "_hsmi", "mkt_tok", "si",
}
TRACKING_PREFIXES = ("utm_",)

SCHEME_RE = re.compile(r"^([a-zA-Z][a-zA-Z0-9+.\-]*):")
# 全角标点（不可能出现在 URL 中）：位于首尾直接去掉，成对的成对剥除
FULLWIDTH_PUNCT_RANGES = (
    (0x2010, 0x2027),  # — – ‘ ’ “ ” … 等
    (0x2030, 0x205E),
    (0x3000, 0x303F),  # 、。〈〉《》「」『』【】〔〕 等
    (0xFF01, 0xFF0F),
    (0xFF1A, 0xFF20),
    (0xFF3B, 0xFF40),
    (0xFF5B, 0xFF65),
    (0x00B7, 0x00B7),
    (0x30FB, 0x30FB),
)
FULLWIDTH_PAIRS = {
    "「": "」", "『": "』", "（": "）", "【": "】", "《": "》", "〈": "〉",
    "“": "”", "‘": "’", "〔": "〕", "〖": "〗", "［": "］", "｛": "｝",
}
# ASCII 符号：仅在原样解析失败时，才从结尾逐个剥掉重试
ASCII_SYMBOLS = set("!\"#$%&'()*+,-./:;<=>?@[\\]^_`{|}~")
ASCII_BRACKET_OPEN = {")": "(", "]": "[", "}": "{"}


def _is_fullwidth_punct(ch: str) -> bool:
    cp = ord(ch)
    return any(lo <= cp <= hi for lo, hi in FULLWIDTH_PUNCT_RANGES)


# ---- 步骤 2：跟随跳转 ----
REDIRECT_LIMIT = 5              # 跳数上限
REDIRECT_SUBBUDGET_SEC = 15.0   # 跳转阶段子预算（从全流程总预算中单独切出）
GLOBAL_BUDGET_SEC = 30.0        # 全流程总预算（含跳转、情报、RDAP、TLS），在 analyze() 入口计时
TOTAL_BUDGET_SEC = GLOBAL_BUDGET_SEC  # 兼容旧引用
REQUEST_TIMEOUT_SEC = 8.0       # 单次请求 timeout 上限
MIN_REMAINING_SEC = 1.0         # 剩余预算 <= 1 秒即停止
MAX_RETRIES = 1                 # 超时/连接重置最多重试 1 次
REDIRECT_STATUSES = {301, 302, 303, 307, 308}
USER_AGENT = "SuspiciousLinkChecker/0.1 (link-safety-check; header-only probe)"

# 内网地址段：每跳目标主机命中即中止，不发请求
_PRIVATE_NETWORKS = [
    ipaddress.ip_network("127.0.0.0/8"),
    ipaddress.ip_network("10.0.0.0/8"),
    ipaddress.ip_network("172.16.0.0/12"),
    ipaddress.ip_network("192.168.0.0/16"),
    ipaddress.ip_network("169.254.0.0/16"),
    ipaddress.ip_network("0.0.0.0/8"),
    ipaddress.ip_network("::1/128"),
    ipaddress.ip_network("fc00::/7"),
]

# 最近一次 follow_redirects 的传输方式说明（仅用到代理时非空）
_LAST_TRANSPORT_NOTE = None


def get_transport_note():
    return _LAST_TRANSPORT_NOTE


# ---------------------------------------------------------------------------
# 步骤 1：URL 规范化
# ---------------------------------------------------------------------------

def _strip_wrapping(raw: str) -> str:
    """只剥全角标点：位于首尾的直接去掉，成对的成对剥除；ASCII 字符一律不动。"""
    s = raw.strip()
    while True:
        before = s
        while s and _is_fullwidth_punct(s[0]):
            s = s[1:]
        while s and _is_fullwidth_punct(s[-1]):
            s = s[:-1]
        # 成对的成对剥除（如 「链接」、（链接））
        while len(s) >= 2 and s[0] in FULLWIDTH_PAIRS and s[-1] == FULLWIDTH_PAIRS[s[0]]:
            s = s[1:-1]
        s = s.strip()
        if s == before:
            break
    return s


def _has_valid_host(netloc: str, hostname: str) -> bool:
    if not hostname:
        return False
    h = hostname.strip("[]")
    if h.lower() == "localhost":
        return True
    try:
        ipaddress.ip_address(h)
        return True
    except ValueError:
        pass
    # 域名至少含一个点，且标签合法
    if "." not in h or len(h) > 253:
        return False
    labels = h.rstrip(".").split(".")
    if any(not label or len(label) > 63 for label in labels):
        return False
    if not re.match(r"^[a-z0-9\u00a1-\uffff-]+$", labels[-1]):
        return False
    return True


def _normalize_once(s: str):
    """对给定的字符串做一次解析+规范化，返回 (normalized, error)。"""
    # 处理协议
    m = SCHEME_RE.match(s)
    if s.startswith("//"):
        s = "https:" + s
    elif m and not re.match(r"^https?://", s, re.IGNORECASE):
        scheme = m.group(1).lower()
        if scheme in ("http", "https"):
            # 形如 http:example.com 的漏写斜杠
            rest = s[len(m.group(0)):].lstrip("/")
            s = scheme + "://" + rest
        elif scheme in ("javascript", "data", "vbscript", "file", "mailto", "tel"):
            return None, "链接不是 http/https 网页地址（协议为 %s），不在检测范围" % scheme
        else:
            # 未知协议：可能是 host:port（如 example.com:8080/x）
            if re.match(r"^[a-zA-Z0-9.\-]+:\d+([/?#]|$)", s):
                s = "https://" + s
            else:
                return None, "链接协议 %s 不受支持，仅支持 http/https" % scheme
    elif not m:
        s = "https://" + s

    try:
        parts = urlsplit(s)
    except ValueError:
        return None, "链接格式无法解析"

    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        return None, "链接协议 %s 不受支持，仅支持 http/https" % scheme

    # 主机名：小写 + IDN 转 punycode
    hostname = parts.hostname
    if not _has_valid_host(parts.netloc, hostname):
        return None, "链接缺少有效的主机名，无法解析"

    host = hostname.rstrip(".") if "." in hostname else hostname
    try:
        host_ascii = host.encode("idna").decode("ascii").lower()
    except UnicodeError:
        host_ascii = host.lower()

    # 端口：去掉默认端口
    try:
        port = parts.port
    except ValueError:
        return None, "链接端口不合法，无法解析"
    # IPv6 字面量在 URL 里必须保留方括号，否则 netloc 无法解析回 IPv6 地址
    try:
        if isinstance(ipaddress.ip_address(host_ascii), ipaddress.IPv6Address):
            host_out = "[%s]" % host_ascii
        else:
            host_out = host_ascii
    except ValueError:
        host_out = host_ascii
    if port is not None and not (
        (scheme == "http" and port == 80) or (scheme == "https" and port == 443)
    ):
        netloc = "%s:%d" % (host_out, port)
    else:
        netloc = host_out
    if parts.username:
        userinfo = parts.username + (":" + parts.password if parts.password else "")
        netloc = userinfo + "@" + netloc

    # 路径：空路径补 "/"，折叠 "." ".."
    path = parts.path or "/"
    if ".." in path.split("/") or "/./" in path or path.startswith("./"):
        trailing = path.endswith("/")
        path = posixpath.normpath(path)
        if not path.startswith("/"):
            path = "/" + path
        if trailing and not path.endswith("/"):
            path += "/"

    # 查询串：去掉跟踪参数、空参数与完全重复的参数
    kept = []
    seen = set()
    for item in parts.query.split("&"):
        if not item:
            continue
        key = item.split("=", 1)[0].lower()
        if not key:
            continue
        if key in TRACKING_PARAMS or key.startswith(TRACKING_PREFIXES):
            continue
        if item in seen:
            continue
        seen.add(item)
        kept.append(item)
    query = "&".join(kept)

    # 去掉片段（# 之后的内容不会发送到服务器）
    normalized = urlunsplit((scheme, netloc, path, query, ""))
    return normalized, None


def normalize_url(raw: str):
    """规范化 URL。

    返回 (normalized_url, changed, error)。
    error 非空表示无法规范化（normalized_url 此时为原串，verdict 应为 unknown）。
    """
    original = raw
    s = _strip_wrapping(raw)
    if not s:
        return original, False, "链接为空，无法解析"

    # 先按原样解析：成功就原样返回，不再改动首尾任何字符
    normalized, error = _normalize_once(s)
    if error is None:
        return normalized, normalized != original.strip(), None

    # 原样解析失败：从结尾逐个剥掉 ASCII 符号，每剥一个重新解析一次，成功即停
    first_error = error
    cur = s
    while cur and cur[-1] in ASCII_SYMBOLS:
        last = cur[-1]
        # 成对括号只在右括号数量多于左括号时才剥
        if last in ASCII_BRACKET_OPEN and cur.count(last) <= cur.count(ASCII_BRACKET_OPEN[last]):
            break
        cur = cur[:-1]
        if not cur:
            break
        normalized, error = _normalize_once(cur)
        if error is None:
            return normalized, normalized != original.strip(), None

    # 剥完了仍不行：返回原来的错误
    return original, False, first_error


# ---------------------------------------------------------------------------
# 步骤 2：手动跟随跳转（不用自动跟随，逐跳记录）
# ---------------------------------------------------------------------------

def _ip_is_internal(ip_str: str) -> bool:
    try:
        ip = ipaddress.ip_address(ip_str.split("%")[0])
    except ValueError:
        return False
    if isinstance(ip, ipaddress.IPv6Address) and ip.ipv4_mapped is not None:
        ip = ip.ipv4_mapped
    return any(ip.version == net.version and ip in net for net in _PRIVATE_NETWORKS)


def _target_is_internal(host: str) -> bool:
    """目标主机（IP 字面量或解析后的全部地址）是否属于内网段。域名解析失败抛 socket.gaierror。"""
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return _ip_is_internal(h)
    except ValueError:
        pass
    infos = socket.getaddrinfo(h, None)
    return any(_ip_is_internal(info[4][0]) for info in infos)


def _internal_resolved_ip(host: str):
    """返回命中内网段的解析 IP（用于拦截原因文案）；取不到返回 None。"""
    h = host.strip("[]")
    try:
        ipaddress.ip_address(h)
        return h if _ip_is_internal(h) else None
    except ValueError:
        pass
    try:
        infos = socket.getaddrinfo(h, None)
    except Exception:
        return None
    for info in infos:
        ip = info[4][0]
        if _ip_is_internal(ip):
            return ip
    return None


def _split_http_target(url: str):
    """拆成 (scheme, host, port, path_with_query)；不是合法 http/https 地址返回 None。"""
    try:
        parts = urlsplit(url)
        scheme = parts.scheme.lower()
        if scheme not in ("http", "https") or not parts.hostname:
            return None
        port = parts.port or (443 if scheme == "https" else 80)
    except ValueError:
        return None
    path = parts.path or "/"
    if parts.query:
        path += "?" + parts.query
    return scheme, parts.hostname, port, path


def _visit_key(url: str):
    t = _split_http_target(url)
    if t is None:
        return ("raw", url)
    scheme, host, port, path = t
    return (scheme, host.lower().rstrip("."), port, path)


def _make_conn(scheme, host, port, timeout, proxy=None):
    if proxy:
        p = urlsplit(proxy)
        phost = p.hostname
        pport = p.port or (443 if p.scheme == "https" else 80)
        if scheme == "https":
            conn = http.client.HTTPSConnection(phost, pport, timeout=timeout)
            conn.set_tunnel(host, port)
            return conn
        return http.client.HTTPConnection(phost, pport, timeout=timeout)
    if scheme == "https":
        return http.client.HTTPSConnection(host, port, timeout=timeout)
    return http.client.HTTPConnection(host, port, timeout=timeout)


def _request_path(scheme, host, port, path, proxy=None):
    if proxy and scheme == "http":
        netloc = ("[%s]" % host) if ":" in host else host
        if port != 80:
            netloc += ":%d" % port
        return "http://%s%s" % (netloc, path)
    return path


def _probe_once(target, timeout, proxy=None):
    """发一次请求并只读响应头（优先 HEAD，405/501 才退回 GET 并读到响应头就断开）。

    返回 (status, location, error_kind, error_msg)；error_kind 为 None 表示成功。
    """
    scheme, host, port, path = target
    req_path = _request_path(scheme, host, port, path, proxy)
    headers = {
        "User-Agent": USER_AGENT,
        "Accept": "*/*",
        "Connection": "close",
    }
    try:
        for method in ("HEAD", "GET"):
            # socket.create_connection 会依次尝试 getaddrinfo 返回的每个地址，
            # 每个地址各用一次 timeout；这里把单次请求 timeout 分摊到各地址，
            # 避免多 IP 站点把 8 秒请求拖成几十秒、吃穿全流程预算。
            if proxy:
                conn_timeout = timeout
            else:
                infos = socket.getaddrinfo(host, port, type=socket.SOCK_STREAM)
                conn_timeout = max(0.1, timeout / max(1, len(infos)))
            conn = _make_conn(scheme, host, port, conn_timeout, proxy)
            try:
                conn.connect()
                if conn.sock is not None:
                    conn.sock.settimeout(timeout)
                conn.request(method, req_path, headers=headers)
                resp = conn.getresponse()  # 只解析状态行和响应头，不读正文
                status = resp.status
                loc = resp.getheader("Location")
            finally:
                conn.close()  # 不下载正文，读完头立即断开
            if method == "HEAD" and status in (405, 501):
                continue
            return status, loc, None, None
    except (socket.timeout, TimeoutError):
        return None, None, "timeout", "请求超时"
    except ConnectionResetError:
        return None, None, "reset", "连接被重置"
    except socket.gaierror:
        return None, None, "dns", "域名无法解析：%s" % host
    except ConnectionRefusedError:
        return None, None, "refused", "连接被拒绝"
    except ssl.SSLError as exc:
        return None, None, "ssl", "TLS/证书错误：%s" % (getattr(exc, "verify_message", None) or getattr(exc, "reason", None) or str(exc))
    except http.client.HTTPException as exc:
        return None, None, "other", "HTTP 协议错误：%s" % (str(exc) or type(exc).__name__)
    except OSError as exc:
        return None, None, "other", "网络错误：%s" % exc
    return None, None, "other", "未知网络错误"


def _env_proxy_for(scheme: str):
    """直连失败后读取环境变量代理，返回 (变量名, 代理URL) 或 (None, None)。"""
    for name in ("HTTPS_PROXY", "https_proxy", "HTTP_PROXY", "http_proxy"):
        val = os.environ.get(name, "").strip()
        if not val:
            continue
        url = val if "://" in val else "http://" + val
        if urlsplit(url).hostname:
            return name, url
    return None, None


def _follow_flow(start_url: str, deadline: float, proxy=None):
    """一次完整的跳转跟随，返回 (final_url, chain, error, err_type)。

    err_type: None（成功） / "network"（网络层失败，可降级代理重试） / "policy"（规则中止）
    """
    current = start_url
    chain = [current]
    visited = {_visit_key(current)}
    hops = 0

    while True:
        # 总预算守卫：剩余 <= 1 秒就停止
        remaining = deadline - time.monotonic()
        if remaining <= MIN_REMAINING_SEC:
            return current, chain, "检测总耗时超过 30 秒预算，已停止", "policy"

        # 协议白名单：起始地址与每一跳都只允许 http / https
        try:
            cur_scheme = urlsplit(current).scheme.lower()
        except ValueError:
            return current, chain, "跳转地址无法解析：%s" % current, "policy"
        if cur_scheme not in ("http", "https"):
            return current, chain, "跳转目标协议不受支持：%s" % cur_scheme, "policy"

        target = _split_http_target(current)
        if target is None:
            return current, chain, "跳转地址无法解析：%s" % current, "policy"

        # 内网保护：目标主机命中内网段时立即中止，不发请求
        try:
            internal = _target_is_internal(target[1])
        except socket.gaierror:
            return current, chain, "域名无法解析：%s" % target[1], "network"
        if internal:
            resolved_ip = _internal_resolved_ip(target[1])
            if resolved_ip:
                return current, chain, "目标为内网地址，已中止（解析到 %s）" % resolved_ip, "policy"
            return current, chain, "目标为内网地址，已中止", "policy"

        # 单跳请求：仅超时/连接被重置重试，最多 1 次
        attempt = 0
        while True:
            remaining = deadline - time.monotonic()
            if remaining <= MIN_REMAINING_SEC:
                return current, chain, "检测总耗时超过 30 秒预算，已停止", "policy"
            timeout = min(REQUEST_TIMEOUT_SEC, remaining)
            status, loc, kind, msg = _probe_once(target, timeout, proxy)
            if kind is None:
                break
            if kind in ("timeout", "reset") and attempt < MAX_RETRIES:
                attempt += 1
                continue
            return current, chain, msg, "network"

        # 3xx：手动解析 Location 下一跳，先过协议白名单再发请求
        if status in REDIRECT_STATUSES:
            loc_raw = (loc or "").strip()
            if not loc_raw:
                return current, chain, "跳转响应缺少 Location，已停止", "policy"
            try:
                next_url = urldefrag(urljoin(current, loc_raw))[0]
                next_scheme = urlsplit(next_url).scheme.lower()
            except ValueError:
                return current, chain, "跳转目标无法解析，已停止", "policy"
            if next_scheme not in ("http", "https"):
                return current, chain, "跳转目标协议不受支持：%s" % next_scheme, "policy"
            if hops >= REDIRECT_LIMIT:
                return current, chain, "跳转次数超过上限", "policy"
            key = _visit_key(next_url)
            if key in visited:
                return current, chain, "检测到跳转成环，已停止", "policy"
            hops += 1
            visited.add(key)
            chain.append(next_url)
            current = next_url
            continue

        # 非跳转响应：到达目的地
        return current, chain, None, None


def follow_redirects(normalized_url: str, deadline=None):
    """手动跟随 3xx 跳转，返回 (final_url, redirects, error)。

    redirects 为按顺序记录的完整跳转链（含起始地址）；使用代理时通过
    get_transport_note() 给出说明。deadline 为全流程共享的 monotonic 截止时间。
    """
    global _LAST_TRANSPORT_NOTE
    _LAST_TRANSPORT_NOTE = None
    if deadline is None:
        deadline = time.monotonic() + GLOBAL_BUDGET_SEC

    final_url, chain, error, err_type = _follow_flow(normalized_url, deadline, proxy=None)
    if error is None or err_type != "network":
        return final_url, chain, error

    # 直连全部失败后读取环境变量代理再试一次；同一 30 秒预算、同一套规则
    start_target = _split_http_target(normalized_url)
    scheme = start_target[0] if start_target else "https"
    env_name, proxy = _env_proxy_for(scheme)
    if not proxy:
        return final_url, chain, error

    p_final, p_chain, p_error, _ = _follow_flow(normalized_url, deadline, proxy=proxy)
    if p_error is None:
        _LAST_TRANSPORT_NOTE = "直连失败，已通过环境变量 %s 的代理完成跳转跟随。" % env_name
    else:
        _LAST_TRANSPORT_NOTE = "直连失败，改用环境变量 %s 的代理重试后仍失败（%s）。" % (env_name, p_error)
    return p_final, p_chain, p_error


# Google Safe Browsing（第一个情报源）
GSB_ENDPOINT = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
GSB_TIMEOUT = 5
GSB_THREAT_TYPES = [
    "MALWARE", "SOCIAL_ENGINEERING", "UNWANTED_SOFTWARE",
    "POTENTIALLY_HARMFUL_APPLICATION",
]


# VirusTotal（第二个情报源，只做 lookup，不提交 URL 扫描）
VT_ENDPOINT = "https://www.virustotal.com/api/v3/urls/"
VT_TIMEOUT = 5


def _vt_url_id(url: str) -> str:
    """VirusTotal URL id：urlsafe_base64(url) 去掉末尾 '='。"""
    return base64.urlsafe_b64encode(url.encode("utf-8")).decode("ascii").rstrip("=")


# ---------------------------------------------------------------------------
# API key 配置：环境变量 > 配置文件 (~/.config/suspicious-link-checker/config.json)
# ---------------------------------------------------------------------------

CONFIG_FILENAME = "config.json"
SOURCE_TO_ENV = {
    "gsb": "GOOGLE_SAFE_BROWSING_API_KEY",
    "virustotal": "VIRUSTOTAL_API_KEY",
}
SOURCE_LABELS = {
    "gsb": "Google Safe Browsing",
    "virustotal": "VirusTotal",
}
_ENV_TO_SOURCE = {v: k for k, v in SOURCE_TO_ENV.items()}


def _config_path():
    """配置文件路径：~/.config/suspicious-link-checker/config.json。"""
    return Path(os.path.expanduser("~")) / ".config" / "suspicious-link-checker" / CONFIG_FILENAME


def _load_config():
    """读取配置文件；不存在/损坏/类型不对一律当作空配置，不抛异常。"""
    path = _config_path()
    try:
        with path.open("r", encoding="utf-8") as f:
            data = json.load(f)
        return data if isinstance(data, dict) else {}
    except Exception:
        return {}


def _save_config(cfg: dict):
    """写入配置文件，目录 700、文件 600 权限（先建目录再写，写后 chmod）。"""
    path = _config_path()
    path.parent.mkdir(parents=True, exist_ok=True)
    try:
        os.chmod(str(path.parent), 0o700)
    except OSError:
        pass
    tmp = path.with_name(path.name + ".tmp")
    with tmp.open("w", encoding="utf-8") as f:
        json.dump(cfg, f, ensure_ascii=False, indent=2)
        f.write("\n")
    os.chmod(str(tmp), 0o600)
    os.replace(str(tmp), str(path))
    os.chmod(str(path), 0o600)


def _canonical_source(name: str):
    """把 gsb/virustotal 或环境变量名统一成环境变量名，未知返回 None。"""
    if not isinstance(name, str):
        return None
    n = name.strip()
    if n in _ENV_TO_SOURCE:
        return n
    if n.lower() in SOURCE_TO_ENV:
        return SOURCE_TO_ENV[n.lower()]
    return None


def _get_api_key(name: str) -> str:
    """统一读取 API key：环境变量优先，其次配置文件。

    name 可以是 GOOGLE_SAFE_BROWSING_API_KEY / VIRUSTOTAL_API_KEY，也可以是 gsb / virustotal。
    环境变量与配置文件同时存在且不同时，以环境变量为准，不报错。
    """
    env_name = _canonical_source(name)
    if not env_name:
        return ""
    env_val = os.environ.get(env_name, "").strip()
    if env_val:
        return env_val
    val = _load_config().get(env_name)
    return val.strip() if isinstance(val, str) else ""


def set_api_key(source: str, key: str) -> bool:
    """写入一个源的 key 到配置文件（不改环境变量）。"""
    env_name = _canonical_source(source)
    if not env_name:
        return False
    cfg = _load_config()
    cfg[env_name] = key.strip()
    _save_config(cfg)
    return True


def clear_api_key(source: str) -> bool:
    """清空一个源的 key（删除配置项）。"""
    env_name = _canonical_source(source)
    if not env_name:
        return False
    cfg = _load_config()
    if env_name in cfg:
        del cfg[env_name]
    _save_config(cfg)
    return True


def reset_api_keys():
    """清空全部已配置 key。"""
    _save_config({})


def _mask_key(key: str) -> str:
    """打码显示 key（如 abcd...xyz），绝不输出明文。"""
    if not key:
        return ""
    if len(key) <= 8:
        return "*" * len(key)
    return key[:4] + "..." + key[-3:]


def get_config_status():
    """返回每个源的配置状态与打码后的值（不暴露明文）。"""
    out = {}
    for source, label in SOURCE_LABELS.items():
        env_name = SOURCE_TO_ENV[source]
        key = _get_api_key(env_name)
        origin = "env" if os.environ.get(env_name, "").strip() else ("file" if key else "")
        out[source] = {
            "label": label,
            "configured": bool(key),
            "masked": _mask_key(key) if key else "",
            "source": origin,
        }
    return out


def format_config_status() -> str:
    lines = []
    for source in ("gsb", "virustotal"):
        st = get_config_status()[source]
        if st["configured"]:
            lines.append("%s: 已配置（%s）" % (st["label"], st["masked"]))
        else:
            lines.append("%s: 未配置" % st["label"])
    return "\n".join(lines)


def _sanitize_reason(msg: str, api_key: str) -> str:
    text = str(msg or "")
    if api_key:
        text = text.replace(api_key, "***")
    text = re.sub(r"(key=)[^&\s]+", r"\1***", text, flags=re.IGNORECASE)
    return text[:200]


def _gsb_lookup(url: str, api_key: str, timeout: float = GSB_TIMEOUT):
    """GSB 查询，返回 (三态对象, 失败原因或 None)。失败原因已脱敏、不含 key。"""
    if not api_key:
        return {"status": "skipped"}, None
    if not (url or "").lower().startswith(("http://", "https://")):
        return {"status": "skipped"}, None
    payload = {
        "client": {"clientId": "suspicious-link-checker", "clientVersion": "0.3"},
        "threatInfo": {
            "threatTypes": GSB_THREAT_TYPES,
            "platformTypes": ["ANY_PLATFORM"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url}],
        },
    }
    try:
        # key 只放在请求头，不拼进 URL，避免出现在日志/异常信息里
        req = urllib.request.Request(
            GSB_ENDPOINT,
            data=json.dumps(payload).encode("utf-8"),
            headers={"Content-Type": "application/json", "X-Goog-Api-Key": api_key},
            method="POST",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                return {"status": "error"}, "HTTP %s" % status
            body = json.loads(resp.read().decode("utf-8"))
        matches = body.get("matches") or []
        threats = []
        for m in matches:
            t = m.get("threatType")
            if t and t not in threats:
                threats.append(t)
        return {"status": "ok", "matched": bool(matches), "threats": threats}, None
    except urllib.error.HTTPError as e:
        return {"status": "error"}, _sanitize_reason("HTTP %s" % e.code, api_key)
    except (socket.timeout, TimeoutError):
        return {"status": "error"}, "请求超时"
    except urllib.error.URLError as e:
        r = getattr(e, "reason", e)
        if isinstance(r, (socket.timeout, TimeoutError)):
            return {"status": "error"}, "请求超时"
        return {"status": "error"}, _sanitize_reason("网络错误：%s" % r, api_key)
    except Exception as e:
        return {"status": "error"}, _sanitize_reason("%s: %s" % (type(e).__name__, e), api_key)


def _vt_lookup(url: str, api_key: str, timeout: float = VT_TIMEOUT):
    """VirusTotal lookup，返回 (三态对象, 失败原因或 None)。失败原因已脱敏、不含 key。"""
    if not api_key:
        return {"status": "skipped"}, None
    if not (url or "").lower().startswith(("http://", "https://")):
        return {"status": "skipped"}, None
    try:
        req = urllib.request.Request(
            VT_ENDPOINT + _vt_url_id(url),
            headers={"x-apikey": api_key, "Accept": "application/json"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                return {"status": "error"}, "HTTP %s" % status
            body = json.loads(resp.read().decode("utf-8"))
        attrs = (body.get("data") or {}).get("attributes") or {}
        stats = attrs.get("last_analysis_stats") or {}
        if not isinstance(stats, dict) or not stats:
            return {"status": "error"}, "响应缺少 last_analysis_stats"
        malicious = int(stats.get("malicious", 0) or 0)
        suspicious = int(stats.get("suspicious", 0) or 0)
        harmless = int(stats.get("harmless", 0) or 0)
        undetected = int(stats.get("undetected", 0) or 0)
        total = sum(v for v in stats.values() if isinstance(v, int))
        return {
            "status": "ok",
            "malicious": malicious,
            "suspicious": suspicious,
            "harmless": harmless,
            "undetected": undetected,
            "total": total,
        }, None
    except urllib.error.HTTPError as e:
        return {"status": "error"}, _sanitize_reason("HTTP %s" % e.code, api_key)
    except (socket.timeout, TimeoutError):
        return {"status": "error"}, "请求超时"
    except urllib.error.URLError as e:
        r = getattr(e, "reason", e)
        if isinstance(r, (socket.timeout, TimeoutError)):
            return {"status": "error"}, "请求超时"
        return {"status": "error"}, _sanitize_reason("网络错误：%s" % r, api_key)
    except Exception as e:
        return {"status": "error"}, _sanitize_reason("%s: %s" % (type(e).__name__, e), api_key)


def _query_gsb(url: str, timeout: float = GSB_TIMEOUT):
    """Google Safe Browsing 查询（key 统一走 _get_api_key），返回三种状态之一：
    {"status": "skipped"}（没配 key，未发请求）
    {"status": "error"}（请求失败/403/429/超时）
    {"status": "ok", "matched": bool, "threats": [...]}（请求成功有数据）
    """
    api_key = _get_api_key("GOOGLE_SAFE_BROWSING_API_KEY")
    obj, _ = _gsb_lookup(url, api_key, timeout=timeout)
    return obj


def _query_vt(url: str, timeout: float = VT_TIMEOUT):
    """VirusTotal URL lookup（只读 GET，不提交扫描；key 统一走 _get_api_key），返回三种状态之一：
    {"status": "skipped"}（没配 key，未发请求）
    {"status": "error"}（404 未收录/429/超时/网络错误）
    {"status": "ok", "malicious": int, "suspicious": int, "harmless": int, "undetected": int, "total": int}
    """
    api_key = _get_api_key("VIRUSTOTAL_API_KEY")
    obj, _ = _vt_lookup(url, api_key, timeout=timeout)
    return obj


def verify_key(source: str, key: str):
    """用给定 key 验证一次（GSB 查 https://example.com/；VT 查 /urls/{id}）。

    返回 (ok, message_or_reason)；失败原因已脱敏、不含 key。
    status=ok 即成功（GSB matched=false / VT malicious=0 也算成功）。
    """
    env_name = _canonical_source(source)
    if not env_name:
        return False, "未知情报源（可选 gsb / virustotal）"
    key = (key or "").strip()
    if not key:
        return False, "key 为空"
    if env_name == "GOOGLE_SAFE_BROWSING_API_KEY":
        obj, reason = _gsb_lookup("https://example.com/", key)
    else:
        obj, reason = _vt_lookup("https://example.com/", key)
    if obj.get("status") == "ok":
        return True, "status=ok"
    if obj.get("status") == "skipped":
        return False, "key 为空"
    return False, reason or "请求失败（key 无效、被限流或网络错误）"


# ---------------------------------------------------------------------------
# 域名年龄检查（RDAP，免费无 key；只在联网流程里调用，静态评测不触发）
# ---------------------------------------------------------------------------

RDAP_TIMEOUT = 5
RDAP_LOOKUP_ENDPOINT = "https://rdap.org/domain/"
RDAP_BOOTSTRAP_URL = "https://data.iana.org/rdap/dns.json"
_RDAP_BOOTSTRAP_CACHE = None


def _rdap_fetch_json(url: str, deadline: float):
    """在剩余预算内 GET JSON；任何失败返回 None（不抛异常、不泄漏敏感信息）。"""
    remaining = deadline - time.monotonic()
    if remaining <= 0.1:
        return None
    try:
        req = urllib.request.Request(url, headers={"Accept": "application/rdap+json, application/json"})
        with urllib.request.urlopen(req, timeout=min(RDAP_TIMEOUT, remaining)) as resp:
            if getattr(resp, "status", 200) != 200:
                return None
            return json.loads(resp.read().decode("utf-8"))
    except Exception:
        return None


def _rdap_registration_from_body(body):
    """从 RDAP 响应的 events 中取 eventAction == registration 的 eventDate，返回 (date_str, age_days) 或 None。"""
    if not isinstance(body, dict):
        return None
    events = body.get("events")
    if not isinstance(events, list):
        return None
    reg_raw = None
    for ev in events:
        if isinstance(ev, dict) and str(ev.get("eventAction", "")).lower() == "registration":
            reg_raw = ev.get("eventDate")
            if reg_raw:
                break
    if not reg_raw or not isinstance(reg_raw, str):
        return None
    try:
        text = reg_raw.strip()
        if text.endswith("Z") or text.endswith("z"):
            text = text[:-1] + "+00:00"
        dt = datetime.datetime.fromisoformat(text)
        if dt.tzinfo is None:
            dt = dt.replace(tzinfo=datetime.timezone.utc)
        reg_date = dt.astimezone(datetime.timezone.utc).date()
        today = datetime.datetime.now(datetime.timezone.utc).date()
        age_days = (today - reg_date).days
        if age_days < 0:
            age_days = 0
        return reg_date.isoformat(), age_days
    except Exception:
        return None


def _rdap_bootstrap_endpoint(tld: str, deadline: float):
    """IANA bootstrap：按 TLD 找注册局 RDAP endpoint（结果缓存在内存）。失败返回 None。"""
    global _RDAP_BOOTSTRAP_CACHE
    if _RDAP_BOOTSTRAP_CACHE is None:
        body = _rdap_fetch_json(RDAP_BOOTSTRAP_URL, deadline)
        if not isinstance(body, dict):
            return None
        mapping = {}
        for svc in body.get("services") or []:
            if not isinstance(svc, list) or len(svc) < 2:
                continue
            tlds, urls = svc[0], svc[1]
            if not isinstance(tlds, list) or not isinstance(urls, list) or not urls:
                continue
            base = urls[0] if isinstance(urls[0], str) else None
            if not base:
                continue
            for t in tlds:
                if isinstance(t, str):
                    mapping[t.lower().lstrip(".")] = base
        _RDAP_BOOTSTRAP_CACHE = mapping
    return _RDAP_BOOTSTRAP_CACHE.get((tld or "").lower().lstrip("."))


def query_domain_age(url: str, deadline=None):
    """查询 final_url 注册域的域名年龄（RDAP；免费无 key；只在联网流程调用）。

    返回三态对象：
      {"status": "ok", "registration_date": "YYYY-MM-DD", "age_days": int}
      {"status": "error"}（失败/404/429/无 RDAP 支持/超时，绝不当作新域名）
      {"status": "skipped"}（解析不出注册域/IP 直连等，未查询）
    预算：整个 RDAP 流程（含失败后 bootstrap 重试）共享 5 秒。
    """
    try:
        host = (urlsplit(url).hostname or "").lower()
    except Exception:
        return {"status": "skipped"}
    if not host:
        return {"status": "skipped"}
    try:
        ipaddress.ip_address(host.strip("[]"))
        return {"status": "skipped"}
    except ValueError:
        pass
    registrable = _static_registrable_domain(host)
    if not registrable or "." not in registrable:
        return {"status": "skipped"}
    tld = registrable.rsplit(".", 1)[-1].lower()
    now = time.monotonic()
    if deadline is None:
        deadline = now + GLOBAL_BUDGET_SEC
    if deadline - now <= MIN_REMAINING_SEC:
        return {"status": "skipped"}
    rdap_deadline = min(deadline, now + RDAP_TIMEOUT)

    # 1) rdap.org 聚合入口（会自动 302 到对应注册局）
    body = _rdap_fetch_json(RDAP_LOOKUP_ENDPOINT + quote(registrable, safe=""), rdap_deadline)
    parsed = _rdap_registration_from_body(body)
    if parsed:
        reg_date, age_days = parsed
        return {"status": "ok", "registration_date": reg_date, "age_days": age_days}

    # 2) 失败则用 IANA bootstrap 找注册局 endpoint 重试一次
    endpoint = _rdap_bootstrap_endpoint(tld, rdap_deadline)
    if endpoint:
        retry_url = endpoint.rstrip("/") + "/domain/" + quote(registrable, safe="")
        body = _rdap_fetch_json(retry_url, rdap_deadline)
        parsed = _rdap_registration_from_body(body)
        if parsed:
            reg_date, age_days = parsed
            return {"status": "ok", "registration_date": reg_date, "age_days": age_days}

    return {"status": "error"}


def query_intel(url: str, deadline=None):
    """步骤 3：查询声誉情报，返回 {来源名: 状态对象}。

    每个源区分三种状态（见 _query_gsb / _query_vt）：
      skipped：没配 key，未发任何请求（或全局剩余预算 <=1 秒跳过）；
      error：请求了但失败/404/429/超时；
      ok：请求成功有数据。
    每个请求 timeout = min(5, 剩余预算)；都没有配置 key 时不发任何请求。
    """
    if deadline is None:
        deadline = time.monotonic() + GLOBAL_BUDGET_SEC
    out = {}
    for name, fn, cap in (
        ("google_safe_browsing", _query_gsb, GSB_TIMEOUT),
        ("virustotal", _query_vt, VT_TIMEOUT),
    ):
        remaining = deadline - time.monotonic()
        if remaining <= MIN_REMAINING_SEC:
            out[name] = {"status": "skipped"}
            continue
        out[name] = fn(url, timeout=min(cap, remaining))
    return out


# ---------------------------------------------------------------------------
# 步骤 4：静态可疑特征（纯字符串判断，不联网、不做 DNS、不跟随跳转）
# ---------------------------------------------------------------------------

# 权重：高=3，中=2，低=1，提示（0 分）；诱骗词按命中个数单独计 2/4 分
_STATIC_WEIGHTS = {"high": 3, "mid": 2, "low": 1, "info": 0}
_STATIC_LEVEL_NAMES = {"high": "高", "mid": "中", "low": "低", "info": "提示"}

# 短链域名：权重 0，只记“短链，需展开”，不算危险
_SHORT_LINK_DOMAINS = {
    "bit.ly", "t.co", "t.cn", "url.cn", "tinyurl.com", "is.gd", "goo.gl", "v.gd",
    "ow.ly", "buff.ly", "rebrand.ly", "shorturl.at", "rb.gy", "cutt.ly", "s.id",
    "tiny.cc", "u.nu", "tr.im", "snip.ly", "suo.im", "dwz.cn",
}

# TLD 三档：高风险 2 分、中风险 1 分、其余按常见 TLD 记 0 分
_TLD_HIGH_RISK = {
    "top", "xyz", "click", "work", "loan", "tk", "gq", "cf", "ml",
    "buzz", "monster", "quest", "sbs",
}
_TLD_MEDIUM_RISK = {
    "cc", "co", "vip", "shop", "icu", "cyou", "bid", "win", "club",
}

# 品牌词 -> 官方注册域（注册域/子域命中官方域则不算伪装）
_BRAND_OFFICIAL_DOMAINS = {
    "paypal": {"paypal.com"},
    "amazon": {"amazon.com", "amazon.cn", "amazon.co.uk", "amazon.co.jp", "amazon.de"},
    "apple": {"apple.com", "apple.com.cn", "icloud.com"},
    "microsoft": {"microsoft.com", "microsoftonline.com", "office.com", "live.com",
                  "outlook.com", "msn.com", "aka.ms"},
    "google": {"google.com", "google.cn", "google.com.hk", "gmail.com", "youtube.com", "youtu.be"},
    "meta": {"meta.com", "facebook.com", "instagram.com", "whatsapp.com"},
    "facebook": {"facebook.com"},
    "instagram": {"instagram.com"},
    "whatsapp": {"whatsapp.com"},
    "steam": {"steampowered.com", "steamcommunity.com", "steamgames.com"},
    "bankofchina": {"boc.cn"},
    "boc": {"boc.cn"},
    "ccb": {"ccb.com"},
    "abc": {"abchina.com", "abc.com"},
    "abchina": {"abchina.com"},
    "icbc": {"icbc.com.cn"},
    "cmb": {"cmbchina.com"},
    "cmbchina": {"cmbchina.com"},
    "unionpay": {"unionpay.com"},
    "alipay": {"alipay.com"},
    "weixin": {"weixin.qq.com", "qq.com"},
    "wechat": {"wechat.com"},
    "taobao": {"taobao.com"},
    "tmall": {"tmall.com"},
    "jd": {"jd.com"},
    "pinduoduo": {"pinduoduo.com"},
    "qq": {"qq.com"},
    "weibo": {"weibo.com"},
    "12306": {"12306.cn"},
    "alibaba": {"alibaba.com"},
    "netflix": {"netflix.com"},
    "telegram": {"telegram.org"},
    "twitter": {"twitter.com", "x.com"},
    "discord": {"discord.com", "discord.gg"},
    "github": {"github.com"},
    "baidu": {"baidu.com"},
    "douyin": {"douyin.com"},
    "tiktok": {"tiktok.com"},
}

# 官方域名名单（safe 的正向证据来源）：品牌官方域 + 政府/教育/知名机构域名
_SAFE_OFFICIAL_DOMAINS = set()
for _doms in _BRAND_OFFICIAL_DOMAINS.values():
    _SAFE_OFFICIAL_DOMAINS |= set(_doms)
_SAFE_OFFICIAL_DOMAINS |= {
    "gov.cn", "gov.uk", "gov.au", "gov", "edu.cn", "edu", "ac.uk", "nhs.uk",
    "bbc.co.uk", "bbc.com", "ox.ac.uk", "cam.ac.uk", "mit.edu", "harvard.edu",
    "python.org", "wikipedia.org", "reddit.com", "bilibili.com", "12306.cn",
    "yahoo.com", "baidu.com", "github.com", "stackoverflow.com", "zhihu.com",
    "who.int", "un.org", "nasa.gov", "mozilla.org", "cloudflare.com",
    "openai.com", "doubao.com", "feishu.cn", "youtube.com", "nytimes.com",
    "reuters.com", "apnews.com",
}

# 展示品牌「主官方域」：优先主域名，避免理由文案里出现别名域
_BRAND_PRIMARY_DISPLAY = {
    "google": "google.com", "microsoft": "microsoft.com", "steam": "steampowered.com",
    "apple": "apple.com", "paypal": "paypal.com", "amazon": "amazon.com",
    "facebook": "facebook.com", "meta": "meta.com", "whatsapp": "whatsapp.com",
    "alipay": "alipay.com", "weixin": "weixin.qq.com", "wechat": "wechat.com",
    "taobao": "taobao.com", "jd": "jd.com", "pinduoduo": "pinduoduo.com",
    "icbc": "icbc.com.cn", "ccb": "ccb.com", "abc": "abchina.com",
    "boc": "boc.cn", "bankofchina": "bankofchina.com", "cmb": "cmbchina.com",
    "qq": "qq.com", "weibo": "weibo.com", "12306": "12306.cn",
    "alibaba": "alibaba.com", "netflix": "netflix.com", "telegram": "telegram.org",
    "twitter": "twitter.com", "discord": "discord.com", "github": "github.com",
    "baidu": "baidu.com", "douyin": "douyin.com", "tiktok": "tiktok.com",
    "unionpay": "unionpay.com", "cloudflare": "cloudflare.com", "openai": "openai.com",
}


def _official_display(brand: str) -> str:
    if brand in _BRAND_PRIMARY_DISPLAY:
        return _BRAND_PRIMARY_DISPLAY[brand]
    return sorted(_BRAND_OFFICIAL_DOMAINS.get(brand, {brand + ".com"}))[0]


# 诱骗词：英文按单词边界匹配，中文按子串匹配
_LURE_WORDS_EN = ("login", "verify", "account", "secure", "wallet", "refund", "bonus", "prize",
                  "password", "passwd", "identity", "confirm", "reset", "unlock", "appeal")
_LURE_WORDS_ZH = ("实名", "认证", "银行卡", "微信", "支付宝", "验证码", "退款", "中奖",
                  "解冻", "冻结", "申诉", "提现", "理赔", "补贴", "红包", "支付", "绑定", "网银", "校验")
# 弱诱骗词：单独记低(1) 分一条（不与强词合并计次，不叠加）
_WEAK_LURE_WORDS_EN = ("security", "pay", "payment", "billing", "update", "signin", "logon", "checkout")

# 内置常见多级后缀表（代替完整 Public Suffix List）：命中时注册域取最后三段
_TWO_LEVEL_SUFFIXES = {
    # 中国大陆 / 港澳台
    "com.cn", "net.cn", "org.cn", "gov.cn", "edu.cn", "ac.cn",
    "com.hk", "org.hk", "edu.hk", "gov.hk",
    "com.tw", "org.tw", "edu.tw", "gov.tw", "com.mo",
    # 英国 / 日本 / 韩国
    "co.uk", "org.uk", "ac.uk", "gov.uk", "me.uk", "nhs.uk", "police.uk", "sch.uk",
    "co.jp", "ne.jp", "or.jp", "ac.jp", "go.jp", "ed.jp",
    "co.kr", "or.kr", "go.kr", "ac.kr", "re.kr",
    # 澳新 / 东南亚 / 南亚 / 其他
    "com.au", "net.au", "org.au", "edu.au", "gov.au",
    "com.sg", "edu.sg", "gov.sg", "com.my", "edu.my", "gov.my",
    "co.in", "net.in", "org.in", "gov.in", "ac.in",
    "co.nz", "net.nz", "org.nz", "govt.nz",
    "com.br", "net.br", "org.br", "gov.br", "com.mx", "org.mx", "gob.mx",
    "co.za", "org.za", "gov.za", "com.tr", "gov.tr", "com.vn",
    "com.ph", "co.id", "or.id", "go.id", "co.th", "or.th", "go.th",
    "co.il", "org.il", "gov.il", "com.ar", "com.ua",
}


def _tld_tier(tld: str):
    """返回 TLD 计分档位：'mid'（高风险 TLD，2 分）/ 'low'（中风险 TLD，1 分）/ None（常见 TLD，0 分）。"""
    tld = (tld or "").lower().lstrip(".")
    if tld in _TLD_HIGH_RISK:
        return "mid"
    if tld in _TLD_MEDIUM_RISK:
        return "low"
    return None


def _static_registrable_domain(host: str) -> str:
    """注册域：先去掉开头 www.，再按内置多级后缀表取 eTLD+1。

    例：www.icbc.com.cn -> icbc.com.cn；www.gov.cn -> gov.cn；www.nhs.uk -> nhs.uk。
    """
    h = host.rstrip(".").lower()
    if h.startswith("www."):
        h = h[4:]
    labels = h.split(".")
    if len(labels) >= 3 and ".".join(labels[-2:]) in _TWO_LEVEL_SUFFIXES:
        return ".".join(labels[-3:])
    return ".".join(labels[-2:]) if len(labels) >= 2 else h


# 形近字归一化：数字/特殊字母 -> 拉丁字母，rn -> m，vv -> w，并去掉重音符号
_HOMOGRAPH_MAP = str.maketrans({
    "0": "o", "1": "l", "5": "s", "3": "e", "4": "a", "7": "t", "8": "b", "9": "g",
    "а": "a", "е": "e", "о": "o", "р": "p", "с": "c", "у": "y", "х": "x",
    "і": "i", "ѕ": "s", "ԁ": "d", "ɡ": "g", "ⅼ": "l", "ӏ": "l",
    "ν": "v", "ο": "o", "α": "a", "ε": "e", "ι": "i", "κ": "k", "ρ": "p",
    "τ": "t", "υ": "u", "χ": "x",
})


def _decode_label(label: str) -> str:
    """punycode 标签解码为 Unicode；失败则原样返回。"""
    if label.lower().startswith("xn--"):
        try:
            return label.encode("ascii").decode("idna")
        except (UnicodeError, ValueError):
            return label
    return label


def _normalize_confusable(text: str) -> str:
    text = unicodedata.normalize("NFD", text)
    text = "".join(ch for ch in text if unicodedata.category(ch) != "Mn")
    text = unicodedata.normalize("NFKC", text).lower()
    text = text.replace("rn", "m").replace("vv", "w")
    return text.translate(_HOMOGRAPH_MAP)


def _static_lure_matches(text: str):
    low = text.lower()
    found = []
    for word in _LURE_WORDS_EN:
        if re.search(r"(?<![a-z])" + re.escape(word) + r"(?![a-z])", low):
            found.append(word)
    for word in _LURE_WORDS_ZH:
        if word in low:
            found.append(word)
    return found


def _static_weak_lure_matches(text: str):
    low = text.lower()
    found = []
    for word in _WEAK_LURE_WORDS_EN:
        if re.search(r"(?<![a-z])" + re.escape(word) + r"(?![a-z])", low):
            found.append(word)
    return found


def _is_official_host(host: str) -> bool:
    """主机名是否属于官方域名名单（含其子域）。"""
    h = host.rstrip(".").lower()
    if not h:
        return False
    try:
        ipaddress.ip_address(h.strip("[]"))
        return False
    except ValueError:
        pass
    reg = _static_registrable_domain(h)
    for cand in (h, reg):
        if cand in _SAFE_OFFICIAL_DOMAINS:
            return True
        for d in _SAFE_OFFICIAL_DOMAINS:
            if cand.endswith("." + d):
                return True
    return False


def is_official_url(url: str) -> bool:
    try:
        host = (urlsplit(url).hostname or "").lower().rstrip(".")
    except ValueError:
        return False
    return _is_official_host(host)


def is_http_plain(url: str) -> bool:
    try:
        return urlsplit(url).scheme.lower() == "http"
    except ValueError:
        return False


def is_https_downgrade(start_url: str, chain) -> bool:
    """起始为 https、后续任一跳变为 http → True（跳转降级强信号）。"""
    try:
        if urlsplit(start_url).scheme.lower() != "https":
            return False
    except ValueError:
        return False
    for u in (chain or [])[1:]:
        try:
            if urlsplit(u).scheme.lower() == "http":
                return True
        except ValueError:
            continue
    return False


def _looks_random_label(registrable: str) -> bool:
    """随机域名判定：只有「无元音 / 数字占比过高 / 长辅音串」才视为随机；

    含可读英文单词（≥3 字母且含元音）或年份（19xx/20xx）的不算。
    """
    if "." not in registrable:
        return False
    main = registrable.split(".", 1)[0]
    if len(main) < 8:
        return False
    parts = [p for p in re.split(r"[-_]", main) if p]
    for part in parts:
        if re.fullmatch(r"(19|20)\d{2}", part):
            return False
        if part.isalpha() and len(part) >= 3 and re.search(r"[aeiouy]", part.lower()):
            return False
    letters = [c for c in main if c.isalpha()]
    if not letters:
        return False
    low = main.lower()
    digits = sum(1 for c in main if c.isdigit())
    if not any(c in "aeiouy" for c in low):
        return True
    if digits / len(main) > 0.5:
        return True
    if re.search(r"[bcdfghjklmnpqrstvwxz]{5,}", low):
        return True
    return False


def _static_references(registrable: str):
    """参考信号（不计分、不影响 verdict、不占 reasons 名额）。

    - 注册域长度 >20 字符；
    - 多级后缀注册域但不在官方域名名单；
    - 主标签疑似随机生成（无元音 / 数字占比过高 / 长辅音串；含可读单词或年份不算）。
    """
    refs = []
    if not registrable:
        return refs
    official = any(registrable == d or registrable.endswith("." + d) for d in _SAFE_OFFICIAL_DOMAINS)
    if len(registrable) > 20:
        refs.append("注册域 %s 长度为 %d 字符，超过 20 字符。" % (registrable, len(registrable)))
    if "." in registrable:
        label, suffix = registrable.split(".", 1)
        if suffix in _TWO_LEVEL_SUFFIXES and not official:
            refs.append("注册域 %s 使用多级后缀 .%s，且不在已知官方域名单中。" % (registrable, suffix))
        if _looks_random_label(registrable):
            refs.append("注册域主标签 %s 疑似随机生成（无元音/数字占比过高等）。" % label)
    return refs


def check_static(url: str):
    """静态可疑特征检查（不联网、不做 DNS、不跟随跳转）。

    返回 (items, score, high_count, references)：
    items 为按命中顺序排列的 (weight, hit, reason) 三元组列表；
    weight 为该特征权重（高 3 / 中 2 / 低 1 / 提示 0，诱骗词多词为 4）；
    hit 为命中的特征描述；reason 为中文理由；
    score 为总权重分（低权重 1 分特征合计最多计 2 分）；high_count 为权重 >=3 的命中条数；
    references 为参考信号（不计分、不影响 verdict）。短链记 0 分，不参与危险判定。
    排序（按 weight 降序）由 analyze()/evaluate_static() 统一完成。
    """
    items = []
    seen_hits = set()
    references = []
    level_points = {"high": 0, "mid": 0, "low": 0}
    high_count = 0

    def add(level: str, hit_text: str, reason: str, points=None):
        nonlocal high_count
        w = _STATIC_WEIGHTS[level] if points is None else points
        hit = "%s(%d)：%s" % (_STATIC_LEVEL_NAMES[level], w, hit_text)
        if hit in seen_hits:
            return
        seen_hits.add(hit)
        if level in level_points:
            level_points[level] += w
        if w >= 3:
            high_count += 1
        items.append((w, hit, reason))

    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port
    except ValueError:
        return [], 0, 0, []
    if not host:
        return [], 0, 0, []
    raw_path = parts.path or ""
    raw_query = parts.query or ""

    # 先把 path/query 的 %XX 解码成 UTF-8 再判断；非法编码才计异常
    invalid_encoding = bool(re.search(r"%(?![0-9A-Fa-f]{2})", raw_path + raw_query))
    try:
        path_text = unquote_to_bytes(raw_path).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        path_text = unquote(raw_path)
        invalid_encoding = True
    try:
        query_text = unquote_to_bytes(raw_query).decode("utf-8")
    except (UnicodeDecodeError, ValueError):
        query_text = unquote(raw_query)
        invalid_encoding = True

    # ---- 高(3)：IP 直连 ----
    is_ip = False
    try:
        ipaddress.ip_address(host.strip("[]"))
        is_ip = True
    except ValueError:
        pass
    if is_ip:
        add("high", "IP 直连（主机名是 IP 字面量 %s）" % host,
            "主机名直接使用 IP 地址 %s，未使用域名。" % host)

    # ---- 高(3)：userinfo 混淆（品牌.com@可疑域名） ----
    if parts.username is not None:
        add("high", "userinfo 混淆（@ 前为 %s，真实主机为 %s）" % (parts.username, host),
            "链接在 @ 前伪造了 %s，实际访问的主机是 %s。" % (parts.username, host))

    host_lures = []
    official = False
    if not is_ip:
        labels = host.split(".")
        tld = labels[-1] if labels else ""
        registrable = _static_registrable_domain(host)
        official = _is_official_host(host)
        # 主机名诱骗词：按 . _ - 分词后匹配；只对非官方域名计分
        if not official:
            for tok in re.split(r"[._\-]+", host.lower()):
                if not tok:
                    continue
                for w in _static_lure_matches(tok):
                    if w not in host_lures:
                        host_lures.append(w)

        # ---- 提示(0)：短链 ----
        if any(host == d or host.endswith("." + d) for d in _SHORT_LINK_DOMAINS):
            add("info", "短链域名 %s，需展开" % host,
                "使用短链域名 %s，需展开后再判断。" % host)

        if not official:
            reg_labels = registrable.split(".")
            main_raw = reg_labels[0] if reg_labels else ""
            main_decoded = _decode_label(main_raw)
            raw_tokens = [t for t in re.split(r"[-_]", main_decoded.lower()) if t]
            norm_tokens = [_normalize_confusable(t) for t in raw_tokens]

            # ---- 中(2)：品牌词伪装 / 形近字伪装（注册域主标签） ----
            brand_found = None
            brand_kind = None
            for brand in _BRAND_OFFICIAL_DOMAINS:
                if brand in raw_tokens:
                    brand_found, brand_kind = brand, "brand"
                    break
            if brand_found is None:
                for brand in _BRAND_OFFICIAL_DOMAINS:
                    if _normalize_confusable(brand) in norm_tokens:
                        brand_found, brand_kind = brand, "homograph"
                        break
            # punycode 标签（xn--...）里命中品牌词：无论解码是否成功都按“形近字/punycode 伪装”计高权重
            if brand_found is not None and main_raw.lower().startswith("xn--"):
                brand_kind = "homograph"
            if brand_found:
                official_dom = _official_display(brand_found)
                if brand_kind == "brand":
                    add("mid", "品牌词伪装（注册域 %s 含品牌词 %s，官方域为 %s）" % (registrable, brand_found, official_dom),
                        "注册域 %s 含品牌词 %s，但不是官方域名 %s。" % (registrable, brand_found, official_dom))
                else:
                    add("high", "形近字/punycode 伪装（注册域 %s 的主标签 %s 归一化后类似品牌词 %s，官方域为 %s）"
                        % (registrable, main_decoded, brand_found, official_dom),
                        "注册域 %s 的主标签使用形近字/混淆字符模仿品牌词 %s（官方域 %s）。"
                        % (registrable, brand_found, official_dom))

            # ---- 中(2)：品牌只出现在子域（注册域非官方） ----
            if brand_found is None and host.endswith("." + registrable) and host != registrable:
                sub = host[:-(len(registrable) + 1)]
                sub_tokens = [t for t in re.split(r"[.\-_]", sub.lower()) if t]
                sub_norm = [_normalize_confusable(t) for t in sub_tokens]
                for brand in _BRAND_OFFICIAL_DOMAINS:
                    if brand in sub_tokens or _normalize_confusable(brand) in sub_norm:
                        official_dom = _official_display(brand)
                        add("mid", "子域伪装（子域 %s 含品牌词 %s，实际注册域为 %s）" % (sub, brand, registrable),
                            "子域 %s 含品牌词 %s，但实际注册域是 %s（官方域 %s）。" % (sub, brand, registrable, official_dom))
                        break

            # ---- 中(2)：随机生成域名（非官方域名；references 中仍保留参考信号） ----
            if _looks_random_label(registrable):
                add("mid", "疑似随机生成域名（注册域 %s）" % registrable,
                    "注册域 %s 的注册域主标签疑似随机生成（无元音/数字占比过高等）。" % registrable)

        # ---- TLD 三档：高风险 2 分 / 中风险 1 分 / 常见 0 分 ----
        tld_tier = _tld_tier(tld)
        if tld_tier == "mid":
            add("mid", "高风险顶级域名 .%s" % tld,
                "使用高风险顶级域名 .%s，常见于钓鱼站点。" % tld)
        elif tld_tier == "low":
            add("low", "中风险顶级域名 .%s" % tld,
                "使用中风险顶级域名 .%s。" % tld)

        # ---- 参考信号（不计分、不影响 verdict） ----
        references = _static_references(registrable)

        # ---- 中(2)：主机名连字符 >=2 或标签超长（>30 字符） ----
        # punycode 标签（xn--...）的连字符是编码本身，不计入；超长按解码后的字符数判断
        hyphen_count = sum(lb.count("-") for lb in labels if not lb.startswith("xn--"))
        long_labels = [lb for lb in labels
                       if len(_decode_label(lb)) > 30 and lb not in _SHORT_LINK_DOMAINS]
        if hyphen_count >= 2 or long_labels:
            details = []
            if hyphen_count >= 2:
                details.append("连字符 %d 个" % hyphen_count)
            if long_labels:
                details.append("超长标签 %s（%d 字符）" % (long_labels[0], len(long_labels[0])))
            add("mid", "主机名异常（%s）" % "；".join(details),
                "主机名包含%s。" % "、".join(details))

        # ---- 低(1)：主机名层级 > 4 层 ----
        if len(labels) > 4:
            add("low", "主机名层级 %d 层（超过 4 层）" % len(labels),
                "主机名共有 %d 层，超过 4 层。" % len(labels))

    # ---- 诱骗词（仅非官方域名；官方域名走正向证据分支，整条跳过） ----
    if not official:
        lure_text = path_text + ("?" + query_text if query_text else "")
        host_tokens = [t for t in re.split(r"[._\-]+", host.lower()) if t] if not is_ip else []
        path_lures = _static_lure_matches(lure_text)
        all_lures = []
        for w in host_lures + path_lures:
            if w not in all_lures:
                all_lures.append(w)
        if all_lures:
            if len(all_lures) == 1:
                w = all_lures[0]
                if host_lures and path_lures:
                    where = "主机名和路径/查询"
                elif host_lures:
                    where = "主机名"
                else:
                    where = "路径/查询"
                add("mid", "%s含诱骗词（%s）" % (where, w),
                    "%s包含诱骗词：%s。" % (where, w), points=2)
            else:
                src_parts = []
                if host_lures:
                    src_parts.append("主机名：%s" % "、".join(host_lures))
                if path_lures:
                    src_parts.append("路径/查询：%s" % "、".join(path_lures))
                detail = "；".join(src_parts)
                add("high", "含多个诱骗词（%s）" % detail,
                    "主机名或路径/查询包含多个诱骗词：%s。" % "、".join(all_lures), points=4)

        # ---- 弱诱骗词：主机名 token + path/query；命中 1 个或多个只记低(1) 分一条 ----
        weak_all = []
        for tok in host_tokens:
            for w in _static_weak_lure_matches(tok):
                if w not in weak_all:
                    weak_all.append(w)
        for w in _static_weak_lure_matches(lure_text):
            if w not in weak_all:
                weak_all.append(w)
        if weak_all:
            add("low", "弱诱骗词（%s）" % "、".join(weak_all),
                "主机名或路径/查询包含弱诱骗词：%s（仅记低(1) 分）。" % "、".join(weak_all))

    # ---- 低(1)：端口异常 / 端口与协议错配 ----
    if port is not None:
        if (scheme == "http" and port == 443) or (scheme == "https" and port == 80):
            add("low", "端口与协议错配（%s 协议使用 %d 端口）" % (scheme, port),
                "%s 协议使用了 %d 端口，端口与协议错配。" % (scheme, port))
        elif port not in (80, 443):
            add("low", "非标准端口 %d" % port, "使用非标准端口 %d。" % port)

    # ---- 低(1)：路径过长（按 UTF-8 解码后的字符数）/ 非法百分号编码 ----
    if len(path_text) > 80:
        add("low", "路径过长（%d 字符，超过 80）" % len(path_text),
            "路径长度为 %d 字符，超过 80 字符。" % len(path_text))
    if invalid_encoding:
        add("low", "路径/查询含非法百分号编码",
            "路径或查询参数包含非法的百分号编码（无法按 UTF-8 解码）。")

    # ---- 低(1)：查询参数 > 8 个 ----
    param_count = len([x for x in raw_query.split("&") if x])
    if param_count > 8:
        add("low", "查询参数 %d 个（超过 8 个）" % param_count,
            "查询参数有 %d 个，超过 8 个。" % param_count)

    # ---- 提示(0)：HTTP 明文（info 级信号，不计分） ----
    if scheme == "http":
        add("info", "未使用 HTTPS（明文 HTTP）", "未使用 HTTPS，传输不加密。")

    # 低权重(1 分)特征合计最多计 2 分；高(3)/中(2) 照常累加
    score = level_points["high"] + level_points["mid"] + min(level_points["low"], 2)
    return items, score, high_count, references


def static_verdict(score: int, high_count: int, official: bool = False,
                   http_plain: bool = False, https_downgrade: bool = False,
                   serious_count: int = 0) -> str:
    """静态特征 → 5 档 verdict 的唯一判定入口（run_static_eval.py 也调用这里）。

    判定顺序（固定）：
      1. 官方域名分支优先：非明文 http 且权重>=2 的命中条数 serious_count==0 → safe；
         否则 info（官方域名不进 suspicious 判定）
      2. high_count >= 1 且总分 >= 3 → suspicious
      3. 总分 >= 4 → suspicious
      4. 总分 >= 3 或 http_plain → info
      5. 其余 → unknown
    https_downgrade 参数保留以兼容旧调用，但不再短路判 suspicious；实际由 analyze() 将
    HTTPS→HTTP 降级作为 中(2) 分联网证据加入 risk_score，参与上述总分规则。
    dangerous 只由情报源或硬证据给出；静态特征不会给出 dangerous。
    """
    if official:
        if serious_count == 0 and not http_plain:
            return "safe"
        return "info"
    if high_count >= 1 and score >= 3:
        return "suspicious"
    if score >= 4:
        return "suspicious"
    if score >= 3 or http_plain:
        return "info"
    return "unknown"


def evaluate_static(url: str) -> dict:
    """只跑规范化 + check_static（不联网、不跳转、不查情报），返回 5 档静态结果。"""
    normalized, _changed, error = normalize_url(url)
    if error:
        return {
            "url": url, "normalized_url": url, "verdict": "unknown", "score": 0,
            "hits": [], "reasons": ["无法规范化该链接：%s。" % error], "references": [],
        }
    items, score, high_count, references = check_static(normalized)
    hits = [hit for _, hit, _ in items]
    ordered = sorted(enumerate(items), key=lambda x: (-x[1][0], x[0]))
    reasons = [reason for _, (_, _, reason) in ordered]
    verdict = static_verdict(score, high_count,
                             official=is_official_url(normalized),
                             http_plain=is_http_plain(normalized),
                             serious_count=sum(1 for w, _hit, _reason in items if w >= 2))
    return {
        "url": url, "normalized_url": normalized, "verdict": verdict, "score": score,
        "hits": hits, "reasons": reasons, "references": references,
    }




# ---------------------------------------------------------------------------
# 步骤 6：TLS 证书检查（联网、无 key；只在联网流程里调用）
# ---------------------------------------------------------------------------

TLS_TIMEOUT = 5


def _format_cert_name(name):
    parts = []
    for rdn in name or ():
        for k, v in rdn:
            parts.append("%s=%s" % (k, v))
    return ", ".join(parts)


def _decode_der_cert_dict(der_bytes):
    """把未校验握手拿到的 DER 证书解码成 getpeercert() 同款 dict；失败返回 None。"""
    if not der_bytes:
        return None
    path = None
    try:
        pem = ssl.DER_cert_to_PEM_cert(der_bytes)
        fd, path = tempfile.mkstemp(prefix="slc_cert_", suffix=".pem")
        with os.fdopen(fd, "w", encoding="ascii") as f:
            f.write(pem)
        return ssl._ssl._test_decode_cert(path)
    except Exception:
        return None
    finally:
        if path:
            try:
                os.unlink(path)
            except OSError:
                pass


def _cert_datetime(text):
    if not text:
        return None
    try:
        normalized = re.sub(r"\s+", " ", str(text).strip())
        return datetime.datetime.strptime(normalized, "%b %d %H:%M:%S %Y %Z").replace(
            tzinfo=datetime.timezone.utc)
    except Exception:
        return None


def _cert_hostname_match(cert, host):
    """按 SAN（无 SAN 时回退 CN）做主机名匹配，支持单层通配符。"""
    host = (host or "").lower().rstrip(".")
    names = []
    for item in (cert or {}).get("subjectAltName") or ():
        if len(item) == 2 and item[0] in ("DNS", "IP Address"):
            names.append(str(item[1]))
    if not names:
        for rdn in (cert or {}).get("subject") or ():
            for k, v in rdn:
                if k == "commonName":
                    names.append(str(v))
    for name in names:
        pat = name.lower().rstrip(".")
        if not pat:
            continue
        if pat == host:
            return True
        if pat.startswith("*."):
            suffix = pat[2:]
            if suffix and host.endswith("." + suffix) and host.count(".") == suffix.count(".") + 1:
                return True
    return False


def _tls_fetch_cert(host, port, timeout, verify):
    """直连建立 TLS 连接并取证书；返回 (cert_dict_or_None, error_or_None)。"""
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    raw = None
    try:
        raw = socket.create_connection((host, port), timeout=timeout)
        raw.settimeout(timeout)
        with ctx.wrap_socket(raw, server_hostname=host) as ssock:
            raw = None
            if verify:
                return ssock.getpeercert(), None
            der = ssock.getpeercert(binary_form=True)
            cert = _decode_der_cert_dict(der)
            if cert is None:
                return None, ssl.SSLError("无法解析服务器证书")
            return cert, None
    except Exception as e:
        if raw is not None:
            try:
                raw.close()
            except Exception:
                pass
        return None, e


def _tls_fetch_cert_via_proxy(host, port, timeout, verify, proxy_url):
    """经 HTTP 代理 CONNECT 隧道建立到目标的 TLS 连接并取证书，返回 (cert, err)。"""
    try:
        pp = urlsplit(proxy_url)
        proxy_host = pp.hostname
        if not proxy_host:
            return None, ValueError("代理地址无效")
        proxy_port = pp.port or (443 if pp.scheme == "https" else 80)
    except Exception as e:
        return None, e
    ctx = ssl.create_default_context()
    if not verify:
        ctx.check_hostname = False
        ctx.verify_mode = ssl.CERT_NONE
    conn = None
    try:
        conn = http.client.HTTPSConnection(proxy_host, proxy_port, timeout=timeout, context=ctx)
        tunnel_headers = {}
        if pp.username:
            raw_auth = "%s:%s" % (unquote(pp.username), unquote(pp.password or ""))
            tunnel_headers["Proxy-Authorization"] = "Basic " + base64.b64encode(
                raw_auth.encode("utf-8")).decode("ascii")
        conn.set_tunnel(host, port, headers=tunnel_headers or None)
        conn.connect()
        sock = conn.sock
        if sock is None:
            return None, ssl.SSLError("代理 CONNECT 隧道未建立")
        if verify:
            cert = sock.getpeercert()
            if not cert:
                der = sock.getpeercert(binary_form=True)
                cert = _decode_der_cert_dict(der)
        else:
            der = sock.getpeercert(binary_form=True)
            cert = _decode_der_cert_dict(der)
        if cert is None:
            return None, ssl.SSLError("无法解析服务器证书")
        return cert, None
    except Exception as e:
        return None, e
    finally:
        if conn is not None:
            try:
                conn.close()
            except Exception:
                pass


def _is_tls_cert_error(err):
    """判断失败是否属于证书校验类错误（这类错误不触发代理重试）。"""
    if isinstance(err, ssl.SSLCertVerificationError):
        return True
    if isinstance(err, ssl.SSLError):
        text = str(err).lower()
        return any(k in text for k in (
            "certificate verify failed", "hostname mismatch", "self-signed",
            "self signed", "expired", "not yet valid", "unable to get local issuer",
        ))
    return False


def _tls_err_text(err):
    if isinstance(err, socket.gaierror):
        return "域名无法解析"
    if isinstance(err, (socket.timeout, TimeoutError)):
        return "连接超时"
    if isinstance(err, ConnectionRefusedError):
        return "连接被拒绝"
    text = str(err) or type(err).__name__
    return text[:160]


def _tls_result_from_cert(cert, host, verify_err=None, via_proxy=False, transport_note=None):
    not_before_dt = _cert_datetime(cert.get("notBefore"))
    not_after_dt = _cert_datetime(cert.get("notAfter"))
    if not_before_dt is None or not_after_dt is None:
        return None
    now = datetime.datetime.now(datetime.timezone.utc)
    days_left = int((not_after_dt - now).total_seconds() // 86400)
    issuer = _format_cert_name(cert.get("issuer"))
    subject = _format_cert_name(cert.get("subject"))
    self_signed = bool(issuer and issuer == subject)
    if verify_err is not None:
        low = str(verify_err).lower()
        if "self-signed" in low or "self signed" in low or "self-signed certificate" in low:
            self_signed = True
    sans = [str(v) for k, v in (cert.get("subjectAltName") or ()) if k in ("DNS", "IP Address")]
    obj = {
        "status": "ok",
        "not_before": not_before_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "not_after": not_after_dt.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "days_left": days_left,
        "issuer": issuer,
        "subject_alt_names": sans,
        "self_signed": self_signed,
        "hostname_match": _cert_hostname_match(cert, host),
        "via_proxy": bool(via_proxy),
    }
    if transport_note:
        obj["transport_note"] = transport_note
    return obj


def _tls_remaining(deadline):
    return deadline - time.monotonic()


def _tls_check_path(host, port, tls_deadline, proxy_url=None):
    """在单一路径（直连或代理）上做校验握手；证书校验失败时在同路径拉未校验证书。

    返回 (status, cert, verify_err, network_err)，status 为 "ok" / "network_error" / "error"。
    """
    def fetch(verify):
        remaining = _tls_remaining(tls_deadline)
        if remaining <= 0.1:
            return None, TimeoutError("TLS 检查预算不足")
        timeout = max(0.1, min(TLS_TIMEOUT, remaining))
        if proxy_url:
            return _tls_fetch_cert_via_proxy(host, port, timeout, verify, proxy_url)
        return _tls_fetch_cert(host, port, timeout, verify)

    cert, err = fetch(True)
    if cert is not None:
        return "ok", cert, None, None
    if not _is_tls_cert_error(err):
        return "network_error", None, None, err

    verify_err = err
    cert2, err2 = fetch(False)
    if cert2 is not None:
        return "ok", cert2, verify_err, None
    if _is_tls_cert_error(err2):
        return "error", None, verify_err, err2
    return "network_error", None, verify_err, err2


def query_tls(url: str, deadline=None):
    """查询 final_url 的 TLS 证书（联网、无 key）。

    三态输出：
      {"status": "ok", ..., "via_proxy": bool, "transport_note": "..."} 
      {"status": "error", "reason": "...", "via_proxy": false}
      {"status": "skipped"}（http、IP 直连、无端口主机或全局剩余预算 <=1 秒）
    联网策略与 follow_redirects 对齐：先直连；网络类失败后读 HTTPS_PROXY/HTTP_PROXY
    经 CONNECT 隧道重试一次（仍受全局 deadline 约束）；证书校验类错误不触发代理。
    校验失败时会在同一路径（直连或代理）再拉一次未校验证书。
    """
    try:
        parts = urlsplit(url)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower().rstrip(".")
        port = parts.port or 443
    except ValueError:
        return {"status": "skipped"}
    if scheme != "https" or not host:
        return {"status": "skipped"}
    try:
        ipaddress.ip_address(host.strip("[]"))
        return {"status": "skipped"}
    except ValueError:
        pass
    now = time.monotonic()
    if deadline is None:
        deadline = now + GLOBAL_BUDGET_SEC
    if deadline - now <= MIN_REMAINING_SEC:
        return {"status": "skipped"}
    # 每次 TLS 请求各自 timeout = min(5 秒, 全局剩余预算)，代理重试仍受全局 deadline 约束
    tls_deadline = deadline

    status, cert, verify_err, net_err = _tls_check_path(host, port, tls_deadline, proxy_url=None)
    if status == "ok":
        res = _tls_result_from_cert(cert, host, verify_err, via_proxy=False)
        if res:
            return res
        return {"status": "error", "reason": "无法解析服务器证书", "via_proxy": False}
    if status == "error":
        return {"status": "error", "reason": _tls_err_text(net_err or verify_err), "via_proxy": False}

    # 直连网络类失败：读环境变量代理，经 CONNECT 隧道重试一次
    proxy_name, proxy_url = _env_proxy_for("https")
    if proxy_url and _tls_remaining(tls_deadline) > 0.1:
        p_status, p_cert, p_verify_err, p_net_err = _tls_check_path(
            host, port, tls_deadline, proxy_url=proxy_url)
        if p_status == "ok":
            note = "TLS 检查经环境变量 %s 的代理完成。" % proxy_name
            res = _tls_result_from_cert(p_cert, host, p_verify_err,
                                        via_proxy=True, transport_note=note)
            if res:
                return res
            return {"status": "error", "reason": "无法解析服务器证书", "via_proxy": True,
                    "transport_note": note}
        reason = _tls_err_text(p_net_err or p_verify_err)
        return {
            "status": "error",
            "reason": reason,
            "via_proxy": False,
            "transport_note": "直连失败，改用环境变量 %s 的代理进行 TLS 检查仍失败。" % proxy_name,
        }
    return {"status": "error", "reason": _tls_err_text(net_err or verify_err), "via_proxy": False}


# ---------------------------------------------------------------------------
# 步骤 7：本地黑名单源（OpenPhish feed，免 key；analyze 只读缓存，不联网）
# ---------------------------------------------------------------------------

OPENPHISH_FEED_URL = "https://openphish.com/feed.txt"
OPENPHISH_CACHE_MAX_AGE = 24 * 3600
OPENPHISH_TIMEOUT = 10
_OPENPHISH_MEM = {}


def _feed_cache_path():
    return Path(os.path.expanduser("~/.cache/suspicious-link-checker/feed_openphish.txt"))


def _feed_updated_at(mtime: float) -> str:
    return datetime.datetime.fromtimestamp(mtime, tz=datetime.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _feed_compare_key(url: str):
    """规范化后比较：统一小写、去主机末尾点、punycode 与 normalize_url 输出一致。"""
    raw = (url or "").strip()
    if not raw:
        return None, None
    try:
        norm, _changed, err = normalize_url(raw)
        if err:
            norm = raw
    except Exception:
        norm = raw
    try:
        parts = urlsplit(norm)
        host = (parts.hostname or "").lower().rstrip(".")
        if not host:
            return None, None
        port = parts.port
        netloc = host if port is None else "%s:%d" % (host, port)
        key = urlunsplit((parts.scheme.lower(), netloc, parts.path or "/", parts.query, ""))
        key = key.lower().rstrip(".")
    except Exception:
        return None, None
    return key, host


def _load_openphish_cache():
    """读取并解析缓存（进程内按 path+mtime 缓存 set）；返回状态 dict。"""
    path = _feed_cache_path()
    try:
        st = os.stat(path)
    except FileNotFoundError:
        _OPENPHISH_MEM.clear()
        return {"state": "missing", "path": str(path)}
    except OSError:
        _OPENPHISH_MEM.clear()
        return {"state": "error", "path": str(path)}
    mtime = st.st_mtime
    if time.time() - mtime > OPENPHISH_CACHE_MAX_AGE:
        return {"state": "expired", "path": str(path), "mtime": mtime}
    if (_OPENPHISH_MEM.get("path") == str(path)
            and _OPENPHISH_MEM.get("mtime") == mtime):
        return {
            "state": "ok", "path": str(path), "mtime": mtime,
            "updated_at": _feed_updated_at(mtime),
            "exact": _OPENPHISH_MEM["exact"], "hosts": _OPENPHISH_MEM["hosts"],
        }
    try:
        text = path.read_text(encoding="utf-8", errors="replace")
    except OSError:
        return {"state": "error", "path": str(path)}
    exact = set()
    hosts = set()
    for line in text.splitlines():
        line = line.strip()
        if not line or line.startswith("#"):
            continue
        key, host = _feed_compare_key(line)
        if key and host:
            exact.add(key)
            hosts.add(host)
    _OPENPHISH_MEM.clear()
    _OPENPHISH_MEM.update({"path": str(path), "mtime": mtime, "exact": exact, "hosts": hosts})
    return {
        "state": "ok", "path": str(path), "mtime": mtime,
        "updated_at": _feed_updated_at(mtime), "exact": exact, "hosts": hosts,
    }


def _query_feeds(url: str):
    """返回 (checks.feeds 三态对象, 需写进 reasons 的缓存状态说明或 None)。"""
    cache = _load_openphish_cache()
    state = cache.get("state")
    if state == "missing":
        return {"status": "skipped"}, "本地黑名单缓存缺失，未做本地黑名单匹配。"
    if state == "expired":
        return {"status": "skipped"}, "本地黑名单缓存已过期（超过 24 小时），未做本地黑名单匹配。"
    if state == "error":
        return {"status": "error"}, "本地黑名单缓存读取失败，未做本地黑名单匹配。"
    key, host = _feed_compare_key(url)
    exact_hit = bool(key and key in cache["exact"])
    host_hit = bool(host and host in cache["hosts"])
    return {
        "status": "ok",
        "source": "openphish",
        "updated_at": cache["updated_at"],
        "exact_hit": exact_hit,
        "host_hit": host_hit,
    }, None


def query_feeds(url: str):
    """本地 OpenPhish 黑名单查询（只读缓存，不联网）。"""
    obj, _note = _query_feeds(url)
    return obj


def update_feeds():
    """联网拉取 OpenPhish feed 写入缓存；失败保留旧缓存。返回 (ok, message, count, path)。"""
    path = _feed_cache_path()
    try:
        req = urllib.request.Request(
            OPENPHISH_FEED_URL,
            headers={"User-Agent": USER_AGENT, "Accept": "text/plain"},
            method="GET",
        )
        with urllib.request.urlopen(req, timeout=OPENPHISH_TIMEOUT) as resp:
            status = getattr(resp, "status", 200)
            if status != 200:
                raise RuntimeError("HTTP %s" % status)
            data = resp.read()
        text = data.decode("utf-8", errors="replace")
        lines = [ln.strip() for ln in text.splitlines() if ln.strip()]
        if not lines:
            raise RuntimeError("返回内容为空")
        path.parent.mkdir(parents=True, exist_ok=True)
        tmp = path.with_name(path.name + ".tmp")
        tmp.write_text("\n".join(lines) + "\n", encoding="utf-8")
        os.replace(str(tmp), str(path))
        _OPENPHISH_MEM.clear()
        return True, "已更新 OpenPhish 本地黑名单：%d 条，缓存文件：%s" % (len(lines), path), len(lines), str(path)
    except Exception as e:
        reason = _sanitize_reason(str(e) or type(e).__name__, "")
        return False, "更新 OpenPhish 本地黑名单失败：%s，已保留旧缓存。" % reason, 0, str(path)


# ---------------------------------------------------------------------------
# 步骤 5：输出结构
# ---------------------------------------------------------------------------

def build_result(url, final_url, verdict, reasons, redirects=None, intel=None, static=None,
                 references=None, domain_age=None, tls=None, feeds=None):
    return {
        "url": url,
        "final_url": final_url,
        "verdict": verdict,
        "reasons": reasons[:5],
        "checks": {
            "redirects": redirects or [],
            "intel": intel or {},
            "feeds": feeds if feeds is not None else {"status": "skipped"},
            "static": static if static is not None else {"命中的可疑特征": []},
            "tls": tls if tls is not None else {"status": "skipped"},
            "domain_age": domain_age if domain_age is not None else {"status": "skipped"},
            "references": references or [],
        },
    }


def _first_http_hop(redirects):
    """返回跳转链中第一个 http 明文的跳数（1 起始），没有则返回 None。"""
    for i, u in enumerate(redirects or [], 1):
        try:
            if (urlsplit(u).scheme or "").lower() == "http":
                return i
        except Exception:
            continue
    return None


def analyze(url: str) -> dict:
    original = url
    # A：全流程统一预算（含跳转、情报、RDAP、TLS），入口计时
    deadline = time.monotonic() + GLOBAL_BUDGET_SEC
    normalized, changed, error = normalize_url(url)

    # 无法规范化：不继续后续步骤，直接返回 unknown
    if error:
        return build_result(
            url=original,
            final_url=original,
            verdict="unknown",
            reasons=["无法规范化该链接：%s。" % error],
        )

    redirect_skip_note = None
    ip_literal_target = False
    try:
        _h = (urlsplit(normalized).hostname or "").strip("[]")
        ipaddress.ip_address(_h)
        ip_literal_target = True
    except (ValueError, TypeError):
        ip_literal_target = False
    if ip_literal_target:
        # 可选优化：静态已命中「IP 直连」高权重，跳过跳转跟随，避免 8s×2 重试等待
        final_url = normalized
        redirects = [normalized]
        redirect_error = None
        redirect_skip_note = "跳转跟随已跳过：IP 直连目标"
    else:
        redirect_deadline = min(deadline, time.monotonic() + REDIRECT_SUBBUDGET_SEC)
        final_url, redirects, redirect_error = follow_redirects(normalized, deadline=redirect_deadline)
        if (redirect_error == "检测总耗时超过 30 秒预算，已停止"
                and redirect_deadline < deadline):
            redirect_error = "跳转阶段超过 %.0f 秒子预算，已停止（后续步骤仍会继续）" % REDIRECT_SUBBUDGET_SEC
    transport_note = get_transport_note()
    intel = query_intel(final_url, deadline=deadline)
    domain_age = query_domain_age(final_url, deadline=deadline)
    tls = query_tls(final_url, deadline=deadline)
    feeds, feed_note = _query_feeds(final_url)
    static_items, static_score, static_high, references = check_static(final_url)

    # 联网证据（域名年龄 / TLS）单独参与打分，不写入 checks.static
    network_entries = []  # (weight, reason)

    # ---- 域名年龄（RDAP，联网） ----
    if isinstance(domain_age, dict) and domain_age.get("status") == "ok":
        age_days = domain_age.get("age_days")
        reg_date = domain_age.get("registration_date")
        if isinstance(age_days, int):
            if age_days <= 7:
                age_points = 3
                age_reason = "域名注册于 %s，仅 %d 天，新注册域名风险较高。" % (reg_date, age_days)
                network_entries.append((age_points, age_reason))
            elif age_days <= 30:
                age_points = 2
                age_reason = "域名注册于 %s，仅 %d 天，新注册域名风险较高。" % (reg_date, age_days)
                network_entries.append((age_points, age_reason))
            else:
                age_reason = "域名注册于 %s，已存在 %d 天。" % (reg_date, age_days)
                network_entries.append((0, age_reason))

    # ---- TLS 证书（联网） ----
    if isinstance(tls, dict) and tls.get("status") == "ok":
        days_left = tls.get("days_left")
        expired = isinstance(days_left, int) and days_left < 0
        mismatch = tls.get("hostname_match") is False
        self_signed = bool(tls.get("self_signed"))
        if expired:
            network_entries.append((
                3,
                "TLS 证书已过期（到期时间 %s，已过期 %d 天）。" % (
                    tls.get("not_after") or "未知", abs(days_left) if isinstance(days_left, int) else 0),
            ))
        if mismatch:
            sans = tls.get("subject_alt_names") or []
            network_entries.append((
                3,
                "TLS 证书域名与目标主机不匹配（证书 SAN：%s）。" % ("、".join(sans) if sans else "无"),
            ))
        if self_signed:
            network_entries.append((
                2,
                "TLS 使用自签证书（签发者：%s），无法确认站点身份。" % (tls.get("issuer") or "未知"),
            ))
        if isinstance(days_left, int) and not expired and 0 <= days_left < 7:
            network_entries.append((1, "TLS 证书剩余有效期不足 7 天（剩余 %d 天）。" % days_left))
    elif isinstance(tls, dict) and tls.get("status") == "error":
        network_entries.append((
            0,
            "TLS 握手失败：%s（非证书原因，未获得证书信息，不加分）。" % (tls.get("reason") or "未知错误"),
        ))
    # skipped：不写任何关于证书的结论

    # ---- 本地黑名单源 OpenPhish（只读缓存；exact 直接 dangerous，host 记中(2)） ----
    feed_exact_reasons = []
    feed_exact_hit = False
    if isinstance(feeds, dict) and feeds.get("status") == "ok":
        if feeds.get("exact_hit"):
            feed_exact_hit = True
            feed_exact_reasons.append(
                "OpenPhish 本地黑名单精确命中该链接（来源：openphish，缓存更新时间：%s）。"
                % (feeds.get("updated_at") or "未知"))
        elif feeds.get("host_hit"):
            network_entries.append((
                2,
                "OpenPhish 本地黑名单主机名命中（来源：openphish），路径不同仍记为中等风险。",
            ))

    official = is_official_url(final_url)
    # 明文传输看整个跳转链：任意一跳是 http 都算明文，不只盯 final_url
    plain_hop = _first_http_hop(redirects)
    http_plain = is_http_plain(final_url) or plain_hop is not None
    downgrade = is_https_downgrade(normalized, redirects)
    # HTTPS→HTTP 降级：作为 中(2) 分联网证据参与 combined 排序（不再在 static_verdict 短路）
    if downgrade:
        network_entries.append((2, "起始为 HTTPS 但跳转降级为 HTTP，传输可能被劫持。"))

    # ---- 统一按 weight 降序排序（同权重保持原命中顺序），低权重合计封顶 2 分 ----
    combined = [(w, i, r) for i, (w, _hit, r) in enumerate(static_items)]
    base_idx = len(combined)
    combined.extend((w, base_idx + j, r) for j, (w, r) in enumerate(network_entries))
    combined.sort(key=lambda item: (-item[0], item[1]))
    ordered_reasons = [r for _w, _i, r in combined]
    risk_score = (sum(w for w, _i, _r in combined if w >= 2)
                  + min(sum(1 for w, _i, _r in combined if w == 1), 2))
    risk_high = sum(1 for w, _i, _r in combined if w >= 3)
    risk_serious = sum(1 for w, _i, _r in combined if w >= 2)
    network_points = sum(w for w, _r in network_entries if w > 0)
    score_word = "综合特征总分" if network_points > 0 else "静态特征总分"

    # 步骤 5 汇总：静态+联网证据走 static_verdict（5 档）；情报命中可直接给 dangerous / suspicious
    static_v = static_verdict(risk_score, risk_high, official=official,
                              http_plain=http_plain, https_downgrade=downgrade,
                              serious_count=risk_serious)
    # 官方域名仅因 HTTPS→HTTP 降级得 2 分且无其它静态信号时，避免被归入 info/suspicious；
    # 保守记为 unknown（仍有降级说明在 reasons）。
    if official and downgrade and static_v == "info" and static_score == 0 and risk_high == 0 and risk_score <= 2:
        static_v = "unknown"

    gsb = intel.get("google_safe_browsing") if isinstance(intel, dict) else None
    vt = intel.get("virustotal") if isinstance(intel, dict) else None
    gsb_status = gsb.get("status") if isinstance(gsb, dict) else ("skipped" if gsb is None else None)
    vt_status = vt.get("status") if isinstance(vt, dict) else ("skipped" if vt is None else None)

    intel_hit_reasons = []
    intel_status_notes = []
    intel_verdict = None

    # ---- Google Safe Browsing ----
    if gsb_status == "ok":
        if gsb.get("matched"):
            threats = gsb.get("threats") or []
            intel_hit_reasons.append(
                "Google Safe Browsing 命中威胁类型：%s（来源：google_safe_browsing）。"
                % ("、".join(threats) if threats else "未知威胁"))
            intel_verdict = "dangerous"
        else:
            intel_status_notes.append("Google Safe Browsing 未命中（不代表一定安全）。")
    elif gsb_status == "error":
        intel_status_notes.append("Google Safe Browsing 查询失败或未收录记录（不代表安全）。")
    # skipped：不写任何情报句子

    # ---- VirusTotal ----
    if vt_status == "ok":
        vt_mal = vt.get("malicious")
        vt_sus = vt.get("suspicious")
        vt_total = vt.get("total")
        if isinstance(vt_mal, int):
            if vt_mal >= 3:
                intel_hit_reasons.append(
                    "VirusTotal %d/%d 引擎判定恶意（来源：virustotal）。"
                    % (vt_mal, vt_total or 0))
                intel_verdict = "dangerous"
            elif vt_mal >= 1 or (isinstance(vt_sus, int) and vt_sus >= 2):
                intel_hit_reasons.append(
                    "VirusTotal 统计 malicious %d/%d、suspicious %d/%d（来源：virustotal）。"
                    % (vt_mal, vt_total or 0, vt_sus if isinstance(vt_sus, int) else 0, vt_total or 0))
                if intel_verdict is None:
                    intel_verdict = "suspicious"
            else:
                intel_status_notes.append("VirusTotal 未命中（不代表一定安全）。")
    elif vt_status == "error":
        intel_status_notes.append("VirusTotal 查询失败或未收录记录（不代表安全）。")
    # skipped：不写任何情报句子

    if feed_exact_hit:
        verdict = "dangerous"
    elif intel_verdict in ("dangerous", "suspicious"):
        verdict = intel_verdict
    else:
        verdict = static_v

    # ---- 结论句（永远存在，顺序固定）----
    if verdict == "safe":
        conclusion = "命中官方域名名单且未发现静态风险特征，判定为安全（safe）。"
    elif verdict == "dangerous":
        conclusion = "综合判定为危险（dangerous）。"
    elif verdict == "suspicious":
        if static_v == "suspicious" and risk_score >= 6:
            conclusion = "%s %d 分（≥6 分），判定为可疑（suspicious）。" % (score_word, risk_score)
        elif static_v == "suspicious" and risk_high >= 1 and risk_score >= 3:
            conclusion = "%s %d 分且命中高权重特征（≥3 分），判定为可疑（suspicious）。" % (score_word, risk_score)
        elif intel_verdict == "suspicious":
            conclusion = "情报源命中风险信号，综合判定为可疑（suspicious）。"
        elif downgrade:
            conclusion = "起始为 HTTPS 但跳转降级为 HTTP，判定为可疑（suspicious）。"
        else:
            conclusion = "综合判定为可疑（suspicious）。"
    elif verdict == "info":
        if risk_score >= 3:
            conclusion = "%s %d 分（3~5 分，无高权重证据），判定为轻微异常（info）。" % (score_word, risk_score)
        elif official and risk_score > 0:
            conclusion = "官方域名存在轻微异常（总分 %d 分），判定为轻微异常（info）。" % risk_score
        elif http_plain:
            conclusion = "未使用 HTTPS，传输不加密，判定为轻微异常（info）。"
        else:
            conclusion = "综合判定为轻微异常（info）。"
    else:
        conclusion = "%s %d 分，信息不足，未发现明显静态特征。" % (score_word, risk_score)

    # ---- reasons 顺序：① 情报命中理由 ② 结论句 ③ 按权重排序的静态+联网理由 ④ 过程说明 ----
    process_notes = []
    if redirect_error:
        process_notes.append("跳转跟随失败：%s，最终地址按停止时的地址记录。" % redirect_error)
    if redirect_skip_note:
        process_notes.append(redirect_skip_note)
    if transport_note:
        process_notes.append(transport_note)
    tls_transport_note = tls.get("transport_note") if isinstance(tls, dict) else None
    if tls_transport_note:
        process_notes.append(tls_transport_note)
    if feed_note:
        process_notes.append(feed_note)
    norm_host = (urlsplit(normalized).hostname or "").lower()
    if any(norm_host == d or norm_host.endswith("." + d) for d in _SHORT_LINK_DOMAINS):
        if final_url != normalized:
            process_notes.append("短链已展开：%s → %s，静态判级基于最终地址。" % (normalized, final_url))
        else:
            process_notes.append("短链已展开（未发生跳转，最终地址仍为 %s），静态判级基于最终地址。" % final_url)
    if plain_hop is not None:
        process_notes.append("跳转链中存在明文 http（第 %d 跳）。" % plain_hop)
    # 降级说明已作为 中(2) 分联网证据进入 ordered_reasons，不再重复写 process_notes
    if changed:
        process_notes.append("已补全协议并规范化链接（去除跟踪参数和片段等多余部分）。")
    else:
        process_notes.append("链接无需规范化，直接用于后续检查。")
    process_notes.extend(intel_status_notes)

    reasons = list(intel_hit_reasons)
    reasons.extend(feed_exact_reasons)
    reasons.append(conclusion)
    reasons.extend(ordered_reasons)
    reasons.extend(process_notes)

    return build_result(
        url=original,
        final_url=final_url,
        verdict=verdict,
        reasons=reasons,
        redirects=redirects,
        intel=intel,
        static={"命中的可疑特征": [hit for _w, hit, _r in static_items]},
        references=references,
        domain_age=domain_age,
        tls=tls,
        feeds=feeds,
    )


def _print_usage(stream=sys.stderr):
    print("用法:", file=stream)
    print("  python3 check_link.py \"<url>\"                      检查链接（输出 JSON）", file=stream)
    print("  python3 check_link.py \"<url>\" --deep [--yes] [--timeout 120]", file=stream)
    print("                                                       追加深度档渲染（独立 120 秒上限）", file=stream)
    print("  python3 check_link.py --set-key <gsb|virustotal> <key> [--no-verify]", file=stream)
    print("  python3 check_link.py --show-config                   查看已配置 key（打码）", file=stream)
    print("  python3 check_link.py --reset                         清空全部已配置 key", file=stream)
    print("  python3 check_link.py --update-feeds                  联网更新 OpenPhish 本地黑名单缓存", file=stream)


_DEEP_SEVERITY = {"safe": 0, "unknown": 1, "info": 2, "suspicious": 3, "dangerous": 4}
_DEEP_CONFIRM_TEMPLATE = "该档会真实渲染并执行页面脚本，可能较慢（最多 %s 秒），期间不会提交任何表单。"
_DEEP_PLAYWRIGHT_HINT = "深度档需要 playwright：pip install playwright && playwright install chromium"


def _find_fast_conclusion_index(reasons):
    keys = ("判定为安全（safe）", "判定为危险（dangerous）", "判定为可疑（suspicious）",
            "判定为轻微异常（info）", "未发现明显静态特征")
    for i, r in enumerate(reasons or []):
        if any(k in r for k in keys):
            return i
    return None


def _run_deep_for_entry(url, timeout, fast_final_url=None):
    """运行深度档，返回 (checks.deep 三态对象, 命中理由列表, 深度档 verdict 或 None)。

    任何失败只降级深度档，不抛异常、不影响快档。
    """
    try:
        import deep_scan as ds
    except Exception as e:
        return {"status": "error", "reason": "缺少深度档模块 deep_scan.py（%s）" % type(e).__name__}, [], None
    try:
        sync_pw, _pw_timeout = ds._load_playwright()
        if sync_pw is None:
            print(_DEEP_PLAYWRIGHT_HINT, file=sys.stderr, flush=True)
            return {"status": "error", "reason": "缺少 playwright"}, [], None
        deep_obj = ds.scan_deep(url, timeout=timeout)
        if not isinstance(deep_obj, dict):
            return {"status": "error", "reason": "深度档返回异常"}, [], None
        if deep_obj.get("status") != "ok":
            return deep_obj, [], None
        base = deep_obj.get("final_url") or fast_final_url or url
        score, _high, _hits, deep_reasons, deep_verdict = ds.score_deep(deep_obj, base)
        deep_hit_reasons = []
        if score > 0 and deep_reasons:
            deep_hit_reasons = list(deep_reasons[:-1])  # 去掉深度档自己的结论句
        return deep_obj, deep_hit_reasons, deep_verdict
    except Exception as e:
        return {"status": "error", "reason": "深度档执行失败：%s" % (str(e)[:160] or type(e).__name__)}, [], None


def _merge_deep_result(fast_result, deep_obj, deep_hit_reasons, deep_verdict):
    result = dict(fast_result)
    checks = dict(fast_result.get("checks") or {})
    checks["deep"] = deep_obj
    result["checks"] = checks
    result["deep"] = True
    fast_verdict = fast_result.get("verdict", "unknown")
    if deep_verdict:
        if _DEEP_SEVERITY.get(deep_verdict, 0) > _DEEP_SEVERITY.get(fast_verdict, 0):
            result["verdict"] = deep_verdict
    if deep_hit_reasons:
        fast_reasons = list(fast_result.get("reasons") or [])
        merged = list(deep_hit_reasons) + fast_reasons
        idx = _find_fast_conclusion_index(fast_reasons)
        if idx is not None and idx + len(deep_hit_reasons) >= 5:
            conclusion = fast_reasons[idx]
            merged = list(deep_hit_reasons) + [conclusion] + [r for r in fast_reasons if r != conclusion]
        result["reasons"] = merged[:5]
    return result


def _parse_check_args(argv):
    """解析检查参数：<url> [--deep] [--yes] [--timeout N]。返回 (url, deep, yes, timeout, err)。"""
    url = None
    deep = False
    yes = False
    timeout = 120.0
    i = 0
    while i < len(argv):
        a = argv[i]
        if a == "--deep":
            deep = True
        elif a == "--yes":
            yes = True
        elif a == "--timeout":
            if i + 1 >= len(argv):
                return None, False, False, 0, "--timeout 需要一个数字（秒）"
            try:
                timeout = float(argv[i + 1])
            except ValueError:
                return None, False, False, 0, "--timeout 需要数字（秒）"
            if timeout <= 0:
                return None, False, False, 0, "--timeout 必须大于 0"
            i += 1
        elif a.startswith("--timeout="):
            try:
                timeout = float(a.split("=", 1)[1])
            except ValueError:
                return None, False, False, 0, "--timeout 需要数字（秒）"
            if timeout <= 0:
                return None, False, False, 0, "--timeout 必须大于 0"
        elif a.startswith("--"):
            return None, False, False, 0, "无法识别的参数：%s" % a
        else:
            if url is not None:
                return None, False, False, 0, "只能检查一个链接"
            url = a
        i += 1
    if url is None:
        return None, False, False, 0, "缺少要检查的链接"
    return url, deep, yes, timeout, None


def main():
    argv = list(sys.argv[1:])

    if not argv:
        _print_usage()
        sys.exit(2)

    if argv[0] == "--show-config" and len(argv) == 1:
        print(format_config_status())
        return

    if argv[0] == "--reset" and len(argv) == 1:
        reset_api_keys()
        print("已清空全部 API key 配置。")
        return

    if argv[0] == "--update-feeds" and len(argv) == 1:
        ok, message, _count, _path = update_feeds()
        print(message, file=sys.stdout if ok else sys.stderr)
        sys.exit(0 if ok else 1)

    if "--set-key" in argv:
        no_verify = False
        rest = []
        for a in argv:
            if a == "--no-verify":
                no_verify = True
            else:
                rest.append(a)
        if len(rest) != 3 or rest[0] != "--set-key":
            print("参数不合法：用法为 --set-key <gsb|virustotal> <key> [--no-verify]", file=sys.stderr)
            sys.exit(2)
        source = rest[1].strip().lower()
        key = rest[2].strip()
        if source not in SOURCE_TO_ENV:
            print("参数不合法：情报源只能是 gsb 或 virustotal", file=sys.stderr)
            sys.exit(2)
        if not key or key.startswith("--"):
            print("参数不合法：key 不能为空", file=sys.stderr)
            sys.exit(2)
        if not no_verify:
            ok, reason = verify_key(source, key)
            if not ok:
                print("验证失败：%s（key 未保存；无网环境可加 --no-verify 跳过验证）" % reason, file=sys.stderr)
                sys.exit(1)
        set_api_key(source, key)
        suffix = "（已跳过联网验证）" if no_verify else "（验证通过）"
        print("已保存 %s：%s %s" % (SOURCE_LABELS[source], _mask_key(key), suffix))
        return

    if not any(a in ("--deep", "--yes") or a.startswith("--timeout") for a in argv):
        if len(argv) == 1 and not argv[0].startswith("--"):
            result = analyze(argv[0])
            print(json.dumps(result, ensure_ascii=False, indent=2))
            return
        print("参数不合法：无法识别的参数组合。", file=sys.stderr)
        _print_usage()
        sys.exit(2)

    url, deep, yes, timeout, err = _parse_check_args(argv)
    if err:
        print("参数不合法：%s" % err, file=sys.stderr)
        _print_usage()
        sys.exit(2)
    if not deep:
        result = analyze(url)
        print(json.dumps(result, ensure_ascii=False, indent=2))
        return

    # --deep：确认（非 tty 且未 --yes 时只跳过深度档，快档照常输出）
    pre_skipped = None
    if not yes:
        print(_DEEP_CONFIRM_TEMPLATE % int(timeout), file=sys.stderr, flush=True)
        if not sys.stdin.isatty():
            pre_skipped = {"status": "skipped", "reason": "需要 --yes 确认"}
        else:
            sys.stderr.write("确认继续？[y/N] ")
            sys.stderr.flush()
            try:
                ans = sys.stdin.readline()
            except (EOFError, KeyboardInterrupt):
                ans = ""
            if ans.strip().lower() not in ("y", "yes"):
                pre_skipped = {"status": "skipped", "reason": "需要 --yes 确认"}

    fast_result = analyze(url)
    if pre_skipped is not None:
        deep_obj, deep_hit_reasons, deep_verdict = pre_skipped, [], None
    else:
        deep_obj, deep_hit_reasons, deep_verdict = _run_deep_for_entry(
            url, timeout=timeout, fast_final_url=fast_result.get("final_url"))
    result = _merge_deep_result(fast_result, deep_obj, deep_hit_reasons, deep_verdict)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()