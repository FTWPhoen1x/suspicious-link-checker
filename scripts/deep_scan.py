#!/usr/bin/env python3
"""深度档：真实 Chromium 渲染页面并提取表单/敏感字段/第三方脚本（独立脚本，不进入默认 analyze 流程）。

用法:
    python3 scripts/deep_scan.py "<url>" [--timeout 120] [--yes]

安全红线：不填表、不点击、不提交、不下载文件、不输入凭据；只读 DOM 并拦截内网/非 http(s) 请求。
"""

import argparse
import json
import shutil
import signal
import socket
import sys
import threading
import time
from pathlib import Path
from urllib.parse import urlsplit

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_link as cl  # noqa: E402

PLAYWRIGHT_HINT = "深度档需要 playwright：pip install playwright && playwright install chromium"
CONFIRM_TEMPLATE = "该档会真实渲染并执行页面脚本，可能较慢（最多 %s 秒），期间不会提交任何表单。"
MAX_WAIT_MS = 15000
THIRD_PARTY_SCRIPT_THRESHOLD = 5


class _DeepHardTimeout(BaseException):
    pass


def _alarm_handler(signum, frame):
    raise _DeepHardTimeout()


def _load_playwright():
    try:
        from playwright.sync_api import sync_playwright, TimeoutError as PWTimeout  # noqa: F401
        return sync_playwright, PWTimeout
    except Exception:
        return None, None


def _host_blocked(host):
    h = (host or "").strip().lower().strip("[]")
    if not h:
        return True
    try:
        return cl._target_is_internal(h)
    except socket.gaierror:
        return False
    except Exception:
        return False


def _same_reg_domain(url_a, url_b):
    try:
        ha = (urlsplit(url_a).hostname or "").lower().rstrip(".")
        hb = (urlsplit(url_b).hostname or "").lower().rstrip(".")
    except Exception:
        return False
    if not ha or not hb:
        return False
    if ha == hb:
        return True
    return cl._static_registrable_domain(ha) == cl._static_registrable_domain(hb)


def _launch_chromium(p):
    errors = []
    try:
        return p.chromium.launch(headless=True, args=["--no-sandbox"])
    except Exception as e:
        errors.append(str(e))
    for exe in (shutil.which("chromium"), shutil.which("chromium-browser"),
                shutil.which("google-chrome"), "/usr/local/bin/chromium"):
        if exe and Path(exe).exists():
            try:
                return p.chromium.launch(headless=True, executable_path=exe, args=["--no-sandbox"])
            except Exception as e:
                errors.append(str(e))
    raise RuntimeError("无法启动 chromium（%s）。可运行：playwright install chromium" % (errors[-1][:160] if errors else "未知错误"))


EXTRACT_JS = r"""
() => {
  const classify = (el) => {
    const tag = (el.tagName || '').toLowerCase();
    const type = (el.getAttribute('type') || '').toLowerCase();
    const blob = ((el.getAttribute('name') || '') + ' ' + (el.getAttribute('id') || '') + ' ' +
                  (el.getAttribute('autocomplete') || '') + ' ' + (el.getAttribute('placeholder') || '')).toLowerCase();
    if (tag === 'input' && type === 'password') return 'password';
    if (tag === 'input' && (blob.includes('cc-number') || blob.includes('ccnumber') ||
        blob.includes('cardnumber') || blob.includes('card-number') || blob.includes('creditcard') ||
        blob.includes('银行卡') || blob.includes('卡号'))) return 'cc-number';
    if (tag === 'input' && (blob.includes('idcard') || blob.includes('id-card') ||
        blob.includes('identity') || blob.includes('身份证') || blob.includes('sfz'))) return 'idcard';
    if (tag === 'input') return type || 'text';
    if (tag === 'select') return 'select';
    if (tag === 'textarea') return 'textarea';
    return tag;
  };
  const sensitiveSet = new Set();
  document.querySelectorAll('input').forEach((el) => {
    const c = classify(el);
    if (c === 'password' || c === 'cc-number' || c === 'idcard') sensitiveSet.add(c);
  });
  const passwordFields = document.querySelectorAll('input[type=password]').length;
  const forms = Array.from(document.forms || []).map((f) => {
    const raw = (f.getAttribute('action') || '').trim();
    let action = '';
    if (raw) {
      try {
        const u = new URL(raw, document.baseURI);
        if (u.protocol === 'http:' || u.protocol === 'https:') action = u.href;
      } catch (e) {}
    }
    const fields = [];
    Array.from(f.elements || []).forEach((el) => {
      const tag = (el.tagName || '').toLowerCase();
      if (tag === 'input' || tag === 'select' || tag === 'textarea') fields.push(classify(el));
    });
    return {action: action, fields: fields};
  });
  const scriptSrcs = Array.from(document.querySelectorAll('script[src]'))
    .map((s) => s.src).filter(Boolean);
  return {
    title: document.title || '',
    password_fields: passwordFields,
    sensitive_fields: Array.from(sensitiveSet),
    forms: forms,
    script_srcs: scriptSrcs,
    final_url: location.href
  };
}
"""


def _extract_from_page(page):
    raw = page.evaluate(EXTRACT_JS)
    final_url = raw.get("final_url") or page.url
    base = final_url
    forms_out = []
    for f in raw.get("forms") or []:
        action = (f.get("action") or "").strip()
        same = True if not action else _same_reg_domain(base, action)
        forms_out.append({
            "action": action,
            "fields": list(f.get("fields") or []),
            "same_registrable_domain": bool(same),
        })
    base_host = (urlsplit(base).hostname or "").lower().rstrip(".")
    base_reg = cl._static_registrable_domain(base_host) if base_host else ""
    third = []
    for src in raw.get("script_srcs") or []:
        try:
            h = (urlsplit(src).hostname or "").lower().rstrip(".")
        except Exception:
            continue
        if not h:
            continue
        reg = cl._static_registrable_domain(h)
        if reg != base_reg and h not in third:
            third.append(h)
    sensitive = [x for x in ("password", "cc-number", "idcard")
                 if x in set(raw.get("sensitive_fields") or [])]
    return {
        "status": "ok",
        "rendered": True,
        "waited_ms": 0,
        "title": raw.get("title") or "",
        "password_fields": int(raw.get("password_fields") or 0),
        "sensitive_fields": sensitive,
        "forms": forms_out,
        "third_party_scripts": third,
        "final_url": final_url,
        "note": "未填表、未点击、未提交",
    }


def scan_deep(url: str, timeout: float = 120.0):
    """运行深度档，返回 checks.deep 语义对象（不抛异常）。"""
    normalized, _changed, err = cl.normalize_url(url)
    if err:
        return {"status": "error", "reason": "无法规范化该链接：%s" % err}
    try:
        parts = urlsplit(normalized)
        scheme = (parts.scheme or "").lower()
        host = (parts.hostname or "").lower().rstrip(".")
    except Exception:
        return {"status": "error", "reason": "链接无法解析"}
    if scheme not in ("http", "https") or not host:
        return {"status": "skipped"}
    try:
        if cl._target_is_internal(host):
            resolved_ip = cl._internal_resolved_ip(host)
            reason = "目标为内网地址，已中止" + ("（解析到 %s）" % resolved_ip if resolved_ip else "")
            return {"status": "error", "reason": reason}
    except socket.gaierror:
        return {"status": "error", "reason": "域名无法解析"}
    except Exception:
        pass

    sync_playwright, PWTimeout = _load_playwright()
    if sync_playwright is None:
        raise ImportError("playwright missing")

    started = time.monotonic()
    timeout = max(0.1, float(timeout))
    timeout_ms = max(100, int(timeout * 1000))
    old_handler = None
    use_alarm = hasattr(signal, "setitimer") and threading.current_thread() is threading.main_thread()
    state = {"blocked": False, "blocked_reason": "", "rendered": False, "current_url": normalized}
    host_cache = {}

    def route_handler(route, request):
        req_url = request.url
        try:
            p = urlsplit(req_url)
        except Exception:
            route.abort()
            return
        if p.scheme not in ("http", "https"):
            route.abort()
            return
        h = (p.hostname or "").lower().rstrip(".")
        if not h:
            route.abort()
            return
        blocked = host_cache.get(h)
        if blocked is None:
            blocked = _host_blocked(h)
            host_cache[h] = blocked
        if blocked:
            state["blocked"] = True
            resolved_ip = cl._internal_resolved_ip(h)
            state["blocked_reason"] = "目标为内网地址，已中止" + ("（解析到 %s）" % resolved_ip if resolved_ip else "")
            try:
                route.abort()
            except Exception:
                pass
            return
        if request.resource_type in ("image", "media", "font"):
            try:
                route.abort()
            except Exception:
                pass
            return
        try:
            route.continue_()
        except Exception:
            pass

    if use_alarm:
        old_handler = signal.getsignal(signal.SIGALRM)
        signal.signal(signal.SIGALRM, _alarm_handler)
        signal.setitimer(signal.ITIMER_REAL, timeout)

    try:
        with sync_playwright() as p:
            browser = None
            try:
                browser = _launch_chromium(p)
                state["rendered"] = True
                context = browser.new_context(user_agent=cl.USER_AGENT, java_script_enabled=True)
                page = context.new_page()
                page.route("**/*", route_handler)
                nav_started = time.monotonic()
                try:
                    page.goto(normalized, wait_until="commit", timeout=min(timeout_ms, 15000))
                except PWTimeout:
                    pass
                except Exception:
                    if state["blocked"]:
                        return {"status": "error", "reason": state["blocked_reason"]}
                remaining_wait = max(100, min(MAX_WAIT_MS, timeout_ms - int((time.monotonic() - started) * 1000)))
                try:
                    page.wait_for_function(
                        "document.readyState !== 'loading' || !!document.querySelector('input[type=password]')",
                        timeout=remaining_wait)
                except PWTimeout:
                    pass
                except Exception:
                    pass
                waited_ms = int((time.monotonic() - nav_started) * 1000)
                if state["blocked"]:
                    return {"status": "error", "reason": state["blocked_reason"]}
                if time.monotonic() - started > timeout:
                    return {
                        "status": "error",
                        "reason": "深度档超过 %.0f 秒硬上限，已强制关闭浏览器" % timeout,
                        "rendered": True,
                        "waited_ms": int((time.monotonic() - started) * 1000),
                        "final_url": state.get("current_url", normalized),
                        "note": "超时截断，未填表、未点击、未提交",
                    }
                deep = _extract_from_page(page)
                deep["waited_ms"] = waited_ms
                if time.monotonic() - started > timeout:
                    deep["note"] = "达到硬上限，已强制关闭浏览器，DOM 为截断时已取到的当前内容；未填表、未点击、未提交"
                return deep
            finally:
                if browser is not None:
                    try:
                        browser.close()
                    except Exception:
                        pass
    except _DeepHardTimeout:
        return {
            "status": "error",
            "reason": "深度档超过 %.0f 秒硬上限，已强制关闭浏览器" % timeout,
            "rendered": bool(state.get("rendered")),
            "waited_ms": int((time.monotonic() - started) * 1000),
            "final_url": state.get("current_url", normalized),
            "note": "超时截断，未填表、未点击、未提交",
        }
    except ImportError:
        raise
    except Exception as e:
        return {"status": "error", "reason": "深度档执行失败：%s" % (str(e)[:200] or type(e).__name__)}
    finally:
        if use_alarm:
            try:
                signal.setitimer(signal.ITIMER_REAL, 0)
            except Exception:
                pass
            if old_handler is not None:
                try:
                    signal.signal(signal.SIGALRM, old_handler)
                except Exception:
                    pass


def score_deep(deep_obj, base_url):
    """深度档证据判分（不写入 checks.static）。返回 (score, high_count, hits, reasons, verdict)。"""
    hits = []
    weighted = []
    reasons = []
    if not isinstance(deep_obj, dict) or deep_obj.get("status") != "ok":
        return 0, 0, hits, reasons, "unknown"
    forms = deep_obj.get("forms") or []
    bad_forms = [f for f in forms if f.get("same_registrable_domain") is False]
    sensitive = deep_obj.get("sensitive_fields") or []
    if sensitive and bad_forms:
        actions = "、".join((f.get("action") or "（空）") for f in bad_forms)
        hit = "高(3)：敏感字段（%s）且表单 action 指向非注册域（%s）" % ("、".join(sensitive), actions)
        hits.append(hit)
        weighted.append((3, "深度扫描发现敏感字段（%s）且表单 action 指向非注册域（%s），命中高(3) 分。" % (
            "、".join(sensitive), actions)))
    elif bad_forms:
        actions = "、".join((f.get("action") or "（空）") for f in bad_forms)
        hit = "中(2)：表单 action 指向非注册域（%s）" % actions
        hits.append(hit)
        weighted.append((2, "深度扫描发现表单 action 指向非注册域（%s），命中中(2) 分。" % actions))
    third = deep_obj.get("third_party_scripts") or []
    if len(third) >= THIRD_PARTY_SCRIPT_THRESHOLD:
        hit = "说明(0)：大量第三方脚本域名（%d 个：%s）" % (len(third), "、".join(third))
        hits.append(hit)
        weighted.append((0, "深度扫描发现 %d 个第三方脚本域名（%s），数量较多但仅作说明，不加分。" % (
            len(third), "、".join(third))))
    weighted.sort(key=lambda x: -x[0])
    reasons.extend(r for _, r in weighted)
    score = sum(w for w, _ in weighted if w > 0)
    high_count = sum(1 for w, _ in weighted if w >= 3)
    serious_count = sum(1 for w, _ in weighted if w >= 2)
    try:
        official = cl.is_official_url(base_url)
        http_plain = cl.is_http_plain(base_url)
    except Exception:
        official, http_plain = False, False
    verdict = cl.static_verdict(score, high_count, official=official,
                                http_plain=http_plain, serious_count=serious_count)
    if score > 0:
        reasons.append("深度档综合风险分 %d 分，判定为 %s。" % (score, verdict))
    else:
        reasons.append("深度档未发现可加分的深度风险信号，判定为 %s。" % verdict)
    return score, high_count, hits, reasons, verdict


def run_deep(url: str, timeout: float = 120.0):
    """扫描 + 判分，返回带 checks.deep 的完整结果（deep: true）。"""
    deep_obj = scan_deep(url, timeout=timeout)
    if deep_obj.get("status") == "ok":
        score, high_count, hits, reasons, verdict = score_deep(deep_obj, deep_obj.get("final_url") or url)
        return {
            "url": url,
            "final_url": deep_obj.get("final_url") or url,
            "verdict": verdict,
            "reasons": reasons[:5],
            "checks": {"deep": deep_obj},
            "deep": True,
            "risk": {"score": score, "high_count": high_count, "hits": hits},
        }
    reason = deep_obj.get("reason") or "深度档未完成"
    return {
        "url": url,
        "final_url": deep_obj.get("final_url") or url,
        "verdict": "unknown",
        "reasons": [reason],
        "checks": {"deep": deep_obj},
        "deep": True,
        "risk": {"score": 0, "high_count": 0, "hits": []},
    }


def main(argv=None):
    parser = argparse.ArgumentParser(description="深度档：Chromium 真实渲染并提取表单/敏感字段/第三方脚本")
    parser.add_argument("url")
    parser.add_argument("--timeout", type=float, default=120.0, help="硬上限秒数（默认 120）")
    parser.add_argument("--yes", action="store_true", help="跳过确认")
    args = parser.parse_args(argv)

    sync_playwright, _pw_timeout = _load_playwright()
    if sync_playwright is None:
        print(PLAYWRIGHT_HINT)
        sys.exit(3)

    print(CONFIRM_TEMPLATE % int(args.timeout), flush=True)
    if not args.yes:
        try:
            ans = input("确认继续？[y/N] ")
        except (EOFError, KeyboardInterrupt):
            ans = ""
        if ans.strip().lower() not in ("y", "yes"):
            print(json.dumps({"url": args.url, "verdict": "unknown", "reasons": ["用户未确认，已取消深度档。"],
                              "checks": {"deep": {"status": "skipped", "reason": "用户未确认"}},
                              "deep": True, "risk": {"score": 0, "high_count": 0, "hits": []}},
                             ensure_ascii=False, indent=2))
            return
    try:
        result = run_deep(args.url, timeout=args.timeout)
    except ImportError:
        print(PLAYWRIGHT_HINT)
        sys.exit(3)
    print(json.dumps(result, ensure_ascii=False, indent=2))


if __name__ == "__main__":
    main()
