#!/usr/bin/env python3
"""交互式配置 suspicious-link-checker 的 API key。

- 输入用 getpass（不回显、不落 shell history）；非终端时不崩溃。
- 直接回车 = 跳过该项（保留原值）；输入 - = 清空该项。
- 输入后立刻联网验证（GSB 查 https://example.com/；VT 查 /urls/{id}），验证成功才写入配置。
- --reset 清空全部已配置 key。
- 配置文件：~/.config/suspicious-link-checker/config.json（chmod 600）。
"""

import argparse
import getpass
import os
import stat
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent))
import check_link as cl  # noqa: E402

SECTIONS = [
    ("gsb", "[1/2] Google Safe Browsing  （免费，每天 1 万次）",
     "https://console.cloud.google.com/apis/library/safebrowsing.googleapis.com"),
    ("virustotal", "[2/2] VirusTotal            （免费，每天 500 次 / 每分钟 4 次）",
     "https://www.virustotal.com/gui/my-apikey"),
]


def _read_secret(prompt: str) -> str:
    """交互终端用 getpass（不回显）；非 tty 时退回按行读取，不崩溃。"""
    if not sys.stdin.isatty():
        try:
            return sys.stdin.readline().rstrip("\r\n")
        except Exception:
            return ""
    try:
        return getpass.getpass(prompt)
    except (EOFError, KeyboardInterrupt):
        return ""


def _humanize_reason(reason: str, key: str = "") -> str:
    text = str(reason or "").strip()
    if key:
        text = text.replace(key, "***")
    if "401" in text:
        return "key 无效，多半是没复制全"
    if "403" in text:
        return "key 没有权限或对应 API 未启用（HTTP 403）"
    if "429" in text:
        return "请求过于频繁或额度用尽（HTTP 429）"
    if "404" in text:
        return "未找到该接口或记录（HTTP 404）"
    if "超时" in text:
        return "请求超时，请检查网络后重试"
    if "网络错误" in text:
        return "网络连接失败，请检查网络后重试"
    return text or "请求失败（key 无效、被限流或网络错误）"


def ask_one(source: str, header: str, apply_url: str):
    print(header)
    print("      申请：%s" % apply_url)
    val = _read_secret("key: ")
    stripped = val.strip()
    if stripped == "":
        print("—  已跳过（保留原值）")
        return
    if stripped == "-":
        cl.clear_api_key(source)
        print("—  已清空")
        return
    key = stripped
    print("… 正在验证（最多 5 秒）", flush=True)
    ok, reason = cl.verify_key(source, key)
    if ok:
        cl.set_api_key(source, key)
        print("✓ 验证通过 · 已保存 %s" % cl._mask_key(key))
    else:
        print("✗ 验证失败：%s · 未保存" % _humanize_reason(reason, key))


def _ensure_config_file():
    path = cl._config_path()
    if not path.exists():
        cl._save_config(cl._load_config())
    try:
        os.chmod(str(path), 0o600)
    except OSError:
        pass
    return path


def _print_summary():
    path = _ensure_config_file()
    try:
        mode = oct(stat.S_IMODE(os.stat(str(path)).st_mode))[2:]
    except OSError:
        mode = "600"
    print("\n当前配置")
    print(cl.format_config_status())
    print("配置文件：%s（权限 %s）" % (path, mode))
    print("查看命令：python3 scripts/check_link.py --show-config")
    for source, _header, _url in SECTIONS:
        env_name = cl.SOURCE_TO_ENV[source]
        if os.environ.get(env_name, "").strip():
            print("注意：检测到环境变量 %s，它会覆盖上面的配置。" % env_name)
    if not any(cl._get_api_key(cl.SOURCE_TO_ENV[source]).strip() for source, _h, _u in SECTIONS):
        print("没配 key 也能用；想要免费黑名单可跑 python3 scripts/check_link.py --update-feeds")


def run_interactive():
    print("可疑链接检测 · API key 配置")
    print("不配置也能用（静态特征、跳转、域名年龄、TLS 照常跑）；配置后多一层黑名单情报。")
    print("输入不回显；直接回车 = 跳过，输入 - = 清空。")
    print()
    for source, header, apply_url in SECTIONS:
        ask_one(source, header, apply_url)
        print()
    _print_summary()


def main(argv=None):
    parser = argparse.ArgumentParser(description="交互式配置 suspicious-link-checker 的 API key")
    parser.add_argument("--reset", action="store_true", help="清空全部已配置 key")
    args = parser.parse_args(argv)
    if args.reset:
        cl.reset_api_keys()
        print("已清空全部 API key 配置。")
        return
    run_interactive()


if __name__ == "__main__":
    main()
