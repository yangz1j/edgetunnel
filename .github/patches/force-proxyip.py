#!/usr/bin/env python3
"""Patch cmliu/edgetunnel worker to add an opt-in forceproxyip=1 mode.

When enabled by a forceproxyip=1 path segment (or a query parameter for
clients that send a real query string), all TCP connections use the configured
proxyIP path instead of trying direct first.  Without the flag the worker
behavior is unchanged.  The source is pinned by SHA-256.
"""
import hashlib
import pathlib
import sys

EXPECTED_SHA256 = "5e98830ced61242619b5b2d279c7da203fff7a28c713488dcea2d96188f76411"

def replace_once(src, old, new, label):
    count = src.count(old)
    if count != 1:
        raise SystemExit(f"{label}: expected exactly 1 match, found {count}")
    return src.replace(old, new, 1)

def main():
    if len(sys.argv) != 2:
        raise SystemExit("usage: force-proxyip.py <worker.js>")
    path = pathlib.Path(sys.argv[1])
    src = path.read_text(encoding="utf-8")
    source_sha = hashlib.sha256(src.encode("utf-8")).hexdigest()
    if source_sha != EXPECTED_SHA256:
        raise SystemExit(
            f"unexpected worker source sha256: {source_sha} "
            f"(expected {EXPECTED_SHA256})"
        )

    old_ctx = (
        "const 反代上下文 = { 木马反代地址: null, 反代IP, 代理类型: null, "
        "代理账号: '', 代理全局: false, 代理参数: {}, 反代兜底: 启用反代兜底 };"
    )
    new_ctx = (
        "const 反代上下文 = { 木马反代地址: null, 反代IP, 代理类型: null, "
        "代理账号: '', 代理全局: false, 代理参数: {}, 反代兜底: 启用反代兜底, "
        "强制反代: false };"
    )
    src = replace_once(src, old_ctx, new_ctx, "context declaration")

    old_snapshot = "\t\t反代上下文.反代兜底 = 启用反代兜底;\n\t};"
    new_snapshot = (
        "\t\t反代上下文.反代兜底 = 启用反代兜底;\n"
        "\t\t反代上下文.强制反代 = (searchParams.has('forceproxyip') || "
        "/[\\/&]forceproxyip[.=](?:1|true|yes)(?:[\\/&]|$)/i.test(pathLower)) && !!反代IP;\n"
        "\t};"
    )
    src = replace_once(src, old_snapshot, new_snapshot, "context snapshot")

    old_ctx_read = (
        "\tconst ctx代理参数 = 反代上下文.代理参数 || {};\n"
        "\tconst ctx反代兜底 = 反代上下文.反代兜底 !== undefined ? 反代上下文.反代兜底 : true;\n"
    )
    new_ctx_read = old_ctx_read + (
        "\tconst ctx强制反代 = 反代上下文.强制反代 !== undefined ? 反代上下文.强制反代 : false;\n"
    )
    src = replace_once(src, old_ctx_read, new_ctx_read, "forward TCP context read")

    old_branch = (
        "\tif (ctx代理类型 && (ctx代理全局 || SOCKS5白名单.some("
        "p => new RegExp(`^${p.replace(/\\*/g, '.*')}$`, 'i').test(host)))) {"
    )
    new_branch = (
        "\tif (!ctx代理类型 && ctx强制反代 && ctx反代IP) {\n"
        "\t\tlog(`[TCP转发] 强制通过反代IP: ${ctx反代IP}`);\n"
        "\t\ttry {\n"
        "\t\t\tawait connecttoPry();\n"
        "\t\t\tif (仅建立连接) return remoteConnWrapper.socket;\n"
        "\t\t} catch (err) {\n"
        "\t\t\tlog(`[TCP转发] 强制反代连接失败: ${err.message}`);\n"
        "\t\t\tthrow err;\n"
        "\t\t}\n"
        "\t} else if (ctx代理类型 && (ctx代理全局 || SOCKS5白名单.some("
        "p => new RegExp(`^${p.replace(/\\*/g, '.*')}$`, 'i').test(host)))) {"
    )
    src = replace_once(src, old_branch, new_branch, "TCP forwarding branch")

    path.write_text(src, encoding="utf-8")
    print(f"patched {path} ({len(src.encode('utf-8'))} bytes)")

if __name__ == "__main__":
    main()
