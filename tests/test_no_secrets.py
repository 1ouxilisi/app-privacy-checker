# -*- coding: utf-8 -*-
"""仓库卫生护栏：不许把私钥 / 证书跟踪进版本库。

背景：`ssl/key.pem`（自签 localhost 证书的私钥）曾被跟踪进仓库，而 `.gitignore`
里早写着 `ssl/`。一旦仓库公开（发 GitHub / 给客户看源码），私钥就跟着出去了，
而且历史里也删不掉。这条测试用"扫已跟踪文件的内容"来兜底，比只查文件名可靠：
换个目录、改个后缀（如 .txt/.bak）也照样能被抓到。

证书本身由 nginx.conf / QUICKSTART.md 里的 openssl 命令现场生成，不需要入库。
"""
import io
import os
import re
import subprocess

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

# 私钥的 PEM 头，OpenSSL 的几种常见写法都覆盖
KEY_HEADERS = re.compile(
    rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----"
)
# 真正的私钥一定跟着整段 base64 密钥体；只写头部的（比如扫描器自己的特征串表）不算
KEY_BODY = re.compile(rb"\n[A-Za-z0-9+/=]{40,}\r?\n")

# 明显是二进制 / 打包产物，不做文本扫描
SKIP_EXT = {
    ".png", ".jpg", ".jpeg", ".gif", ".ico", ".webp", ".bmp",
    ".zip", ".apk", ".ipa", ".jar", ".dex", ".so", ".dll", ".exe", ".pyd",
    ".pdf", ".docx", ".xlsx", ".pptx", ".whl", ".gz", ".7z", ".rar",
    ".woff", ".woff2", ".ttf", ".eot", ".mp4", ".mp3",
}
MAX_BYTES = 2 * 1024 * 1024


def _tracked_files():
    try:
        out = subprocess.run(
            ["git", "ls-files", "-z"],
            cwd=ROOT, capture_output=True, timeout=60,
        )
    except (OSError, subprocess.SubprocessError):
        pytest.skip("取不到 git 文件列表（非 git 环境）")
    if out.returncode != 0:
        pytest.skip("不是 git 仓库，跳过仓库卫生检查")
    return [p for p in out.stdout.decode("utf-8", "replace").split("\0") if p]


def test_no_private_key_in_tracked_files():
    bad = []
    for rel in _tracked_files():
        if os.path.splitext(rel)[1].lower() in SKIP_EXT:
            continue
        path = os.path.join(ROOT, rel)
        try:
            if os.path.getsize(path) > MAX_BYTES:
                continue
            with io.open(path, "rb") as fh:
                blob = fh.read()
        except OSError:
            continue
        if KEY_HEADERS.search(blob) and KEY_BODY.search(blob):
            bad.append(rel)
    assert not bad, (
        "这些文件里有私钥，不能入库（改由部署时 openssl 现场生成）：%s" % ", ".join(bad)
    )


def test_ssl_dir_not_tracked():
    tracked = [p for p in _tracked_files() if p.replace("\\", "/").startswith("ssl/")]
    assert not tracked, "ssl/ 下的证书与私钥应留在本机，不入库：%s" % ", ".join(tracked)


def test_gitignore_covers_certificates():
    with io.open(os.path.join(ROOT, ".gitignore"), encoding="utf-8", errors="ignore") as fh:
        lines = [ln.strip() for ln in fh]
    assert any(ln.rstrip("/") == "ssl" for ln in lines), ".gitignore 里应保留 ssl/ 规则"
