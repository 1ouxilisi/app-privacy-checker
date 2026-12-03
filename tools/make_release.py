"""打包"可对外交付"的源码发布包。

白名单式打包：只把明确要卖/要给人看的目录和文件装进去，
ssl/ 私钥、内部定价、法律文件、临时备份、扫描缓存、测试 APK、截图等一律不进包。

打完立刻做三项自检，任何一项不过就直接删包并以非零码退出：
  1) 包里没有任何 .pem/.pfx/.key/.db/.apk 之类敏感或大样本文件；
  2) 包里每个文件都扫一遍 PEM 私钥特征（头 + base64 密钥体），命中即失败；
  3) 包内 scanner/version.py 的版本号与本次打包版本一致。

用法：
    python tools/make_release.py            # 打包到 dist/release/
    python tools/make_release.py --check    # 只打印将打包的文件清单，不落盘
"""

from __future__ import annotations

import argparse
import hashlib
import os
import re
import sys
import zipfile
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
DIST = ROOT / "dist" / "release"

# 整目录打包（相对仓库根）
INCLUDE_DIRS = [
    "scanner",
    "rules",
    "tools",
    "tests",
    "gui",
    "mobile",
    "templates",
    "config",
    "data",
    "k8s",
    "helm",
    ".github",
    "docs",
]

# 单文件打包
INCLUDE_FILES = [
    "app.py",
    "app_web_v17.py",
    "main.py",
    "build.bat",
    "run_cli.bat",
    "run_gui.bat",
    "run_web.bat",
    "requirements.txt",
    "pytest.ini",
    "README.md",
    "README.en.md",
    "QUICKSTART.md",
    "LICENSE",
    "Dockerfile",
    "docker-compose.yml",
    "nginx.conf",
    "Jenkinsfile",
    ".gitlab-ci.yml",
    ".dockerignore",
    ".env.example",
    ".gitignore",
    "App隐私合规检测-v18.spec",
    "设置解冻口令.cmd",
]

# 目录内排除（相对仓库根的 glob 片段，命中即跳过）
EXCLUDE_PARTS = {
    "__pycache__",
    ".pytest_cache",
    "output",
    "scan_results",
    "uploads",
    "web_results",
    "web_uploads",
    "reports",
    "cache",
    "logs",
    "ssl",
    "_archive",
}

# 内部/商业文档，不随源码交付
EXCLUDE_RELPATHS = {
    "docs/PRODUCT_INFO.md",
    "docs/定价策略与商业模式.md",
    "docs/法律文件包.md",
    "docs/USER_MANUAL.md",
}

# 按扩展名一律排除
EXCLUDE_SUFFIXES = {
    ".pem", ".pfx", ".key", ".crt", ".cer", ".p12",
    ".db", ".sqlite", ".sqlite3",
    ".apk", ".ipa",
    ".pyc",
}

PEM_HEADER = re.compile(rb"-----BEGIN (?:RSA |EC |DSA |OPENSSH |ENCRYPTED )?PRIVATE KEY-----")
PEM_BODY = re.compile(rb"[A-Za-z0-9+/]{40,}")

FIRST_RUN = """# 解压后三步

v{version} 源码包。证书、扫描缓存、样本安装包、内部商业文档都不在包里。

1. 装依赖（Python 3.10+，建议虚拟环境）

       pip install -r requirements.txt

2. 补回文件属性

       python tools/restore_readonly.py

   zip 解压会丢掉只读位，不补的话规则冻结测试会误报一条失败。

3. 验证

       python -m pytest -q

   预期 0 failed（少量 skipped 属正常，数量随提交略有变化）。

- 需要 HTTPS 就在本机另行生成自签证书，或用 HTTP 本地跑。
- 扫描报告与样本安装包不在包内，用你自己的安装包跑。
- 数字口径见 docs/numbers.json，用法见 docs/用户手册.md。
"""

FIRST_RUN = """# 解压后三步

本包是 v{version} 源码包，已剔除证书私钥、扫描缓存、测试样本 APK 与内部商业文档。

1. 装依赖（建议 Python 3.10+ 虚拟环境）：

       pip install -r requirements.txt

2. 补回文件属性（zip 会丢失只读位，不补的话规则冻结测试会误报一条失败）：

       python tools/restore_readonly.py

3. 验证：

       python -m pytest -q

   预期 0 failed（少量 skipped 属正常，具体条数随版本变化，以 docs/numbers.json 为准）。用法见 `docs/用户手册.md`。

说明：
- `ssl/` 目录不随包交付。需要 HTTPS 时自行生成自签证书，或直接用 HTTP 本地跑。
- 测试样本 APK 与扫描报告不在包内，需要时用你自己的安装包跑。
"""


def read_version() -> str:
    text = (ROOT / "scanner" / "version.py").read_text(encoding="utf-8")
    m = re.search(r'__version__\s*=\s*["\']([^"\']+)["\']', text)
    if not m:
        sys.exit("未能从 scanner/version.py 解析出 __version__")
    return m.group(1)


def tracked_files() -> list[str] | None:
    """用 git 的已跟踪清单作为底稿：包里只会有版本库里真有的文件。"""
    import subprocess

    for exe in ("git", r"C:\Program Files\Git\cmd\git.exe", "git.exe"):
        try:
            out = subprocess.run(
                [exe, "ls-files", "-z"], cwd=ROOT, stdout=subprocess.PIPE, stderr=subprocess.DEVNULL
            )
        except Exception:
            continue
        if out.returncode == 0 and out.stdout:
            return [x for x in out.stdout.decode("utf-8").split("\0") if x]
    return None


def collect() -> list[Path]:
    picked: list[Path] = []
    names = tracked_files()
    if names is None:
        print("  警告：拿不到 git 跟踪清单，退化为按白名单遍历工作区（可能混入本地文件）")
        names = [
            p.relative_to(ROOT).as_posix()
            for p in ROOT.rglob("*")
            if p.is_file() and ".git" not in p.relative_to(ROOT).parts
        ]
    for rel in names:
        if rel not in INCLUDE_FILES and rel.split("/")[0] not in INCLUDE_DIRS:
            continue
        if set(rel.split("/")[:-1]) & EXCLUDE_PARTS:
            continue
        if rel in EXCLUDE_RELPATHS:
            continue
        p = ROOT / rel
        if not p.is_file():
            continue
        if p.suffix.lower() in EXCLUDE_SUFFIXES:
            continue
        picked.append(p)
    missing = [f for f in INCLUDE_FILES if not (ROOT / f).is_file()]
    for f in missing:
        print(f"  警告：清单里的文件不存在，已跳过 {f}")
    return sorted(set(picked))


def scan_private_key(data: bytes) -> bool:
    """头后面要真有 base64 密钥体才算真密钥，避免把检测规则里的正则当命中。"""
    for m in PEM_HEADER.finditer(data):
        tail = data[m.end(): m.end() + 400]
        if PEM_BODY.search(tail) and b"MII" in tail:
            return True
    return False


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--check", action="store_true", help="只列清单不打包")
    args = ap.parse_args()

    version = read_version()
    files = collect()

    total = sum(p.stat().st_size for p in files)
    print(f"版本 {version} | 待打包 {len(files)} 个文件 | 原始 {total / 1024 / 1024:.2f} MB")

    if args.check:
        for p in files:
            print("  ", p.relative_to(ROOT).as_posix())
        return 0

    DIST.mkdir(parents=True, exist_ok=True)
    zip_path = DIST / f"app-privacy-checker-v{version}-src.zip"
    manifest_path = DIST / f"app-privacy-checker-v{version}-src.manifest.txt"
    prefix = f"app-privacy-checker-v{version}"

    leaks: list[str] = []
    manifest_lines: list[str] = []
    with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
        zf.writestr(f"{prefix}/FIRST_RUN.md", FIRST_RUN.format(version=version))
        for p in files:
            rel = p.relative_to(ROOT).as_posix()
            data = p.read_bytes()
            if scan_private_key(data):
                leaks.append(rel)
                continue
            zf.writestr(f"{prefix}/{rel}", data)
            manifest_lines.append(f"{hashlib.sha256(data).hexdigest()}  {len(data):>9}  {rel}")

    problems: list[str] = []
    if leaks:
        problems.append(f"包里检出疑似私钥：{leaks}")

    with zipfile.ZipFile(zip_path) as zf:
        names = zf.namelist()
        for n in names:
            low = n.lower()
            if any(low.endswith(s) for s in EXCLUDE_SUFFIXES):
                problems.append(f"包里出现不该有的文件：{n}")
            if "/ssl/" in low or low.endswith("/ssl"):
                problems.append(f"包里出现 ssl 目录：{n}")
        try:
            vtext = zf.read(f"{prefix}/scanner/version.py").decode("utf-8")
            if f'"{version}"' not in vtext and f"'{version}'" not in vtext:
                problems.append("包内版本号与打包版本不一致")
        except KeyError:
            problems.append("包里缺少 scanner/version.py")

    size_mb = zip_path.stat().st_size / 1024 / 1024
    sha = hashlib.sha256(zip_path.read_bytes()).hexdigest()

    if problems:
        zip_path.unlink(missing_ok=True)
        print("打包失败：")
        for p in problems:
            print("  -", p)
        return 1

    manifest_path.write_text(
        f"package: {zip_path.name}\nversion: {version}\nsha256: {sha}\n"
        f"files: {len(names)}\n\n" + "\n".join(manifest_lines) + "\n",
        encoding="utf-8",
    )
    print(f"完成：{zip_path}")
    print(f"  包内 {len(names)} 个文件，{size_mb:.2f} MB，sha256 {sha[:16]}…")
    print(f"  清单：{manifest_path}")
    print("  自检通过：无私钥、无 ssl/、无 .pem/.db/.apk、版本一致")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
