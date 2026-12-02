"""解包后重新给冻结文件加回只读属性。

zip、git、网盘下载都会丢文件属性，而 rules/.rule_lock.json 把"只读属性丢失"也当作漂移，
所以别人解压后直接跑 pytest 会看到一条失败，其实内容没动。

本脚本按冻结清单把只读属性加回去，同时核对哈希：内容对不上的一律不碰，只报告。
"""

from __future__ import annotations

import argparse
import hashlib
import json
import os
import stat
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
LOCK = ROOT / "rules" / ".rule_lock.json"


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def is_readonly(path: Path) -> bool:
    return not (path.stat().st_mode & stat.S_IWUSR)


def set_flag(path: Path, readonly: bool) -> None:
    mode = path.stat().st_mode
    if readonly:
        os.chmod(path, mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
    else:
        os.chmod(path, mode | stat.S_IWUSR)


def main() -> int:
    ap = argparse.ArgumentParser(description="给冻结的规则文件加回只读属性")
    ap.add_argument("--dry-run", action="store_true", help="只报告不动文件")
    ap.add_argument("--off", action="store_true", help="反向：去掉只读属性")
    args = ap.parse_args()

    if not LOCK.exists():
        print(f"没有冻结清单 {LOCK.relative_to(ROOT)}，先跑 python tools/rule_lock.py freeze")
        return 2

    expected = json.loads(LOCK.read_text(encoding="utf-8")).get("files", {})
    changed, mismatch, missing, already = [], [], [], []

    for rel, digest in sorted(expected.items()):
        p = ROOT / rel
        if not p.exists():
            missing.append(rel)
            continue
        if sha256(p) != digest:
            mismatch.append(rel)
            continue
        want = not args.off
        if is_readonly(p) == want:
            already.append(rel)
            continue
        if not args.dry_run:
            set_flag(p, want)
        changed.append(rel)

    for rel in changed:
        print(("已去掉只读 " if args.off else "已加回只读 ") + rel)
    for rel in mismatch:
        print("内容与冻结快照不一致，未处理: " + rel)
    for rel in missing:
        print("文件缺失: " + rel)

    print(
        f"\n共 {len(expected)} 个文件：处理 {len(changed)}，原本正确 {len(already)}，"
        f"内容不一致 {len(mismatch)}，缺失 {len(missing)}"
    )
    return 1 if (mismatch or missing) else 0


if __name__ == "__main__":
    sys.exit(main())
