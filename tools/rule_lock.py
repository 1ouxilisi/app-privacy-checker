#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""规则与引擎冻结锁。

背景：同一台机器上有多个会话并行改 rules/ 与 scanner/rule_engine.py，
基准跑完就被下一次改动作废，对外材料里的数字永远追不上。
本工具把"冻结"做成可验证的事实，而不是口头约定。

用法：
    python tools/rule_lock.py freeze --note "v18.3 终版"
    python tools/rule_lock.py status          # 漂移则退出码 1
    python tools/rule_lock.py unfreeze --reason "为什么必须改" [--note "改了什么"]

freeze 做两件事：
  1. 把 rules/*.yaml、rules/rules_manifest.json、scanner/rule_engine.py
     的 sha256 写进 rules/.rule_lock.json（含冻结时间与备注）；
  2. 把这些文件置为只读（Windows 用文件属性，POSIX 用 0444），
     任何会话想改都必须先 unfreeze。

status 逐文件比哈希，报告新增/修改/缺失，供 CI 或提交前检查。
tests/test_rule_lock.py 会调用它，规则一动 pytest 就红。
"""

import argparse
import hashlib
import json
import os
import stat
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK_FILE = ROOT / "rules" / ".rule_lock.json"
JOURNAL = ROOT / "docs" / "规则冻结记录.md"


def targets():
    """被冻结的文件：所有规则 yaml + manifest + 规则引擎。"""
    files = sorted((ROOT / "rules").glob("*.yaml"))
    manifest = ROOT / "rules" / "rules_manifest.json"
    if manifest.exists():
        files.append(manifest)
    files.append(ROOT / "scanner" / "rule_engine.py")
    return [p for p in files if p.exists()]


def sha256(path):
    h = hashlib.sha256()
    with open(path, "rb") as f:
        for chunk in iter(lambda: f.read(1 << 16), b""):
            h.update(chunk)
    return h.hexdigest()


def combined(digests):
    payload = "\n".join(f"{k}:{v}" for k, v in sorted(digests.items()))
    return hashlib.sha256(payload.encode("utf-8")).hexdigest()


def rel(path):
    return path.relative_to(ROOT).as_posix()


def is_readonly(path):
    mode = path.stat().st_mode
    return not (mode & stat.S_IWUSR)


def set_readonly(path, readonly):
    mode = path.stat().st_mode
    if readonly:
        os.chmod(path, mode & ~stat.S_IWUSR & ~stat.S_IWGRP & ~stat.S_IWOTH)
    else:
        os.chmod(path, mode | stat.S_IWUSR)


def current_digests():
    return {rel(p): sha256(p) for p in targets()}


def load_lock():
    if not LOCK_FILE.exists():
        return None
    return json.loads(LOCK_FILE.read_text(encoding="utf-8"))


def journal(line):
    JOURNAL.parent.mkdir(parents=True, exist_ok=True)
    stamp = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
    if not JOURNAL.exists():
        JOURNAL.write_text(
            "# 规则冻结记录\n\n"
            "规则与引擎的每次解冻/重冻都记在这里。目的是让\"这批数字对应哪版规则\"可追溯。\n\n",
            encoding="utf-8",
        )
    with open(JOURNAL, "a", encoding="utf-8") as f:
        f.write(f"- {stamp} {line}\n")


def cmd_freeze(args):
    digests = current_digests()
    lock = {
        "frozen_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "note": args.note or "",
        "combined": combined(digests),
        "files": digests,
    }
    # 先解掉只读再写锁文件本身
    if LOCK_FILE.exists():
        set_readonly(LOCK_FILE, False)
    LOCK_FILE.write_text(json.dumps(lock, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    for p in targets():
        set_readonly(p, True)
    print(f"已冻结 {len(digests)} 个文件，combined={lock['combined'][:16]}…")
    for k, v in digests.items():
        print(f"  {v[:12]}  {k}")
    journal(f"冻结（{args.note or '无备注'}），{len(digests)} 个文件，combined={lock['combined'][:16]}…")
    return 0


def cmd_unfreeze(args):
    lock = load_lock()
    for p in targets():
        if p.exists():
            set_readonly(p, False)
    if LOCK_FILE.exists():
        set_readonly(LOCK_FILE, False)
        LOCK_FILE.unlink()
    print(f"已解除只读并删除锁文件（{len(lock['files']) if lock else 0} 个文件）。")
    print("改完规则后请重新 freeze，否则 pytest 会因缺少锁而失败。")
    journal(f"解冻（原因：{args.reason}）")
    return 0


def check():
    """返回 (ok, lines)。供 status 与测试复用。"""
    lock = load_lock()
    if not lock:
        return False, ["没有找到 rules/.rule_lock.json：规则未冻结。先跑 python tools/rule_lock.py freeze"]
    cur = current_digests()
    old = lock["files"]
    lines = []
    changed = [k for k in sorted(set(cur) & set(old)) if cur[k] != old[k]]
    added = sorted(set(cur) - set(old))
    removed = sorted(set(old) - set(cur))
    for k in changed:
        lines.append(f"已修改: {k}")
    for k in added:
        lines.append(f"新增未登记: {k}")
    for k in removed:
        lines.append(f"已删除: {k}")
    # 只读属性丢失也算漂移（有人 chmod 过）
    writable = [k for k in sorted(cur) if not is_readonly(ROOT / k)]
    for k in writable:
        lines.append(f"只读属性丢失: {k}")
    if lines:
        return False, lines
    return True, [f"规则未变动（冻结于 {lock['frozen_at']}，combined={combined(cur)[:16]}…）"]


def cmd_status(args):
    ok, lines = check()
    for line in lines:
        print(line)
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description="规则与引擎冻结锁")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_freeze = sub.add_parser("freeze", help="记录哈希并置只读")
    p_freeze.add_argument("--note", default="", help="这批规则的说明")
    p_freeze.set_defaults(func=cmd_freeze)

    p_unfreeze = sub.add_parser("unfreeze", help="解除只读、删除锁文件")
    p_unfreeze.add_argument("--reason", required=True, help="为什么必须改规则")
    p_unfreeze.set_defaults(func=cmd_unfreeze)

    p_status = sub.add_parser("status", help="检查是否漂移")
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
