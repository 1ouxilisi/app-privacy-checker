#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""规则与引擎冻结锁。

背景：同一台机器上有多个会话并行改 rules/ 与 scanner/rule_engine.py，
基准跑完就被下一次改动作废，对外材料里的数字永远追不上。
本工具把"冻结"做成可验证的事实，而不是口头约定。

用法：
    python tools/rule_lock.py freeze --note "v19.0 终版"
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
import hmac
import json
import os
import stat
import sys
from datetime import datetime
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
LOCK_FILE = ROOT / "rules" / ".rule_lock.json"
UNFROZEN = ROOT / "rules" / ".rule_unfrozen.json"
PASS_FILE = ROOT / "rules" / ".rule_lock_pass.json"
JOURNAL = ROOT / "docs" / "规则冻结记录.md"
PBKDF2_ITERS = 200_000


def targets():
    """被冻结的文件：所有规则 yaml + manifest + 规则引擎。"""
    files = sorted((ROOT / "rules").glob("*.yaml"))
    manifest = ROOT / "rules" / "rules_manifest.json"
    if manifest.exists():
        files.append(manifest)
    files.append(ROOT / "scanner" / "rule_engine.py")
    return [p for p in files if p.exists()]


def sha256(path):
    """与 scanner/ruleset.py 同一口径：换行先归一成 CRLF 再摘要。

    锁是 Windows 上冻的（值按 CRLF 字节算），Linux/CI 上 clone 出来是 LF，
    不归一的话每个文件都报"已修改"，锁在非 Windows 机器上等于废的。
    """
    with open(path, "rb") as f:
        data = f.read()
    return hashlib.sha256(data.replace(b"\r\n", b"\n").replace(b"\n", b"\r\n")).hexdigest()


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
    if UNFROZEN.exists():
        try:
            set_readonly(UNFROZEN, False)
        except OSError:
            pass
        UNFROZEN.unlink()
    print(f"已冻结 {len(digests)} 个文件，combined={lock['combined'][:16]}…")
    for k, v in digests.items():
        print(f"  {v[:12]}  {k}")
    journal(f"冻结（{args.note or '无备注'}），{len(digests)} 个文件，combined={lock['combined'][:16]}…")
    return 0


def load_pass():
    if not PASS_FILE.exists():
        return None
    try:
        return json.loads(PASS_FILE.read_text(encoding="utf-8"))
    except Exception:
        return None


def pass_digest(passphrase, salt_hex, iters):
    return hashlib.pbkdf2_hmac(
        "sha256", passphrase.encode("utf-8"), bytes.fromhex(salt_hex), iters).hex()


def verify_pass(passphrase):
    """口令只存 PBKDF2 哈希：知道哈希也算不出口令，只有本人在场才拿得到口令。"""
    rec = load_pass()
    if not rec:
        return False, "尚未设置解锁口令（rules/.rule_lock_pass.json 不存在）"
    if not passphrase:
        return False, "没有提供口令"
    got = pass_digest(passphrase, rec["salt"], rec["iterations"])
    if not hmac.compare_digest(got, rec["hash"]):
        return False, "口令不正确"
    return True, ""


def cmd_setpass(args):
    """设置/轮换解锁口令。必须在真实终端交互输入，无人值守会话设不起来。"""
    if not sys.stdin.isatty():
        print("[!] 设置口令必须在真实终端里手工输入，当前不是交互终端。")
        print("    请直接在 PowerShell / cmd 窗口里运行：python tools/rule_lock.py setpass")
        return 3
    if PASS_FILE.exists() and not args.force:
        print("[!] 口令已存在。确实要轮换请加 --force（轮换同样需要你在终端输入）。")
        return 2
    import getpass
    p1 = getpass.getpass("设置解锁口令（至少 8 位，只存哈希）：")
    if len(p1) < 8:
        print("[!] 口令太短，至少 8 位。")
        return 2
    p2 = getpass.getpass("再输一次：")
    if p1 != p2:
        print("[!] 两次输入不一致。")
        return 2

    salt = os.urandom(16).hex()
    rec = {
        "salt": salt,
        "hash": pass_digest(p1, salt, PBKDF2_ITERS),
        "iterations": PBKDF2_ITERS,
        "set_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "operator": os.environ.get("USERNAME") or os.environ.get("USER") or "unknown",
    }
    if PASS_FILE.exists():
        set_readonly(PASS_FILE, False)
    PASS_FILE.write_text(json.dumps(rec, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")
    set_readonly(PASS_FILE, True)
    print(f"口令已设置（PBKDF2-SHA256，{PBKDF2_ITERS} 次迭代，不存明文）。")
    journal("设置/轮换解锁口令（交互式终端输入，仅存哈希）")
    return 0


def cmd_unfreeze(args):
    """解冻必须由本人在场：口令 + 充分理由，否则拒绝。

    口令只存 PBKDF2 哈希，读得到锁文件也推不出口令；设置口令还要求交互终端，
    所以并发会话没法自助开锁，也没法先偷偷设一个口令再开锁。
    """
    lock = load_lock()
    if not lock:
        print("[!] 当前没有冻结锁，无需解冻。")
        return 2

    ok, why = verify_pass(getattr(args, "passphrase", "") or "")
    if not ok:
        print(f"[!] 拒绝解冻：{why}。")
        print("    解冻需要你在终端里提供口令。没设置过就先运行 python tools/rule_lock.py setpass（要交互输入）。")
        return 2

    reason = (args.reason or "").strip()
    if len(reason) < 10:
        print("[!] 拒绝解冻：--reason 太短。写清楚为什么必须改、改完谁负责重跑基准（至少 10 个字）。")
        return 2

    for p in targets():
        if p.exists():
            set_readonly(p, False)
    set_readonly(LOCK_FILE, False)
    LOCK_FILE.unlink()

    operator = os.environ.get("USERNAME") or os.environ.get("USER") or "unknown"
    UNFROZEN.write_text(json.dumps({
        "unfrozen_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        "operator": operator,
        "reason": reason,
        "note": args.note or "",
        "prev_combined": lock["combined"],
    }, ensure_ascii=False, indent=2) + "\n", encoding="utf-8")

    print(f"已解除只读并删除锁文件（{len(lock.get('files', {}))} 个文件）。")
    print("改完规则后请重新 freeze，否则 pytest 会因缺少锁而失败。")
    journal(f"解冻（口令校验通过；操作者 {operator}；原因：{reason}；原 combined={lock['combined'][:16]}…"
            + (f"；说明：{args.note}" if args.note else "") + "）")
    return 0


def check():
    """返回 (ok, lines)。供 status 与测试复用。"""
    lock = load_lock()
    if not lock:
        msg = ["没有找到 rules/.rule_lock.json：规则未冻结。先跑 python tools/rule_lock.py freeze"]
        if UNFROZEN.exists():
            try:
                u = json.loads(UNFROZEN.read_text(encoding="utf-8"))
                msg.insert(0, "规则当前处于解冻状态：%s 由 %s 解冻，原因「%s」，原 combined=%s…"
                           % (u.get("unfrozen_at"), u.get("operator"), u.get("reason"),
                              str(u.get("prev_combined"))[:16]))
                msg.insert(1, "这期间跑出来的基准数字与对外材料都不代表冻结口径。")
            except Exception:
                msg.insert(0, "检测到 rules/.rule_unfrozen.json，但内容无法解析。")
        return False, msg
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
    # 只读属性只作提示，不算漂移：git 不保存 0444，任何全新 clone（Linux/CI）都是可写，
    # 早先把它算成漂移，会让"规则一字未改"的仓库在非 Windows 机器上永远报红。
    writable = [k for k in sorted(cur) if not is_readonly(ROOT / k)]
    if changed or added or removed:
        return False, lines
    notes = [f"规则未变动（冻结于 {lock['frozen_at']}，combined={combined(cur)[:16]}…）"]
    if writable:
        notes.append(f"提示：{len(writable)} 个规则文件当前可写（fresh clone 的正常状态，不影响判定）")
    return True, notes


def cmd_status(args):
    ok, lines = check()
    for line in lines:
        print(line)
    rec = load_pass()
    print(f"解锁口令：{'已设置（%s，%s）' % (rec.get('set_at'), rec.get('operator')) if rec else '未设置（解冻前必须先 setpass）'}")
    if not rec:
        print("当前无人可解冻：没有口令，任何会话（包括助手）都开不了锁——这是最严状态。")
        print("需要改规则那天，在真实终端跑 setpass 现设一个只有你知道的口令（别发到对话里）。")
    return 0 if ok else 1


def main():
    parser = argparse.ArgumentParser(description="规则与引擎冻结锁")
    sub = parser.add_subparsers(dest="cmd", required=True)

    p_freeze = sub.add_parser("freeze", help="记录哈希并置只读")
    p_freeze.add_argument("--note", default="", help="这批规则的说明")
    p_freeze.set_defaults(func=cmd_freeze)

    p_unfreeze = sub.add_parser("unfreeze", help="解除只读、删除锁文件（需要口令，本人在场）")
    p_unfreeze.add_argument("--reason", required=True, help="为什么必须改规则（≥10 字，会记进冻结记录）")
    p_unfreeze.add_argument("--pass", dest="passphrase", required=True,
                            help="解锁口令（setpass 时由本人在终端设置，只存哈希）")
    p_unfreeze.add_argument("--note", default="", help="这次改了什么（可留空）")
    p_unfreeze.set_defaults(func=cmd_unfreeze)

    p_setpass = sub.add_parser("setpass", help="设置/轮换解锁口令（必须在真实终端交互输入）")
    p_setpass.add_argument("--force", action="store_true", help="已有口令时强制轮换")
    p_setpass.set_defaults(func=cmd_setpass)

    p_status = sub.add_parser("status", help="检查是否漂移")
    p_status.set_defaults(func=cmd_status)

    args = parser.parse_args()
    return args.func(args)


if __name__ == "__main__":
    sys.exit(main())
