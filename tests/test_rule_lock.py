# -*- coding: utf-8 -*-
"""规则冻结锁的守卫测试。

规则或引擎一改，这个测试就红——这是"冻结"真正生效的地方：
口头约定没用，pytest 红才有用。

确实需要改规则时（必须本人在终端操作）：
    python tools/rule_lock.py setpass                      # 首次：交互式设置口令
    python tools/rule_lock.py unfreeze --pass *** --reason "..."
    # 改规则、重跑基准、更新数字
    python tools/rule_lock.py freeze --note "..."

解冻要口令（只存 PBKDF2 哈希）+ 至少 10 个字的原因，并写进 docs/规则冻结记录.md；
口令只能在真实终端里设置，所以无人值守的并发会话无法自助开锁。
"""

import json
import os
from argparse import Namespace

import tools.rule_lock as rl
from tools.rule_lock import check, cmd_setpass, cmd_unfreeze, load_lock


def test_rule_lock_exists():
    assert load_lock() is not None, "规则未冻结：先跑 python tools/rule_lock.py freeze"


def test_rules_not_drifted():
    ok, lines = check()
    assert ok, "规则/引擎与冻结快照不一致：\n" + "\n".join(lines)


def test_lock_records_combined_hash():
    lock = load_lock()
    assert lock and lock.get("combined"), "锁文件缺少 combined 哈希"
    assert len(lock["files"]) >= 8, "锁文件记录的文件数异常偏少"


def test_unfreeze_journal_exists():
    """解冻必须留痕，否则没人知道数字对应哪版规则。"""
    from tools.rule_lock import JOURNAL

    if JOURNAL.exists():
        text = JOURNAL.read_text(encoding="utf-8")
        assert "冻结" in text


def test_setpass_requires_real_terminal():
    """非交互终端（CI / 无人值守会话）不能设置口令。"""
    rc = cmd_setpass(Namespace(force=True))
    assert rc == 3, "非 TTY 下设置口令必须被拒绝（退出码 3）"


def _tmp_repo(tmp_path, passphrase=None):
    """搭一个最小假仓库：一份规则文件 + 一个锁文件（可选带口令哈希）。"""
    import hashlib

    root = tmp_path / "repo"
    (root / "rules").mkdir(parents=True)
    (root / "scanner").mkdir()
    (root / "rules" / "a.yaml").write_text("rules: []\n", encoding="utf-8")
    (root / "scanner" / "rule_engine.py").write_text("# engine\n", encoding="utf-8")
    lock = {"frozen_at": "2026-12-02 10:37:34", "note": "t",
            "combined": "b41d1bc5" + "0" * 56,
            "files": {"rules/a.yaml": "x", "scanner/rule_engine.py": "y"}}
    (root / "rules" / ".rule_lock.json").write_text(json.dumps(lock), encoding="utf-8")
    if passphrase:
        salt = "00" * 16
        rec = {"salt": salt, "iterations": 1000,
               "hash": hashlib.pbkdf2_hmac("sha256", passphrase.encode(),
                                           bytes.fromhex(salt), 1000).hex(),
               "set_at": "t", "operator": "t"}
        (root / "rules" / ".rule_lock_pass.json").write_text(json.dumps(rec), encoding="utf-8")
    saved = (rl.ROOT, rl.LOCK_FILE, rl.UNFROZEN, rl.PASS_FILE, rl.JOURNAL)
    rl.ROOT = root
    rl.LOCK_FILE = root / "rules" / ".rule_lock.json"
    rl.UNFROZEN = root / "rules" / ".rule_unfrozen.json"
    rl.PASS_FILE = root / "rules" / ".rule_lock_pass.json"
    rl.JOURNAL = root / "docs" / "规则冻结记录.md"
    return root, saved


def _restore(saved):
    rl.ROOT, rl.LOCK_FILE, rl.UNFROZEN, rl.PASS_FILE, rl.JOURNAL = saved


def test_unfreeze_without_passphrase_refused(tmp_path):
    root, saved = _tmp_repo(tmp_path, passphrase=None)
    try:
        rc = cmd_unfreeze(Namespace(reason="需要补一条规范 URI 噪声规则，改完重跑基准",
                                    passphrase="whatever", note=""))
        assert rc == 2
        assert (root / "rules" / ".rule_lock.json").exists(), "被拒绝的解冻不能动锁文件"
    finally:
        _restore(saved)


def test_unfreeze_wrong_passphrase_refused(tmp_path):
    root, saved = _tmp_repo(tmp_path, passphrase="correct-horse")
    try:
        rc = cmd_unfreeze(Namespace(reason="需要补一条规范 URI 噪声规则，改完重跑基准",
                                    passphrase="wrong-pass", note=""))
        assert rc == 2
        assert (root / "rules" / ".rule_lock.json").exists()
    finally:
        _restore(saved)


def test_unfreeze_short_reason_refused(tmp_path):
    root, saved = _tmp_repo(tmp_path, passphrase="correct-horse")
    try:
        rc = cmd_unfreeze(Namespace(reason="改一下", passphrase="correct-horse", note=""))
        assert rc == 2
        assert (root / "rules" / ".rule_lock.json").exists()
    finally:
        _restore(saved)


def test_unfreeze_with_passphrase_proceeds(tmp_path):
    root, saved = _tmp_repo(tmp_path, passphrase="correct-horse")
    try:
        rc = cmd_unfreeze(Namespace(reason="需要补一条规范 URI 噪声规则，改完重跑基准",
                                    passphrase="correct-horse", note="测试"))
        assert rc == 0
        assert not (root / "rules" / ".rule_lock.json").exists(), "解冻成功应删除锁文件"
        marker = json.loads((root / "rules" / ".rule_unfrozen.json").read_text(encoding="utf-8"))
        assert marker["reason"].startswith("需要补一条")
        assert marker["prev_combined"].startswith("b41d1bc5")
        assert os.access(root / "rules" / "a.yaml", os.W_OK), "解冻后规则文件应恢复可写"
    finally:
        _restore(saved)
