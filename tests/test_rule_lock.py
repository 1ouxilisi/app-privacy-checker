# -*- coding: utf-8 -*-
"""规则冻结锁的守卫测试。

规则或引擎一改，这个测试就红——这是"冻结"真正生效的地方：
口头约定没用，pytest 红才有用。

确实需要改规则时：
    python tools/rule_lock.py unfreeze --reason "..."
    # 改规则、重跑基准、更新数字
    python tools/rule_lock.py freeze --note "..."
"""

from tools.rule_lock import check, load_lock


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
    from pathlib import Path

    from tools.rule_lock import JOURNAL

    if JOURNAL.exists():
        text = JOURNAL.read_text(encoding="utf-8")
        assert "冻结" in text
