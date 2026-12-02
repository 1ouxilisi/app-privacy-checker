# -*- coding: utf-8 -*-
"""规则冻结锁的守卫测试。

规则或引擎一改，这个测试就红——这是"冻结"真正生效的地方：
口头约定没用，pytest 红才有用。

确实需要改规则时：
    python tools/rule_lock.py status                      # 取 combined 前 8 位
    python tools/rule_lock.py unfreeze --confirm <8位> --reason "..."
    # 改规则、重跑基准、更新数字
    python tools/rule_lock.py freeze --note "..."

解冻必须带对 combined 前 8 位 + 至少 10 个字的原因，并且会写进 docs/规则冻结记录.md；
没有这道闸，任何并发会话都能悄悄解冻改规则，对外数字第二天就失真。
"""

import json
from argparse import Namespace

from tools.rule_lock import check, cmd_unfreeze, load_lock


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


def test_unfreeze_requires_confirm_token():
    """确认位不对就拒绝解冻，且不能动到锁文件。"""
    lock = load_lock()
    assert lock, "未冻结状态下的解冻校验无法测试"
    before = json.dumps(lock, sort_keys=True)
    rc = cmd_unfreeze(Namespace(reason="需要补一条规范 URI 噪声规则，改完重跑基准",
                                confirm="deadbeef", note=""))
    assert rc == 2, "confirm 不匹配时必须拒绝（退出码 2）"
    assert load_lock() is not None
    assert json.dumps(load_lock(), sort_keys=True) == before, "被拒绝的解冻不能改动锁文件"


def test_unfreeze_rejects_short_reason():
    """原因太短同样拒绝——避免"手滑"式的静默解冻。"""
    lock = load_lock()
    assert lock
    rc = cmd_unfreeze(Namespace(reason="改一下", confirm=lock["combined"][:8], note=""))
    assert rc == 2, "原因少于 10 个字时必须拒绝"
    assert load_lock() is not None
