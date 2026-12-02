#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十四批：规则热重载管理器状态机单元测试。

rules_dir 一律注入 tmp_path 空临时目录，构造 RuleHotReloader，验证状态快照、
无变化不重载、回调注册/注销、added/modified/removed 三态变更检测、强制重载版本递增、
增改删文件校验与缺失文件哈希。全程不读写真实 rules 目录，不触碰规则冻结锁。
"""
import os

from scanner.rule_hot_reload import RuleHotReloader


def test_status_on_empty_dir(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))
    status = reloader.get_status()
    assert status["version"] == 1
    assert status["rules_count"] == 0
    assert status["watched_files"] == 0
    assert status["callbacks_count"] == 0
    assert status["watching"] is False


def test_reload_without_change_is_not_reloaded(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))
    outcome = reloader.reload()
    assert outcome["success"] is True
    assert outcome["reloaded"] is False
    assert outcome["message"] == "无变化，未重载"


def test_callback_register_and_unregister(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))
    callback = lambda version, count, changes: None

    reloader.register_callback(callback)
    assert reloader.get_status()["callbacks_count"] == 1

    reloader.unregister_callback(callback)
    assert reloader.get_status()["callbacks_count"] == 0


def test_detect_changes_added_modified_removed(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))
    target = tmp_path / "a.yaml"

    target.write_text("rules: []\n", encoding="utf-8")
    assert reloader._detect_changes()["added"] == ["a.yaml"]

    target.write_text("rules: []\n# changed\n", encoding="utf-8")
    assert reloader._detect_changes()["modified"] == ["a.yaml"]

    target.unlink()
    assert reloader._detect_changes()["removed"] == ["a.yaml"]


def test_force_reload_bumps_version(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))
    outcome = reloader.reload(force=True)
    assert outcome["success"] is True
    assert outcome["version"] == 2
    assert outcome["reloaded"] is True


def test_add_rule_file_validation(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))

    ok = reloader.add_rule_file("extra.yaml", "rules: []\n")
    assert ok["success"] is True

    # 同名重复添加被拒绝
    duplicate = reloader.add_rule_file("extra.yaml", "rules: []\n")
    assert duplicate["success"] is False

    # 非 yaml/yml 后缀被拒绝
    bad_ext = reloader.add_rule_file("extra.txt", "not a rule")
    assert bad_ext["success"] is False


def test_update_and_delete_missing_file_fail(tmp_path):
    reloader = RuleHotReloader(rules_dir=str(tmp_path))
    assert reloader.update_rule_file("nope.yaml", "x")["success"] is False
    assert reloader.delete_rule_file("nope.yaml")["success"] is False


def test_calculate_hash_of_missing_file_is_empty(tmp_path):
    missing = os.path.join(str(tmp_path), "does-not-exist.yaml")
    digest = RuleHotReloader._calculate_hash(missing)
    assert digest == ""
