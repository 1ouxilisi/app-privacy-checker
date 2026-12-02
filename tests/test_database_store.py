#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十六批（上）：Database 持久化层临时库隔离单元测试。

db_path 一律注入 tmp_path 下的临时 SQLite 文件，覆盖用户创建/查重/查询、扫描历史
写入与结果明细回读、API Key 创建/校验/吊销、系统配置读写与默认值、看板统计结构。
不连接工程根真实数据库，不触碰规则冻结锁。
"""
from scanner.database import Database


def test_create_user_and_query(tmp_path):
    db = Database(db_path=str(tmp_path / "users.db"))

    assert db.create_user("u1", "alice", "hash-1") is True
    # 重复主键创建返回 False
    assert db.create_user("u1", "alice", "hash-1") is False

    user = db.get_user("u1")
    assert user["id"] == "u1"
    assert user["username"] == "alice"
    assert db.get_user_by_username("alice")["id"] == "u1"
    assert db.get_user("missing") is None


def test_scan_history_lifecycle(tmp_path):
    db = Database(db_path=str(tmp_path / "history.db"))

    assert db.create_scan_history("s1", {"app_name": "AppA", "package_name": "com.a"}) is True
    history = db.get_scan_history("s1")
    assert history["scan_id"] == "s1"
    assert history["app_name"] == "AppA"
    assert len(db.list_scan_history()) == 1

    db.update_scan_result(
        "s1",
        {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1},
        [{"id": "P-1", "name": "位置采集", "risk_level": "high",
          "matched_items": ["android.location"]}],
    )
    results = db.get_scan_results("s1")
    assert len(results) == 1
    assert results[0]["matched_items"] == ["android.location"]

    assert db.delete_scan_history("s1") is True
    assert db.get_scan_history("s1") is None


def test_api_key_create_validate_and_revoke(tmp_path):
    db = Database(db_path=str(tmp_path / "keys.db"))
    db.create_user("u1", "alice", "hash-1")

    key_id, plain_key = db.create_api_key("u1", "default-key")
    assert key_id and plain_key.startswith("apc_")

    # 正确明文可校验通过
    assert db.validate_api_key(plain_key)["id"] == key_id
    # 错误明文返回 None
    assert db.validate_api_key("apc-not-a-key") is None

    db.revoke_api_key(key_id)
    # 吊销后同一明文不再通过
    assert db.validate_api_key(plain_key) is None


def test_config_get_set_and_default(tmp_path):
    db = Database(db_path=str(tmp_path / "config.db"))

    db.set_config("theme", "dark", "界面主题")
    assert db.get_config("theme") == "dark"
    # 缺失键返回默认值
    assert db.get_config("missing", "fallback") == "fallback"


def test_dashboard_stats_structure(tmp_path):
    db = Database(db_path=str(tmp_path / "stats.db"))
    db.create_scan_history("s1", {"app_name": "AppA", "package_name": "com.a"})
    db.update_scan_result("s1", {"high": 1, "medium": 1, "low": 0, "info": 0, "total": 2}, [])

    stats = db.get_dashboard_stats()
    assert stats["total_scans"] == 1
    assert stats["risk_summary"]["high"] == 1
    assert "trend" in stats
    assert "platforms" in stats
