#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十六批（下）：HistoryManager 历史记录临时库隔离单元测试。

db_path 注入 tmp_path 下的临时 SQLite，覆盖记录写入/回读、按包名过滤历史、
统计汇总、删除/清空、版本对比的结构与数据不足分支。不写工程根真实历史库。
"""
from scanner.history_manager import HistoryManager


def _scan_data():
    return {
        "basic_info": {"app_name": "AppA", "package_name": "com.a", "version_name": "1.0"},
        "platform": "android",
    }


def test_add_and_get_record(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "history.db"))

    record_id = manager.add_record(
        _scan_data(), [{"id": "P-1", "name": "位置采集"}],
        {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1},
    )
    assert isinstance(record_id, int)

    records = manager.get_all_records()
    assert len(records) == 1
    assert records[0]["app_name"] == "AppA"

    detail = manager.get_record(record_id)
    assert detail["app_name"] == "AppA"
    assert detail["summary"]["high"] == 1
    assert detail["results"] == [{"id": "P-1", "name": "位置采集"}]


def test_app_history_filter_by_package(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "filter.db"))
    manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1})

    other = dict(_scan_data())
    other["basic_info"] = dict(other["basic_info"], package_name="com.b")
    manager.add_record(other, [], {"high": 0, "medium": 2, "low": 0, "info": 0, "total": 2})

    assert len(manager.get_app_history("com.a")) == 1
    assert len(manager.get_app_history("com.b")) == 1
    assert manager.get_app_history("com.missing") == []


def test_statistics_summary(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "stats.db"))
    manager.add_record(_scan_data(), [], {"high": 2, "medium": 1, "low": 0, "info": 0, "total": 3})
    manager.add_record(_scan_data(), [], {"high": 0, "medium": 1, "low": 1, "info": 0, "total": 2})

    stats = manager.get_statistics()
    assert stats["total_scans"] == 2
    assert stats["unique_apps"] == 1
    assert stats["total_high"] == 2
    assert stats["total_medium"] == 2
    assert stats["total_low"] == 1


def test_delete_record(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "delete.db"))
    record_id = manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1})

    assert manager.delete_record(record_id) is True
    assert manager.delete_record(record_id) is False
    assert manager.get_record(record_id) is None


def test_clear_all_records(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "clear.db"))
    manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1})
    manager.clear_all()
    assert manager.get_all_records() == []


def test_compare_versions_insufficient_data(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "cmp.db"))
    manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1})

    result = manager.compare_versions("com.a")
    assert result["trend"] == "数据不足"
    assert result["records"] == [] or len(result["records"]) == 1


def test_compare_versions_structure_with_two_records(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "cmp2.db"))
    manager.add_record(_scan_data(), [], {"high": 3, "medium": 1, "low": 0, "info": 0, "total": 4})
    manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1})

    result = manager.compare_versions("com.a")
    for field in ("high_change", "medium_change", "low_change", "total_change",
                  "latest_version", "previous_version"):
        assert field in result
    # 趋势文案只取三种既定结论之一
    assert result["trend"] in ("改善", "恶化", "持平")


def test_compare_versions_trend_flat_when_total_unchanged(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "flat.db"))
    manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 2})
    manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 2})

    result = manager.compare_versions("com.a")
    assert result["trend"] == "持平"
    assert result["total_change"] == 0


def test_get_all_records_respects_limit(tmp_path):
    manager = HistoryManager(db_path=str(tmp_path / "limit.db"))
    for _ in range(3):
        manager.add_record(_scan_data(), [], {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1})
    assert len(manager.get_all_records()) == 3
    assert len(manager.get_all_records(limit=2)) == 2
