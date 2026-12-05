#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第三十七批：Web 扫描服务内存任务状态 / 查询 / 渲染隔离单测。

覆盖 web_scan_service 中不读文件、不联网、不访问数据库的纯内存分支：
- WebScanService.get_task：按 scan_id 命中 / 未命中；
- WebScanService.get_task_status：任务状态字典渲染；
- WebScanService.get_task_result：内存 result 命中、无结果且无落盘文件时 None；
- WebScanService.list_tasks：按创建时间倒序、limit 截断；
- WebScanService.get_stats：按状态计数、汇总结果摘要问题数。

隔离边界：构造时注入 tmp_path 作为 results_dir；测试直接往 tasks 内存表注入
ScanTask，不调用 submit_scan（其会起后台线程跑真实 APK/IPA 全链路扫描，属集成层，
不在本批背书）。get_task_result 的“从落盘 JSON 回载”分支同样不纳入。
"""
from scanner.web_scan_service import WebScanService, ScanTask


def _make_task(scan_id, file_path="demo.apk", status="pending", created_at=None):
    task = ScanTask(scan_id, file_path)
    task.status = status
    if created_at is not None:
        task.created_at = created_at
    return task


def test_get_task_hit_and_miss(tmp_path):
    service = WebScanService(str(tmp_path))
    task = _make_task("t1")
    service.tasks["t1"] = task

    assert service.get_task("t1") is task
    assert service.get_task("missing") is None


def test_get_task_status_renders_dict(tmp_path):
    service = WebScanService(str(tmp_path))
    service.tasks["t1"] = _make_task("t1", file_path="demo.ipa", status="running")

    status = service.get_task_status("t1")
    assert status is not None
    assert status["scan_id"] == "t1"
    assert status["filename"] == "demo.ipa"
    assert status["platform"] == "iOS"
    assert status["status"] == "running"
    assert "has_result" in status
    assert service.get_task_status("missing") is None


def test_get_task_result_memory_branch(tmp_path):
    service = WebScanService(str(tmp_path))
    service.tasks["t1"] = _make_task("t1")
    service.tasks["t1"].result = {"summary": {"total": 3, "high": 1}}

    assert service.get_task_result("t1") == {"summary": {"total": 3, "high": 1}}

    # 未设 result 且 results_dir 下无落盘文件时返回 None
    service.tasks["t2"] = _make_task("t2")
    assert service.get_task_result("t2") is None
    assert service.get_task_result("missing") is None


def test_list_tasks_sorted_desc_and_limited(tmp_path):
    service = WebScanService(str(tmp_path))
    service.tasks["old"] = _make_task("old", created_at="2026-12-03T10:00:00")
    service.tasks["new"] = _make_task("new", created_at="2026-12-03T10:01:00")

    ordered = service.list_tasks()
    assert [t["scan_id"] for t in ordered] == ["new", "old"]

    limited = service.list_tasks(limit=1)
    assert len(limited) == 1
    assert limited[0]["scan_id"] == "new"


def test_get_stats_counts_by_status_and_summary(tmp_path):
    service = WebScanService(str(tmp_path))
    service.tasks["done"] = _make_task("done", status="completed")
    # v19.18：结果写盘后 result 会被释放，summary 常驻内存，统计只读 summary
    service.tasks["done"].summary = {"total": 5, "high": 2}
    service.tasks["run"] = _make_task("run", status="running")
    service.tasks["fail"] = _make_task("fail", status="failed")
    service.tasks["wait"] = _make_task("wait", status="pending")

    stats = service.get_stats()
    assert stats["total_tasks"] == 4
    assert stats["completed"] == 1
    assert stats["running"] == 1
    assert stats["failed"] == 1
    assert stats["pending"] == 1
    assert stats["total_issues"] == 5
    assert stats["high_issues"] == 2
