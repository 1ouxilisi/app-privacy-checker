#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十五批：数据看板聚合统计与渲染单元测试。

- DashboardGeneratorV2：从内存历史记录聚合风险计数、平台分布与趋势，渲染 HTML 到 tmp_path。
- DashboardGenerator：用内存桩替代真实 HistoryManager，验证记录汇总与 HTML 落盘；
  _build_html 为纯 HTML 组装，可直接传入 kwargs 断言。
全程不访问数据库，不写工程根目录。
"""
from scanner.dashboard import DashboardGenerator
from scanner.dashboard_v2 import DashboardGeneratorV2


# ---------- DashboardGeneratorV2 ----------

def test_v2_aggregate_sums_counts_and_platforms():
    gen = DashboardGeneratorV2()
    records = [
        {"high_count": 2, "medium_count": 1, "low_count": 0, "total_count": 3,
         "platform": "android", "created_at": "2026-11-30"},
        {"high_count": 0, "medium_count": 3, "low_count": 2, "total_count": 5,
         "platform": "ios", "created_at": "2026-11-29"},
    ]
    stats = gen._aggregate_stats(records, days=30)

    assert stats["total_scans"] == 2
    assert stats["risk_summary"] == {"high": 2, "medium": 4, "low": 2, "total": 8}
    platforms = {p["platform"]: p["count"] for p in stats["platforms"]}
    assert platforms == {"android": 1, "ios": 1}
    # 趋势按日期聚合，两条记录各成一条
    assert len(stats["trend"]) == 2


def test_v2_empty_stats_structure():
    gen = DashboardGeneratorV2()
    empty = gen._get_empty_stats()
    assert empty["total_scans"] == 0
    assert empty["risk_summary"] == {"high": 0, "medium": 0, "low": 0, "total": 0}
    assert empty["trend"] == []
    assert empty["platforms"] == []


def test_v2_generate_from_history_renders_html(tmp_path):
    gen = DashboardGeneratorV2()
    records = [
        {"high_count": 1, "medium_count": 0, "low_count": 0, "total_count": 1,
         "platform": "android", "created_at": "2026-11-30"},
    ]
    out = tmp_path / "v2_dashboard.html"
    gen.generate_from_history(records, str(out), days=30)

    html = out.read_text(encoding="utf-8")
    assert "android" in html
    assert "数据看板" in html


# ---------- DashboardGenerator (v1) ----------

class StubHistoryManager:
    """内存桩，替代真实 HistoryManager，避免数据库访问。"""

    def __init__(self, records):
        self._records = records

    def get_all_records(self, limit=500):
        return self._records

    def get_app_history(self, package_name, limit=100):
        return self._records

    def get_statistics(self):
        return {}


def test_v1_build_html_assembles_chart_and_rows():
    gen = DashboardGenerator()
    html = gen._build_html(
        total_scans=2, unique_apps=2, total_high=2, total_medium=4, total_low=2,
        avg_high=1.0, avg_medium=2.0, compliance_score=85,
        trend_labels=["11-30 10:00"], trend_high=[2], trend_medium=[1], trend_low=[0],
        top_risky=[("com.a", {"name": "AppA", "high": 2, "medium": 1, "scans": 1})],
        app_filter=None,
    )
    assert "AppA" in html
    assert "11-30 10:00" in html
    # 85 分对应等级 B
    assert "B" in html


def test_v1_generate_with_stub_history_writes_html(tmp_path):
    records = [
        {"package_name": "com.a", "app_name": "AppA", "high_count": 2,
         "medium_count": 1, "low_count": 0, "scan_time": "2026-11-30 10:00"},
        {"package_name": "com.b", "app_name": "AppB", "high_count": 0,
         "medium_count": 3, "low_count": 2, "scan_time": "2026-11-29 09:00"},
    ]
    gen = DashboardGenerator()
    out = tmp_path / "v1_dashboard.html"
    gen.generate(StubHistoryManager(records), str(out))

    html = out.read_text(encoding="utf-8")
    assert "AppA" in html
    assert "AppB" in html
    # 累计高风险计数 2 出现在汇总区
    assert ">2<" in html
