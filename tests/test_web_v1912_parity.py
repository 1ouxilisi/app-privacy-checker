# -*- coding: utf-8 -*-
"""v19.12：网页版与命令行同口径（调用点索引、可复核字段、结果页两块、落盘瘦身）。

这四条都是"跑起来才看得见"的缺陷，不是猜想：
- Web 侧没把规则过滤器传给 scanner，`if not self.filters: return` 一路空转，
  call_sites/perm_requests 恒为空 → 网页版比命令行少 10 条命中、权限申请点表空着；
- Web 结果顶层没有 rule_count / scan_mode / parse_diagnostics / ruleset，
  产品页宣称的"可复核三行"在网页版无从可查；
- 结果页模板从未渲染权限申请点对照表（PDF/Word 有）；
- 每次扫描落盘 20.3 MB（原始字符串表 + 方法表），100 次扫描就是 2 GB。
"""
import io
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.web_scan_service import WebScanService, ScanTask


def _read(rel):
    return io.open(os.path.join(ROOT, rel), encoding="utf-8").read()


def test_web_passes_rule_filters_into_scanner():
    """scanner 必须先拿到 engine.match_filters()，否则调用点索引不建。"""
    src = _read("scanner/web_scan_service.py")
    assert "engine.match_filters()" in src
    assert "APKScanner(task.file_path, filters=engine_filters)" in src
    # 顺序也要对：engine 必须在 scanner 之前建
    assert src.index("engine_filters = engine.match_filters()") < src.index("APKScanner(task.file_path, filters=engine_filters)")


def test_web_result_carries_reviewable_fields():
    """网页版结果要和命令行 JSON 同构，三行（规则条数/模式/解析异常）必须随结果落盘。"""
    src = _read("scanner/web_scan_service.py")
    for field in ('"rule_count"', '"scan_mode"', '"parse_diagnostics"', '"ruleset"',
                  '"artifact"', '"version"', '"call_site_stats"'):
        assert field in src, field


def test_trim_for_disk_drops_big_tables_but_keeps_counts(tmp_path):
    service = WebScanService(str(tmp_path))
    result = {
        "results": [{"id": "PERM-001"}],
        "summary": {"total": 1},
        "scan_data": {
            "all_classes": ["Lcom/a/B;"],
            "all_methods": ["m%d" % i for i in range(100)],
            "all_strings": ["s%d" % i for i in range(50)],
            "parse_diagnostics": {"methods": 100, "strings": 50, "classes": 1},
        },
    }
    trimmed = service._trim_for_disk(result)
    sd = trimmed["scan_data"]
    assert sd["all_methods"] == [] and sd["all_strings"] == []
    assert sd["all_classes"] == ["Lcom/a/B;"]           # 类描述符留着，体积小且可复核
    assert sd["parse_diagnostics"]["methods"] == 100     # 计数不能丢，报告要靠它说"扫了多少"
    assert trimmed["trimmed_for_disk"] == {"all_methods": 100, "all_strings": 50}
    # 不改原对象（内存里的结果还要给当前页面用）
    assert result["scan_data"]["all_methods"] != []


def test_save_result_writes_trimmed_payload(tmp_path):
    service = WebScanService(str(tmp_path))
    task = ScanTask("s1", "demo.apk")
    task.result = {"scan_data": {"all_methods": ["a", "b"], "all_strings": ["x"]}, "results": []}
    service._save_result(task)
    import json
    saved = json.load(open(os.path.join(str(tmp_path), "s1.json"), encoding="utf-8"))
    assert saved["scan_data"]["all_methods"] == []
    assert saved["trimmed_for_disk"]["all_methods"] == 2


def test_result_page_renders_permission_and_fingerprints():
    tpl = _read("templates/v17_scan_result.html")
    assert "权限申请点对照表" in tpl
    assert "可复核三行" in tpl
    assert "规则集指纹" in tpl and "扫描模式" in tpl
    # 路由必须把权限行算好传进去（否则模板里的 if perm_rows 永远是假）
    app_src = _read("app_web_v17.py")
    assert "permission_view.permission_rows" in app_src
    assert "perm_rows=perm_rows" in app_src


def test_result_page_reads_disk_after_restart():
    """重启后内存里没任务，但结果已落盘；不能被 task_status 的判断挡在门外。"""
    app_src = _read("app_web_v17.py")
    assert "result_data = scan_service.get_task_result(scan_id)" in app_src
    assert '"status": "completed", "progress": 100' in app_src
