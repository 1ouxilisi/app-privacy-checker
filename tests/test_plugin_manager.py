#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十三批：插件管理器内存调度单元测试。

通过继承 PluginBase 在内存中构造桩插件，直接 register_plugin 注册到 PluginManager，
验证元数据映射、按类别过滤、禁用跳过、执行异常兜底、注册/注销与 modified_results 合并。
不调用 load_all / initialize，因此不读写磁盘插件目录。
"""
from scanner.plugin_manager import PluginBase, PluginManager


class DemoPlugin(PluginBase):
    PLUGIN_NAME = "demo-plugin"
    PLUGIN_VERSION = "1.1.0"
    PLUGIN_AUTHOR = "tester"
    PLUGIN_DESCRIPTION = "演示检测插件"
    PLUGIN_CATEGORY = "detection"

    def run(self, scan_data, results, **kwargs):
        return {
            "findings": [{"id": "D-1", "name": "演示问题", "risk_level": "low"}],
            "summary": {"hits": 1},
        }


class AnalysisPlugin(PluginBase):
    PLUGIN_NAME = "analysis-plugin"
    PLUGIN_CATEGORY = "analysis"

    def run(self, scan_data, results, **kwargs):
        return {"findings": [{"id": "A-1", "risk_level": "info"}]}


class BrokenPlugin(PluginBase):
    PLUGIN_NAME = "broken-plugin"
    PLUGIN_CATEGORY = "detection"

    def run(self, scan_data, results, **kwargs):
        raise RuntimeError("插件内部崩溃")


def test_plugin_get_info_maps_metadata():
    plugin = DemoPlugin()
    info = plugin.get_info()
    assert info["name"] == "demo-plugin"
    assert info["version"] == "1.1.0"
    assert info["author"] == "tester"
    assert info["description"] == "演示检测插件"
    assert info["category"] == "detection"
    assert info["enabled"] is True


def test_manager_runs_only_matching_category():
    manager = PluginManager()
    manager.register_plugin(DemoPlugin())
    manager.register_plugin(AnalysisPlugin())

    outcome = manager.run_all({"all_strings": []}, [], category="detection")

    assert [f["id"] for f in outcome["new_findings"]] == ["D-1"]
    report_plugins = [r["plugin"] for r in outcome["plugin_reports"]]
    assert report_plugins == ["demo-plugin"]
    # 分析类插件被类别过滤，不出现在报告中
    assert "analysis-plugin" not in report_plugins


def test_manager_catches_plugin_exception():
    manager = PluginManager()
    manager.register_plugin(BrokenPlugin())

    outcome = manager.run_all({}, [], category="detection")
    report = outcome["plugin_reports"][0]
    assert report["success"] is False
    assert "插件内部崩溃" in report["error"]
    # 异常不向上抛出，新发现列表为空
    assert outcome["new_findings"] == []


def test_manager_skips_disabled_plugin():
    manager = PluginManager()
    plugin = DemoPlugin()
    plugin.enabled = False
    manager.register_plugin(plugin)

    outcome = manager.run_all({}, [], category="detection")
    assert outcome["plugin_reports"] == []
    assert outcome["new_findings"] == []


def test_manager_register_and_unregister():
    manager = PluginManager()
    manager.register_plugin(DemoPlugin())
    assert [p["name"] for p in manager.get_plugin_list()] == ["demo-plugin"]

    manager.unregister_plugin("demo-plugin")
    assert manager.get_plugin_list() == []


def test_manager_uses_modified_results_when_returned():
    class Replacer(PluginBase):
        PLUGIN_NAME = "replacer"
        PLUGIN_CATEGORY = "detection"

        def run(self, scan_data, results, **kwargs):
            return {"modified_results": [{"id": "R-1", "risk_level": "low"}]}

    manager = PluginManager()
    manager.register_plugin(Replacer())
    outcome = manager.run_all([], [{"id": "ORIG-1"}])

    assert outcome["all_results"] == [{"id": "R-1", "risk_level": "low"}]
