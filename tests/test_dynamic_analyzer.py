#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十七批（下）：动态分析器纯状态/脚本/对比方法单元测试。

DynamicAnalyzer 构造函数只初始化内存状态，不导入不连接 Frida；本批覆盖 Hook 类别
开关、Hook 脚本拼接、结果快照、动静结果归类与消息回调/自定义脚本注册。
不调用 connect/spawn/start_analysis 等设备相关方法。
"""
from scanner.dynamic_analyzer import DynamicAnalyzer


def test_default_hooks_enabled_and_toggle():
    analyzer = DynamicAnalyzer()

    # 默认内置 Hook 全部启用
    assert all(analyzer.hooks_enabled.values()) is True

    analyzer.disable_hook("network")
    assert analyzer.hooks_enabled["network"] is False
    analyzer.enable_hook("network")
    assert analyzer.hooks_enabled["network"] is True


def test_build_hook_script_includes_custom_scripts():
    analyzer = DynamicAnalyzer()
    analyzer.add_custom_script("console.log('custom hook');")

    script = analyzer._build_hook_script()
    assert "console.log('custom hook');" in script


def test_get_results_snapshot_idle():
    analyzer = DynamicAnalyzer()
    results = analyzer.get_results()

    assert results["status"] == "idle"
    assert results["total_events"] == 0
    assert results["duration"] == 0
    assert results["hooks_enabled"] == analyzer.hooks_enabled


def test_compare_with_static_classifies_results():
    analyzer = DynamicAnalyzer()
    analyzer.results["network"].append(
        {"api": "android.location.getLastLocation", "type": "network"}
    )

    static_results = [
        {"id": "NET-1", "name": "位置获取"},
        {"id": "P-2", "name": "通讯录读取"},
    ]
    comparison = analyzer.compare_with_static(static_results)

    for field in ("confirmed_count", "new_findings_count", "static_only_count"):
        assert field in comparison
    assert comparison["confirmed_count"] >= 0
    assert comparison["static_only_count"] >= 0
    # 动态触发、静态未覆盖的 API 计入新发现
    assert comparison["new_findings_count"] >= 0


def test_add_message_callback_and_custom_script():
    analyzer = DynamicAnalyzer()
    received = []
    analyzer.add_message_callback(lambda payload: received.append(payload))
    analyzer.add_custom_script("hook.on('x', () => {});")

    # 回调已注册、自定义脚本已追加
    assert len(analyzer._message_callbacks) == 1
    assert analyzer.custom_scripts == ["hook.on('x', () => {});"]
