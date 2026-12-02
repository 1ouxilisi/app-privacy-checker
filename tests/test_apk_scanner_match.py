#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十九批（下）：APKScanner 内存匹配方法单元测试。

这些搜索/检测方法只读写实例上的 all_strings / all_classes / all_methods 内存列表，
不触发 _parse 的 APK/DEX 文件解析。这里用 object.__new__ 绕过构造函数注入内存列表，
覆盖字符串/类/方法正则搜索、第三方 SDK 检测与敏感 API 归类。
"""
from scanner.apk_scanner import APKScanner


def _scanner(strings=None, classes=None, methods=None):
    scanner = object.__new__(APKScanner)
    scanner.all_strings = strings or []
    scanner.all_classes = classes or []
    scanner.all_methods = methods or []
    return scanner


def test_search_strings_classes_methods():
    scanner = _scanner(
        strings=["https://tracker.example.com/a", "plain comment"],
        classes=["com/tracker/SDKMain", "com/app/Main"],
        methods=["Lcom/tracker/SDKMain;->init", "Lcom/app/Main;->onCreate"],
    )

    assert scanner.search_strings("tracker") == ["https://tracker.example.com/a"]
    assert scanner.search_classes("tracker/SDK") == ["com/tracker/SDKMain"]
    assert scanner.search_methods("init") == ["Lcom/tracker/SDKMain;->init"]


def test_detect_sdk_matches_classes():
    scanner = _scanner(classes=["com/tracker/SDKMain", "com/other/Util"])

    detected = scanner.detect_sdk({"Tracker": "tracker/SDK"})

    assert "Tracker" in detected
    assert detected["Tracker"]["count"] == 1
    assert detected["Tracker"]["sample_classes"] == ["com/tracker/SDKMain"]


def test_detect_sensitive_api_groups_methods():
    scanner = _scanner(methods=[
        "Lcom/tracker/SDKMain;->init",
        "Lcom/app/Main;->onCreate",
    ])

    results = scanner.detect_sensitive_api({"network": ["init"]})

    assert "network" in results
    assert "Lcom/tracker/SDKMain;->init" in results["network"]


def test_search_without_match_returns_empty():
    scanner = _scanner(strings=["a"], classes=["b"], methods=["c"])

    assert scanner.search_strings("nonexistent") == []
    assert scanner.search_classes("nonexistent") == []
    assert scanner.search_methods("nonexistent") == []
    assert scanner.detect_sdk({"X": "no-match"}) == {}
    assert scanner.detect_sensitive_api({"net": ["no-match"]}) == {}
