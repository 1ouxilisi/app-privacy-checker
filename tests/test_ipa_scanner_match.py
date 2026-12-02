#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二十二批：IPAScanner 内存匹配与字典提取隔离单测。

这些检测/提取方法只读写实例上的 info_plist / all_strings / frameworks / plugins
内存状态，不触发 _parse 的 zip 解压与二进制读取。这里用 object.__new__ 绕过会
抛 FileNotFoundError 的构造函数，注入内存状态，覆盖：基本信息、权限映射、
URL Scheme、SDK 指纹、字符串正则搜索、隐私政策 URL、ATS 配置与报告聚合结构。
"""
from scanner.ipa_scanner import IPAScanner


def _scanner(plist=None, strings=None, frameworks=None, plugins=None):
    s = object.__new__(IPAScanner)
    s.ipa_path = ""
    s.temp_dir = None
    s.app_dir = None
    s.info_plist = plist or {}
    s.all_strings = strings or []
    s.frameworks = frameworks or []
    s.plugins = plugins or []
    s.binary_path = None
    return s


def test_basic_info_fields():
    plist = {
        "CFBundleDisplayName": "示例App",
        "CFBundleIdentifier": "com.example.demo",
        "CFBundleShortVersionString": "2.3.1",
        "CFBundleVersion": "231",
        "MinimumOSVersion": "13.0",
        "CFBundleExecutable": "DemoApp",
    }
    s = _scanner(plist=plist, frameworks=["Alamofire.framework"], plugins=["Share.appex"])
    info = s.get_basic_info()
    assert info["app_name"] == "示例App"
    assert info["bundle_id"] == "com.example.demo"
    assert info["version"] == "2.3.1"
    assert info["build"] == "231"
    assert info["platform"] == "iOS"
    assert info["frameworks_count"] == 1
    assert info["plugins_count"] == 1


def test_url_schemes_extracted():
    plist = {"CFBundleURLTypes": [
        {"CFBundleURLSchemes": ["myapp", "https"]},
        {"CFBundleURLSchemes": ["thirdparty"]},
    ]}
    s = _scanner(plist=plist)
    assert s._get_url_schemes() == ["myapp", "https", "thirdparty"]


def test_permissions_mapping():
    plist = {
        "NSCameraUsageDescription": "需要使用相机",
        "NSContactsUsageDescription": "需要读取通讯录",
    }
    s = _scanner(plist=plist)
    perms = s.get_permissions()
    assert perms["NSCameraUsageDescription"]["name"] == "相机权限"
    assert perms["NSCameraUsageDescription"]["description"] == "需要使用相机"
    assert perms["NSContactsUsageDescription"]["description"] == "需要读取通讯录"

    names = s.get_permission_list()
    assert "NSCameraUsageDescription (相机权限)" in names
    assert any("通讯录" in n for n in names)


def test_detect_sdk_from_strings():
    s = _scanner(strings=["MobClick", "WXApiObject", "plain comment"])
    detected = s.detect_sdk()
    assert "友盟统计" in detected
    assert "微信SDK" in detected
    assert detected["友盟统计"]["count"] >= 1
    assert detected["微信SDK"]["samples"]


def test_search_strings_regex_case_insensitive():
    s = _scanner(strings=["https://Tracker.example.com/a", "plain comment"])
    assert s.search_strings("tracker") == ["https://Tracker.example.com/a"]
    assert s.search_strings("nonexistent") == []


def test_privacy_policy_url_detected():
    s = _scanner(strings=["https://example.com/privacy", "https://example.com/about"])
    found = s.check_privacy_policy()
    assert any("privacy" in u for u in found)

    empty = _scanner(strings=[])
    assert empty.check_privacy_policy() == []


def test_ats_default_when_empty():
    s = _scanner(plist={})
    ats = s.check_app_transport_security()
    assert ats["ats_enabled"] is True
    assert ats["allows_arbitrary"] is False
    assert ats["details"] == "默认启用 ATS"


def test_ats_arbitrary_loads():
    plist = {"NSAppTransportSecurity": {
        "NSAllowsArbitraryLoads": True,
        "NSExceptionDomains": {"legacy.example.com": {}},
    }}
    s = _scanner(plist=plist)
    ats = s.check_app_transport_security()
    assert ats["ats_enabled"] is False
    assert ats["allows_arbitrary"] is True
    assert "legacy.example.com" in ats["exception_domains"]


def test_full_report_data_structure():
    s = _scanner(
        plist={"NSCameraUsageDescription": "相机"},
        strings=["MobClick"],
        frameworks=["Alamofire.framework"],
    )
    report = s.get_full_report_data()
    assert report["platform"] == "ios"
    for key in ("basic_info", "permissions", "permission_details", "url_schemes",
                "frameworks", "plugins", "all_strings", "detected_sdks",
                "ats_config", "privacy_policy_urls"):
        assert key in report
    assert report["all_classes"] == []
    assert report["all_methods"] == []
    assert "友盟统计" in report["detected_sdks"]
