#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
iOS Mach-O 分析器与深度分析器内存隔离单测。

`MachOAnalyzer(binary_data)` 构造只吃内存 bytes、不读盘；`IOSDeepAnalyzer` 的
SDK/敏感 API 检测只依赖注入的 `macho_analyzer`，权限/ATS/Scheme 提取只读内存
`info_plist` 字典。这里绕过会读 zip 的构造函数，直接注入内存状态，覆盖：
- 二进制字符串 / ObjC 类名 / URL / 域名提取；
- 第三方 SDK 类名指纹、敏感 API 类别命中；
- Info.plist 权限、ATS、URL Scheme 提取与报告聚合结构。

口径贴合 `scanner/ios_deep_analyzer.py`：非 Mach-O magic 的二进制只提取字符串；
类名/方法/URL 提取仅在识别到合法头部后触发。
"""
import os
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.ios_deep_analyzer import MachOAnalyzer, IOSDeepAnalyzer  # noqa: E402

MH_MAGIC_64 = 0xFEEDFACF


def _macho(body: bytes) -> bytes:
    """最小合法 Mach-O 64 头（ncmds=0），后接二进制内容。"""
    header = struct.pack('<IIIIIIII', MH_MAGIC_64, 7, 3, 0, 0, 0, 0, 0)
    return header + body


def _body() -> bytes:
    return (b"MobClick\x00CLLocationManager\x00"
            b"https://analytics.umeng.com/path\x00example.com\x00viewDidLoad:")


def _analyzer_with(macho, plist):
    """绕过读 zip 的构造，手动注入内存状态。"""
    a = object.__new__(IOSDeepAnalyzer)
    a.ipa_path = ""
    a.app_name = "示例App"
    a.bundle_id = "com.example.demo"
    a.version = "1.0"
    a.info_plist = plist
    a.macho_analyzer = macho
    a.detected_sdks = []
    a.detected_sensitive_apis = {}
    return a


# ---------- MachOAnalyzer ----------

@pytest.mark.unit
def test_empty_binary_summary_zero():
    m = MachOAnalyzer(b"")
    summary = m.get_summary()
    assert summary["strings_count"] == 0
    assert summary["objc_classes_count"] == 0
    assert summary["objc_methods_count"] == 0
    assert summary["urls_count"] == 0
    assert summary["domains_count"] == 0
    assert summary["urls"] == []
    assert summary["domains"] == []


@pytest.mark.unit
def test_macho_extracts_strings_classes_urls():
    m = MachOAnalyzer(_macho(_body()))
    assert "MobClick" in m.objc_classes
    assert "CLLocationManager" in m.objc_classes
    assert any("analytics.umeng.com" in u for u in m.urls)
    assert "example.com" in m.domains
    summary = m.get_summary()
    assert summary["strings_count"] == 5
    assert summary["is_64bit"] is True
    assert summary["objc_classes_count"] >= 2


# ---------- IOSDeepAnalyzer（注入内存状态） ----------

@pytest.mark.unit
def test_deep_detect_sdk_from_classes():
    macho = MachOAnalyzer(_macho(_body()))
    a = _analyzer_with(macho, {})
    a._detect_sdks()
    assert "友盟" in a.detected_sdks


@pytest.mark.unit
def test_deep_detect_sensitive_api():
    macho = MachOAnalyzer(_macho(_body()))
    a = _analyzer_with(macho, {})
    a._detect_sensitive_apis()
    assert "位置" in a.detected_sensitive_apis
    assert any("CLLocationManager" in v for v in a.detected_sensitive_apis["位置"])


@pytest.mark.unit
def test_extract_permissions_mapping():
    plist = {
        "NSCameraUsageDescription": "需要使用相机",
        "NSContactsUsageDescription": "需要读取通讯录",
    }
    a = _analyzer_with(MachOAnalyzer(b""), plist)
    perms = a._extract_permissions()
    assert perms.get("相机") == "需要使用相机"
    assert perms.get("通讯录") == "需要读取通讯录"


@pytest.mark.unit
def test_extract_ats_config():
    plist = {
        "NSAppTransportSecurity": {
            "NSAllowsArbitraryLoads": True,
            "NSExceptionDomains": {"legacy.example.com": {}},
        }
    }
    a = _analyzer_with(MachOAnalyzer(b""), plist)
    ats = a._extract_ats()
    assert ats["allows_arbitrary_loads"] is True
    assert "legacy.example.com" in ats["exception_domains"]
    assert ats["allows_local_networking"] is False


@pytest.mark.unit
def test_extract_url_schemes():
    plist = {
        "CFBundleURLTypes": [
            {"CFBundleURLSchemes": ["myapp", "https"]},
            {"CFBundleURLSchemes": ["thirdparty"]},
        ]
    }
    a = _analyzer_with(MachOAnalyzer(b""), plist)
    schemes = a._extract_url_schemes()
    assert "myapp" in schemes
    assert "thirdparty" in schemes


@pytest.mark.unit
def test_full_report_and_basic_info_structure():
    macho = MachOAnalyzer(_macho(_body()))
    a = _analyzer_with(macho, {"NSCameraUsageDescription": "相机"})
    a._detect_sdks()
    a._detect_sensitive_apis()

    report = a.get_full_report()
    for key in ("app_name", "bundle_id", "version", "info_plist",
                "macho_analysis", "detected_sdks", "detected_sensitive_apis",
                "permissions", "ats_config", "url_schemes"):
        assert key in report

    basic = a.get_basic_info()
    assert basic["应用名称"] == "示例App"
    assert basic["检测SDK数"] == len(a.detected_sdks)
    assert basic["敏感API类别数"] == len(a.detected_sensitive_apis)
    assert basic["Mach-O字符串数"] == macho.get_summary()["strings_count"]
