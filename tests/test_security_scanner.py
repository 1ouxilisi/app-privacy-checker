#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十八批（上）：SecurityScanner 纯静态判定单元测试。

构造时传入空 apk_path（原生库/签名 ZIP 读取在源码中被异常静默吞掉），
all_classes / all_strings 以内存列表注入，覆盖混淆程度估计、调试态判定、
硬编码密钥正则命中与加固厂商列表返回。不读取真实 APK 文件。
"""
from scanner.security_scanner import SecurityScanner


def _scanner(classes=None, strings=None):
    return SecurityScanner("", all_classes=classes or [], all_strings=strings or [])


def test_obfuscation_empty_classes_is_not_obfuscated():
    scanner = _scanner()
    result = scanner.detect_obfuscation()

    assert result["obfuscated"] is False
    assert result["rate"] == 0
    assert result["short_name_ratio"] == 0


def test_obfuscation_short_name_ratio_and_level():
    classes = ["com/a/b/MainActivity", "a", "ab", "com/other/Util"]
    scanner = _scanner(classes=classes)
    result = scanner.detect_obfuscation()

    assert result["total_class_count"] == 4
    assert result["short_name_count"] == 2
    assert result["obfuscated"] is True
    assert result["rate"] == 50.0
    assert result["level"] == "高"


def test_debuggable_detection():
    positive = _scanner(strings=['android:debuggable="true"'])
    assert positive.check_debuggable() is True

    negative = _scanner(strings=["network: cleartextTrafficPermitted=false"])
    assert negative.check_debuggable() is False


def test_hardcoded_api_key_detection():
    scanner = _scanner(strings=['api_key="ABCDEFGH1234567890XYZ"'])
    found = scanner.check_api_keys_hardcoded()

    assert len(found) == 1
    assert found[0]["type"] == "API Key"

    clean = _scanner(strings=["regular source code comment"])
    assert clean.check_api_keys_hardcoded() == []


def test_hardening_detection_returns_vendor_list():
    scanner = _scanner(classes=["com/secneo/apkprotect/Shell"], strings=[])
    detected = scanner.detect_hardening()
    assert isinstance(detected, list)
    assert all(isinstance(v, str) for v in detected)
