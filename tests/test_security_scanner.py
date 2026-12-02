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


def test_obfuscation_low_level_when_short_names_at_threshold():
    # 10 个类仅 1 个短名：ratio=0.1，不超过 10% 阈值 → 低/无
    classes = ["com/example/Service%d" % i for i in range(9)] + ["a"]
    result = _scanner(classes=classes).detect_obfuscation()
    assert result["obfuscated"] is False
    assert result["level"] == "低/无"


def test_obfuscation_mid_level_between_thresholds():
    # 10 个类 2 个短名：ratio=0.2 → 中档
    classes = ["com/example/Service%d" % i for i in range(8)] + ["a", "ab"]
    result = _scanner(classes=classes).detect_obfuscation()
    assert result["obfuscated"] is True
    assert result["level"] == "中"
    assert result["rate"] == 20.0


def test_obfuscation_internal_class_suffix_matches_short_name():
    # 内部类形如 Main$a，按 $后 1~2 位小写字母识别为混淆命名
    result = _scanner(classes=["com/x/Main$a"]).detect_obfuscation()
    assert result["short_name_count"] == 1
    assert result["obfuscated"] is True


def test_hardening_detected_from_native_lib_name():
    scanner = _scanner(classes=[])
    scanner.native_libs = ["libDexHelper.so"]  # 梆梆加固原生库特征
    assert "梆梆加固" in scanner.detect_hardening()


def test_hardcoded_secret_key_token_password_and_aws_stripe():
    scanner = _scanner(strings=[
        'secret_key="ABCDEFGH1234567890XYZ"',
        'access_token="ABCDEFGH1234567890XYZ1234"',
        'password="abc12345"',
        "AKIAIOSFODNN7EXAMPLE",
        "sk_live_abcdefghijklmnopqrstuvwxyz12",
    ])
    found = scanner.check_api_keys_hardcoded()
    labels = {item["type"] for item in found}
    assert "Secret Key" in labels
    assert "Access Token" in labels
    assert "Password" in labels
    assert "AWS Access Key" in labels
    assert "Stripe Key" in labels
    # 样本截断到 20 字符并带省略号
    assert all(item["sample"].endswith("...") for item in found)


def test_full_security_report_aggregates_sections():
    scanner = _scanner(
        classes=["com/secneo/apkprotect/Shell", "a"],
        strings=['android:debuggable="true"', 'api_key="ABCDEFGH1234567890XYZ"'],
    )
    report = scanner.get_full_security_report()
    assert set(report) == {
        "hardening", "obfuscation", "signature", "debuggable",
        "hardcoded_keys", "native_libs_count",
    }
    assert report["debuggable"] is True
    assert report["native_libs_count"] == 0
    assert "obfuscated" in report["obfuscation"]
