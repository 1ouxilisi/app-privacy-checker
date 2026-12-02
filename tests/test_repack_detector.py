#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十八批（下）：RepackDetector 纯静态判定单元测试。

构造时传入空 apk_path（文件清单 ZIP 读取在源码中被异常静默吞掉），
all_strings / all_classes 内存注入，file_list 作为实例状态直接赋值，
覆盖重打包工具残留、签名一致性、Manifest 可疑权限、DEX 完整性与综合风险评分结论。
不读取真实 APK 文件。
"""
from scanner.repack_detector import RepackDetector


def _detector(strings=None, classes=None, file_list=None):
    detector = RepackDetector("", all_strings=strings or [], all_classes=classes or [])
    detector.file_list = file_list or []
    return detector


def test_detect_repack_tool_residue():
    detector = _detector(strings=["brut.androlib 残留痕迹"])
    assert "apktool" in detector.detect_repack_tools()

    clean = _detector(strings=["normal app string"])
    assert clean.detect_repack_tools() == []


def test_signature_consistency_single_and_multiple():
    single = _detector(file_list=["META-INF/CERT.RSA", "META-INF/CERT.SF"])
    single_result = single.check_signature_consistency()
    assert single_result["has_signature"] is True
    assert single_result["v1_signing"] is True
    assert single_result["multiple_signatures"] is False

    multi = _detector(file_list=["META-INF/CERT1.RSA", "META-INF/CERT2.RSA"])
    multi_result = multi.check_signature_consistency()
    assert multi_result["multiple_signatures"] is True
    assert "重签名" in multi_result["signature_issue"]


def test_manifest_tampering_suspicious_permission():
    detector = _detector(strings=["INSTALL_PACKAGES", "android:versionName=1.0"])
    result = detector.check_manifest_tampering()

    assert "INSTALL_PACKAGES" in result["suspicious_permissions"]
    assert any("可疑权限" in ind for ind in result["tampering_indicators"])


def test_dex_integrity_multidex_and_suspicious():
    multi = _detector(file_list=["classes.dex", "classes2.dex"])
    multi_result = multi.check_dex_integrity()
    assert multi_result["dex_count"] == 2
    assert multi_result["has_multidex"] is True
    assert multi_result["suspicious_dex"] == []

    odd = _detector(file_list=["classes.dex", "evil.dex"])
    odd_result = odd.check_dex_integrity()
    assert "evil.dex" in odd_result["suspicious_dex"]


def test_full_report_risk_score_and_verdict():
    detector = _detector(
        strings=["brut.androlib", "INSTALL_PACKAGES"],
        file_list=["classes.dex", "META-INF/CERT.RSA", "META-INF/CERT.SF"],
    )
    report = detector.get_full_report()

    assert report["risk_score"] > 0
    assert report["risk_score"] <= 100
    assert report["risk_factors"]
    assert report["verdict"] != "安全 - 未检测到重打包或篡改迹象"


def test_full_report_clean_when_no_indicators():
    detector = _detector(strings=["normal"], file_list=["classes.dex"])
    report = detector.get_full_report()

    assert report["risk_score"] == 0
    assert report["verdict"].startswith("安全")
    assert report["risk_factors"] == []
