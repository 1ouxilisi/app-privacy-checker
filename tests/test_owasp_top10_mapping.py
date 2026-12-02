#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十一批：OWASP Mobile Top 10 风险映射纯内存单元测试。

覆盖 owasp_scanner 中不读文件、不联网、不访问数据库的聚合判定链路：
analyze 接收内存中的扫描结果/网络摘要/安全信息，映射到 M1-M10 风险项，
get_report 统计高/中风险数量与风险评分，generate_text_report 渲染文本报告。
"""
from scanner.owasp_scanner import OWASPMobileScanner


def test_owasp_empty_input_report_is_zero():
    scanner = OWASPMobileScanner()
    report = scanner.analyze([])
    assert report["total_risks"] == 0
    assert report["risk_score"] == 0
    assert report["risk_level"] == "low"
    assert report["detected"] == []
    # 未检测项覆盖全部 Top10
    assert len(report["not_detected"]) == 10
    assert set(report["all_top10"]) == set(report["detected"] + report["not_detected"])


def test_owasp_maps_credential_and_permission_findings():
    scanner = OWASPMobileScanner()
    results = [
        {"id": "AUTH-001", "name": "密码明文存储", "risk_level": "high"},
        {"id": "PERM-001", "name": "申请敏感权限", "risk_level": "high"},
    ]
    report = scanner.analyze(results)
    detected = report["detected"]
    # 凭证类 → M1；认证/权限类 → M3；隐私权限问题 → M7
    assert "M1" in detected
    assert "M3" in detected
    assert "M7" in detected


def test_owasp_maps_plain_http_traffic():
    scanner = OWASPMobileScanner()
    report = scanner.analyze([], network_summary={"http_plain_count": 3})
    assert "M5" in report["detected"]
    m5 = next(f for f in report["findings"] if f["id"] == "M5")
    assert "HTTP" in m5["evidence"][0]


def test_owasp_risk_score_capped_and_level_high():
    scanner = OWASPMobileScanner()
    results = [
        {"id": "AUTH-001", "name": "密码明文存储", "risk_level": "high"},
        {"id": "PERM-001", "name": "申请敏感权限", "risk_level": "high"},
    ]
    report = scanner.analyze(results, network_summary={"http_plain_count": 2})
    # 多个 high 级风险，评分应进入 high 档
    assert report["risk_score"] >= 60
    assert report["risk_level"] == "high"


def test_owasp_text_report_contains_summary():
    scanner = OWASPMobileScanner()
    scanner.analyze([{"id": "PERM-001", "name": "权限申请", "risk_level": "medium"}])
    text = scanner.generate_text_report()
    assert "OWASP" in text
    assert "M7" in text
    assert "风险评分" in text


def test_add_finding_dedup_and_accumulates_evidence():
    scanner = OWASPMobileScanner()
    scanner._add_finding("M1", "证据A")
    first = scanner.findings["M1"]
    assert first["evidence_count"] == 1
    assert scanner.evidence["M1"] == ["证据A"]
    # 条目字段来自 TOP10 定义
    for key in ("name", "name_en", "risk", "description", "impact", "remediation"):
        assert key in first

    scanner._add_finding("M1", "证据B")
    assert scanner.findings["M1"]["evidence_count"] == 2
    assert scanner.evidence["M1"] == ["证据A", "证据B"]
