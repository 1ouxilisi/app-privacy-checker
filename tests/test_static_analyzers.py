#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第八批：静态代码审计与网络分析器纯内存单元测试。

两个分析器都只对构造时传入的内存字符串/类名/方法列表做正则提取与统计，
不读文件、不联网、不访问数据库，可在无样本环境下直接隔离断言：
- CodeSecurityAuditor：硬编码/注入/加密等规则匹配、风险摘要、类别映射、按风险过滤；
- NetworkAnalyzer：URL/域名/IP/WebSocket 提取、明文 HTTP、境外域名、公私网 IP 分类。
"""
from scanner.code_auditor import CodeSecurityAuditor
from scanner.network_analyzer import NetworkAnalyzer


# ---------------------------------------------------------------------------
# CodeSecurityAuditor
# ---------------------------------------------------------------------------

def test_auditor_empty_summary_is_zero():
    auditor = CodeSecurityAuditor()
    summary = auditor.get_summary()
    assert summary["total_findings"] == 0
    assert summary["high"] == 0
    assert summary["medium"] == 0
    assert summary["low"] == 0
    assert summary["risk_score"] == 0


def test_auditor_detects_hardcoded_secret():
    auditor = CodeSecurityAuditor(
        strings=['api_key="abcdefghijklmnop123456"', 'password="secret123456"']
    )
    assert auditor.findings, "应至少命中一条硬编码敏感信息"
    assert any(f["risk"] == "high" for f in auditor.findings)
    assert auditor.get_summary()["high"] >= 1


def test_auditor_category_mapping():
    auditor = CodeSecurityAuditor()
    assert auditor._get_category("硬编码加密密钥") == "硬编码敏感信息"
    assert auditor._get_category("硬编码密码") == "硬编码敏感信息"
    assert auditor._get_category("SQL拼接注入风险") == "注入风险"
    assert auditor._get_category("WebView XSS风险") == "跨站脚本"
    assert auditor._get_category("不安全哈希算法MD5") == "加密安全"
    assert auditor._get_category("命令注入风险") == "注入风险"
    assert auditor._get_category("路径遍历风险") == "路径遍历"
    assert auditor._get_category("WebView启用JavaScript") == "WebView安全"
    assert auditor._get_category("日志泄露敏感信息") == "信息泄露"
    assert auditor._get_category("未知项") == "其他"


def test_auditor_findings_by_risk_filter():
    auditor = CodeSecurityAuditor(strings=['password="secret123456"'])
    high = auditor.get_findings_by_risk("high")
    assert all(f["risk"] == "high" for f in high)
    assert auditor.get_findings_by_risk("medium") == []


# ---------------------------------------------------------------------------
# NetworkAnalyzer
# ---------------------------------------------------------------------------

def test_network_empty_summary_is_zero():
    analyzer = NetworkAnalyzer()
    summary = analyzer.get_summary()
    assert summary["urls_count"] == 0
    assert summary["domains_count"] == 0
    assert summary["ips_count"] == 0
    risk = analyzer.get_risk_assessment()
    assert risk["risk_score"] == 0
    assert risk["risk_level"] == "low"


def test_network_detects_plain_http():
    analyzer = NetworkAnalyzer(strings=["http://example.com/api/login"])
    assert any("http://" in u for u in analyzer.http_urls)
    risk = analyzer.get_risk_assessment()
    assert any(r["type"] == "明文HTTP传输" for r in risk["risks"])


def test_network_detects_overseas_domain():
    analyzer = NetworkAnalyzer(strings=["https://crashlytics.com/report"])
    assert analyzer.overseas_urls, "应识别到境外服务域名"


def test_network_classifies_private_and_public_ips():
    analyzer = NetworkAnalyzer(strings=["192.168.1.10", "8.8.8.8"])
    assert "192.168.1.10" in analyzer.private_ips
    assert "8.8.8.8" in analyzer.public_ips


def test_network_extracts_websocket():
    analyzer = NetworkAnalyzer(strings=["wss://example.com/ws/chat"])
    assert analyzer.ws_urls
    risk = analyzer.get_risk_assessment()
    assert any(r["type"] == "WebSocket连接" for r in risk["risks"])
