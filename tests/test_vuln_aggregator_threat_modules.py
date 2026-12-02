#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第六批：漏洞扫描 / 安全聚合 / 威胁情报纯静态方法单元测试。

覆盖不读文件、不联网、不依赖 DB 连接的静态判定与映射方法：
- vulnerability_scanner：严重级转 CVSS、UUID 生成、可利用性评估、风险加权评分、
  等级分档、按组件去重的修复建议；
- security_aggregator：安全等级分档、按严重级计数；
- threat_intel：检出比率转威胁等级、按威胁等级出处置建议。

这些方法只对传入的内存结构做映射、加权与分档，可在无样本、无 DB、无网络环境下
直接隔离断言；简化桩方法（恒真/恒 unknown）不纳入本批，避免为桩逻辑背书。
"""
import uuid as uuid_lib

import pytest

from scanner.vulnerability_scanner import (
    VulnerabilityDatabase,
    SBOMGenerator,
    VulnerabilityScanner,
)
from scanner.security_aggregator import SecurityAggregator, SecurityLevel
from scanner.threat_intel import ThreatIntelAnalyzer, ThreatLevel


# ---------------------------------------------------------------------------
# vulnerability_scanner
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "severity,expected",
    [
        ("critical", 9.5),
        ("high", 8.0),
        ("medium", 5.5),
        ("low", 2.5),
        ("none", 0.0),
    ],
)
def test_severity_to_cvss_mapping(severity, expected):
    assert VulnerabilityDatabase._severity_to_cvss(severity) == expected


def test_severity_to_cvss_unknown_fallback():
    # 未识别严重级按中性 5.0 兜底
    assert VulnerabilityDatabase._severity_to_cvss("n/a") == 5.0


def test_generate_uuid_is_uuid4_and_unique():
    a = SBOMGenerator._generate_uuid()
    b = SBOMGenerator._generate_uuid()
    # 可被标准库解析为合法 UUID
    uuid_lib.UUID(a)
    uuid_lib.UUID(b)
    assert a != b


def test_assess_exploitability_mapping_and_fallback():
    assert "公开EXP" in VulnerabilityScanner._assess_exploitability("critical")
    assert "特定条件" in VulnerabilityScanner._assess_exploitability("medium")
    assert "苛刻条件" in VulnerabilityScanner._assess_exploitability("low")
    assert VulnerabilityScanner._assess_exploitability("none") == "无风险"
    assert VulnerabilityScanner._assess_exploitability("n/a") == "未知"


def test_risk_score_empty_is_zero():
    assert VulnerabilityScanner._calculate_risk_score([]) == 0


def test_risk_score_weighted_and_capped():
    # critical=25, high=15, medium=8, low=3, none=0
    score = VulnerabilityScanner._calculate_risk_score(
        [
            {"severity": "critical"},
            {"severity": "high"},
            {"severity": "medium"},
            {"severity": "low"},
        ]
    )
    assert score == 25 + 15 + 8 + 3
    # 缺省严重级按 none(0) 计权，不报错
    assert VulnerabilityScanner._calculate_risk_score([{}]) == 0
    # 超出 100 封顶
    assert VulnerabilityScanner._calculate_risk_score([{"severity": "critical"}] * 5) == 100


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, "critical"),
        (70, "critical"),
        (69, "high"),
        (50, "high"),
        (49, "medium"),
        (30, "medium"),
        (29, "low"),
        (10, "low"),
        (9, "safe"),
        (0, "safe"),
    ],
)
def test_vuln_score_to_level_boundaries(score, expected):
    assert VulnerabilityScanner._score_to_level(score) == expected


def test_vuln_recommendations_dedup_by_component():
    vulns = [
        {
            "component_name": "okhttp",
            "cve_id": "CVE-2023-0001",
            "severity": "high",
            "fixed_version": "4.11.0",
        },
        {
            "component_name": "okhttp",
            "cve_id": "CVE-2023-0002",
            "severity": "medium",
            "fixed_version": "4.11.0",
        },
        {
            "component_name": "gson",
            "cve_id": "CVE-2022-1234",
            "severity": "low",
            "fixed_version": "2.10.1",
        },
    ]
    recs = VulnerabilityScanner._generate_recommendations(vulns)
    # 同组件只出一条建议，两个组件两条
    assert len(recs) == 2
    joined = " ".join(recs)
    assert "okhttp" in joined
    assert "gson" in joined
    assert "CVE-2023-0001" in joined
    assert "4.11.0" in joined


def test_vuln_recommendations_empty_fallback():
    recs = VulnerabilityScanner._generate_recommendations([])
    assert len(recs) == 1
    assert "未检测到已知组件漏洞" in recs[0]


# ---------------------------------------------------------------------------
# SBOMGenerator 组件识别与依赖链（纯内存，不读盘）
# ---------------------------------------------------------------------------

def test_sbom_identify_known_vulnerable_component():
    gen = SBOMGenerator()
    comp = gen._identify_component("com.alibaba.fastjson.JSON")
    assert comp is not None
    assert comp["type"] == "library"
    assert comp["name"] == "Fastjson"
    assert comp["version"] == "unknown"
    assert comp["package_prefix"] == "com.alibaba.fastjson"
    assert comp["purl"].startswith("pkg:maven/com.alibaba.fastjson@")


def test_sbom_identify_sdk_component():
    gen = SBOMGenerator()
    comp = gen._identify_component("com.umeng.analytics.MobclickAgent")
    assert comp is not None
    assert comp["type"] == "library"
    assert comp["version"] == "unknown"
    assert comp["package_prefix"] == "com.umeng"
    assert comp["name"]  # 末段转标题，非空


def test_sbom_identify_unknown_component_returns_none():
    gen = SBOMGenerator()
    assert gen._identify_component("com.example.myapp.Main") is None


def test_sbom_build_dependencies_links_root_to_components():
    gen = SBOMGenerator()
    gen.components = [
        {"bom-ref": "pkg:maven/com.alibaba.fastjson@unknown"},
        {"bom-ref": "pkg:maven/org.apache.logging.log4j@unknown"},
    ]
    deps = gen._build_dependencies()
    assert deps == [{
        "ref": "root",
        "dependsOn": [
            "pkg:maven/com.alibaba.fastjson@unknown",
            "pkg:maven/org.apache.logging.log4j@unknown",
        ],
    }]


# ---------------------------------------------------------------------------
# security_aggregator
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "score,expected",
    [
        (100, SecurityLevel.EXCELLENT),
        (90, SecurityLevel.EXCELLENT),
        (89, SecurityLevel.GOOD),
        (75, SecurityLevel.GOOD),
        (74, SecurityLevel.FAIR),
        (60, SecurityLevel.FAIR),
        (59, SecurityLevel.POOR),
        (40, SecurityLevel.POOR),
        (39, SecurityLevel.CRITICAL),
        (0, SecurityLevel.CRITICAL),
    ],
)
def test_aggregator_score_to_level_boundaries(score, expected):
    assert SecurityAggregator._score_to_level(score) is expected


def test_aggregator_count_by_severity_default_info():
    findings = [
        {"severity": "critical"},
        {"severity": "high"},
        {"severity": "high"},
        {},  # 缺省归 info
    ]
    counts = SecurityAggregator._count_by_severity(findings)
    assert counts == {"critical": 1, "high": 2, "info": 1}


# ---------------------------------------------------------------------------
# threat_intel
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "ratio,expected",
    [
        (0.5, ThreatLevel.MALICIOUS.value),
        (0.2, ThreatLevel.HIGH.value),
        (0.05, ThreatLevel.MEDIUM.value),
        (0.01, ThreatLevel.LOW.value),
        (0.0, ThreatLevel.SAFE.value),
    ],
)
def test_threat_score_to_level_boundaries(ratio, expected):
    assert ThreatIntelAnalyzer._score_to_level(ratio) == expected


def test_threat_recommendations_by_level():
    malicious = ThreatIntelAnalyzer._generate_recommendations({"threat_level": "malicious"})
    assert any("恶意" in r for r in malicious)
    assert len(malicious) == 3

    high = ThreatIntelAnalyzer._generate_recommendations({"threat_level": "high"})
    assert any("高危" in r for r in high)

    medium = ThreatIntelAnalyzer._generate_recommendations({"threat_level": "medium"})
    assert any("中危" in r for r in medium)

    low = ThreatIntelAnalyzer._generate_recommendations({"threat_level": "low"})
    assert any("低危" in r for r in low)


def test_threat_recommendations_unknown_level_fallback_safe():
    # 缺省或未识别等级走安全兜底建议
    recs = ThreatIntelAnalyzer._generate_recommendations({})
    assert len(recs) == 1
    assert "安全" in recs[0]
