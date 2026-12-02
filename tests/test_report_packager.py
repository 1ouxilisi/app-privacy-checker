# -*- coding: utf-8 -*-
"""
报告打包器 ReportPackager 纯内存隔离单元测试。

覆盖不读真实扫描产物、不写仓内 reports/ 的提取、计数、分级、分组方法：
合规扣分与等级、等保映射、整改排序、修复项映射、CVE 提取、风险概览、
整改进度、投入优先级、SBOM 兜底与合规声明。输出目录一律注入 tmp_path。
"""
import pytest

from scanner.report_packager import ReportPackager


@pytest.fixture
def packager(tmp_path):
    return ReportPackager(str(tmp_path / "reports"))


# ---------------------------------------------------------------------------
# 合规提取与等级
# ---------------------------------------------------------------------------

def test_extract_compliance_counts_and_grade(packager):
    scan_result = {
        "issues": [
            {"severity": "high"},
            {"severity": "medium"},
            {"severity": "low"},
        ],
    }
    result = packager._extract_compliance(scan_result)
    assert result["high"] == 1
    assert result["medium"] == 1
    assert result["low"] == 1
    assert result["total"] == 3
    # 100 - 10(high) - 5(medium) - 2(low) = 83 → B（良好）
    assert result["score"] == 83
    assert result["grade"] == "B（良好）"


def test_extract_compliance_empty_full_score_A(packager):
    result = packager._extract_compliance({"issues": []})
    assert result["score"] == 100
    assert result["grade"] == "A（优秀）"
    assert result["total"] == 0


# ---------------------------------------------------------------------------
# 等保映射 / 整改排序 / 修复项 / CVE 提取
# ---------------------------------------------------------------------------

def test_dengbao_mapping_compliant_when_empty(packager):
    compliant = packager._generate_dengbao_mapping({"issues": []})
    assert len(compliant) == 8
    assert all(item["compliance_status"] == "符合" for item in compliant)

    pending = packager._generate_dengbao_mapping({"issues": [{"severity": "high"}]})
    assert all(item["compliance_status"] == "待整改" for item in pending)


def test_remediation_sorted_by_severity_and_ranked(packager):
    scan_result = {"issues": [
        {"severity": "low", "description": "低"},
        {"severity": "critical", "description": "紧急"},
        {"severity": "high", "description": "高"},
    ]}
    remediation = packager._generate_remediation(scan_result)
    order = [item["severity"] for item in remediation]
    assert order == ["critical", "high", "low"]
    assert [item["rank"] for item in remediation] == [1, 2, 3]
    assert remediation[0]["issue"] == "紧急"


def test_generate_fixes_field_fallback(packager):
    vulns = [{
        "rule_id": "R-1", "description": "证书校验绕过",
        "severity": "high", "suggestion": "升级依赖", "file": "lib/OkHttp.java",
    }]
    fixes = packager._generate_fixes(vulns)
    assert fixes == [{
        "vuln_id": "R-1", "title": "证书校验绕过", "severity": "high",
        "fix": "升级依赖", "code_location": "lib/OkHttp.java",
    }]


def test_extract_cves_filters_without_cve_and_builds_link(packager):
    vulns = [
        {"cve": "CVE-2024-1234", "description": "tls", "severity": "high"},
        {"description": "无 CVE 编号"},
    ]
    cves = packager._extract_cves(vulns)
    assert len(cves) == 1
    assert cves[0]["cve"] == "CVE-2024-1234"
    assert cves[0]["nvd_link"] == "https://nvd.nist.gov/vuln/detail/CVE-2024-1234"


# ---------------------------------------------------------------------------
# 风险概览 / 进度 / 投入优先级 / SBOM / 声明
# ---------------------------------------------------------------------------

def test_risk_overview_score_and_level(packager):
    scan_result = {"issues": [
        {"severity": "critical"}, {"severity": "high"},
        {"severity": "medium"}, {"severity": "low"},
    ]}
    overview = packager._generate_risk_overview(scan_result)
    # critical25 + high15 + medium8 + low3 = 51 → 高
    assert overview["risk_score"] == 51
    assert overview["risk_level"] == "高"
    assert overview["critical"] == 1
    assert overview["total"] == 4


def test_progress_fixed_pending_percent(packager):
    scan_result = {"issues": [
        {"status": "fixed"}, {"status": "fixed"}, {"status": "open"},
    ]}
    progress = packager._generate_progress(scan_result)
    assert progress["total"] == 3
    assert progress["fixed"] == 2
    assert progress["pending"] == 1
    assert progress["progress_percent"] == 66.7

    empty = packager._generate_progress({"issues": []})
    assert empty["progress_percent"] == 100


@pytest.mark.parametrize(
    "risk_level,priority,budget",
    [
        ("极高", "立即投入", "高"),
        ("高", "立即投入", "高"),
        ("中", "计划投入", "中"),
        ("低", "维持投入", "低"),
    ],
)
def test_investment_priority_by_risk_level(packager, risk_level, priority, budget):
    # 直接构造风险概览，绕过评分链路
    packager._generate_risk_overview = lambda _: {"risk_level": risk_level}
    investment = packager._generate_investment({})
    assert investment["priority"] == priority
    assert investment["budget_level"] == budget
    assert investment["items"]


def test_sbom_falls_back_to_dependencies(packager):
    scan_result = {"dependencies": [{"name": "okhttp", "version": "4.11.0"}]}
    sbom = packager._generate_sbom(scan_result)
    assert sbom["format"] == "CycloneDX"
    assert sbom["version"] == "1.4"
    assert sbom["components"] == [{"name": "okhttp", "version": "4.11.0"}]


def test_declaration_contains_score_grade_and_app_name(packager):
    scan_result = {"app_name": "测试应用"}
    declaration = packager._generate_declaration(
        scan_result, {"score": 83, "grade": "B（良好）"}
    )
    assert declaration["app_name"] == "测试应用"
    assert declaration["compliance_score"] == 83
    assert "83" in declaration["declaration"]
    assert "B（良好）" in declaration["declaration"]
