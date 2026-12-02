#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第五批：纯静态报告/审计判定方法单元测试。

覆盖三个模块中不读文件、不访问网络、不依赖持久化状态的静态方法：
- APISecurityTester：严重级/类型计数、OWASP 归类、评分、等级分档、整改建议；
- ComplianceReportGenerator：影响评估、合规等级、整改建议、工作量估算、整改期限；
- DeepCodeAuditor：风险评分、代码审计整改建议。

这些方法只对传入的内存结构做统计、归类与字符串映射，可在无样本、无 DB 环境下
直接隔离断言，不触碰规则冻结锁与业务规则本身。
"""
import pytest

from scanner.api_security_tester import APISecurityTester
from scanner.compliance_report import ComplianceReportGenerator, ComplianceLevel
from scanner.code_audit_deep import DeepCodeAuditor


# ---------------------------------------------------------------------------
# APISecurityTester 统计 / 评分 / 分级 / 建议
# ---------------------------------------------------------------------------

def test_api_count_by_severity_default_info():
    findings = [
        {"severity": "critical"},
        {"severity": "high"},
        {"severity": "high"},
        {},  # 缺省归 info
        {"severity": "low"},
    ]
    counts = APISecurityTester._count_by_severity(findings)
    assert counts == {"critical": 1, "high": 2, "info": 1, "low": 1}


def test_api_count_by_type_default_unknown():
    findings = [
        {"type": "sql_injection"},
        {"type": "xss"},
        {"type": "sql_injection"},
        {},  # 缺省归 unknown
    ]
    counts = APISecurityTester._count_by_type(findings)
    assert counts == {"sql_injection": 2, "xss": 1, "unknown": 1}


def test_api_map_to_owasp_grouping():
    findings = [
        {"owasp": "API1:2023", "title": "未认证接口"},
        {"owasp": "API1:2023", "title": "弱认证"},
        {"title": "未归类问题"},  # 缺省 API8:2023
    ]
    mapping = APISecurityTester._map_to_owasp(findings)
    assert mapping["API1:2023"]["count"] == 2
    assert mapping["API1:2023"]["issues"] == ["未认证接口", "弱认证"]
    assert mapping["API8:2023"]["count"] == 1
    assert mapping["API8:2023"]["issues"] == ["未归类问题"]


def test_api_calculate_score_empty_is_full():
    assert APISecurityTester._calculate_score([]) == 100


def test_api_calculate_score_weighted_and_floored():
    # critical=20, high=12, medium=6, low=2, info=0
    score = APISecurityTester._calculate_score(
        [{"severity": "critical"}, {"severity": "high"}, {"severity": "medium"}, {"severity": "low"}]
    )
    assert score == 100 - (20 + 12 + 6 + 2)
    # 扣分超过满分时下限为 0，不得出现负分
    assert APISecurityTester._calculate_score([{"severity": "critical"}] * 10) == 0


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, "safe"),
        (90, "safe"),
        (89, "low"),
        (70, "low"),
        (69, "medium"),
        (50, "medium"),
        (49, "high"),
        (30, "high"),
        (29, "critical"),
        (0, "critical"),
    ],
)
def test_api_score_to_level_boundaries(score, expected):
    assert APISecurityTester._score_to_level(score) == expected


def test_api_recommendations_by_type():
    findings = [
        {"type": "authentication_missing"},
        {"type": "idor"},
        {"type": "sql_injection"},
        {"type": "xss"},
        {"type": "rate_limit_missing"},
    ]
    recs = APISecurityTester._generate_recommendations(findings)
    joined = " ".join(recs)
    assert "【认证】" in joined
    assert "【授权】" in joined
    assert "【注入】" in joined
    assert "【XSS】" in joined
    assert "【限流】" in joined


def test_api_recommendations_empty_fallback():
    recs = APISecurityTester._generate_recommendations([])
    assert len(recs) == 1
    assert "API安全状况良好" in recs[0]


# ---------------------------------------------------------------------------
# ComplianceReportGenerator 影响 / 分级 / 建议 / 工作量 / 期限
# ---------------------------------------------------------------------------

def test_assess_impact_mapping_and_fallback():
    assert "监管处罚" in ComplianceReportGenerator._assess_impact("high")
    assert "用户信任" in ComplianceReportGenerator._assess_impact("medium")
    assert "后续版本" in ComplianceReportGenerator._assess_impact("low")
    assert ComplianceReportGenerator._assess_impact("unknown") == "影响待评估"


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, ComplianceLevel.EXCELLENT),
        (90, ComplianceLevel.EXCELLENT),
        (89, ComplianceLevel.GOOD),
        (75, ComplianceLevel.GOOD),
        (74, ComplianceLevel.FAIR),
        (60, ComplianceLevel.FAIR),
        (59, ComplianceLevel.POOR),
        (40, ComplianceLevel.POOR),
        (39, ComplianceLevel.CRITICAL),
        (0, ComplianceLevel.CRITICAL),
    ],
)
def test_compliance_score_to_level_boundaries(score, expected):
    assert ComplianceReportGenerator._score_to_level(score) is expected


def test_remediation_advice_known_and_unknown():
    known = ComplianceReportGenerator._get_remediation_advice({"id": "pipl_001"})
    assert "隐私政策" in known
    unknown = ComplianceReportGenerator._get_remediation_advice({"id": "not_exists"})
    assert unknown == "根据法规要求进行整改，确保符合相关规定"


def test_estimate_effort_mapping_and_fallback():
    assert ComplianceReportGenerator._estimate_effort("high") == "1-3天"
    assert ComplianceReportGenerator._estimate_effort("medium") == "4-8小时"
    assert ComplianceReportGenerator._estimate_effort("low") == "1-2小时"
    assert ComplianceReportGenerator._estimate_effort("n/a") == "待评估"


def test_suggest_deadline_mapping_and_fallback():
    assert "7天内" in ComplianceReportGenerator._suggest_deadline("high")
    assert "2周" in ComplianceReportGenerator._suggest_deadline("medium")
    assert "1个月" in ComplianceReportGenerator._suggest_deadline("low")
    assert ComplianceReportGenerator._suggest_deadline("n/a") == "待评估"


# ---------------------------------------------------------------------------
# ComplianceReportGenerator 检查项判定 / 框架检查 / 清单与框架列表
# ---------------------------------------------------------------------------

def _gen():
    return ComplianceReportGenerator()


def test_evaluate_policy_compliant_when_policy_found():
    gen = _gen()
    status, evidence = gen._evaluate_check(
        {"id": "pipl_001"}, {}, [{"id": "PRIV-1", "name": "隐私政策"}]
    )
    assert status == "compliant"
    assert "隐私政策" in evidence


def test_evaluate_policy_needs_review_without_policy():
    gen = _gen()
    status, _ = gen._evaluate_check({"id": "pipl_001"}, {}, [])
    assert status == "needs_review"


def test_evaluate_permission_non_compliant_on_high_over_request():
    gen = _gen()
    status, _ = gen._evaluate_check(
        {"id": "pipl_003"}, {"permissions": ["READ_PHONE_STATE"]},
        [{"level": "high", "name": "申请定位权限"}],
    )
    assert status == "non_compliant"


def test_evaluate_permission_needs_review_when_too_many():
    gen = _gen()
    status, _ = gen._evaluate_check(
        {"id": "miit_002"}, {"permissions": ["p"] * 21}, []
    )
    assert status == "needs_review"


def test_evaluate_permission_compliant_with_reasonable_count():
    gen = _gen()
    status, _ = gen._evaluate_check(
        {"id": "pipl_003"}, {"permissions": ["p"] * 3}, []
    )
    assert status == "compliant"


def test_evaluate_http_transport_non_compliant():
    gen = _gen()
    status, evidence = gen._evaluate_check(
        {"id": "pipl_004"}, {"urls": ["http://a.com/api"]}, []
    )
    assert status == "non_compliant"
    assert "HTTP" in evidence


def test_evaluate_https_transport_compliant():
    gen = _gen()
    status, _ = gen._evaluate_check(
        {"id": "pipl_004"}, {"urls": ["https://a.com/api"]}, []
    )
    assert status == "compliant"


def test_evaluate_sensitive_permission_needs_review():
    gen = _gen()
    status, _ = gen._evaluate_check(
        {"id": "pipl_008"}, {"permissions": ["BIOMETRIC_FINGERPRINT"]}, []
    )
    assert status == "needs_review"


def test_evaluate_third_party_sdk_needs_review():
    gen = _gen()
    status, _ = gen._evaluate_check(
        {"id": "pipl_009"}, {"sdks": [{"type": "third_party"}]}, []
    )
    assert status == "needs_review"


def test_evaluate_unknown_check_defaults_to_review():
    gen = _gen()
    status, _ = gen._evaluate_check({"id": "unknown_999"}, {}, [])
    assert status == "needs_review"


def test_check_framework_structure_and_findings_count():
    gen = _gen()
    report = gen._check_framework("pipl", {}, [])
    assert report["framework"] == "pipl"
    assert report["total_checks"] == len(report["findings"])
    assert report["total_checks"] > 0
    for key in ("name", "description", "compliant", "non_compliant",
                "score", "level", "gaps"):
        assert key in report


def test_generate_checklist_all_single_framework_and_unknown():
    gen = _gen()
    all_checks = gen.generate_checklist("all")
    pipl_checks = gen.generate_checklist("pipl")
    assert len(all_checks) == sum(f["checks_count"] for f in gen.list_frameworks())
    assert len(pipl_checks) > 0
    assert len(pipl_checks) < len(all_checks)
    assert gen.generate_checklist("no_such_framework") == []


def test_list_frameworks_metadata():
    gen = _gen()
    frameworks = gen.list_frameworks()
    assert len(frameworks) == 3
    assert {fw["id"] for fw in frameworks} == {"pipl", "gdpr", "miit"}
    for fw in frameworks:
        assert fw["checks_count"] > 0
        for key in ("id", "name", "description"):
            assert key in fw


# ---------------------------------------------------------------------------
# DeepCodeAuditor 风险评分 / 审计建议
# ---------------------------------------------------------------------------

def test_risk_score_empty_is_zero():
    assert DeepCodeAuditor._calculate_risk_score([]) == 0


def test_risk_score_weighted():
    # critical=25, high=15, medium=8, low=3, info=1
    score = DeepCodeAuditor._calculate_risk_score(
        [{"severity": "critical"}, {"severity": "high"}, {"severity": "medium"}, {"severity": "low"}]
    )
    assert score == 25 + 15 + 8 + 3
    # 未标注严重级按 info(1) 计权
    assert DeepCodeAuditor._calculate_risk_score([{}]) == 1


def test_risk_score_capped_at_100():
    # 5 个 critical 合计 125，封顶 100
    assert DeepCodeAuditor._calculate_risk_score([{"severity": "critical"}] * 5) == 100


def test_audit_recommendations_by_type():
    vulns = [
        {"type": "sql_injection"},
        {"type": "xss"},
        {"type": "deserialization"},
        {"type": "weak_crypto"},
    ]
    recs = DeepCodeAuditor._generate_recommendations(vulns)
    joined = " ".join(recs)
    assert "【SQL注入】" in joined
    assert "【XSS】" in joined
    assert "【反序列化】" in joined
    assert "【弱加密】" in joined


def test_audit_recommendations_empty_fallback():
    recs = DeepCodeAuditor._generate_recommendations([])
    assert len(recs) == 1
    assert "未检测到明显漏洞" in recs[0]
