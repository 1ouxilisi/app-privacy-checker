#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
纯逻辑模块单元测试：评分器、一致性检测器、结果版本对比器。

这三个模块不依赖文件 / 网络 / 数据库，只做规则与判定计算。本文件把此前主要靠
e2e 间接覆盖的判定逻辑固化成断言：评分扣分与等级、政策-代码一致性三分类、
版本差异的 added / fixed / persisted 分类与总体判定。
"""
import pytest

from scanner.compliance_scorer import ComplianceScorer
from scanner.consistency_checker import ConsistencyChecker
from scanner.result_comparator import ResultComparator


# ---------------------------------------------------------------------------
# ComplianceScorer 风险指数（内部加权口径）
# ---------------------------------------------------------------------------

def test_empty_results_full_score_grade_a():
    scorer = ComplianceScorer()
    scorer.set_data([])
    report = scorer.get_score_report()
    assert report["total_score"] == 100.0
    assert report["grade"] == "A"
    assert report["grade_label"] == "优"
    radar = scorer.get_radar_data()
    assert all(s == 100 for s in radar["scores"])


def test_single_high_risk_deduction_lowers_grade():
    scorer = ComplianceScorer()
    scorer.set_data([{"id": "PERM-001", "risk_level": "high", "match_count": 1}])
    report = scorer.get_score_report()
    # 权限维度扣 10 分 -> 90；其余维度 100；综合 98.0，仍在 A 档（>=90）
    assert report["total_score"] == 98.0
    assert report["grade"] == "A"
    assert report["dimension_scores"]["permission"]["score"] == 90


@pytest.mark.parametrize(
    "rule_id,dimension",
    [
        ("PERM-001", "permission"),
        ("SDK-012", "sdk"),
        ("BEH-003", "behavior"),
        ("COMP-007", "component"),
        ("NET-002", "network"),
        ("PRIV-005", "privacy"),
    ],
)
def test_rule_dimension_mapping(rule_id, dimension):
    scorer = ComplianceScorer()
    assert scorer._get_rule_dimension(rule_id) == dimension


def test_issue_count_by_risk():
    scorer = ComplianceScorer()
    scorer.set_data([
        {"id": "P1", "risk_level": "high"},
        {"id": "P2", "risk_level": "medium"},
        {"id": "P3", "risk_level": "low"},
        {"id": "P4", "risk_level": "info"},
    ])
    counts = scorer.get_score_report()["issue_count"]
    assert counts["high"] == 1
    assert counts["medium"] == 1
    assert counts["low"] == 1
    assert counts["info"] == 1
    assert counts["total"] == 4


def test_prioritized_fixes_skip_info_and_sort_desc():
    scorer = ComplianceScorer()
    scorer.set_data([
        {"id": "L1", "name": "低风险项", "risk_level": "low", "match_count": 1},
        {"id": "H1", "name": "高风险项", "risk_level": "high", "match_count": 1},
        {"id": "I1", "name": "提示项", "risk_level": "info"},
    ])
    fixes = scorer.get_prioritized_fixes()
    ids = [f["id"] for f in fixes]
    assert "I1" not in ids  # info 不进入整改清单
    assert ids == ["H1", "L1"]  # 优先级降序
    assert fixes[0]["priority_score"] > fixes[1]["priority_score"]


def test_match_count_deduction_capped_at_three():
    scorer = ComplianceScorer()
    # match_count=10 只按 3 倍扣分：2 * min(10, 3) = 6，而不是 20
    scorer.set_data([{"id": "LOW-1", "risk_level": "low", "match_count": 10}])
    assert scorer.dimension_scores["behavior"] == 94


def test_score_text_renders_report_dimensions_and_fix():
    scorer = ComplianceScorer()
    scorer.set_data([
        {"id": "PERM-001", "name": "申请定位权限", "risk_level": "high",
         "match_count": 1, "suggestion": "确认定位为必要功能"},
        {"id": "NET-001", "name": "HTTP 明文 URL", "risk_level": "low",
         "match_count": 3, "suggestion": "升级为 HTTPS"},
    ])
    text = scorer.generate_score_text()
    assert "风险指数报告" in text
    assert "风险指数" in text
    assert "权限合规" in text  # 维度名进入文本
    assert "申请定位权限" in text  # 整改项进入 TOP 清单
    assert "HTTP 明文 URL" in text


@pytest.mark.parametrize(
    "grade,keyword",
    [
        ("A", "持续保持"),
        ("B", "优先整改中风险"),
        ("C", "尽快整改"),
        ("D", "立即整改"),
        ("F", "必须立即停止"),
    ],
)
def test_grade_advice_by_level(grade, keyword):
    scorer = ComplianceScorer()
    scorer.set_data([])
    scorer.grade = grade  # 纯文案分支只依赖等级，逐档断言建议口径
    assert keyword in scorer.get_grade_advice()


# ---------------------------------------------------------------------------
# ConsistencyChecker 隐私政策-代码一致性
# ---------------------------------------------------------------------------

def test_empty_policy_and_code_all_not_involved():
    checker = ConsistencyChecker()
    checker.set_policy_text("")
    checker.set_code_data()
    results = checker.check_consistency()
    assert results["consistent"] == []
    assert results["undeclared"] == []
    assert results["over_declared"] == []
    assert len(results["not_involved"]) == len(ConsistencyChecker.DATA_COLLECTION_MAP)
    assert results["consistency_score"] == 100


def test_undeclared_collection_detected():
    checker = ConsistencyChecker()
    checker.set_policy_text("本应用尊重用户隐私。")
    checker.set_code_data(permissions=["ACCESS_FINE_LOCATION"])
    results = checker.check_consistency()
    undeclared = [i["data_type"] for i in results["undeclared"]]
    assert "位置信息" in undeclared
    item = next(i for i in results["undeclared"] if i["data_type"] == "位置信息")
    assert item["evidence"]


def test_over_declared_detected():
    checker = ConsistencyChecker()
    checker.set_policy_text("我们收集您的位置信息。")
    checker.set_code_data()
    results = checker.check_consistency()
    over = [i["data_type"] for i in results["over_declared"]]
    assert "位置信息" in over


def test_consistent_when_both_present():
    checker = ConsistencyChecker()
    checker.set_policy_text("我们收集您的位置信息。")
    checker.set_code_data(permissions=["ACCESS_FINE_LOCATION"])
    results = checker.check_consistency()
    consistent = [i["data_type"] for i in results["consistent"]]
    assert "位置信息" in consistent


def test_risk_summary_counts():
    checker = ConsistencyChecker()
    checker.set_policy_text("本应用尊重用户隐私。")
    checker.set_code_data(permissions=["ACCESS_FINE_LOCATION"])
    results = checker.check_consistency()
    summary = checker.get_risk_summary(results)
    assert summary["高风险_未声明收集"] == 1
    assert summary["中风险_过度声明"] == 0


def test_consistency_report_text_renders_sections_and_evidence():
    checker = ConsistencyChecker()
    checker.set_policy_text("我们收集您的位置信息。")
    checker.set_code_data(permissions=["ACCESS_FINE_LOCATION"], classes=["LocationManager"])
    results = checker.check_consistency()
    text = checker.generate_report_text(results)
    assert "一致性检测报告" in text
    assert "一致性评分" in text
    assert "位置信息" in text

    # 存在未声明收集项时，文本列出高风险段与证据行
    checker2 = ConsistencyChecker()
    checker2.set_policy_text("本应用尊重用户隐私。")
    checker2.set_code_data(permissions=["READ_SMS"])
    results2 = checker2.check_consistency()
    text2 = checker2.generate_report_text(results2)
    assert "高风险" in text2


# ---------------------------------------------------------------------------
# ResultComparator 版本差异对比
# ---------------------------------------------------------------------------

def _result(rid, name, risk, match_count=1):
    return {"id": rid, "name": name, "risk_level": risk, "match_count": match_count}


def test_added_fixed_persisted_split():
    cmp = ResultComparator()
    cmp.set_old([_result("A", "旧问题甲", "high"), _result("B", "旧问题乙", "medium")])
    cmp.set_new([_result("B", "旧问题乙", "medium"), _result("C", "新问题丙", "low")])
    diff = cmp.compare()
    assert [r["id"] for r in diff["added"]] == ["C"]
    assert [r["id"] for r in diff["fixed"]] == ["A"]
    persisted = [p["id"] for p in diff["persisted"]]
    assert persisted == ["B"]


def test_persisted_match_count_change():
    cmp = ResultComparator()
    cmp.set_old([_result("B", "问题乙", "medium", match_count=2)])
    cmp.set_new([_result("B", "问题乙", "medium", match_count=5)])
    diff = cmp.compare()
    p = diff["persisted"][0]
    assert p["old_match_count"] == 2
    assert p["new_match_count"] == 5
    assert p["match_count_change"] == 3


def test_stats_by_risk():
    cmp = ResultComparator()
    cmp.set_old([_result("A", "甲", "high"), _result("B", "乙", "medium")])
    cmp.set_new([_result("B", "乙", "medium"), _result("C", "丙", "low"), _result("D", "丁", "high")])
    stats = cmp.compare()["stats"]
    assert stats["added_count"] == 2
    assert stats["fixed_count"] == 1
    assert stats["persisted_count"] == 1
    assert stats["added_high"] == 1
    assert stats["fixed_high"] == 1


def test_verdict_improved_when_high_decreases():
    cmp = ResultComparator()
    cmp.set_old([], summary={"total": 3, "high": 3})
    cmp.set_new([], summary={"total": 1, "high": 1})
    assert cmp.compare()["verdict"] == "improved"


def test_verdict_regressed_when_high_increases():
    cmp = ResultComparator()
    cmp.set_old([], summary={"total": 0, "high": 0})
    cmp.set_new([], summary={"total": 2, "high": 2})
    assert cmp.compare()["verdict"] == "regressed"


def test_verdict_unchanged_when_no_change():
    cmp = ResultComparator()
    cmp.set_old([], summary={"total": 1, "high": 0})
    cmp.set_new([], summary={"total": 1, "high": 0})
    assert cmp.compare()["verdict"] == "unchanged"
