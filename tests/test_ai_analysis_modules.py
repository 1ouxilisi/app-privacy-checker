#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第七批：AI 分析与误报过滤纯判定方法单元测试。

覆盖不读扫描样本、不联网、不写工程真实库文件的内存判定/加权/映射方法：
- ai_analyzer：得分建议、优先级加权、优先级分档、修复时间估算、法律风险评估、
  总整改工作量估算；
- ai_filter：权限是否存在对应 API 调用的映射判定。

实例化只读取默认配置与只读兜底数据，测试过程不写 data/ 下任何真实库文件。
"""
import pytest

from scanner.ai_analyzer import AIAnalyzer
from scanner.ai_filter import AIFalsePositiveFilter


@pytest.fixture
def analyzer():
    return AIAnalyzer()


@pytest.fixture
def fp_filter():
    return AIFalsePositiveFilter()


# ---------------------------------------------------------------------------
# ai_analyzer 整改排序建议（按命中结构，不按分数）
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "high,medium,keyword",
    [
        (0, 0, "低危项按需处理"),
        (0, 3, "P1/P2"),
        (2, 5, "先处理高危项"),
    ],
)
def test_priority_recommendation_by_structure(analyzer, high, medium, keyword):
    assert keyword in analyzer._get_priority_recommendation(high, medium)


# ---------------------------------------------------------------------------
# ai_analyzer 优先级评分与分档
# ---------------------------------------------------------------------------

def test_priority_score_weighted_and_capped(analyzer):
    # critical(50) + 个保法核心条款(30) + 权限类(20) = 100，封顶 100
    issue = {
        "risk_level": "critical",
        "legal_basis": "个人信息保护法 第六十六条",
        "type": "permission",
    }
    assert analyzer._calculate_priority_score(issue) == 100

    # 空问题：low(10) + 无法律依据(0) + 其他类型(5) = 15
    assert analyzer._calculate_priority_score({}) == 15


@pytest.mark.parametrize(
    "score,expected",
    [
        (100, "P0-紧急"),
        (80, "P0-紧急"),
        (79, "P1-高"),
        (60, "P1-高"),
        (59, "P2-中"),
        (40, "P2-中"),
        (39, "P3-低"),
        (0, "P3-低"),
    ],
)
def test_priority_level_boundaries(analyzer, score, expected):
    assert analyzer._score_to_priority(score) == expected


# ---------------------------------------------------------------------------
# ai_analyzer 修复时间 / 法律风险
# ---------------------------------------------------------------------------

def test_fix_time_by_risk_and_type(analyzer):
    assert analyzer._estimate_fix_time({"risk_level": "critical"}) == "1-3天"
    assert analyzer._estimate_fix_time({"risk_level": "high", "type": "permission"}) == "3-5天"
    assert analyzer._estimate_fix_time({"risk_level": "high", "type": "api"}) == "5-7天"
    assert analyzer._estimate_fix_time({"risk_level": "high", "type": "other"}) == "3-7天"
    assert analyzer._estimate_fix_time({"risk_level": "medium"}) == "1-2周"
    assert analyzer._estimate_fix_time({"risk_level": "low"}) == "纳入日常迭代"


def test_legal_risk_assessment(analyzer):
    assert "5000万" in analyzer._assess_legal_risk({"risk_level": "critical"})
    # 即使非 critical，法律依据含第六十六条也判极高
    assert "5000万" in analyzer._assess_legal_risk({"legal_basis": "第六十六条"})
    assert "监管约谈" in analyzer._assess_legal_risk({"risk_level": "high"})
    assert "用户投诉" in analyzer._assess_legal_risk({"risk_level": "medium"})
    assert "无直接法律风险" in analyzer._assess_legal_risk({"risk_level": "low"})


# ---------------------------------------------------------------------------
# ai_analyzer 总工作量估算
# ---------------------------------------------------------------------------

def test_total_effort_empty_is_under_one_day(analyzer):
    assert analyzer._estimate_total_effort([]) == "小于1人天"


def test_total_effort_weighted(analyzer):
    # 1 高危(2) + 2 中危(0.5*2=1) + 3 低危(0.1*3=0.3) = 3.3 人天
    results = (
        [{"risk_level": "high"}]
        + [{"risk_level": "medium"}] * 2
        + [{"risk_level": "low"}] * 3
    )
    effort = analyzer._estimate_total_effort(results)
    assert "3.3人天" in effort
    assert "1周内" in effort


# ---------------------------------------------------------------------------
# ai_filter 权限-API 调用映射判定
# ---------------------------------------------------------------------------

def test_permission_has_api_call_match(fp_filter):
    assert fp_filter._permission_has_api_call("CAMERA", ["takePicture"]) is True


def test_permission_has_api_call_unknown_default_true(fp_filter):
    # 不在映射表的权限默认认为有调用，避免误判；源码对未匹配方法也保守返回 True
    assert fp_filter._permission_has_api_call("UNKNOWN_PERM", ["anything"]) is True


# ---------------------------------------------------------------------------
# ai_analyzer 聚合 / 趋势 / 摘要 / 分类
# ---------------------------------------------------------------------------

def test_overall_assessment_empty_has_no_score(analyzer):
    """不再产出合规评分/等级：只给数得出来的命中结构。"""
    assessment = analyzer._generate_overall_assessment({}, [])
    assert "score" not in assessment
    assert "level" not in assessment
    assert assessment["total_issues"] == 0
    assert assessment["high_risk_ratio"] == 0.0


def test_overall_assessment_counts_and_ratio(analyzer):
    summary = {"total": 4, "high": 1, "medium": 1, "low": 2}
    assessment = analyzer._generate_overall_assessment(summary, [])
    assert assessment["high_risk_ratio"] == 0.25
    assert assessment["high_risk"] == 1
    assert "25%" in assessment["verdict"]


def test_overall_assessment_all_high(analyzer):
    summary = {"total": 5, "high": 5, "medium": 0, "low": 0}
    assessment = analyzer._generate_overall_assessment(summary, [])
    assert assessment["high_risk_ratio"] == 1.0
    assert "100%" in assessment["verdict"]


def test_prioritize_risks_sorted_and_fields(analyzer):
    results = [
        {"id": "L1", "name": "低风险项", "risk_level": "low", "type": "string"},
        {"id": "H1", "name": "高危项", "risk_level": "critical", "type": "permission"},
    ]
    ranked = analyzer._prioritize_risks(results)
    assert ranked[0]["id"] == "H1"
    assert ranked[1]["id"] == "L1"
    top = ranked[0]
    for key in ("id", "name", "risk_level", "priority_score", "priority_level",
                "estimated_fix_time", "legal_risk", "description"):
        assert key in top


def test_remediation_plan_phases_and_timeline(analyzer):
    results = [{"id": "H1", "name": "高危项", "risk_level": "critical",
                "type": "permission", "legal_basis": "个人信息保护法第六十六条",
                "suggestion": "加固权限"}]
    plan = analyzer._generate_remediation_plan(results)
    assert set(plan["phases"]) == {
        "立即整改（P0）", "短期整改（P1）", "中期整改（P2）", "长期优化（P3）",
    }
    assert plan["total_items"] == 1
    assert plan["timeline"]
    assert plan["timeline"][0]["phase"].startswith("第一阶段")
    assert "estimated_total_effort" in plan


def test_compliance_trend_counts_and_position(analyzer):
    results = [
        {"id": "P1", "name": "申请定位权限", "type": "permission"},
        {"id": "N1", "name": "HTTP 明文传输", "type": "string"},
    ]
    trend = analyzer._analyze_compliance_trend(results, {"total": 2, "high": 1, "medium": 0, "low": 0})
    assert trend["by_type"]["permission"] == 1
    assert "个人信息收集" in trend["by_category"]
    assert len(trend["weakest_links"]) <= 3
    assert trend["high_risk_ratio"] == 0.5
    assert trend["benchmark"] is None
    assert trend["benchmark_note"]
    assert "industry_position" not in trend
    assert trend["improvement_direction"]


def test_improvement_direction_empty_fallback(analyzer):
    assert analyzer._get_improvement_direction({}) == ["保持现有合规水平，定期进行合规自查"]


def test_executive_summary_empty(analyzer):
    summary = analyzer._generate_executive_summary({}, [], {"app_name": "Demo"})
    assert "Demo" in summary["one_liner"]
    assert len(summary["key_metrics"]) == 6
    assert summary["target_audience"]


def test_executive_summary_high_risk_decision(analyzer):
    summary = analyzer._generate_executive_summary(
        {"total": 1, "high": 1, "medium": 0, "low": 0}, [], {"app_name": "Demo"}
    )
    assert "高危" in summary["one_liner"]
    assert "专项整改" in summary["decision_recommendation"]


def test_by_category_groups_and_fallback(analyzer):
    results = [
        {"id": "P1", "name": "申请定位权限", "risk_level": "high"},
        {"id": "X1", "name": "其他杂项", "risk_level": "low"},
    ]
    cats = analyzer._analyze_by_category(results)
    names = {c["category"] for c in cats}
    assert "个人信息收集" in names
    assert "其他合规要求" in names
    perm = next(c for c in cats if c["category"] == "个人信息收集")
    assert perm["high_count"] == 1


def test_analyze_offline_end_to_end_and_cache(analyzer):
    scan_result = {
        "scan_id": "s1",
        "scan_data": {"basic_info": {"app_name": "Demo", "package_name": "com.demo", "version_name": "1.0"}},
        "results": [{"id": "P1", "name": "申请定位权限", "risk_level": "high", "type": "permission"}],
        "summary": {"total": 1, "high": 1, "medium": 0, "low": 0, "info": 0},
    }
    out = analyzer.analyze(scan_result)
    for key in ("overall_assessment", "risk_priority", "remediation_plan",
                "compliance_trend", "executive_summary", "category_analysis"):
        assert key in out
    assert out["llm_enhanced"] is False
    assert out["app_name"] == "Demo"
    # 同一 scan_id 命中缓存，返回同一对象
    assert analyzer.analyze(scan_result) is out


# ---------------------------------------------------------------------------
# ai_filter 规则构建 / 规则匹配 / 置信度 / 摘要 / 反馈学习
# ---------------------------------------------------------------------------

def test_build_fp_rules_has_unique_ids_and_fields(fp_filter):
    rules = fp_filter._build_fp_rules()
    ids = [r["id"] for r in rules]
    assert len(ids) == len(set(ids))
    for rule in rules:
        for key in ("id", "name", "match_type", "confidence_reduction", "fp_probability"):
            assert key in rule


def test_match_rule_class_name(fp_filter):
    rule = next(r for r in fp_filter.fp_rules if r["match_type"] == "class_name")
    assert fp_filter._match_rule(rule, {}, [], [], ["TestClass"]) is True


def test_match_rule_package_name(fp_filter):
    rule = next(r for r in fp_filter.fp_rules if r["match_type"] == "package_name")
    assert fp_filter._match_rule(rule, {}, [], [], ["android.os.Bundle"]) is True


def test_match_rule_string_content(fp_filter):
    rule = next(r for r in fp_filter.fp_rules if r["match_type"] == "string_content")
    assert fp_filter._match_rule(rule, {}, [], [], ["Address"]) is True


def test_match_rule_known_library(fp_filter):
    rule = next(r for r in fp_filter.fp_rules if r["match_type"] == "known_library")
    issue = {"name": "okhttp 明文请求"}
    assert fp_filter._match_rule(rule, issue, [], [], []) is True


def test_match_rule_obfuscated_name(fp_filter):
    rule = next(r for r in fp_filter.fp_rules if r["match_type"] == "obfuscated_name")
    assert fp_filter._match_rule(rule, {}, [], [], ["ab"]) is True


def test_match_rule_no_match(fp_filter):
    rule = next(r for r in fp_filter.fp_rules if r["match_type"] == "class_name")
    assert fp_filter._match_rule(rule, {}, [], [], ["SecureRealClass"]) is False


def test_calculate_confidence_critical_multi_evidence(fp_filter):
    issue = {"risk_level": "critical",
             "matched_items": ["EvidenceClassOne", "EvidenceClassTwo", "EvidenceClassThree",
                               "EvidenceClassFour", "EvidenceClassFive"]}
    confidence, fp_prob, matched = fp_filter._calculate_confidence(issue, [], [], [])
    # 基础 70 + critical 15 + 5 项证据 10 = 95
    assert confidence == 95
    assert 0 <= fp_prob <= 0.95
    assert isinstance(matched, list)


def test_calculate_confidence_single_match_drops_score(fp_filter):
    issue = {"risk_level": "low", "matched_items": ["only-one"]}
    confidence, fp_prob, _ = fp_filter._calculate_confidence(issue, [], [], [])
    # 基础 70 - 单匹配 5 = 65
    assert confidence == 65
    assert fp_prob > 0.1


def test_calculate_confidence_clamped(fp_filter):
    issue = {"risk_level": "critical", "matched_items": ["x"]}
    confidence, _, _ = fp_filter._calculate_confidence(issue, [], [], [])
    assert 5 <= confidence <= 100


def test_filter_summary_empty(fp_filter):
    assert fp_filter._generate_filter_summary({"total": 0, "likely_fp": 0, "possible_fp": 0,
                                               "high_confidence": 0}) == "无检测结果。"


def test_filter_summary_with_fp_and_high_conf(fp_filter):
    stats = {"total": 10, "likely_fp": 2, "possible_fp": 3, "high_confidence": 4}
    summary = fp_filter._generate_filter_summary(stats)
    assert "10项" in summary
    assert "2项" in summary
    assert "4项" in summary


def test_filter_summary_no_fp_fallback(fp_filter):
    stats = {"total": 5, "likely_fp": 0, "possible_fp": 0, "high_confidence": 5}
    summary = fp_filter._generate_filter_summary(stats)
    assert "未发现明显误报" in summary


def _isolated_fp_filter(fp_filter):
    """重置内存误报库并桩掉写盘，避免污染真实 data 库。"""
    fp_filter.false_positive_db = {"rules": [], "stats": {"total_marked": 0, "by_rule_id": {}}}
    fp_filter._save_false_positive_db = lambda: None
    return fp_filter


def test_mark_and_unmark_fp_in_memory(fp_filter):
    fp_filter = _isolated_fp_filter(fp_filter)
    assert fp_filter.mark_false_positive("R-1", "测试项", "疑似误报") is True
    stats = fp_filter.get_fp_stats()
    assert stats["total_rules"] == 1
    assert stats["total_marked"] == 1
    assert stats["by_rule_id"]["R-1"] == 1
    assert stats["built_in_rules"] == len(fp_filter.fp_rules)

    # 重复标记同一规则只更新条目，不新增规则
    fp_filter.mark_false_positive("R-1", "测试项", "复核后仍为误报")
    assert fp_filter.get_fp_stats()["total_rules"] == 1

    assert fp_filter.unmark_false_positive("R-1") is True
    assert fp_filter.get_fp_stats()["total_rules"] == 0


def test_filter_results_offline_aggregation(fp_filter):
    scan_result = {
        "results": [
            {"id": "P1", "name": "高危权限", "risk_level": "critical", "type": "permission",
             "matched_items": ["android.permission.CAMERA"]},
        ],
        "scan_data": {"all_classes": [], "all_methods": ["takePicture"], "permissions": ["CAMERA"]},
    }
    out = fp_filter.filter_results(scan_result)
    assert len(out["filtered_results"]) == 1
    item = out["filtered_results"][0]
    for key in ("confidence", "fp_probability", "matched_fp_rules"):
        assert key in item
    for key in ("total", "likely_fp", "possible_fp", "high_confidence", "medium_confidence", "low_confidence"):
        assert key in out["fp_stats"]
    assert isinstance(out["filter_summary"], str)
    assert out["filtered_at"]
