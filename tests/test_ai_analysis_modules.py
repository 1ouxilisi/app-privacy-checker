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
# ai_analyzer 得分建议
# ---------------------------------------------------------------------------

@pytest.mark.parametrize(
    "score,keyword",
    [
        (100, "保持现有合规水平"),
        (85, "保持现有合规水平"),
        (70, "中风险项整改"),
        (50, "高危项整改"),
        (0, "暂停应用更新"),
    ],
)
def test_score_recommendation_boundaries(analyzer, score, keyword):
    assert keyword in analyzer._get_score_recommendation(score)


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
