#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v18 AI模块单元测试
覆盖：AI分析引擎、误报过滤器、配置管理、报告增强器
"""
import os
import sys
import json
import pytest

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


# ==================== 测试数据 ====================

SAMPLE_SCAN_RESULT = {
    "scan_id": "test_v18_001",
    "filename": "test_app.apk",
    "platform": "Android",
    "scan_type": "full",
    "depth": "normal",
    "scan_data": {
        "basic_info": {
            "package_name": "com.test.app",
            "app_name": "测试应用",
            "version_name": "1.0.0",
            "version_code": "100",
            "min_sdk": "21",
            "target_sdk": "33"
        },
        "permissions": [
            "android.permission.INTERNET",
            "android.permission.ACCESS_FINE_LOCATION",
            "android.permission.READ_CONTACTS",
            "android.permission.CAMERA",
            "android.permission.RECORD_AUDIO"
        ],
        "all_classes": ["com.test.app.MainActivity", "com.test.app.TestUtils", "androidx.appcompat.app.AppCompatActivity"],
        "all_methods": ["getLastKnownLocation", "Camera.open", "MediaRecorder.start"],
        "all_strings": ["location", "contact", "password", "test", "debug"]
    },
    "results": [
        {
            "id": "PRIV-001",
            "name": "检测到位置信息收集",
            "type": "permission",
            "risk_level": "high",
            "risk_level_cn": "高危",
            "description": "应用申请了ACCESS_FINE_LOCATION权限，可能收集用户精确位置信息",
            "legal_basis": "《个人信息保护法》第十三条 - 处理个人信息应取得个人同意",
            "suggestion": "如非必要功能，移除位置权限；如必要，在隐私政策中明确说明用途并取得用户同意",
            "matched_items": ["android.permission.ACCESS_FINE_LOCATION"],
            "match_count": 1
        },
        {
            "id": "PRIV-002",
            "name": "检测到通讯录读取权限",
            "type": "permission",
            "risk_level": "high",
            "risk_level_cn": "高危",
            "description": "应用申请了READ_CONTACTS权限，可能读取用户通讯录",
            "legal_basis": "《个人信息保护法》第二十八条 - 敏感个人信息处理需取得单独同意",
            "suggestion": "评估通讯录权限必要性，非必要则移除；必要则取得用户单独同意",
            "matched_items": ["android.permission.READ_CONTACTS"],
            "match_count": 1
        },
        {
            "id": "PRIV-003",
            "name": "检测到相机权限",
            "type": "permission",
            "risk_level": "medium",
            "risk_level_cn": "中危",
            "description": "应用申请了CAMERA权限，可能访问用户相机",
            "legal_basis": "《个人信息保护法》第十三条",
            "suggestion": "在隐私政策中说明相机用途，使用时动态申请权限",
            "matched_items": ["android.permission.CAMERA"],
            "match_count": 1
        },
        {
            "id": "PRIV-004",
            "name": "检测到麦克风权限",
            "type": "permission",
            "risk_level": "medium",
            "risk_level_cn": "中危",
            "description": "应用申请了RECORD_AUDIO权限，可能录制用户音频",
            "legal_basis": "《个人信息保护法》第二十八条",
            "suggestion": "评估麦克风权限必要性，非必要则移除",
            "matched_items": ["android.permission.RECORD_AUDIO"],
            "match_count": 1
        },
        {
            "id": "PRIV-005",
            "name": "检测到网络访问权限",
            "type": "permission",
            "risk_level": "low",
            "risk_level_cn": "低危",
            "description": "应用申请了INTERNET权限，可访问网络",
            "legal_basis": "《网络安全法》第二十二条",
            "suggestion": "确保网络传输使用HTTPS加密",
            "matched_items": ["android.permission.INTERNET"],
            "match_count": 1
        },
        {
            "id": "SEC-001",
            "name": "检测到硬编码密码字符串",
            "type": "string",
            "risk_level": "high",
            "risk_level_cn": "高危",
            "description": "代码中检测到password字符串，可能存在硬编码密码",
            "legal_basis": "《网络安全法》第二十一条 - 网络安全等级保护",
            "suggestion": "移除硬编码密码，使用安全存储机制（如Android Keystore）",
            "matched_items": ["password"],
            "match_count": 1
        },
        {
            "id": "PRIV-006",
            "name": "检测到测试类中的API调用",
            "type": "api",
            "risk_level": "low",
            "risk_level_cn": "低危",
            "description": "检测到位置API调用，可能位于测试代码中",
            "legal_basis": "《个人信息保护法》第十三条",
            "suggestion": "确认API调用是否位于生产代码",
            "matched_items": ["com.test.app.TestUtils.getLocation"],
            "match_count": 1
        }
    ],
    "summary": {
        "total": 7,
        "high": 3,
        "medium": 2,
        "low": 2,
        "info": 0,
        "by_type": {"permission": 5, "string": 1, "api": 1}
    },
    "security": {"hardcoded_secrets": [], "vulnerabilities": {}},
    "scanned_at": "2026-08-25T10:00:00.000000"
}


# ==================== AI分析引擎测试 ====================

class TestAIAnalyzer:
    """AI智能分析引擎测试"""

    def test_analyzer_creation(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        assert analyzer is not None

    def test_analyze_returns_result(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        assert result is not None
        assert "overall_assessment" in result
        assert "risk_priority" in result
        assert "remediation_plan" in result
        assert "executive_summary" in result

    def test_overall_assessment(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        oa = result["overall_assessment"]
        assert "score" in oa
        assert "level" in oa
        assert "verdict" in oa
        assert "recommendation" in oa
        assert oa["total_issues"] == 7
        assert oa["high_risk"] == 3

    def test_risk_priority_sorted(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        rp = result["risk_priority"]
        assert len(rp) == 7
        # 验证按优先级降序排列
        scores = [r["priority_score"] for r in rp]
        assert scores == sorted(scores, reverse=True)

    def test_remediation_plan(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        rp = result["remediation_plan"]
        assert "phases" in rp
        assert "timeline" in rp
        assert "estimated_total_effort" in rp

    def test_executive_summary(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        es = result["executive_summary"]
        assert "one_liner" in es
        assert "key_metrics" in es
        assert "decision_recommendation" in es
        assert len(es["key_metrics"]) >= 5

    def test_category_analysis(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        ca = result["category_analysis"]
        assert len(ca) > 0
        for c in ca:
            assert "category" in c
            assert "count" in c

    def test_compliance_trend(self):
        from scanner.ai_analyzer import AIAnalyzer
        analyzer = AIAnalyzer()
        result = analyzer.analyze(SAMPLE_SCAN_RESULT)
        ct = result["compliance_trend"]
        assert "by_type" in ct
        assert "weakest_links" in ct
        assert "improvement_direction" in ct


# ==================== 误报过滤器测试 ====================

class TestAIFalsePositiveFilter:
    """AI误报过滤器测试"""

    def test_filter_creation(self):
        from scanner.ai_filter import AIFalsePositiveFilter
        fp_filter = AIFalsePositiveFilter()
        assert fp_filter is not None

    def test_filter_results(self):
        from scanner.ai_filter import AIFalsePositiveFilter
        fp_filter = AIFalsePositiveFilter()
        result = fp_filter.filter_results(SAMPLE_SCAN_RESULT)
        assert "filtered_results" in result
        assert "fp_stats" in result
        assert "filter_summary" in result
        assert len(result["filtered_results"]) == 7

    def test_confidence_scores(self):
        from scanner.ai_filter import AIFalsePositiveFilter
        fp_filter = AIFalsePositiveFilter()
        result = fp_filter.filter_results(SAMPLE_SCAN_RESULT)
        for issue in result["filtered_results"]:
            assert "confidence" in issue
            assert "fp_probability" in issue
            assert 0 <= issue["confidence"] <= 100
            assert 0 <= issue["fp_probability"] <= 1

    def test_test_class_fp_detection(self):
        """测试类中的API调用应被识别为可能误报"""
        from scanner.ai_filter import AIFalsePositiveFilter
        fp_filter = AIFalsePositiveFilter()
        result = fp_filter.filter_results(SAMPLE_SCAN_RESULT)
        # PRIV-006匹配项包含TestUtils，应被识别为可能误报
        priv006 = [r for r in result["filtered_results"] if r["id"] == "PRIV-006"][0]
        assert priv006["fp_probability"] > 0.1  # 误报概率应高于基础值

    def test_fp_stats(self):
        from scanner.ai_filter import AIFalsePositiveFilter
        fp_filter = AIFalsePositiveFilter()
        result = fp_filter.filter_results(SAMPLE_SCAN_RESULT)
        stats = result["fp_stats"]
        assert stats["total"] == 7
        assert "high_confidence" in stats
        assert "likely_fp" in stats
        assert "possible_fp" in stats

    def test_mark_unmark_fp(self):
        from scanner.ai_filter import AIFalsePositiveFilter
        fp_filter = AIFalsePositiveFilter()
        # 标记误报
        result = fp_filter.mark_false_positive("TEST-RULE-001", "测试规则", "测试原因")
        assert result is True
        # 验证统计
        stats = fp_filter.get_fp_stats()
        assert stats["total_marked"] >= 1
        # 取消标记
        result = fp_filter.unmark_false_positive("TEST-RULE-001")
        assert result is True


# ==================== 配置管理测试 ====================

class TestAIConfig:
    """AI配置管理测试"""

    def test_config_creation(self):
        from scanner.ai_config import AIConfig
        config = AIConfig()
        assert config is not None

    def test_default_config(self):
        from scanner.ai_config import AIConfig
        config = AIConfig()
        assert config.is_ai_enabled() is True
        assert config.is_analysis_enabled() is True
        assert config.is_fp_filter_enabled() is True
        # 默认不启用LLM（需要API Key）
        assert config.is_llm_enabled() is False

    def test_get_set_config(self, tmp_path):
        from scanner.ai_config import AIConfig
        config = AIConfig(str(tmp_path / "ai_config.json"))
        config.set("test_key", "test_value")
        assert config.get("test_key") == "test_value"

    def test_get_all_hides_api_key(self, tmp_path):
        from scanner.ai_config import AIConfig
        config = AIConfig(str(tmp_path / "ai_config.json"))
        config.set("llm_api_key", "sk-1234567890abcdef")
        all_config = config.get_all()
        # API Key应被隐藏
        assert "sk-1234567890" not in all_config.get("llm_api_key", "")
        assert "***" in all_config.get("llm_api_key", "")

    def test_llm_config(self):
        from scanner.ai_config import AIConfig
        config = AIConfig()
        llm_config = config.get_llm_config()
        assert "provider" in llm_config
        assert "model" in llm_config
        assert "api_key" in llm_config

    def test_analysis_config(self):
        from scanner.ai_config import AIConfig
        config = AIConfig()
        ac = config.get_analysis_config()
        assert "include_overall_assessment" in ac
        assert "include_risk_priority" in ac
        assert "include_remediation_plan" in ac


# ==================== 报告增强器测试 ====================

class TestAIReportEnhancer:
    """AI报告增强器测试"""

    def test_enhancer_creation(self):
        from scanner.ai_report_enhancer import AIReportEnhancer
        enhancer = AIReportEnhancer()
        assert enhancer is not None

    def test_generate_markdown(self):
        from scanner.ai_analyzer import AIAnalyzer
        from scanner.ai_report_enhancer import AIReportEnhancer
        # 先运行AI分析
        analyzer = AIAnalyzer()
        scan_result = dict(SAMPLE_SCAN_RESULT)
        scan_result["ai_analysis"] = analyzer.analyze(scan_result)
        # 生成报告
        enhancer = AIReportEnhancer()
        report = enhancer.enhance_report(scan_result, format="markdown")
        assert report is not None
        assert len(report) > 100
        assert "AI智能分析报告" in report
        assert "整体合规评估" in report

    def test_generate_html(self):
        from scanner.ai_analyzer import AIAnalyzer
        from scanner.ai_report_enhancer import AIReportEnhancer
        analyzer = AIAnalyzer()
        scan_result = dict(SAMPLE_SCAN_RESULT)
        scan_result["ai_analysis"] = analyzer.analyze(scan_result)
        enhancer = AIReportEnhancer()
        report = enhancer.enhance_report(scan_result, format="html")
        assert report is not None
        assert "<html" in report
        assert "<body" in report

    def test_generate_text(self):
        from scanner.ai_analyzer import AIAnalyzer
        from scanner.ai_report_enhancer import AIReportEnhancer
        analyzer = AIAnalyzer()
        scan_result = dict(SAMPLE_SCAN_RESULT)
        scan_result["ai_analysis"] = analyzer.analyze(scan_result)
        enhancer = AIReportEnhancer()
        report = enhancer.enhance_report(scan_result, format="text")
        assert report is not None
        assert len(report) > 50

    def test_empty_ai_analysis(self):
        from scanner.ai_report_enhancer import AIReportEnhancer
        enhancer = AIReportEnhancer()
        report = enhancer.enhance_report({}, format="markdown")
        assert report == ""


# ==================== 集成测试 ====================

class TestAIIntegration:
    """AI模块集成测试"""

    def test_full_pipeline(self):
        """完整AI处理流水线：分析→过滤→报告"""
        from scanner.ai_analyzer import AIAnalyzer
        from scanner.ai_filter import AIFalsePositiveFilter
        from scanner.ai_report_enhancer import AIReportEnhancer

        # 1. 误报过滤
        fp_filter = AIFalsePositiveFilter()
        filtered = fp_filter.filter_results(SAMPLE_SCAN_RESULT)
        assert filtered["fp_stats"]["total"] == 7

        # 2. AI分析
        scan_result = dict(SAMPLE_SCAN_RESULT)
        scan_result["results"] = filtered["filtered_results"]
        scan_result["fp_filter"] = {"stats": filtered["fp_stats"], "summary": filtered["filter_summary"]}

        analyzer = AIAnalyzer()
        ai_result = analyzer.analyze(scan_result)
        assert ai_result["overall_assessment"]["total_issues"] == 7

        # 3. 生成报告
        scan_result["ai_analysis"] = ai_result
        enhancer = AIReportEnhancer()
        report = enhancer.enhance_report(scan_result, format="markdown")
        assert "风险优先级排序" in report
        assert "AI整改计划" in report
        assert "高管摘要" in report

    def test_web_scan_service_integration(self):
        """验证Web扫描服务中AI模块可正常导入"""
        try:
            from scanner.web_scan_service import WebScanService
            # 验证类存在且可实例化（不实际运行扫描）
            assert WebScanService is not None
        except ImportError as e:
            pytest.fail(f"WebScanService导入失败: {e}")


if __name__ == "__main__":
    pytest.main([__file__, "-v"])
