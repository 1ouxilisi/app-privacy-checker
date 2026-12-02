#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Web 表现层纯渲染函数单元测试。

覆盖 web_integration 中不读文件、不联网、不访问 DB 的内存渲染函数：
`_result_to_markdown`（扫描结果转 Markdown）与 `_result_to_html`（Markdown 转 HTML）。
二者只对传入的结果字典做字符串组装与正则转换，可在无样本、无 Flask 请求环境下直接断言。
"""
from scanner.web_integration import _result_to_markdown, _result_to_html


def test_markdown_renders_header_fields_and_defaults():
    # 最小结果：缺省字段应回退为空串/0，不抛异常
    md = _result_to_markdown({})
    assert "全维度安全扫描报告" in md
    assert "综合安全评分" in md

    result = {
        "scanned_at": "2026-12-02 10:00:00",
        "tool_version": "v19.0",
        "overall_security_score": 88,
        "security_level": "good",
        "total_findings": 3,
    }
    md = _result_to_markdown(result)
    assert "2026-12-02 10:00:00" in md
    assert "v19.0" in md
    assert "88/100" in md
    assert "good" in md
    assert "3" in md


def test_markdown_renders_optional_sections():
    result = {
        "overall_security_score": 75,
        "security_level": "fair",
        "total_findings": 0,
        "dimension_scores": {
            "static": {"name": "静态合规", "score": 90, "weight": 20}
        },
        "findings_by_severity": {"high": 1, "medium": 2},
        "recommendations": ["加固传输加密"],
        "improvement_plan": [
            {
                "priority": 1,
                "dimension_name": "代码审计",
                "current_score": 60,
                "target_score": 80,
                "estimated_effort": "4-8小时",
                "action": "升级依赖组件",
            }
        ],
    }
    md = _result_to_markdown(result)
    assert "## 各维度评分" in md
    assert "静态合规" in md
    assert "## 发现分布" in md
    assert "## 安全建议" in md
    assert "加固传输加密" in md
    assert "## 改进计划" in md
    assert "代码审计" in md
    assert "升级依赖组件" in md


def test_html_wraps_doctype_and_converts_markdown():
    result = {
        "overall_security_score": 88,
        "security_level": "good",
        "total_findings": 1,
        "recommendations": ["**加固**传输"],
    }
    html = _result_to_html(result)
    assert "<!DOCTYPE html>" in html
    assert "<html>" in html
    assert "<h1>" in html
    assert "<strong>加固</strong>" in html
    assert "<li>" in html
