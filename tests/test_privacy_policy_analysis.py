#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十批：隐私政策提取与合规分析纯内存单元测试。

覆盖 privacy_analyzer 中不联网、不读文件的纯内存部分：
- HTMLTextExtractor：HTML 纯文本提取、跳过 script/style；
- PrivacyPolicyAnalyzer.extract_urls：隐私政策相关 URL 提取；
- PrivacyPolicyAnalyzer.analyze_text：条款命中/缺失、高风险表述、评分与等级。

fetch_content / analyze 涉及联网抓取，不在纯单测范围。
"""
from scanner.privacy_analyzer import HTMLTextExtractor, PrivacyPolicyAnalyzer


# ---------------------------------------------------------------------------
# HTMLTextExtractor
# ---------------------------------------------------------------------------

def test_extractor_plain_text():
    ext = HTMLTextExtractor()
    ext.feed("<p>hello <b>world</b></p>")
    text = ext.get_text()
    assert "hello" in text
    assert "world" in text


def test_extractor_skips_script_and_style():
    ext = HTMLTextExtractor()
    ext.feed("<script>alert(1)</script><style>.x{}</style><p>visible text</p>")
    text = ext.get_text()
    assert "alert(1)" not in text
    assert ".x{}" not in text
    assert "visible text" in text


# ---------------------------------------------------------------------------
# extract_urls
# ---------------------------------------------------------------------------

def test_extract_privacy_policy_urls():
    analyzer = PrivacyPolicyAnalyzer()
    urls = analyzer.extract_urls([
        "see https://example.com/privacy-policy",
        "agreement at http://x.com/agreement, and policy https://y.com/legal",
    ])
    joined = " ".join(urls)
    assert "https://example.com/privacy-policy" in joined
    assert "http://x.com/agreement" in joined
    assert "https://y.com/legal" in joined


def test_extract_urls_strips_trailing_punctuation():
    analyzer = PrivacyPolicyAnalyzer()
    urls = analyzer.extract_urls(["https://example.com/privacy."])
    assert urls == ["https://example.com/privacy"]


def test_extract_urls_empty_when_no_match():
    analyzer = PrivacyPolicyAnalyzer()
    assert analyzer.extract_urls(["plain text without links"]) == []


# ---------------------------------------------------------------------------
# analyze_text
# ---------------------------------------------------------------------------

def test_analyze_text_empty_returns_error():
    analyzer = PrivacyPolicyAnalyzer()
    result = analyzer.analyze_text("")
    assert result["error"] == "无内容"
    assert result["score"] == 0


def test_analyze_text_clauses_found_and_missing():
    analyzer = PrivacyPolicyAnalyzer()
    # 只覆盖部分必备条款
    text = "我们收集个人信息，用于提供服务，存储并加密保护。"
    result = analyzer.analyze_text(text)
    # 命中的条款标记为 True
    assert result["clauses_found"]["信息收集范围"] is True
    # 未覆盖的条款进入缺失列表
    assert "用户权利" in result["clauses_missing"]
    assert "联系方式" in result["clauses_missing"]


def test_analyze_text_records_high_risk_phrases():
    analyzer = PrivacyPolicyAnalyzer()
    text = "包括但不限于，我们可能收集信息，视为同意且无需通知。"
    result = analyzer.analyze_text(text)
    assert "视为同意" in result["high_risk_phrases"]
    assert "无需通知" in result["high_risk_phrases"]


def test_analyze_text_full_clauses_high_score_grade():
    analyzer = PrivacyPolicyAnalyzer()
    # 覆盖全部必备条款的关键词
    base = (
        "收集 个人信息 信息类型 收集范围 用途 目的 使用范围 存储 保存 保护 安全 加密 "
        "共享 披露 第三方 提供 转让 委托处理 权利 查询 更正 删除 撤回 注销 访问 复制 "
        "Cookie 追踪 标识符 未成年 儿童 监护人 更新 变更 修改 修订 联系 客服 邮箱 电话 投诉 "
        "生效 实施 发布日期 "
    )
    text = base * 50  # 补足篇幅，拿满篇幅分
    result = analyzer.analyze_text(text)
    assert result["score"] >= 80
    assert result["grade"] in ("A", "B")


def test_analyze_text_low_score_grade_f():
    analyzer = PrivacyPolicyAnalyzer()
    result = analyzer.analyze_text("简短内容")
    assert result["grade"] == "F"


# ---------------------------------------------------------------------------
# HTMLTextExtractor 跳过区与块级换行分支
# ---------------------------------------------------------------------------

def test_extractor_skips_nav_header_footer():
    ext = HTMLTextExtractor()
    ext.feed("<nav>nav secret</nav><header>header x</header>"
             "<footer>footer y</footer><p>main content</p>")
    text = ext.get_text()
    assert "nav secret" not in text
    assert "header x" not in text
    assert "footer y" not in text
    assert "main content" in text


def test_extractor_block_tag_inserts_newline():
    ext = HTMLTextExtractor()
    ext.feed("<p>line one</p><p>line two</p>")
    text = ext.get_text()
    assert "\n" in text
    assert "line one" in text
    assert "line two" in text


# ---------------------------------------------------------------------------
# analyze_text 中等等级档与高风险扣分
# ---------------------------------------------------------------------------

def test_analyze_text_mid_grade():
    analyzer = PrivacyPolicyAnalyzer()
    keywords = "收集 使用 存储 共享 权利 未成年 更新 联系 "
    text = keywords * 200
    result = analyzer.analyze_text(text)
    assert result["grade"] in ("C", "D")
    assert 60 <= result["score"] < 80


def test_high_risk_phrase_penalizes_score():
    analyzer = PrivacyPolicyAnalyzer()
    base = "收集 使用 存储 共享 权利 未成年 更新 联系 " * 100
    clean = analyzer.analyze_text(base)
    risky = analyzer.analyze_text(base + "视为同意 无需通知")
    # 两条高风险表述各扣 3 分
    assert risky["score"] == clean["score"] - 6
    assert len(risky["high_risk_phrases"]) == 2
