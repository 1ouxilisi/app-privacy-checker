#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
硬编码密钥检测：纯静态判定单元测试。

覆盖 EntropyAnalyzer 的香农熵与高熵判定，以及 HardcodedSecretDetector 的
非密钥排除、误报检测、脱敏展示。这些方法不读文件、不访问网络，只做字符串/
统计判定，可在无样本环境下直接隔离断言。
"""
import pytest

from scanner.hardcoded_secrets import EntropyAnalyzer, HardcodedSecretDetector, SecretType


# ---------------------------------------------------------------------------
# EntropyAnalyzer 熵值分析
# ---------------------------------------------------------------------------

def test_entropy_empty_string_is_zero():
    assert EntropyAnalyzer.shannon_entropy("") == 0.0


def test_entropy_single_char_is_zero():
    assert EntropyAnalyzer.shannon_entropy("aaaa") == 0.0


def test_entropy_two_equal_symbols_is_one_bit():
    # 等概率二元分布的熵为 1 bit
    assert EntropyAnalyzer.shannon_entropy("01") == pytest.approx(1.0)


def test_entropy_mixed_is_higher_than_repeated():
    mixed = EntropyAnalyzer.shannon_entropy("a7f3k9p2q8r1t4u6")
    repeated = EntropyAnalyzer.shannon_entropy("aaaaaaaaaaaaaaaa")
    assert mixed > repeated


def test_high_entropy_too_short_returns_false():
    assert EntropyAnalyzer.is_high_entropy("abc123") is False


def test_high_entropy_rejects_illegal_chars():
    # 含空格/点等非密钥字符直接判否
    assert EntropyAnalyzer.is_high_entropy("a b c d e f g h i j k 1 2 3 4 5 6") is False


def test_high_entropy_long_random_like_string():
    token = "A7f3K9p2Q8r1T4u6V0w2X4y6Z8b1D3f5"
    assert EntropyAnalyzer.is_high_entropy(token) is True


def test_high_entropy_respects_custom_threshold():
    token = "A7f3K9p2Q8r1T4u6V0w2X4y6Z8b1D3f5"
    # 阈值抬到极高则不应命中
    assert EntropyAnalyzer.is_high_entropy(token, threshold=100.0) is False


# ---------------------------------------------------------------------------
# HardcodedSecretDetector 非密钥排除
# ---------------------------------------------------------------------------

@pytest.mark.parametrize("value", [
    "data:application/json;base64,xxxx",
    "blob:https://example.com/uuid",
    "http://example.com/path",
    "123e4567-e89b-12d3-a456-426614174000",  # UUID
    "1234567890",  # 纯数字
    "example",  # 白名单
])
def test_likely_not_secret_excludes_non_secrets(value):
    assert HardcodedSecretDetector._is_likely_not_secret(value) is True


def test_likely_not_secret_keeps_real_secret():
    assert HardcodedSecretDetector._is_likely_not_secret("a7f3k9p2q8r1t4u6") is False


# ---------------------------------------------------------------------------
# HardcodedSecretDetector 误报检测
# ---------------------------------------------------------------------------

def test_false_positive_whitelist_value():
    assert HardcodedSecretDetector._is_false_positive("Admin", "x", "password") is True


def test_false_positive_comment_line_not_treated_as_fp():
    # 注释行里的内容仍需报告（降级处理），不算误报
    assert HardcodedSecretDetector._is_false_positive("sk-abc", "// TODO: leak", "api_key") is False


def test_false_positive_placeholder_in_example_line():
    line = "for example, set your_api_key below"
    assert HardcodedSecretDetector._is_false_positive("your_api_key", line, "api_key") is True


def test_real_secret_in_normal_line_is_not_fp():
    line = 'String key = "sk-abcdef1234567890"'
    assert HardcodedSecretDetector._is_false_positive("sk-abcdef1234567890", line, "api_key") is False


# ---------------------------------------------------------------------------
# HardcodedSecretDetector 脱敏展示
# ---------------------------------------------------------------------------

def test_mask_value_short_string_all_stars():
    assert HardcodedSecretDetector._mask_value("abc") == "***"
    assert HardcodedSecretDetector._mask_value("12345678") == "********"


def test_mask_value_long_string_keeps_ends():
    masked = HardcodedSecretDetector._mask_value("1234567890abcd")
    assert masked == "1234******abcd"
    # 首尾明文保留，中间被遮蔽
    assert masked.startswith("1234")
    assert masked.endswith("abcd")


# ---------------------------------------------------------------------------
# HardcodedSecretDetector 风险评分与分类建议
# ---------------------------------------------------------------------------

def test_secret_risk_score_weighted_and_capped():
    detector = HardcodedSecretDetector()
    detector.findings = [
        {"severity": "critical"}, {"severity": "high"},
        {"severity": "medium"}, {"severity": "low"},
    ]
    # critical=25, high=15, medium=8, low=3
    assert detector._calculate_risk_score() == 25 + 15 + 8 + 3

    detector.findings = [{"severity": "critical"}] * 5
    assert detector._calculate_risk_score() == 100  # 封顶 100

    detector.findings = []
    assert detector._calculate_risk_score() == 0


def test_secret_recommendations_grouped_by_type():
    detector = HardcodedSecretDetector()
    detector.findings = [
        {"type": SecretType.API_KEY.value},
        {"type": SecretType.PASSWORD.value},
        {"type": SecretType.PRIVATE_KEY.value},
        {"type": SecretType.JWT_TOKEN.value},
        {"type": SecretType.DATABASE_URL.value},
        {"type": SecretType.GITHUB_TOKEN.value},
    ]
    recs = detector._generate_recommendations()
    joined = " ".join(recs)
    assert "密钥泄露" in joined
    assert "密码泄露" in joined
    assert "私钥泄露" in joined
    assert "Token泄露" in joined
    assert "数据库连接泄露" in joined
    assert "GitHub Token泄露" in joined


def test_secret_recommendations_empty_fallback():
    detector = HardcodedSecretDetector()
    recs = detector._generate_recommendations()
    assert len(recs) == 1
    assert "未检测到硬编码敏感信息" in recs[0]


# ---------------------------------------------------------------------------
# HardcodedSecretDetector.scan_code 代码字符串扫描（纯内存）
# ---------------------------------------------------------------------------

def test_scan_code_detects_hardcoded_key():
    detector = HardcodedSecretDetector()
    code = 'api_key = "sk-abcdef1234567890abcdef"'
    findings = detector.scan_code(code, "demo.py")
    assert findings
    top = findings[0]
    for key in ("type", "name", "severity", "file", "line", "code",
                "matched_value", "value_length", "entropy"):
        assert key in top
    assert top["file"] == "demo.py"
    assert top["line"] == 1


def test_scan_code_clean_code_returns_no_findings():
    detector = HardcodedSecretDetector()
    code = "def hello(name):\n    return f\"hi {name}\""
    findings = detector.scan_code(code, "clean.py")
    assert findings == []
