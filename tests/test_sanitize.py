#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
字符串清洗（sanitize）专项回归。

由根目录早期手工脚本 test_word.py 移植补全：旧脚本只在真实扫描结果上人工
打印非法字符数量，未把清洗规则固化成断言。这里覆盖：非法字符识别、控制字符
移除、换行/制表保留、None 兜底、长度截断、字典/列表递归清洗、结果列表长度上限、
非法字符位置定位。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.sanitize import (  # noqa: E402
    sanitize_string,
    sanitize_dict,
    sanitize_list,
    sanitize_results,
    contains_illegal_chars,
    find_illegal_positions,
)


@pytest.mark.unit
class TestDetectIllegalChars:
    def test_detects_null_byte(self):
        assert contains_illegal_chars("a\x00b") is True

    def test_detects_control_char(self):
        assert contains_illegal_chars("a\x1fb") is True

    def test_clean_text_not_flagged(self):
        text = "中文 English 123 换行\n制表\t回车\r"
        assert contains_illegal_chars(text) is False

    def test_non_string_not_flagged(self):
        assert contains_illegal_chars(None) is False
        assert contains_illegal_chars(12345) is False


@pytest.mark.unit
class TestSanitizeString:
    def test_removes_null_and_control(self):
        out = sanitize_string("a\x00b\x1fc")
        assert "\x00" not in out and "\x1f" not in out
        assert out == "abc"

    def test_keeps_newline_tab_carriage_return(self):
        text = "line1\nline2\tcol\r"
        assert sanitize_string(text) == text

    def test_none_to_empty(self):
        assert sanitize_string(None) == ""

    def test_non_string_stringified(self):
        assert sanitize_string(123) == "123"

    def test_max_length_truncates(self):
        out = sanitize_string("abcdefgh", max_length=5)
        assert out == "abcde..."

    def test_zero_max_length_keeps_full(self):
        assert sanitize_string("abcdef", max_length=0) == "abcdef"


@pytest.mark.unit
class TestRecursiveSanitize:
    def test_sanitize_dict_recursive_nested(self):
        data = {
            "key\x00": "value\x1f",
            "nested": {"inner": ["x\x00y", "ok"], "deep": {"k": "v\x1e"}},
        }
        out = sanitize_dict(data)
        assert "key\x00" not in out
        assert out["key"] == "value"
        assert out["nested"]["inner"] == ["xy", "ok"]
        assert out["nested"]["deep"]["k"] == "v"

    def test_sanitize_list_recursive(self):
        data = ["a\x00b", {"k": "v\x1f"}]
        out = sanitize_list(data)
        assert out == ["ab", {"k": "v"}]

    def test_sanitize_results_truncates_long_strings(self):
        long = "x" * 600
        results = [{"id": "PERM-001", "description": long}]
        out = sanitize_results(results)
        desc = out[0]["description"]
        assert len(desc) <= 503
        assert desc.endswith("...")

    def test_find_illegal_positions(self):
        positions = find_illegal_positions("a\x00b\x1fc")
        assert positions == [1, 3]
        assert find_illegal_positions("clean") == []
