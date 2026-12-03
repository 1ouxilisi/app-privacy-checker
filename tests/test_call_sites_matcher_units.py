#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第三十八批：call_sites 匹配器（_pattern_gate / _ApiMatcher）隔离单测。

覆盖不读文件、不解析 DEX 字节流的纯内存匹配逻辑：
- _pattern_gate：从规则模式里提取最长字面量做预筛门槛并小写化；无可用字面量返回空串；
- _ApiMatcher.search：字面量门槛先过、命中再跑正则；多模式任一命中；坏正则被跳过不抛；
  空模式表返回 False；匹配忽略大小写。

隔离边界：本批只背书纯匹配判定；_Dex 的 type_desc / method_ref / field_class 等
依赖 DEX 表偏移解析，属 DEX 解析集成层，不在本批覆盖。
"""
import pytest

from scanner.call_sites import _pattern_gate, _ApiMatcher


# ---- _pattern_gate -------------------------------------------------------

@pytest.mark.unit
def test_gate_picks_longest_literal():
    assert _pattern_gate("com/umeng/|com.umeng") == "umeng"


@pytest.mark.unit
def test_gate_lowercases_literal():
    assert _pattern_gate("GetDeviceId") == "getdeviceid"


@pytest.mark.unit
def test_gate_empty_when_no_literal():
    assert _pattern_gate(".*|^$|\\d+") == ""


# ---- _ApiMatcher ----------------------------------------------------------

@pytest.mark.unit
def test_matcher_hits_when_regex_matches():
    m = _ApiMatcher(["com/umeng/|com.umeng"])
    assert m.search("Lcom/umeng/DeviceCollector;") is True


@pytest.mark.unit
def test_matcher_skips_when_gate_literal_missing():
    m = _ApiMatcher(["com/byazt/"])
    assert m.search("Lokhttp3/OkHttpClient;") is False


@pytest.mark.unit
def test_matcher_hits_if_any_pattern_matches():
    m = _ApiMatcher(["com/umeng/", "cn/jpush/"])
    assert m.search("Lcn/jpush/android/service/DeviceUtil;") is True


@pytest.mark.unit
def test_matcher_empty_patterns_returns_false():
    assert _ApiMatcher([]).search("Lcom/example/app/Foo;") is False


@pytest.mark.unit
def test_matcher_bad_regex_is_skipped_without_raise():
    m = _ApiMatcher(["[unclosed", "com/umeng/"])
    assert m.search("Lcom/umeng/x;") is True


@pytest.mark.unit
def test_matcher_is_case_insensitive():
    m = _ApiMatcher(["com/UMENG/"])
    assert m.search("Lcom/umeng/collector;") is True


@pytest.mark.unit
def test_matcher_no_false_positive_on_unrelated_ref():
    m = _ApiMatcher(["com/qiniu/"])
    assert m.search("Lcom/example/app/Thing;") is False
