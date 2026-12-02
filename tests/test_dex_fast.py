#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第十九批（上）：dex_fast 纯函数单元测试。

覆盖 uleb128 变长整数解码与大包文件体积判定；不解析真实 DEX/APK，
is_large_apk 仅对临时小文件与缺失路径做边界断言。
"""
import os

from scanner.dex_fast import _uleb128, is_large_apk


def test_uleb128_single_byte():
    value, next_offset = _uleb128(b"\x01", 0)
    assert value == 1
    assert next_offset == 1

    value, next_offset = _uleb128(b"\x7f", 0)
    assert value == 127
    assert next_offset == 1


def test_uleb128_multi_byte():
    # 0x80 续位 + 0x01 → 1 << 7 = 128
    value, next_offset = _uleb128(b"\x80\x01", 0)
    assert value == 128
    assert next_offset == 2


def test_is_large_apk_small_file_is_false(tmp_path):
    target = tmp_path / "small.apk"
    target.write_bytes(b"x" * 100)

    assert is_large_apk(str(target), size_mb=40) is False
    # 缺失文件按异常兜底返回 False
    assert is_large_apk(str(tmp_path / "missing.apk")) is False
