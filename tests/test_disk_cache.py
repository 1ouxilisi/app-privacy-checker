#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
第二十四批：DiskCache 磁盘缓存隔离单测。

`performance_optimizer.DiskCache` 按 key 落盘 JSON 缓存，构造可注入 cache_dir，
这里用 tmp_path 隔离临时缓存目录，不触碰工程根 `cache/`。覆盖：命中、未命中、
过期文件删除、单条删除、清空、统计结构与缓存键路径稳定性。
"""
import os
import time

import pytest

from scanner.performance_optimizer import DiskCache


@pytest.mark.unit
def test_disk_set_get_hit(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"))
    cache.set("k1", {"a": 1, "b": "x"})
    assert cache.get("k1") == {"a": 1, "b": "x"}


@pytest.mark.unit
def test_disk_miss_returns_none(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"))
    assert cache.get("missing-key") is None


@pytest.mark.unit
def test_disk_expired_removes_file(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"))
    cache.set("old", {"v": 1})
    path = cache._get_cache_path("old")
    old = time.time() - 2 * 86400  # 模拟两天前写入
    os.utime(path, (old, old))

    assert cache.get("old", ttl=1) is None
    assert not os.path.exists(path)


@pytest.mark.unit
def test_disk_delete(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"))
    cache.set("k", {"v": 2})
    cache.delete("k")
    assert cache.get("k") is None


@pytest.mark.unit
def test_disk_clear(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"))
    cache.set("a", 1)
    cache.set("b", 2)
    cache.clear()
    assert cache.get_stats()["file_count"] == 0


@pytest.mark.unit
def test_disk_stats_structure(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"), max_size_mb=64)
    cache.set("k", {"v": 3})
    stats = cache.get_stats()
    assert stats["cache_dir"] == str(tmp_path / "dc")
    assert stats["file_count"] == 1
    assert stats["total_size_mb"] >= 0
    assert stats["max_size_mb"] == 64


@pytest.mark.unit
def test_cache_path_stable_and_distinct(tmp_path):
    cache = DiskCache(str(tmp_path / "dc"))
    p1 = cache._get_cache_path("same")
    p2 = cache._get_cache_path("same")
    p3 = cache._get_cache_path("other")
    assert p1 == p2
    assert p1 != p3
    assert p1.endswith(".json")
