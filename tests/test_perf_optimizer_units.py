# -*- coding: utf-8 -*-
"""性能优化器与二级扫描缓存的隔离单元测试。

LRUCache 与 DiskCache 已分别在 test_state_config_modules / test_disk_cache 覆盖；
这里补齐 performance_optimizer 内尚未直接断言的：
- ``ScanCache`` 内存+磁盘两级缓存的读写、失效、清空与统计结构
- ``PerformanceOptimizer.cached_scan`` 缓存命中复用、关闭缓存每次执行、性能统计
磁盘缓存目录全部注入 tmp_path，不触碰工程根 cache/。
"""
from scanner.performance_optimizer import (
    ScanCache, PerformanceOptimizer, DiskCache, get_performance_optimizer,
)


def _scan_cache(tmp_path):
    sc = ScanCache()
    sc.disk_cache = DiskCache(str(tmp_path / "disk"))
    return sc


def _optimizer(tmp_path):
    opt = PerformanceOptimizer()
    opt.scan_cache.disk_cache = DiskCache(str(tmp_path / "disk"))
    return opt


def test_set_get_memory_roundtrip(tmp_path):
    sc = _scan_cache(tmp_path)
    sc.set("/data/a.apk", {"issues": [1]})
    assert sc.get("/data/a.apk") == {"issues": [1]}


def test_invalidate_removes_memory_entry(tmp_path):
    sc = _scan_cache(tmp_path)
    sc.set("/data/a.apk", {"issues": []})
    sc.invalidate("/data/a.apk")
    # invalidate 只清理内存条目；磁盘残留由 get 回源（既有行为，不在此断言）
    assert not any("/data/a.apk" in k for k in sc.memory_cache.cache.keys())


def test_clear_and_stats_structure(tmp_path):
    sc = _scan_cache(tmp_path)
    sc.set("/data/a.apk", {"issues": []})
    stats = sc.get_stats()
    assert "memory" in stats and "disk" in stats
    sc.clear()
    assert sc.get("/data/a.apk") is None


def test_cached_scan_reuses_result(tmp_path):
    opt = _optimizer(tmp_path)
    calls = []

    def scan_func(fp):
        calls.append(fp)
        return {"issues": [len(calls)]}

    first = opt.cached_scan(scan_func, "/data/a.apk")
    second = opt.cached_scan(scan_func, "/data/a.apk")
    # 第二次命中缓存，扫描函数只执行一次
    assert len(calls) == 1
    assert second["_from_cache"] is True
    assert first["issues"] == [1]


def test_cached_scan_disabled_always_runs(tmp_path):
    opt = _optimizer(tmp_path)
    calls = []

    def scan_func(fp):
        calls.append(fp)
        return {"issues": []}

    opt.cached_scan(scan_func, "/data/b.apk", use_cache=False)
    opt.cached_scan(scan_func, "/data/b.apk", use_cache=False)
    assert len(calls) == 2


def test_performance_stats_structure(tmp_path):
    opt = _optimizer(tmp_path)
    opt.cached_scan(lambda fp: {"issues": []}, "/data/c.apk")
    stats = opt.get_performance_stats()
    assert stats["total_scans"] == 1
    for key in ("avg_scan_time", "min_scan_time", "max_scan_time", "cache_stats"):
        assert key in stats


def test_clear_cache_drops_entries(tmp_path):
    opt = _optimizer(tmp_path)
    opt.cached_scan(lambda fp: {"issues": [1]}, "/data/d.apk")
    opt.clear_cache()
    assert opt.scan_cache.get("/data/d.apk") is None


def test_singleton_identity():
    a = get_performance_optimizer()
    b = get_performance_optimizer()
    assert a is b
