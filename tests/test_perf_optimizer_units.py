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


# ---------------------------------------------------------------------------
# 缓存键生成 / 文件哈希 / 容量淘汰 内部辅助
# ---------------------------------------------------------------------------

import hashlib
import os
import time


def test_make_key_uses_explicit_hash_and_scan_type(tmp_path):
    sc = _scan_cache(tmp_path)
    key = sc._make_key("/data/a.apk", file_hash="abc123", scan_type="quick")
    assert key == "quick:/data/a.apk:abc123"


def test_make_key_missing_file_leaves_hash_empty(tmp_path):
    sc = _scan_cache(tmp_path)
    # 文件不存在且未给 hash：不触发读盘，键尾哈希留空
    key = sc._make_key("/nonexistent/a.apk")
    assert key == "full:/nonexistent/a.apk:"


def test_compute_file_hash_matches_md5(tmp_path):
    f = tmp_path / "sample.bin"
    payload = b"privacy-checker-hash-content"
    f.write_bytes(payload)
    digest = ScanCache._compute_file_hash(str(f))
    assert digest == hashlib.md5(payload).hexdigest()


def test_compute_file_hash_missing_returns_empty(tmp_path):
    assert ScanCache._compute_file_hash(str(tmp_path / "absent.bin")) == ""


def test_check_size_drops_oldest_when_over_limit(tmp_path):
    dc = DiskCache(str(tmp_path / "disk"))
    old_file = os.path.join(dc.cache_dir, "old.json")
    new_file = os.path.join(dc.cache_dir, "new.json")
    with open(old_file, "w", encoding="utf-8") as f:
        f.write('{"v": 1}')
    with open(new_file, "w", encoding="utf-8") as f:
        f.write('{"v": 2}')
    # 阈值 = 新文件大小：删掉最旧文件后总大小恰好不超限，较新文件保留
    dc.max_size_bytes = os.path.getsize(new_file)
    old_ts = time.time() - 1000
    os.utime(old_file, (old_ts, old_ts))
    dc._check_size()
    # 超限时按修改时间淘汰最旧文件，较新文件保留
    assert not os.path.exists(old_file)
    assert os.path.exists(new_file)
