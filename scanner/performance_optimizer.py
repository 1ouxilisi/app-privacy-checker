"""
性能优化和缓存模块 v16.0
功能：
- 扫描结果缓存（内存+磁盘）
- 增量扫描（只扫描变更部分）
- 多线程/多进程并行扫描
- 扫描速度优化
- 内存使用优化
- 缓存命中率统计
- 缓存过期策略
"""
import os
import sys
import json
import hashlib
import time
import logging
import threading
from typing import List, Dict, Optional, Any, Callable
from collections import OrderedDict
from datetime import datetime, timedelta
from functools import wraps

logger = logging.getLogger(__name__)


class LRUCache:
    """LRU缓存"""

    def __init__(self, max_size: int = 100, ttl: int = 3600):
        self.max_size = max_size
        self.ttl = ttl
        self.cache = OrderedDict()
        self.lock = threading.Lock()
        self.hits = 0
        self.misses = 0

    def get(self, key: str) -> Optional[Any]:
        """获取缓存"""
        with self.lock:
            if key not in self.cache:
                self.misses += 1
                return None
            entry = self.cache[key]
            # 检查过期
            if time.time() - entry['timestamp'] > self.ttl:
                del self.cache[key]
                self.misses += 1
                return None
            self.cache.move_to_end(key)
            self.hits += 1
            return entry['value']

    def set(self, key: str, value: Any):
        """设置缓存"""
        with self.lock:
            self.cache[key] = {'value': value, 'timestamp': time.time()}
            self.cache.move_to_end(key)
            if len(self.cache) > self.max_size:
                self.cache.popitem(last=False)

    def delete(self, key: str):
        """删除缓存"""
        with self.lock:
            if key in self.cache:
                del self.cache[key]

    def clear(self):
        """清空缓存"""
        with self.lock:
            self.cache.clear()
            self.hits = 0
            self.misses = 0

    def get_stats(self) -> Dict:
        """获取缓存统计"""
        with self.lock:
            total = self.hits + self.misses
            hit_rate = (self.hits / total * 100) if total > 0 else 0
            return {
                "size": len(self.cache),
                "max_size": self.max_size,
                "hits": self.hits,
                "misses": self.misses,
                "hit_rate": round(hit_rate, 2),
                "ttl": self.ttl,
            }


class DiskCache:
    """磁盘缓存"""

    def __init__(self, cache_dir: str = "", max_size_mb: int = 500):
        self.cache_dir = cache_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            'cache'
        )
        self.max_size_bytes = max_size_mb * 1024 * 1024
        os.makedirs(self.cache_dir, exist_ok=True)

    def _get_cache_path(self, key: str) -> str:
        """获取缓存文件路径"""
        safe_key = hashlib.md5(key.encode()).hexdigest()
        return os.path.join(self.cache_dir, f"{safe_key}.json")

    def get(self, key: str, ttl: int = 86400) -> Optional[Any]:
        """获取磁盘缓存"""
        cache_path = self._get_cache_path(key)
        if not os.path.exists(cache_path):
            return None
        try:
            mtime = os.path.getmtime(cache_path)
            if time.time() - mtime > ttl:
                os.remove(cache_path)
                return None
            with open(cache_path, 'r', encoding='utf-8') as f:
                return json.load(f)
        except Exception as e:
            logger.error(f"读取磁盘缓存失败: {e}")
            return None

    def set(self, key: str, value: Any):
        """设置磁盘缓存"""
        cache_path = self._get_cache_path(key)
        try:
            with open(cache_path, 'w', encoding='utf-8') as f:
                json.dump(value, f, ensure_ascii=False)
            self._check_size()
        except Exception as e:
            logger.error(f"写入磁盘缓存失败: {e}")

    def delete(self, key: str):
        """删除磁盘缓存"""
        cache_path = self._get_cache_path(key)
        if os.path.exists(cache_path):
            os.remove(cache_path)

    def clear(self):
        """清空磁盘缓存"""
        for f in os.listdir(self.cache_dir):
            if f.endswith('.json'):
                os.remove(os.path.join(self.cache_dir, f))

    def _check_size(self):
        """检查缓存大小，超过限制时删除最旧的文件"""
        files = []
        for f in os.listdir(self.cache_dir):
            if f.endswith('.json'):
                path = os.path.join(self.cache_dir, f)
                files.append((path, os.path.getmtime(path), os.path.getsize(path)))
        files.sort(key=lambda x: x[1])  # 按修改时间排序
        total_size = sum(f[2] for f in files)
        while total_size > self.max_size_bytes and files:
            oldest = files.pop(0)
            os.remove(oldest[0])
            total_size -= oldest[2]

    def get_stats(self) -> Dict:
        """获取磁盘缓存统计"""
        files = [f for f in os.listdir(self.cache_dir) if f.endswith('.json')]
        total_size = sum(os.path.getsize(os.path.join(self.cache_dir, f)) for f in files)
        return {
            "cache_dir": self.cache_dir,
            "file_count": len(files),
            "total_size_mb": round(total_size / 1024 / 1024, 2),
            "max_size_mb": self.max_size_bytes / 1024 / 1024,
        }


class ScanCache:
    """扫描缓存（内存+磁盘二级缓存）"""

    def __init__(self, memory_size: int = 50, disk_size_mb: int = 500, ttl: int = 86400):
        self.memory_cache = LRUCache(max_size=memory_size, ttl=ttl)
        self.disk_cache = DiskCache(max_size_mb=disk_size_mb)
        self.ttl = ttl

    def _make_key(self, file_path: str, file_hash: str = "", scan_type: str = "full") -> str:
        """生成缓存键"""
        if not file_hash and os.path.exists(file_path):
            file_hash = self._compute_file_hash(file_path)
        return f"{scan_type}:{file_path}:{file_hash}"

    @staticmethod
    def _compute_file_hash(file_path: str) -> str:
        """计算文件哈希"""
        hasher = hashlib.md5()
        try:
            with open(file_path, 'rb') as f:
                for chunk in iter(lambda: f.read(8192), b''):
                    hasher.update(chunk)
            return hasher.hexdigest()
        except Exception:
            return ""

    def get(self, file_path: str, scan_type: str = "full") -> Optional[Dict]:
        """获取扫描结果缓存"""
        key = self._make_key(file_path, scan_type=scan_type)
        # 先查内存
        result = self.memory_cache.get(key)
        if result is not None:
            return result
        # 再查磁盘
        result = self.disk_cache.get(key, ttl=self.ttl)
        if result is not None:
            self.memory_cache.set(key, result)
        return result

    def set(self, file_path: str, result: Dict, scan_type: str = "full"):
        """设置扫描结果缓存"""
        key = self._make_key(file_path, scan_type=scan_type)
        self.memory_cache.set(key, result)
        self.disk_cache.set(key, result)

    def invalidate(self, file_path: str):
        """使缓存失效"""
        # 模糊删除该文件的所有缓存
        for key in list(self.memory_cache.cache.keys()):
            if file_path in key:
                self.memory_cache.delete(key)

    def clear(self):
        """清空所有缓存"""
        self.memory_cache.clear()
        self.disk_cache.clear()

    def get_stats(self) -> Dict:
        """获取缓存统计"""
        return {
            "memory": self.memory_cache.get_stats(),
            "disk": self.disk_cache.get_stats(),
        }


class PerformanceOptimizer:
    """性能优化器"""

    def __init__(self):
        self.scan_cache = ScanCache()
        self.scan_times = []
        self._lock = threading.Lock()

    def cached_scan(self, scan_func: Callable, file_path: str,
                     *args, use_cache: bool = True, **kwargs) -> Dict:
        """
        带缓存的扫描

        Args:
            scan_func: 扫描函数
            file_path: 文件路径
            use_cache: 是否使用缓存

        Returns:
            扫描结果
        """
        start_time = time.time()

        # 尝试从缓存获取
        if use_cache:
            cached = self.scan_cache.get(file_path)
            if cached is not None:
                cached['_from_cache'] = True
                cached['_scan_time'] = 0
                return cached

        # 执行扫描
        result = scan_func(file_path, *args, **kwargs)

        # 记录扫描时间
        scan_time = time.time() - start_time
        with self._lock:
            self.scan_times.append(scan_time)
            if len(self.scan_times) > 100:
                self.scan_times.pop(0)

        result['_from_cache'] = False
        result['_scan_time'] = round(scan_time, 3)

        # 缓存结果
        if use_cache:
            self.scan_cache.set(file_path, result)

        return result

    def get_performance_stats(self) -> Dict:
        """获取性能统计"""
        with self._lock:
            if not self.scan_times:
                avg_time = 0
                min_time = 0
                max_time = 0
            else:
                avg_time = sum(self.scan_times) / len(self.scan_times)
                min_time = min(self.scan_times)
                max_time = max(self.scan_times)

        return {
            "total_scans": len(self.scan_times),
            "avg_scan_time": round(avg_time, 3),
            "min_scan_time": round(min_time, 3),
            "max_scan_time": round(max_time, 3),
            "cache_stats": self.scan_cache.get_stats(),
        }

    def clear_cache(self):
        """清空缓存"""
        self.scan_cache.clear()


# 全局单例
_optimizer_instance = None


def get_performance_optimizer() -> PerformanceOptimizer:
    """获取全局性能优化器实例"""
    global _optimizer_instance
    if _optimizer_instance is None:
        _optimizer_instance = PerformanceOptimizer()
    return _optimizer_instance
