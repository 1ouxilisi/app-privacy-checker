"""
增量扫描缓存 v7.0
通过文件哈希校验实现增量扫描：
- 文件未修改则跳过扫描，直接返回缓存结果
- 大幅提升批量扫描速度
- 缓存持久化到JSON文件
"""
import os
import json
import hashlib
from datetime import datetime
from typing import Dict, Optional, Tuple, List


class ScanCache:
    """扫描缓存管理器"""

    def __init__(self, cache_file: str = ""):
        self.cache_file = cache_file or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "scan_cache.json"
        )
        self.cache: Dict = {}
        self._load()

    def _load(self):
        """加载缓存"""
        if os.path.exists(self.cache_file):
            try:
                with open(self.cache_file, "r", encoding="utf-8") as f:
                    self.cache = json.load(f)
            except Exception:
                self.cache = {}
        else:
            self.cache = {}

    def _save(self):
        """保存缓存"""
        try:
            with open(self.cache_file, "w", encoding="utf-8") as f:
                json.dump(self.cache, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    @staticmethod
    def calculate_file_hash(file_path: str, algorithm: str = "sha256") -> str:
        """计算文件哈希"""
        if not os.path.exists(file_path):
            return ""
        h = hashlib.new(algorithm)
        try:
            with open(file_path, "rb") as f:
                # 分块读取，避免大文件内存问题
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    @staticmethod
    def get_file_info(file_path: str) -> Dict:
        """获取文件信息"""
        if not os.path.exists(file_path):
            return {}
        stat = os.stat(file_path)
        return {
            "path": file_path,
            "size": stat.st_size,
            "mtime": stat.st_mtime,
            "mtime_str": datetime.fromtimestamp(stat.st_mtime).strftime("%Y-%m-%d %H:%M:%S"),
        }

    @staticmethod
    def rules_signature(rules_dir: str) -> str:
        """规则库指纹：规则文件增删改都会改变它。

        缓存必须绑定规则库版本，否则改了规则后仍会命中旧结果，
        对外报告里的"检出项 / 规则总数"就会出现与当前规则库不符的假数字。
        """
        if not rules_dir or not os.path.isdir(rules_dir):
            return ""
        h = hashlib.sha256()
        try:
            names = sorted(f for f in os.listdir(rules_dir) if f.lower().endswith((".yaml", ".yml")))
        except Exception:
            return ""
        for n in names:
            p = os.path.join(rules_dir, n)
            try:
                st = os.stat(p)
            except Exception:
                continue
            h.update(("%s|%d|%d|" % (n, st.st_size, int(st.st_mtime))).encode("utf-8"))
        return h.hexdigest()[:16]

    def is_cached(self, file_path: str, rules_sig: str = "") -> bool:
        """检查文件是否有有效缓存（传入 rules_sig 时同时校验规则库版本）"""
        if not os.path.exists(file_path):
            return False
        file_hash = self.calculate_file_hash(file_path)
        if not file_hash:
            return False
        if file_hash in self.cache:
            cached = self.cache[file_hash]
            # 验证文件路径和大小是否匹配
            if cached.get("file_path") == file_path and cached.get("file_size") == os.path.getsize(file_path):
                if rules_sig and cached.get("rules_sig") != rules_sig:
                    return False
                return True
        return False

    def get_cache(self, file_path: str, rules_sig: str = "") -> Optional[Dict]:
        """获取缓存的扫描结果（同时带回 summary，避免命中缓存时统计清零）"""
        if not self.is_cached(file_path, rules_sig):
            return None
        file_hash = self.calculate_file_hash(file_path)
        entry = self.cache.get(file_hash, {})
        result = entry.get("result")
        if not isinstance(result, dict):
            return None
        result = dict(result)
        result["summary"] = entry.get("result_summary") or {}
        return result

    def get_cache_info(self, file_path: str) -> Optional[Dict]:
        """获取缓存信息（不含结果）"""
        if not self.is_cached(file_path):
            return None
        file_hash = self.calculate_file_hash(file_path)
        cached = self.cache.get(file_hash, {})
        return {
            "file_hash": file_hash,
            "file_path": cached.get("file_path"),
            "file_size": cached.get("file_size"),
            "scan_time": cached.get("scan_time"),
            "result_summary": cached.get("result_summary", {}),
        }

    def set_cache(self, file_path: str, result: Dict, summary: Dict = None, rules_sig: str = ""):
        """设置缓存"""
        if not os.path.exists(file_path):
            return
        file_hash = self.calculate_file_hash(file_path)
        if not file_hash:
            return

        file_info = self.get_file_info(file_path)
        self.cache[file_hash] = {
            "file_path": file_path,
            "file_size": file_info.get("size", 0),
            "file_hash": file_hash,
            "rules_sig": rules_sig,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "result": result,
            "result_summary": summary or {},
        }
        self._save()

    def invalidate(self, file_path: str):
        """使指定文件的缓存失效"""
        file_hash = self.calculate_file_hash(file_path)
        if file_hash and file_hash in self.cache:
            del self.cache[file_hash]
            self._save()

    def clear(self):
        """清空所有缓存"""
        self.cache = {}
        self._save()

    def cleanup(self) -> int:
        """清理无效缓存（文件不存在或哈希不匹配）"""
        removed = 0
        to_remove = []
        for file_hash, cached in self.cache.items():
            file_path = cached.get("file_path", "")
            if not os.path.exists(file_path):
                to_remove.append(file_hash)
                removed += 1
            elif os.path.getsize(file_path) != cached.get("file_size", 0):
                to_remove.append(file_hash)
                removed += 1
        for h in to_remove:
            del self.cache[h]
        if removed > 0:
            self._save()
        return removed

    def get_stats(self) -> Dict:
        """获取缓存统计"""
        total = len(self.cache)
        total_size = sum(c.get("file_size", 0) for c in self.cache.values())
        # 按日期统计
        by_date = {}
        for c in self.cache.values():
            date = c.get("scan_time", "")[:10]
            by_date[date] = by_date.get(date, 0) + 1

        return {
            "total_cached": total,
            "total_file_size": total_size,
            "total_file_size_mb": round(total_size / (1024 * 1024), 2),
            "cache_file": self.cache_file,
            "by_date": by_date,
        }

    def check_batch(self, file_paths: List[str]) -> Tuple[List[str], List[str], Dict[str, Dict]]:
        """
        批量检查缓存状态
        返回: (需要扫描的文件列表, 已缓存的文件列表, 缓存结果映射)
        """
        to_scan = []
        cached_files = []
        cached_results = {}

        for fp in file_paths:
            if self.is_cached(fp):
                cached_files.append(fp)
                result = self.get_cache(fp)
                if result:
                    cached_results[fp] = result
            else:
                to_scan.append(fp)

        return to_scan, cached_files, cached_results
