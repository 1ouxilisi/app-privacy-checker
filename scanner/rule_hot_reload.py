"""
规则热更新机制 v11.0
功能：
- 规则文件变化监控（基于修改时间和文件哈希）
- 运行时动态重载规则，无需重启服务
- 规则版本管理
- 热更新回调通知
- 线程安全的规则访问
- 自动轮询 + 手动触发
"""
import os
import time
import hashlib
import threading
import logging
from datetime import datetime
from typing import List, Dict, Optional, Callable, Set
from scanner.rule_engine import RuleEngine

logger = logging.getLogger(__name__)


class RuleHotReloader:
    """规则热更新管理器"""

    def __init__(self, rules_dir: str = "", poll_interval: int = 30):
        """
        初始化热更新管理器

        Args:
            rules_dir: 规则目录
            poll_interval: 轮询间隔（秒），默认30秒
        """
        self.rules_dir = rules_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules"
        )
        self.poll_interval = poll_interval
        self._engine = RuleEngine(self.rules_dir)
        self._file_hashes: Dict[str, str] = {}
        self._file_mtimes: Dict[str, float] = {}
        self._version = 1
        self._last_reload = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._callbacks: List[Callable] = []
        self._lock = threading.RLock()
        self._poll_thread: Optional[threading.Thread] = None
        self._running = False
        self._init_file_state()

    def _init_file_state(self):
        """初始化文件状态（记录所有规则文件的哈希和修改时间）"""
        self._file_hashes.clear()
        self._file_mtimes.clear()
        if not os.path.exists(self.rules_dir):
            return
        for filename in os.listdir(self.rules_dir):
            if filename.endswith(".yaml") or filename.endswith(".yml"):
                filepath = os.path.join(self.rules_dir, filename)
                self._file_hashes[filename] = self._calculate_hash(filepath)
                self._file_mtimes[filename] = os.path.getmtime(filepath)

    @staticmethod
    def _calculate_hash(filepath: str) -> str:
        """计算文件 SHA-256 哈希"""
        h = hashlib.sha256()
        try:
            with open(filepath, "rb") as f:
                while True:
                    chunk = f.read(8192)
                    if not chunk:
                        break
                    h.update(chunk)
            return h.hexdigest()
        except Exception:
            return ""

    def _detect_changes(self) -> Dict[str, List[str]]:
        """
        检测规则文件变化

        Returns:
            {"added": [...], "modified": [...], "removed": [...]}
        """
        changes = {"added": [], "modified": [], "removed": []}
        if not os.path.exists(self.rules_dir):
            return changes

        current_files = set()
        for filename in os.listdir(self.rules_dir):
            if filename.endswith(".yaml") or filename.endswith(".yml"):
                current_files.add(filename)
                filepath = os.path.join(self.rules_dir, filename)
                current_hash = self._calculate_hash(filepath)
                current_mtime = os.path.getmtime(filepath)

                if filename not in self._file_hashes:
                    changes["added"].append(filename)
                elif current_hash != self._file_hashes[filename]:
                    changes["modified"].append(filename)

                self._file_hashes[filename] = current_hash
                self._file_mtimes[filename] = current_mtime

        # 检测删除的文件
        for filename in list(self._file_hashes.keys()):
            if filename not in current_files:
                changes["removed"].append(filename)
                del self._file_hashes[filename]
                del self._file_mtimes[filename]

        return changes

    def reload(self, force: bool = False) -> Dict:
        """
        重新加载规则

        Args:
            force: 是否强制重载（即使没有检测到变化）

        Returns:
            {"success": bool, "version": int, "rules_count": int, "changes": {...}, "message": str}
        """
        with self._lock:
            changes = self._detect_changes()
            has_changes = any(changes.values())

            if not has_changes and not force:
                return {
                    "success": True,
                    "version": self._version,
                    "rules_count": len(self._engine.rules),
                    "changes": changes,
                    "message": "无变化，未重载",
                    "reloaded": False,
                }

            try:
                new_engine = RuleEngine(self.rules_dir)
                old_count = len(self._engine.rules)
                new_count = len(new_engine.rules)
                self._engine = new_engine
                self._version += 1
                self._last_reload = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                # 触发回调
                for callback in self._callbacks:
                    try:
                        callback(self._version, new_count, changes)
                    except Exception as e:
                        logger.error(f"热更新回调执行失败: {e}")

                return {
                    "success": True,
                    "version": self._version,
                    "rules_count": new_count,
                    "old_count": old_count,
                    "changes": changes,
                    "message": f"规则重载成功: {old_count} -> {new_count} 条",
                    "reloaded": True,
                }
            except Exception as e:
                return {
                    "success": False,
                    "version": self._version,
                    "rules_count": len(self._engine.rules),
                    "changes": changes,
                    "message": f"规则重载失败: {str(e)}",
                    "reloaded": False,
                }

    def get_rules(self) -> List[Dict]:
        """获取当前规则列表（线程安全）"""
        with self._lock:
            return list(self._engine.rules)

    def get_engine(self) -> RuleEngine:
        """获取当前规则引擎（线程安全）"""
        with self._lock:
            return self._engine

    def get_status(self) -> Dict:
        """获取热更新状态"""
        with self._lock:
            return {
                "version": self._version,
                "rules_count": len(self._engine.rules),
                "rules_dir": self.rules_dir,
                "poll_interval": self.poll_interval,
                "last_reload": self._last_reload,
                "watching": self._running,
                "watched_files": len(self._file_hashes),
                "callbacks_count": len(self._callbacks),
            }

    def register_callback(self, callback: Callable):
        """
        注册热更新回调函数

        回调函数签名: callback(version: int, rules_count: int, changes: Dict)
        """
        with self._lock:
            self._callbacks.append(callback)

    def unregister_callback(self, callback: Callable):
        """注销热更新回调"""
        with self._lock:
            if callback in self._callbacks:
                self._callbacks.remove(callback)

    def start_watching(self):
        """启动后台轮询线程，自动检测规则文件变化并热更新"""
        if self._running:
            return
        self._running = True
        self._poll_thread = threading.Thread(target=self._poll_loop, daemon=True)
        self._poll_thread.start()
        logger.info(f"规则热更新轮询已启动，间隔 {self.poll_interval} 秒")

    def stop_watching(self):
        """停止后台轮询线程"""
        self._running = False
        if self._poll_thread:
            self._poll_thread.join(timeout=5)
            self._poll_thread = None
        logger.info("规则热更新轮询已停止")

    def _poll_loop(self):
        """后台轮询循环"""
        while self._running:
            try:
                result = self.reload(force=False)
                if result.get("reloaded"):
                    logger.info(f"规则热更新: {result['message']}")
            except Exception as e:
                logger.error(f"规则热更新轮询异常: {e}")
            time.sleep(self.poll_interval)

    def add_rule_file(self, filename: str, content: str) -> Dict:
        """
        添加新的规则文件

        Args:
            filename: 文件名（.yaml 或 .yml）
            content: 文件内容

        Returns:
            {"success": bool, "message": str}
        """
        if not filename.endswith(".yaml") and not filename.endswith(".yml"):
            return {"success": False, "message": "文件名必须以 .yaml 或 .yml 结尾"}

        filepath = os.path.join(self.rules_dir, filename)
        if os.path.exists(filepath):
            return {"success": False, "message": f"文件已存在: {filename}"}

        try:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)
            # 触发重载
            self.reload(force=True)
            return {"success": True, "message": f"规则文件已添加: {filename}"}
        except Exception as e:
            return {"success": False, "message": f"添加失败: {str(e)}"}

    def update_rule_file(self, filename: str, content: str) -> Dict:
        """
        更新规则文件内容

        Args:
            filename: 文件名
            content: 新内容

        Returns:
            {"success": bool, "message": str}
        """
        filepath = os.path.join(self.rules_dir, filename)
        if not os.path.exists(filepath):
            return {"success": False, "message": f"文件不存在: {filename}"}

        try:
            with open(filepath, "w", encoding="utf-8") as f:
                f.write(content)
            # 触发重载
            self.reload(force=True)
            return {"success": True, "message": f"规则文件已更新: {filename}"}
        except Exception as e:
            return {"success": False, "message": f"更新失败: {str(e)}"}

    def delete_rule_file(self, filename: str) -> Dict:
        """
        删除规则文件

        Args:
            filename: 文件名

        Returns:
            {"success": bool, "message": str}
        """
        filepath = os.path.join(self.rules_dir, filename)
        if not os.path.exists(filepath):
            return {"success": False, "message": f"文件不存在: {filename}"}

        try:
            os.remove(filepath)
            # 触发重载
            self.reload(force=True)
            return {"success": True, "message": f"规则文件已删除: {filename}"}
        except Exception as e:
            return {"success": False, "message": f"删除失败: {str(e)}"}

    def list_rule_files(self) -> List[Dict]:
        """列出所有规则文件信息"""
        files = []
        if not os.path.exists(self.rules_dir):
            return files
        for filename in sorted(os.listdir(self.rules_dir)):
            if filename.endswith(".yaml") or filename.endswith(".yml"):
                filepath = os.path.join(self.rules_dir, filename)
                files.append({
                    "filename": filename,
                    "size": os.path.getsize(filepath),
                    "modified": datetime.fromtimestamp(os.path.getmtime(filepath)).strftime("%Y-%m-%d %H:%M:%S"),
                    "hash": self._file_hashes.get(filename, "")[:16],
                })
        return files


# 全局单例
_hot_reloader_instance = None


def get_hot_reloader(rules_dir: str = "", poll_interval: int = 30) -> RuleHotReloader:
    """获取全局热更新管理器实例"""
    global _hot_reloader_instance
    if _hot_reloader_instance is None:
        _hot_reloader_instance = RuleHotReloader(rules_dir, poll_interval)
    return _hot_reloader_instance
