"""
扫描任务队列管理器
支持大批量扫描任务的管理、暂停、继续、进度持久化
"""
import os
import json
import time
import threading
from datetime import datetime
from enum import Enum

_ID_LOCK = threading.Lock()
_LAST_ID = 0


def _next_task_id():
    """毫秒时间戳做 id，但要单调且唯一。

    只用 int(time.time() * 1000)：同一毫秒内连续加两个任务就撞号，
    remove_task 按 id 过滤会把两条一起删掉；队列并发默认 3，批量提交必现。
    """
    global _LAST_ID
    with _ID_LOCK:
        n = int(time.time() * 1000)
        if n <= _LAST_ID:
            n = _LAST_ID + 1
        _LAST_ID = n
    return n


class TaskStatus(Enum):
    PENDING = "pending"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    SKIPPED = "skipped"


class ScanTask:
    """单个扫描任务"""
    def __init__(self, file_path, task_id=None):
        self.id = task_id if task_id is not None else _next_task_id()
        self.file_path = file_path
        self.file_name = os.path.basename(file_path)
        self.status = TaskStatus.PENDING
        self.progress = 0
        self.result = None
        self.error = None
        self.created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.started_at = None
        self.completed_at = None
        self.duration = 0

    def to_dict(self):
        return {
            "id": self.id,
            "file_path": self.file_path,
            "file_name": self.file_name,
            "status": self.status.value,
            "progress": self.progress,
            "error": self.error,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration": self.duration,
        }


class TaskQueue:
    """扫描任务队列"""

    def __init__(self, state_file=None):
        self.tasks = []
        self.current_index = -1
        self.is_paused = False
        self.is_running = False
        self.state_file = state_file or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "task_queue.json"
        )
        self._load_state()

    def add_task(self, file_path):
        """添加任务"""
        task = ScanTask(file_path)
        self.tasks.append(task)
        self._save_state()
        return task

    def add_tasks(self, file_paths):
        """批量添加任务"""
        tasks = []
        for f in file_paths:
            tasks.append(self.add_task(f))
        return tasks

    def remove_task(self, task_id):
        """移除任务"""
        self.tasks = [t for t in self.tasks if t.id != task_id]
        self._save_state()

    def clear(self):
        """清空队列"""
        self.tasks.clear()
        self.current_index = -1
        self._save_state()

    def get_next_task(self):
        """获取下一个待执行的任务"""
        for i, task in enumerate(self.tasks):
            if task.status == TaskStatus.PENDING:
                self.current_index = i
                return task
        return None

    def start_task(self, task):
        """标记任务开始"""
        task.status = TaskStatus.RUNNING
        task.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.is_running = True
        self._save_state()

    def complete_task(self, task, result):
        """标记任务完成"""
        task.status = TaskStatus.COMPLETED
        task.result = result
        task.progress = 100
        task.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        if task.started_at:
            try:
                start = datetime.strptime(task.started_at, "%Y-%m-%d %H:%M:%S")
                end = datetime.strptime(task.completed_at, "%Y-%m-%d %H:%M:%S")
                task.duration = (end - start).total_seconds()
            except Exception:
                pass
        self._save_state()

    def fail_task(self, task, error):
        """标记任务失败"""
        task.status = TaskStatus.FAILED
        task.error = str(error)
        task.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self._save_state()

    def pause(self):
        """暂停队列"""
        self.is_paused = True
        self._save_state()

    def resume(self):
        """继续队列"""
        self.is_paused = False
        self._save_state()

    def get_statistics(self):
        """获取队列统计"""
        stats = {
            "total": len(self.tasks),
            "pending": sum(1 for t in self.tasks if t.status == TaskStatus.PENDING),
            "running": sum(1 for t in self.tasks if t.status == TaskStatus.RUNNING),
            "completed": sum(1 for t in self.tasks if t.status == TaskStatus.COMPLETED),
            "failed": sum(1 for t in self.tasks if t.status == TaskStatus.FAILED),
            "is_paused": self.is_paused,
            "is_running": self.is_running,
        }
        stats["progress"] = int((stats["completed"] + stats["failed"]) / stats["total"] * 100) if stats["total"] > 0 else 0
        return stats

    def get_all_tasks(self):
        """获取所有任务（用于UI展示）"""
        return [t.to_dict() for t in self.tasks]

    def _save_state(self):
        """保存队列状态到文件"""
        try:
            data = {
                "tasks": [t.to_dict() for t in self.tasks],
                "current_index": self.current_index,
                "is_paused": self.is_paused,
                "saved_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            }
            with open(self.state_file, "w", encoding="utf-8") as f:
                json.dump(data, f, ensure_ascii=False, indent=2)
        except Exception:
            pass

    def _load_state(self):
        """从文件加载队列状态"""
        try:
            if os.path.exists(self.state_file):
                with open(self.state_file, "r", encoding="utf-8") as f:
                    data = json.load(f)
                # 只恢复未完成的任务（已完成的结果不保存，避免文件过大）
                for t_data in data.get("tasks", []):
                    if t_data.get("status") in ("pending", "running"):
                        task = ScanTask(t_data["file_path"], t_data["id"])
                        task.status = TaskStatus(t_data["status"])
                        self.tasks.append(task)
                # 恢复历史的 id 也算"已用过"，否则重启后新任务可能撞上旧 id
                global _LAST_ID
                used = [t.id for t in self.tasks if isinstance(t.id, int)]
                if used:
                    with _ID_LOCK:
                        _LAST_ID = max([_LAST_ID] + used)
                self.is_paused = data.get("is_paused", False)
        except Exception:
            pass
