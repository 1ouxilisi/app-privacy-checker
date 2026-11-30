"""
扫描任务优先级调度器 v11.0
功能：
- 优先级队列（高/中/低优先级）
- 并发控制（同时运行的任务数限制）
- 任务调度器（自动从队列取任务执行）
- 任务状态管理
- 任务取消/暂停/继续
- 任务统计
"""
import os
import time
import threading
import logging
from datetime import datetime
from typing import List, Dict, Optional, Callable
from queue import PriorityQueue
from enum import Enum

logger = logging.getLogger(__name__)


class TaskPriority(Enum):
    """任务优先级"""
    HIGH = 0      # 高优先级（立即执行）
    MEDIUM = 1    # 中优先级（正常排队）
    LOW = 2       # 低优先级（空闲时执行）


class TaskStatus(Enum):
    """任务状态"""
    PENDING = "pending"       # 等待中
    RUNNING = "running"       # 运行中
    COMPLETED = "completed"   # 已完成
    FAILED = "failed"         # 失败
    CANCELLED = "cancelled"   # 已取消
    PAUSED = "paused"         # 已暂停


class ScanTask:
    """扫描任务"""

    def __init__(self, task_id: str, file_path: str, priority: TaskPriority = TaskPriority.MEDIUM,
                 callback: Callable = None, user_id: str = None):
        self.task_id = task_id
        self.file_path = file_path
        self.priority = priority
        self.callback = callback
        self.user_id = user_id
        self.status = TaskStatus.PENDING
        self.progress = 0
        self.result = None
        self.error = None
        self.created_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
        self.started_at = None
        self.completed_at = None
        self.duration = None
        self._cancel_event = threading.Event()

    def to_dict(self) -> Dict:
        return {
            "task_id": self.task_id,
            "file_path": self.file_path,
            "filename": os.path.basename(self.file_path),
            "priority": self.priority.name,
            "priority_value": self.priority.value,
            "status": self.status.value,
            "progress": self.progress,
            "user_id": self.user_id,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "duration": self.duration,
            "error": self.error,
        }

    def cancel(self):
        """请求取消任务"""
        self._cancel_event.set()
        self.status = TaskStatus.CANCELLED

    def is_cancelled(self) -> bool:
        return self._cancel_event.is_set()


class TaskScheduler:
    """任务优先级调度器"""

    def __init__(self, max_concurrent: int = 2, scan_function: Callable = None):
        """
        初始化调度器

        Args:
            max_concurrent: 最大并发任务数
            scan_function: 扫描函数，签名: scan_function(file_path, task) -> result
        """
        self.max_concurrent = max_concurrent
        self.scan_function = scan_function
        self._queue = PriorityQueue()
        self._tasks: Dict[str, ScanTask] = {}
        self._running_tasks: Dict[str, threading.Thread] = {}
        self._lock = threading.RLock()
        self._scheduler_thread: Optional[threading.Thread] = None
        self._running = False
        self._task_counter = 0

    def add_task(self, file_path: str, priority: TaskPriority = TaskPriority.MEDIUM,
                 callback: Callable = None, user_id: str = None) -> str:
        """
        添加任务到队列

        Returns:
            task_id
        """
        with self._lock:
            self._task_counter += 1
            task_id = f"task_{datetime.now().strftime('%Y%m%d%H%M%S')}_{self._task_counter}"
            task = ScanTask(task_id, file_path, priority, callback, user_id)
            self._tasks[task_id] = task
            # PriorityQueue 按 (priority_value, task_id) 排序，task_id 确保同优先级按添加顺序
            self._queue.put((priority.value, task_id))
            logger.info(f"任务已添加: {task_id} (优先级: {priority.name}, 文件: {os.path.basename(file_path)})")
            return task_id

    def _scheduler_loop(self):
        """调度器主循环"""
        while self._running:
            try:
                with self._lock:
                    running_count = len(self._running_tasks)

                if running_count >= self.max_concurrent:
                    time.sleep(0.5)
                    continue

                if self._queue.empty():
                    time.sleep(0.5)
                    continue

                # 取下一个任务
                priority_value, task_id = self._queue.get_nowait()
                with self._lock:
                    task = self._tasks.get(task_id)
                    if not task or task.status != TaskStatus.PENDING:
                        continue
                    if task.is_cancelled():
                        task.status = TaskStatus.CANCELLED
                        continue

                    task.status = TaskStatus.RUNNING
                    task.started_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

                    # 启动工作线程
                    worker = threading.Thread(target=self._execute_task, args=(task,), daemon=True)
                    self._running_tasks[task_id] = worker
                    worker.start()

            except Exception as e:
                logger.error(f"调度器异常: {e}")
                time.sleep(1)

    def _execute_task(self, task: ScanTask):
        """执行任务"""
        try:
            logger.info(f"任务开始执行: {task.task_id}")

            if self.scan_function:
                result = self.scan_function(task.file_path, task)
                task.result = result
            else:
                # 默认模拟执行
                for i in range(10):
                    if task.is_cancelled():
                        break
                    task.progress = (i + 1) * 10
                    time.sleep(0.5)
                task.result = {"success": True, "message": "模拟扫描完成"}

            if task.is_cancelled():
                task.status = TaskStatus.CANCELLED
            else:
                task.status = TaskStatus.COMPLETED
                task.progress = 100

        except Exception as e:
            task.status = TaskStatus.FAILED
            task.error = str(e)
            logger.error(f"任务执行失败: {task.task_id}, 错误: {e}")
        finally:
            task.completed_at = datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            if task.started_at:
                try:
                    start = datetime.strptime(task.started_at, "%Y-%m-%d %H:%M:%S")
                    end = datetime.strptime(task.completed_at, "%Y-%m-%d %H:%M:%S")
                    task.duration = str(end - start)
                except Exception:
                    pass

            # 从运行列表移除
            with self._lock:
                self._running_tasks.pop(task.task_id, None)

            # 执行回调
            if task.callback:
                try:
                    task.callback(task.to_dict())
                except Exception as e:
                    logger.error(f"任务回调执行失败: {e}")

            logger.info(f"任务完成: {task.task_id}, 状态: {task.status.value}")

    def start(self):
        """启动调度器"""
        if self._running:
            return
        self._running = True
        self._scheduler_thread = threading.Thread(target=self._scheduler_loop, daemon=True)
        self._scheduler_thread.start()
        logger.info(f"任务调度器已启动，最大并发: {self.max_concurrent}")

    def stop(self, wait: bool = True, timeout: int = 30):
        """停止调度器"""
        self._running = False
        if self._scheduler_thread:
            self._scheduler_thread.join(timeout=5)
            self._scheduler_thread = None

        if wait:
            deadline = time.time() + timeout
            while self._running_tasks and time.time() < deadline:
                time.sleep(0.5)

            # 取消所有运行中的任务
            with self._lock:
                for task in self._tasks.values():
                    if task.status == TaskStatus.RUNNING:
                        task.cancel()

        logger.info("任务调度器已停止")

    def cancel_task(self, task_id: str) -> bool:
        """取消任务"""
        with self._lock:
            task = self._tasks.get(task_id)
            if not task:
                return False
            if task.status in [TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED]:
                return False
            task.cancel()
            return True

    def get_task(self, task_id: str) -> Optional[Dict]:
        """获取任务信息"""
        with self._lock:
            task = self._tasks.get(task_id)
            return task.to_dict() if task else None

    def list_tasks(self, status: TaskStatus = None, limit: int = 100) -> List[Dict]:
        """列出任务"""
        with self._lock:
            tasks = list(self._tasks.values())
            if status:
                tasks = [t for t in tasks if t.status == status]
            tasks.sort(key=lambda t: t.created_at, reverse=True)
            return [t.to_dict() for t in tasks[:limit]]

    def get_stats(self) -> Dict:
        """获取调度器统计"""
        with self._lock:
            stats = {
                "total_tasks": len(self._tasks),
                "running": sum(1 for t in self._tasks.values() if t.status == TaskStatus.RUNNING),
                "pending": sum(1 for t in self._tasks.values() if t.status == TaskStatus.PENDING),
                "completed": sum(1 for t in self._tasks.values() if t.status == TaskStatus.COMPLETED),
                "failed": sum(1 for t in self._tasks.values() if t.status == TaskStatus.FAILED),
                "cancelled": sum(1 for t in self._tasks.values() if t.status == TaskStatus.CANCELLED),
                "max_concurrent": self.max_concurrent,
                "queue_size": self._queue.qsize(),
                "running": len(self._running_tasks),
            }
            return stats

    def clear_completed(self):
        """清理已完成的任务"""
        with self._lock:
            to_remove = [tid for tid, t in self._tasks.items()
                         if t.status in [TaskStatus.COMPLETED, TaskStatus.FAILED, TaskStatus.CANCELLED]]
            for tid in to_remove:
                del self._tasks[tid]
            logger.info(f"已清理 {len(to_remove)} 个已完成任务")


# 全局单例
_scheduler_instance = None


def get_task_scheduler(max_concurrent: int = 2, scan_function: Callable = None) -> TaskScheduler:
    """获取全局任务调度器实例"""
    global _scheduler_instance
    if _scheduler_instance is None:
        _scheduler_instance = TaskScheduler(max_concurrent, scan_function)
    return _scheduler_instance
