"""
分布式任务队列模块 v12.0
基于 Redis + Celery 的分布式扫描任务队列，支持横向扩展。
功能：
- Celery 应用配置
- Redis 连接抽象（支持无 Redis 时的本地降级）
- 分布式扫描任务定义
- Worker 启动脚本
- 任务状态查询和结果获取
- 批量任务分发
"""
import os
import sys
import json
import time
import logging
from datetime import datetime
from typing import List, Dict, Optional, Any, Callable
from enum import Enum

logger = logging.getLogger(__name__)

# 尝试导入 Celery 和 Redis
try:
    from celery import Celery
    from celery.result import AsyncResult
    CELERY_AVAILABLE = True
except ImportError:
    CELERY_AVAILABLE = False
    logger.warning("Celery 未安装，分布式功能不可用，将使用本地模式")

try:
    import redis
    REDIS_AVAILABLE = True
except ImportError:
    REDIS_AVAILABLE = False
    logger.warning("Redis 未安装，分布式功能不可用")


class TaskStatus(Enum):
    """任务状态"""
    PENDING = "pending"
    STARTED = "started"
    RUNNING = "running"
    SUCCESS = "success"
    FAILURE = "failure"
    REVOKED = "revoked"
    RETRY = "retry"


class DistributedScanner:
    """分布式扫描器"""

    def __init__(self, broker_url: str = None, backend_url: str = None):
        """
        初始化分布式扫描器

        Args:
            broker_url: Celery broker URL（Redis/RabbitMQ）
            backend_url: 结果后端 URL
        """
        self.broker_url = broker_url or os.environ.get("CELERY_BROKER_URL", "redis://localhost:6379/0")
        self.backend_url = backend_url or os.environ.get("CELERY_RESULT_BACKEND", "redis://localhost:6379/1")
        self._celery_app = None
        self._local_tasks: Dict[str, Dict] = {}
        self._local_task_counter = 0

    @property
    def celery_app(self):
        """获取或创建 Celery 应用"""
        if self._celery_app is None and CELERY_AVAILABLE:
            self._celery_app = Celery(
                "app_privacy_checker",
                broker=self.broker_url,
                backend=self.backend_url,
            )
            self._celery_app.conf.update(
                task_serializer="json",
                accept_content=["json"],
                result_serializer="json",
                timezone="Asia/Shanghai",
                enable_utc=True,
                task_track_started=True,
                task_time_limit=3600,  # 1小时超时
                task_soft_time_limit=3000,
                worker_prefetch_multiplier=1,
                worker_max_tasks_per_child=100,
                result_expires=86400,  # 24小时过期
            )
            self._register_tasks()
        return self._celery_app

    def _register_tasks(self):
        """注册 Celery 任务"""
        if not self._celery_app:
            return

        @self._celery_app.task(name="scan.apk", bind=True, max_retries=3)
        def scan_apk_task(self, file_path: str, options: Dict = None) -> Dict:
            """扫描 APK 任务"""
            return _execute_scan(file_path, "android", options or {})

        @self._celery_app.task(name="scan.ipa", bind=True, max_retries=3)
        def scan_ipa_task(self, file_path: str, options: Dict = None) -> Dict:
            """扫描 IPA 任务"""
            return _execute_scan(file_path, "ios", options or {})

        @self._celery_app.task(name="scan.batch")
        def scan_batch_task(file_paths: List[str], options: Dict = None) -> List[Dict]:
            """批量扫描任务"""
            results = []
            for fp in file_paths:
                try:
                    platform = "ios" if fp.endswith(".ipa") else "android"
                    results.append(_execute_scan(fp, platform, options or {}))
                except Exception as e:
                    results.append({"file_path": fp, "error": str(e), "success": False})
            return results

        self._scan_apk_task = scan_apk_task
        self._scan_ipa_task = scan_ipa_task
        self._scan_batch_task = scan_batch_task

    def is_available(self) -> bool:
        """检查分布式功能是否可用"""
        return CELERY_AVAILABLE and REDIS_AVAILABLE

    def submit_scan(self, file_path: str, platform: str = "auto",
                    priority: int = 0, options: Dict = None) -> Dict:
        """
        提交扫描任务

        Args:
            file_path: 文件路径
            platform: 平台（android/ios/auto）
            priority: 优先级（0=普通，1=高）
            options: 扫描选项

        Returns:
            {"task_id": str, "status": str, "mode": str}
        """
        if platform == "auto":
            platform = "ios" if file_path.lower().endswith(".ipa") else "android"

        if self.is_available():
            return self._submit_celery_task(file_path, platform, priority, options)
        else:
            return self._submit_local_task(file_path, platform, options)

    def _submit_celery_task(self, file_path: str, platform: str,
                             priority: int, options: Dict) -> Dict:
        """提交 Celery 任务"""
        try:
            if platform == "android":
                task = self._scan_apk_task.apply_async(
                    args=[file_path, options], priority=priority
                )
            else:
                task = self._scan_ipa_task.apply_async(
                    args=[file_path, options], priority=priority
                )
            return {
                "task_id": task.id,
                "status": TaskStatus.PENDING.value,
                "mode": "distributed",
                "message": "任务已提交到分布式队列",
            }
        except Exception as e:
            logger.error(f"Celery 任务提交失败，降级到本地模式: {e}")
            return self._submit_local_task(file_path, platform, options)

    def _submit_local_task(self, file_path: str, platform: str, options: Dict) -> Dict:
        """本地模式提交任务（同步执行）"""
        self._local_task_counter += 1
        task_id = f"local_{datetime.now().strftime('%Y%m%d%H%M%S')}_{self._local_task_counter}"

        try:
            result = _execute_scan(file_path, platform, options or {})
            self._local_tasks[task_id] = {
                "task_id": task_id,
                "status": TaskStatus.SUCCESS.value,
                "result": result,
                "mode": "local",
            }
            return {
                "task_id": task_id,
                "status": TaskStatus.SUCCESS.value,
                "mode": "local",
                "message": "本地扫描完成",
            }
        except Exception as e:
            self._local_tasks[task_id] = {
                "task_id": task_id,
                "status": TaskStatus.FAILURE.value,
                "error": str(e),
                "mode": "local",
            }
            return {
                "task_id": task_id,
                "status": TaskStatus.FAILURE.value,
                "mode": "local",
                "error": str(e),
            }

    def get_task_status(self, task_id: str) -> Dict:
        """
        获取任务状态

        Returns:
            {"task_id": str, "status": str, "result": dict, "error": str}
        """
        # 本地任务
        if task_id in self._local_tasks:
            return self._local_tasks[task_id]

        # Celery 任务
        if self.is_available() and self.celery_app:
            try:
                result = AsyncResult(task_id, app=self.celery_app)
                status = result.status
                response = {
                    "task_id": task_id,
                    "status": status.lower(),
                    "mode": "distributed",
                }
                if status == "SUCCESS":
                    response["result"] = result.result
                elif status == "FAILURE":
                    response["error"] = str(result.result)
                return response
            except Exception as e:
                return {"task_id": task_id, "status": "unknown", "error": str(e)}

        return {"task_id": task_id, "status": "unknown", "error": "任务不存在"}

    def submit_batch(self, file_paths: List[str], options: Dict = None) -> Dict:
        """
        提交批量扫描任务

        Returns:
            {"task_id": str, "file_count": int, "mode": str}
        """
        if self.is_available() and self._scan_batch_task:
            try:
                task = self._scan_batch_task.apply_async(args=[file_paths, options or {}])
                return {
                    "task_id": task.id,
                    "file_count": len(file_paths),
                    "mode": "distributed",
                    "message": "批量任务已提交",
                }
            except Exception as e:
                logger.error(f"批量任务提交失败: {e}")

        # 本地模式逐个执行
        results = []
        for fp in file_paths:
            platform = "ios" if fp.lower().endswith(".ipa") else "android"
            try:
                results.append(_execute_scan(fp, platform, options or {}))
            except Exception as e:
                results.append({"file_path": fp, "error": str(e), "success": False})

        return {
            "task_id": f"local_batch_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "file_count": len(file_paths),
            "mode": "local",
            "results": results,
        }

    def get_worker_status(self) -> Dict:
        """获取 Worker 状态（需要 Celery）"""
        if not self.is_available() or not self.celery_app:
            return {"available": False, "message": "分布式功能不可用"}

        try:
            inspect = self.celery_app.control.inspect()
            active = inspect.active() or {}
            scheduled = inspect.scheduled() or {}
            reserved = inspect.reserved() or {}

            workers = []
            for worker_name in set(list(active.keys()) + list(scheduled.keys()) + list(reserved.keys())):
                workers.append({
                    "name": worker_name,
                    "active_tasks": len(active.get(worker_name, [])),
                    "scheduled_tasks": len(scheduled.get(worker_name, [])),
                    "reserved_tasks": len(reserved.get(worker_name, [])),
                })

            return {
                "available": True,
                "workers_count": len(workers),
                "workers": workers,
            }
        except Exception as e:
            return {"available": False, "error": str(e)}


def _execute_scan(file_path: str, platform: str, options: Dict) -> Dict:
    """
    执行扫描（内部函数，被 Celery 任务调用）

    注意：此函数在 Worker 进程中执行，需要确保所有依赖在 Worker 环境中可用。
    """
    start_time = time.time()

    try:
        sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

        if platform == "android":
            from scanner.apk_scanner import APKScanner
            scanner = APKScanner()
            scan_data = scanner.scan(file_path)
        else:
            from scanner.ipa_scanner import IPAScanner
            scanner = IPAScanner()
            scan_data = scanner.scan(file_path)

        # 规则引擎检测
        from scanner.rule_engine import RuleEngine
        engine = RuleEngine()
        results, summary = engine.scan(scan_data)

        duration = time.time() - start_time

        return {
            "success": True,
            "file_path": file_path,
            "platform": platform,
            "scan_data": scan_data,
            "results": results,
            "summary": summary,
            "duration": round(duration, 2),
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }
    except Exception as e:
        duration = time.time() - start_time
        return {
            "success": False,
            "file_path": file_path,
            "platform": platform,
            "error": str(e),
            "duration": round(duration, 2),
        }


# 全局单例
_distributed_instance = None


def get_distributed_scanner(broker_url: str = None) -> DistributedScanner:
    """获取全局分布式扫描器实例"""
    global _distributed_instance
    if _distributed_instance is None:
        _distributed_instance = DistributedScanner(broker_url)
    return _distributed_instance
