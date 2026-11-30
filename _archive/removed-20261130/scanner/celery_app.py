"""
Celery Worker 启动脚本 v12.0
用法:
    celery -A scanner.celery_app worker --loglevel=info --concurrency=4
    或: python -m scanner.celery_app worker --loglevel=info
"""
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.distributed_worker import get_distributed_scanner

# 获取 Celery 应用
scanner = get_distributed_scanner()
celery_app = scanner.celery_app

# 确保任务已注册
if celery_app:
    scanner._register_tasks()

if __name__ == "__main__":
    if celery_app:
        celery_app.start()
    else:
        print("Celery 未安装，请运行: pip install celery redis")
        sys.exit(1)
