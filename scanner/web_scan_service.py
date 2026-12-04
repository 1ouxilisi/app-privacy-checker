"""
v19.6 Web扫描服务 - 真实APK/IPA扫描引擎集成
功能：异步扫描任务管理、状态查询、结果持久化、扫描进度
"""
import os
import sys
import json
import threading
import time
import logging
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

logger = logging.getLogger(__name__)


class ScanTask:
    """扫描任务"""

    def __init__(self, scan_id: str, file_path: str, scan_type: str = "full", depth: str = "normal"):
        self.scan_id = scan_id
        self.file_path = file_path
        self.scan_type = scan_type
        self.depth = depth
        self.status = "pending"  # pending/running/completed/failed
        self.progress = 0
        self.message = "等待扫描"
        self.created_at = datetime.now().isoformat()
        self.started_at = None
        self.completed_at = None
        self.result = None
        self.error = None
        self.filename = os.path.basename(file_path)
        self.platform = "iOS" if file_path.lower().endswith('.ipa') else "Android"

    def to_dict(self) -> Dict:
        return {
            "scan_id": self.scan_id,
            "filename": self.filename,
            "platform": self.platform,
            "scan_type": self.scan_type,
            "depth": self.depth,
            "status": self.status,
            "progress": self.progress,
            "message": self.message,
            "created_at": self.created_at,
            "started_at": self.started_at,
            "completed_at": self.completed_at,
            "error": self.error,
            "has_result": self.result is not None,
        }


class WebScanService:
    """Web扫描服务"""

    def __init__(self, results_dir: str = ""):
        self.results_dir = results_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scan_results'
        )
        os.makedirs(self.results_dir, exist_ok=True)
        self.tasks: Dict[str, ScanTask] = {}
        self._lock = threading.Lock()
        self._rules_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'rules')

    def submit_scan(self, file_path: str, scan_type: str = "full", depth: str = "normal") -> ScanTask:
        """提交扫描任务"""
        scan_id = datetime.now().strftime('%Y%m%d_%H%M%S_') + str(int(time.time() * 1000))[-4:]
        task = ScanTask(scan_id, file_path, scan_type, depth)

        with self._lock:
            self.tasks[scan_id] = task

        # 异步执行扫描
        thread = threading.Thread(target=self._run_scan, args=(task,), daemon=True)
        thread.start()

        logger.info(f"扫描任务已提交: {scan_id}, 文件: {task.filename}")
        return task

    def _run_scan(self, task: ScanTask):
        """执行扫描（在线程中运行）"""
        try:
            task.status = "running"
            task.started_at = datetime.now().isoformat()
            task.progress = 10
            task.message = "正在解析文件..."

            # 1. 创建扫描器
            from scanner.apk_scanner import APKScanner
            from scanner.ipa_scanner import IPAScanner

            if task.platform == "iOS":
                scanner = IPAScanner(task.file_path)
            else:
                scanner = APKScanner(task.file_path)

            task.progress = 30
            task.message = "正在提取应用信息..."

            # 2. 获取扫描数据
            scan_data = scanner.get_full_report_data()
            scan_data["file_path"] = task.file_path
            scan_data["scan_id"] = task.scan_id

            task.progress = 50
            task.message = "正在运行规则检测..."

            # 3. 运行规则引擎
            from scanner.rule_engine import RuleEngine
            engine = RuleEngine(self._rules_dir)
            results = engine.run(scan_data)
            summary = engine.summarize(results)

            task.progress = 70
            task.message = "正在生成安全检测..."

            # 4. 安全检测（v15模块，可选）
            security_results = self._run_security_scan(task.file_path, scan_data)

            task.progress = 90
            task.message = "正在整理结果..."

            # 5. 整理结果
            full_result = {
                "scan_id": task.scan_id,
                "filename": task.filename,
                "platform": task.platform,
                "scan_type": task.scan_type,
                "depth": task.depth,
                "scan_data": scan_data,
                "results": results,
                "summary": summary,
                "security": security_results,
                "scanned_at": datetime.now().isoformat(),
            }

            task.progress = 92
            task.message = "正在生成命中结构与整改计划..."

            # 5.5 命中结构分析 + 误报过滤（本地规则，未配置 LLM 时不做大模型分析）
            ai_analysis = None
            fp_filtered = None
            try:
                from scanner.ai_config import get_ai_config
                ai_config = get_ai_config()

                if ai_config.is_fp_filter_enabled():
                    from scanner.ai_filter import get_fp_filter
                    fp_filter = get_fp_filter(ai_config.get_llm_config() if ai_config.is_llm_enabled() else None)
                    fp_filtered = fp_filter.filter_results(full_result)
                    if fp_filtered:
                        full_result["results"] = fp_filtered.get("filtered_results", results)
                        full_result["fp_filter"] = {
                            "stats": fp_filtered.get("fp_stats", {}),
                            "summary": fp_filtered.get("filter_summary", "")
                        }

                if ai_config.is_analysis_enabled():
                    from scanner.ai_analyzer import get_ai_analyzer
                    analyzer = get_ai_analyzer(ai_config.get_llm_config() if ai_config.is_llm_enabled() else None)
                    ai_analysis = analyzer.analyze(full_result)
                    full_result["ai_analysis"] = ai_analysis

                logger.info(f"[分析] 命中结构分析完成: {task.scan_id}")
            except Exception as e:
                logger.warning(f"[分析] 命中结构分析失败（不影响核心扫描）: {e}")

            task.result = full_result
            task.status = "completed"
            task.completed_at = datetime.now().isoformat()
            task.progress = 100
            task.message = "扫描完成"
            # 6. 持久化结果
            self._save_result(task)

            logger.info(f"扫描完成: {task.scan_id}, 高{summary.get('high',0)} 中{summary.get('medium',0)} 低{summary.get('low',0)}")

        except Exception as e:
            task.status = "failed"
            task.error = str(e)
            task.message = f"扫描失败: {e}"
            task.completed_at = datetime.now().isoformat()
            logger.error(f"扫描失败: {task.scan_id}, 错误: {e}", exc_info=True)

    def _run_security_scan(self, file_path: str, scan_data: Dict) -> Dict:
        """运行安全检测（v15模块，降级处理）"""
        security = {}
        try:
            # 硬编码检测
            try:
                from scanner.hardcoded_secrets import get_hardcoded_secret_detector
                detector = get_hardcoded_secret_detector()
                if os.path.isdir(file_path):
                    sec_result = detector.scan_directory(file_path)
                else:
                    sec_result = detector.scan_file(file_path)
                security['hardcoded_secrets'] = sec_result
            except Exception as e:
                security['hardcoded_secrets'] = {"error": str(e), "findings": []}

            # 漏洞扫描（基于组件）
            try:
                from scanner.vulnerability_scanner import VulnerabilityScanner
                vs = VulnerabilityScanner()
                components = scan_data.get('components', scan_data.get('dependencies', []))
                vuln_result = vs.scan_components(components) if hasattr(vs, 'scan_components') else {}
                security['vulnerabilities'] = vuln_result
            except Exception as e:
                security['vulnerabilities'] = {"error": str(e)}

        except Exception as e:
            security['error'] = str(e)

        return security

    def _save_result(self, task: ScanTask):
        """保存扫描结果到文件"""
        if not task.result:
            return
        result_file = os.path.join(self.results_dir, f"{task.scan_id}.json")
        try:
            with open(result_file, 'w', encoding='utf-8') as f:
                json.dump(task.result, f, ensure_ascii=False, indent=2, default=str)
        except Exception as e:
            logger.error(f"保存扫描结果失败: {e}")

    def get_task(self, scan_id: str) -> Optional[ScanTask]:
        """获取扫描任务"""
        with self._lock:
            return self.tasks.get(scan_id)

    def get_task_status(self, scan_id: str) -> Optional[Dict]:
        """获取任务状态（字典格式）"""
        task = self.get_task(scan_id)
        if not task:
            return None
        return task.to_dict()

    def get_task_result(self, scan_id: str) -> Optional[Dict]:
        """获取扫描结果"""
        task = self.get_task(scan_id)
        if not task or not task.result:
            # 尝试从文件加载
            result_file = os.path.join(self.results_dir, f"{scan_id}.json")
            if os.path.exists(result_file):
                try:
                    with open(result_file, 'r', encoding='utf-8') as f:
                        return json.load(f)
                except Exception:
                    pass
            return None
        return task.result

    def list_tasks(self, limit: int = 20) -> List[Dict]:
        """列出最近的扫描任务"""
        with self._lock:
            tasks = sorted(self.tasks.values(), key=lambda t: t.created_at, reverse=True)
            return [t.to_dict() for t in tasks[:limit]]

    def get_stats(self) -> Dict:
        """获取扫描统计"""
        with self._lock:
            total = len(self.tasks)
            completed = sum(1 for t in self.tasks.values() if t.status == 'completed')
            running = sum(1 for t in self.tasks.values() if t.status == 'running')
            failed = sum(1 for t in self.tasks.values() if t.status == 'failed')
            pending = sum(1 for t in self.tasks.values() if t.status == 'pending')

            total_issues = 0
            high_issues = 0
            for t in self.tasks.values():
                if t.result and 'summary' in t.result:
                    s = t.result['summary']
                    total_issues += s.get('total', 0)
                    high_issues += s.get('high', 0)

            return {
                "total_tasks": total,
                "completed": completed,
                "running": running,
                "failed": failed,
                "pending": pending,
                "total_issues": total_issues,
                "high_issues": high_issues,
            }


# 全局单例
_scan_service_instance = None


def get_web_scan_service() -> WebScanService:
    """获取全局Web扫描服务实例"""
    global _scan_service_instance
    if _scan_service_instance is None:
        _scan_service_instance = WebScanService()
    return _scan_service_instance
