"""
v19.24 Web扫描服务 - 真实APK/IPA扫描引擎集成
功能：异步扫描任务管理、状态查询、结果持久化、扫描进度
"""
import os
import re
import sys
import json
import threading
import time
import logging
from datetime import datetime
from typing import Dict, List, Optional
from collections import defaultdict

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

from scanner.version import __version__  # noqa: E402  版本单一来源

logger = logging.getLogger(__name__)


class ScanTask:
    """扫描任务"""

    def __init__(self, scan_id: str, file_path: str, scan_type: str = "full", depth: str = "normal",
                 display_name: str = ""):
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
        # 结果落盘后 result 会被释放，summary 常驻内存供状态/列表/统计使用
        self.summary = {}
        self.error = None
        # 落盘用的文件名带随机前缀防并发覆盖，展示名仍是用户上传时的原名
        self.filename = display_name or os.path.basename(file_path)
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
            # 结果写盘后会从内存释放，所以"有没有结果"看 summary 与内存里的对象
            "has_result": self.result is not None or bool(self.summary),
            # 刚扫完的任务也带 summary：v19.23 之前只有磁盘恢复出来的任务有，
            # 于是"刚扫完 total 为空、重启后才出现数字"，前端拿不到计数。
            "summary": self.summary or {},
            "from_disk": False,
        }


class WebScanService:
    """Web扫描服务"""

    # 结果保留个数：每份结果 1–2 MB，跑久了 scan_results/ 会一直长。
    # 只清理 scan_id 格式（YYYYMMDD_HHMMSS_xxxx）的 json，同目录其他文件一律不动。
    KEEP_RESULTS = int(os.environ.get("PRIVACY_CHECKER_KEEP_RESULTS", "50"))
    # 上传包是客户的 APK，扫完就该删，没有理由在磁盘上过夜。
    # 排查问题时可设 PRIVACY_CHECKER_KEEP_UPLOADS=1 保留。
    KEEP_UPLOADS = os.environ.get("PRIVACY_CHECKER_KEEP_UPLOADS", "0").strip().lower() in ("1", "true", "yes")
    # 并发上限：对外说的是"4C8G 约 3 并发"（单次 standard 峰值内存约 650 MB），
    # 但此前是每来一个请求就开一个线程，没有任何上限——十个人同时传包就能把机器打爆。
    MAX_CONCURRENCY = max(1, int(os.environ.get("PRIVACY_CHECKER_MAX_CONCURRENCY", "3")))
    # 内存里保留的任务条数（元信息 + summary，交通里程表用，不含结果）
    MAX_TASKS_IN_MEMORY = 200
    _SCAN_ID_RE = re.compile(r"^\d{8}_\d{6}_\d+$")

    def __init__(self, results_dir: str = ""):
        self.results_dir = results_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'scan_results'
        )
        os.makedirs(self.results_dir, exist_ok=True)
        self.tasks: Dict[str, ScanTask] = {}
        self._lock = threading.Lock()
        self._slots = threading.Semaphore(self.MAX_CONCURRENCY)
        self._waiting = 0
        # 服务重启后内存任务表清空，但结果还在盘上：磁盘摘要缓存（scan_id -> (mtime, dict)）
        self._disk_cache: Dict[str, tuple] = {}
        self._rules_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'rules')
        self.upload_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'uploads')
        # 上次进程留下的包：服务重启后没人再需要它们（结果已落盘），一并清掉
        self._prune_uploads()

    def _prune_uploads(self) -> list:
        """启动时清空 uploads/（不删目录本身）。KEEP_UPLOADS 为真时不动。"""
        if self.KEEP_UPLOADS or not os.path.isdir(self.upload_dir):
            return []
        removed = []
        for name in os.listdir(self.upload_dir):
            p = os.path.join(self.upload_dir, name)
            if os.path.isfile(p):
                try:
                    os.remove(p)
                    removed.append(name)
                except OSError:
                    pass
        if removed:
            logger.info(f"清理了 {len(removed)} 个上次遗留的上传包")
        return removed

    def _release_upload(self, task: ScanTask) -> bool:
        """扫描结束（成功或失败）就删掉这次上传的包。"""
        if self.KEEP_UPLOADS:
            return False
        p = getattr(task, 'file_path', '') or ''
        if not p or not os.path.isfile(p):
            return False
        try:
            os.remove(p)
            logger.info(f"已删除上传包: {os.path.basename(p)}")
            return True
        except OSError as e:
            logger.warning(f"删除上传包失败: {e}")
            return False

    def _enter_queue(self, task: ScanTask):
        """拿并发名额；拿不到就保持 pending 并显示排队位次，拿到后由调用方转 running。"""
        if self._slots.acquire(blocking=False):
            return
        with self._lock:
            self._waiting += 1
            pos = self._waiting
        task.status = 'pending'
        task.message = f"排队中（前面还有 {pos} 个，并发上限 {self.MAX_CONCURRENCY}）"
        logger.info(f"任务排队: {task.scan_id}, 位次 {pos}")
        self._slots.acquire()
        with self._lock:
            self._waiting -= 1
        task.message = "已排到，开始扫描"

    def _trim_tasks(self):
        """内存里只留最近 MAX_TASKS_IN_MEMORY 条任务元信息（结果在磁盘上）。"""
        with self._lock:
            if len(self.tasks) <= self.MAX_TASKS_IN_MEMORY:
                return
            keep = sorted(self.tasks.values(), key=lambda t: t.created_at, reverse=True)[:self.MAX_TASKS_IN_MEMORY]
            keep_ids = {t.scan_id for t in keep}
            for sid in [s for s in self.tasks if s not in keep_ids and self.tasks[s].status not in ('running', 'pending')]:
                self.tasks.pop(sid, None)

    def submit_scan(self, file_path: str, scan_type: str = "full", depth: str = "normal",
                    display_name: str = "") -> ScanTask:
        """提交扫描任务（display_name 只影响展示，落盘文件名可以带前缀防覆盖）"""
        scan_id = datetime.now().strftime('%Y%m%d_%H%M%S_') + str(int(time.time() * 1000))[-4:]
        task = ScanTask(scan_id, file_path, scan_type, depth, display_name=display_name)

        with self._lock:
            self.tasks[scan_id] = task
        self._trim_tasks()

        # 异步执行扫描
        thread = threading.Thread(target=self._run_scan, args=(task,), daemon=True)
        thread.start()

        logger.info(f"扫描任务已提交: {scan_id}, 文件: {task.filename}")
        return task

    def _run_scan(self, task: ScanTask):
        """执行扫描（在线程中运行）"""
        self._enter_queue(task)
        try:
            task.status = "running"
            task.started_at = datetime.now().isoformat()
            task.progress = 10
            task.message = "正在解析文件..."

            # 1. 规则引擎先建：扫描器要靠它的匹配过滤器去建"调用点 / 权限申请点"索引
            #    （v19.24：此前这里直接 APKScanner(path) 不传 filters，scanner 里
            #     `if not self.filters: return` 一路空转，call_sites / perm_requests 恒为 {}，
            #     网页版因此比命令行少 10 条命中、权限申请点对照表也是空的）
            from scanner.apk_scanner import APKScanner
            from scanner.ipa_scanner import IPAScanner
            from scanner.rule_engine import RuleEngine

            engine = RuleEngine(self._rules_dir)
            engine_filters = None
            try:
                engine_filters = engine.match_filters()
            except Exception as e:
                logger.warning(f"取规则过滤器失败（调用点与权限申请点索引将缺失）: {e}")

            if task.platform == "iOS":
                scanner = IPAScanner(task.file_path)
            else:
                scanner = APKScanner(task.file_path, filters=engine_filters)

            task.progress = 30
            task.message = "正在提取应用信息..."

            # 2. 获取扫描数据
            scan_data = scanner.get_full_report_data()
            scan_data["file_path"] = task.file_path
            scan_data["scan_id"] = task.scan_id

            task.progress = 50
            task.message = "正在运行规则检测..."

            # 3. 运行规则引擎（engine 已在上方建好）
            results = engine.run(scan_data)
            summary = engine.summarize(results)

            task.progress = 70
            task.message = "正在生成安全检测..."

            # 4. 安全检测（v15模块，可选）
            security_results = self._run_security_scan(task.file_path, scan_data, results)

            task.progress = 90
            task.message = "正在整理结果..."

            # 5. 整理结果
            #    与命令行 JSON 同构：可复核三行（rule_count / scan_mode /
            #    parse_diagnostics.parse_errors）在网页侧原来根本没有，结果页和
            #    三套报告包拿不到"这次用了多少条规则、走的哪种模式、解析有没有静默失败"。
            _basic = scan_data.get("basic_info") or {}
            try:
                from scanner.export_manager import _rule_total
                _rules_count = _rule_total()
            except Exception:
                _rules_count = 0
            full_result = {
                "scan_id": task.scan_id,
                "filename": task.filename,
                "platform": task.platform,
                "scan_type": task.scan_type,
                "depth": task.depth,
                "version": "v" + __version__,
                "rule_count": _rules_count,
                "app_info": {
                    "app_name": _basic.get("app_name", ""),
                    "package_name": _basic.get("package_name", _basic.get("bundle_id", "")),
                    "version": _basic.get("version_name", _basic.get("version", "")),
                    "platform": scan_data.get("platform", "android"),
                },
                "artifact": scan_data.get("artifact") or {},
                "ruleset": scan_data.get("ruleset") or {},
                "scan_mode": scan_data.get("scan_mode") or "standard",
                "fast_index": scan_data.get("fast_index"),
                "parse_diagnostics": scan_data.get("parse_diagnostics") or {},
                "packer": scan_data.get("packer") or {},
                "call_site_stats": scan_data.get("call_site_stats") or {},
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
            task.summary = summary or {}
            task.status = "completed"
            task.completed_at = datetime.now().isoformat()
            task.progress = 100
            task.message = "扫描完成"
            # 6. 持久化结果，写盘成功后再把内存里的大对象放掉
            #    （每份结果几十 MB 常驻内存，几个人同时扫就能把这台机器吃满；磁盘那份足够回看）
            if self._save_result(task):
                task.result = None

            logger.info(f"扫描完成: {task.scan_id}, 高{summary.get('high',0)} 中{summary.get('medium',0)} 低{summary.get('low',0)}")

        except Exception as e:
            task.status = "failed"
            task.error = str(e)
            task.message = f"扫描失败: {e}"
            task.completed_at = datetime.now().isoformat()
            logger.error(f"扫描失败: {task.scan_id}, 错误: {e}", exc_info=True)
        finally:
            # 成功或失败都把上传包删掉（已经落盘的报告不依赖原文件），并交回并发名额
            self._release_upload(task)
            self._slots.release()

    def _run_security_scan(self, file_path: str, scan_data: Dict, results=None) -> Dict:
        """组件与硬编码密钥（v19.24：走 security_section，证据可复核、不进风险统计）"""
        try:
            from scanner.security_section import run_security_section
            return run_security_section(scan_data, results=results)
        except Exception as e:
            logger.warning(f"组件与密钥维度失败（不影响规则检测）: {e}")
            return {
                "components": [], "components_count": 0,
                "vulnerabilities": {}, "hardcoded_secrets": {"count": 0, "findings": []},
                "error": str(e),
                "notes": ["组件与密钥维度执行失败，本块为空（不影响规则检测结果）。"],
                "limits": [],
            }

    def _save_result(self, task: ScanTask) -> bool:
        """保存扫描结果到文件（v19.24：落盘前裁掉原始字符串表/方法表）"""
        if not task.result:
            return False
        result_file = os.path.join(self.results_dir, f"{task.scan_id}.json")
        try:
            payload = self._trim_for_disk(task.result)
            # 客户原文件名（可能是中文）跟着结果一起落盘：重启后列表与报告抬头还能认出来，
            # 而不是只剩 APK 里的英文应用名。
            payload.setdefault('display_name', getattr(task, 'display_name', '') or task.filename or '')
            with open(result_file, 'w', encoding='utf-8') as f:
                json.dump(payload, f, ensure_ascii=False, indent=2, default=str)
            self._prune_results()
            return True
        except Exception as e:
            logger.error(f"保存扫描结果失败: {e}")
            return False

    def _prune_results(self, keep: int = None) -> list:
        """只留最近 keep 份结果，返回被删文件名（便于日志/测试核对）。"""
        keep = self.KEEP_RESULTS if keep is None else keep
        if keep <= 0:
            return []
        try:
            names = [f for f in os.listdir(self.results_dir)
                     if f.endswith(".json") and self._SCAN_ID_RE.match(f[:-5])]
        except OSError:
            return []
        names.sort(key=lambda f: os.path.getmtime(os.path.join(self.results_dir, f)), reverse=True)
        removed = []
        for name in names[keep:]:
            try:
                os.remove(os.path.join(self.results_dir, name))
                removed.append(name)
            except OSError:
                pass
        if removed:
            logger.info(f"结果保留 {keep} 份，清理了 {len(removed)} 份旧结果")
        return removed

    # 单次扫描的原始表：all_methods 十万条、all_strings 十几万条，落盘占九成体积。
    # 规则结果、组件/密钥、权限申请点都在扫描时算完并已在结果里，回读不需要这些原表；
    # 报告里"扫了多少"看 parse_diagnostics，所以裁掉不会让任何一节变空。
    _TRIM_KEYS = ("all_methods", "all_strings")

    def _trim_for_disk(self, result: Dict) -> Dict:
        out = dict(result)
        scan_data = out.get("scan_data")
        if not isinstance(scan_data, dict):
            return out
        sd = dict(scan_data)
        trimmed = {}
        for key in self._TRIM_KEYS:
            val = sd.get(key)
            if isinstance(val, (list, tuple, dict)) and val:
                trimmed[key] = len(val)
                sd[key] = [] if not isinstance(val, dict) else {}
        if trimmed:
            sd["trimmed_for_disk"] = trimmed
            out["scan_data"] = sd
            out["trimmed_for_disk"] = trimmed
        return out

    def get_task(self, scan_id: str) -> Optional[ScanTask]:
        """获取扫描任务"""
        with self._lock:
            return self.tasks.get(scan_id)

    def _disk_status(self, scan_id: str) -> Optional[Dict]:
        """服务重启后从落盘结果恢复一条"已完成"状态。

        内存任务表在重启后就空了，但 scan_results/ 里的 JSON 还在。过去这段时间
        状态接口返回 404、报告下载也 404，结果页却能看——同一份结果三种命。
        """
        if not self._SCAN_ID_RE.match(scan_id or ''):
            return None
        path = os.path.join(self.results_dir, f"{scan_id}.json")
        try:
            mtime = os.path.getmtime(path)
        except OSError:
            return None
        hit = self._disk_cache.get(scan_id)
        if hit and hit[0] == mtime:
            return hit[1]
        try:
            with open(path, 'r', encoding='utf-8') as f:
                data = json.load(f)
        except (OSError, ValueError):
            return None
        summary = data.get('summary') or {}
        info = data.get('app_info') or {}
        ts = datetime.fromtimestamp(mtime).isoformat(timespec='seconds')
        entry = {
            'scan_id': scan_id,
            'filename': data.get('display_name') or info.get('app_name') or info.get('package_name') or scan_id,
            'platform': info.get('platform', 'android'),
            'scan_type': data.get('scan_mode') or 'full',
            'depth': 'normal',
            'status': 'completed',
            'progress': 100,
            'message': '服务重启后从磁盘结果恢复（内存任务表已清空）',
            'created_at': ts,
            'started_at': ts,
            'completed_at': ts,
            'error': None,
            'has_result': True,
            'from_disk': True,
            'summary': summary,
        }
        self._disk_cache[scan_id] = (mtime, entry)
        return entry

    def get_task_status(self, scan_id: str) -> Optional[Dict]:
        """获取任务状态（字典格式）；内存里没有就回落到磁盘结果。"""
        task = self.get_task(scan_id)
        if task:
            return task.to_dict()
        return self._disk_status(scan_id)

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
        """列出最近的扫描任务；内存里的排前面，磁盘里没被占位的补后面。

        重启后内存任务表是空的，但客户回来找上一次的扫描时不该看到空列表。
        """
        with self._lock:
            tasks = sorted(self.tasks.values(), key=lambda t: t.created_at, reverse=True)
            out = [t.to_dict() for t in tasks[:limit]]
            known = {d['scan_id'] for d in out}
        if len(out) >= limit:
            return out
        try:
            names = sorted((n for n in os.listdir(self.results_dir) if n.endswith('.json')), reverse=True)
        except OSError:
            return out
        for name in names:
            if len(out) >= limit:
                break
            sid = name[:-5]
            if sid in known:
                continue
            entry = self._disk_status(sid)
            if entry:
                out.append(entry)
        return out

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
                s = t.summary or {}
                total_issues += s.get('total', 0)
                high_issues += s.get('high', 0)

            return {
                "total_tasks": total,
                "completed": completed,
                "running": running,
                "failed": failed,
                "pending": pending,
                "waiting": self._waiting,
                "max_concurrency": self.MAX_CONCURRENCY,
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
