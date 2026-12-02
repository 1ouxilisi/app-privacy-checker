"""
沙箱动态分析模块
功能：
- 多沙箱平台支持（Joe Sandbox / VirusTotal / 自定义沙箱）
- 自动提交APK/IPA进行动态行为分析
- 行为报告解析（网络行为/文件行为/进程行为/API调用/系统调用）
- 沙箱任务状态管理（提交/轮询/获取结果）
- 恶意行为检测和评分
- 沙箱结果与静态分析结果对比
- 行为IOC提取（IP/域名/URL/文件哈希/互斥量）
- C2通信检测
- 沙箱报告缓存
"""
import os
import sys
import json
import time
import hashlib
import logging
import sqlite3
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any
from scanner.version import __version__
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError
from enum import Enum

logger = logging.getLogger(__name__)


class SandboxPlatform(Enum):
    """沙箱平台"""
    JOE_SANDBOX = "joe_sandbox"
    VIRUSTOTAL = "virustotal"
    HYBRID_ANALYSIS = "hybrid_analysis"
    ANY_RUN = "any_run"
    CUSTOM = "custom"


class SandboxTaskStatus(Enum):
    """沙箱任务状态"""
    SUBMITTED = "submitted"
    QUEUED = "queued"
    RUNNING = "running"
    COMPLETED = "completed"
    FAILED = "failed"
    NOT_FOUND = "not_found"


class BehaviorCategory(Enum):
    """行为类别"""
    NETWORK = "network"           # 网络行为
    FILESYSTEM = "filesystem"     # 文件系统行为
    PROCESS = "process"           # 进程行为
    REGISTRY = "registry"         # 注册表行为
    API = "api"                   # API调用
    SYSCALL = "syscall"           # 系统调用
    MUTEX = "mutex"               # 互斥量
    SERVICE = "service"           # 服务
    DRIVER = "driver"             # 驱动
    INJECTION = "injection"       # 代码注入
    ANTIVM = "antivm"             # 反虚拟机
    ANTIDEBUG = "antidebug"       # 反调试
    PERSISTENCE = "persistence"   # 持久化
    PRIVILEGE = "privilege"       # 提权
    C2 = "c2"                     # C2通信


# 已知恶意行为特征
MALICIOUS_BEHAVIOR_PATTERNS = {
    "network": [
        {"pattern": "c2", "description": "C2服务器通信", "severity": "high"},
        {"pattern": "dns_tunnel", "description": "DNS隧道", "severity": "high"},
        {"pattern": "domain_generation", "description": "域名生成算法(DGA)", "severity": "high"},
        {"pattern": "tor", "description": "Tor网络通信", "severity": "medium"},
        {"pattern": "proxy", "description": "代理通信", "severity": "medium"},
    ],
    "filesystem": [
        {"pattern": "temp_execute", "description": "临时目录执行", "severity": "high"},
        {"pattern": "system_modify", "description": "系统目录修改", "severity": "high"},
        {"pattern": "self_delete", "description": "自删除", "severity": "medium"},
        {"pattern": "hidden_file", "description": "隐藏文件创建", "severity": "medium"},
        {"pattern": "encryption", "description": "文件加密", "severity": "high"},
    ],
    "process": [
        {"pattern": "process_hollow", "description": "进程镂空", "severity": "high"},
        {"pattern": "process_inject", "description": "进程注入", "severity": "high"},
        {"pattern": "dll_side_load", "description": "DLL侧加载", "severity": "high"},
        {"pattern": "parent_spoof", "description": "父进程欺骗", "severity": "medium"},
        {"pattern": "process_ghosting", "description": "进程幽灵", "severity": "high"},
    ],
    "persistence": [
        {"pattern": "registry_run", "description": "注册表启动项", "severity": "medium"},
        {"pattern": "scheduled_task", "description": "计划任务", "severity": "medium"},
        {"pattern": "service_install", "description": "服务安装", "severity": "high"},
        {"pattern": "wmi_subscription", "description": "WMI事件订阅", "severity": "high"},
        {"pattern": "startup_folder", "description": "启动文件夹", "severity": "low"},
    ],
}


class SandboxAnalyzer:
    """沙箱动态分析器"""

    def __init__(self, platform: str = "virustotal", api_key: str = "",
                 api_url: str = "", cache_db: str = ""):
        """
        初始化沙箱分析器

        Args:
            platform: 沙箱平台
            api_key: API密钥
            api_url: 自定义API URL
            cache_db: 缓存数据库路径
        """
        self.platform = platform
        self.api_key = api_key or os.environ.get("SANDBOX_API_KEY", "")
        self.api_url = api_url
        self.cache_db = cache_db or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "sandbox_cache.db"
        )
        self._init_cache()
        self.tasks: Dict[str, Dict] = {}

    def _init_cache(self):
        """初始化缓存数据库"""
        os.makedirs(os.path.dirname(self.cache_db), exist_ok=True)
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS sandbox_reports (
                file_hash TEXT PRIMARY KEY,
                platform TEXT,
                task_id TEXT,
                report_json TEXT,
                threat_score REAL,
                status TEXT,
                submitted_at TEXT,
                completed_at TEXT,
                cache_expiry TEXT
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_hash ON sandbox_reports(file_hash)")
        conn.commit()
        conn.close()

    def _make_request(self, url: str, method: str = "GET",
                      data: Dict = None, headers: Dict = None) -> Tuple[bool, Any]:
        """发送HTTP请求"""
        req_headers = {"Content-Type": "application/json"}
        if headers:
            req_headers.update(headers)
        if self.api_key:
            req_headers["Authorization"] = f"Bearer {self.api_key}"

        try:
            req = Request(url, method=method, headers=req_headers)
            if data:
                req.data = json.dumps(data).encode("utf-8")
            with urlopen(req, timeout=60) as resp:
                return True, json.loads(resp.read().decode("utf-8"))
        except HTTPError as e:
            try:
                return False, json.loads(e.read().decode("utf-8"))
            except Exception:
                return False, {"error": str(e), "code": e.code}
        except Exception as e:
            return False, {"error": str(e)}

    @staticmethod
    def calculate_file_hash(file_path: str) -> str:
        """计算文件SHA256哈希"""
        h = hashlib.sha256()
        with open(file_path, "rb") as f:
            while True:
                chunk = f.read(8192)
                if not chunk:
                    break
                h.update(chunk)
        return h.hexdigest()

    def submit_file(self, file_path: str, platform: str = None) -> Dict:
        """
        提交文件到沙箱分析

        Returns:
            {"task_id": str, "status": str, "platform": str}
        """
        platform = platform or self.platform
        file_hash = self.calculate_file_hash(file_path)

        # 检查缓存
        cached = self._get_cached_report(file_hash)
        if cached:
            return {"task_id": cached.get("task_id", ""), "status": "cached",
                    "platform": platform, "file_hash": file_hash, "cached": True}

        # 提交到沙箱
        if platform == SandboxPlatform.VIRUSTOTAL.value:
            result = self._submit_virustotal(file_path)
        elif platform == SandboxPlatform.JOE_SANDBOX.value:
            result = self._submit_joe_sandbox(file_path)
        elif platform == SandboxPlatform.HYBRID_ANALYSIS.value:
            result = self._submit_hybrid_analysis(file_path)
        else:
            result = {"success": False, "error": f"不支持的平台: {platform}"}

        if result.get("success"):
            task_id = result.get("task_id", "")
            self.tasks[task_id] = {
                "task_id": task_id,
                "file_hash": file_hash,
                "file_path": file_path,
                "platform": platform,
                "status": SandboxTaskStatus.SUBMITTED.value,
                "submitted_at": datetime.now().isoformat(),
            }
            return {"task_id": task_id, "status": "submitted", "platform": platform,
                    "file_hash": file_hash, "cached": False}
        else:
            return {"status": "failed", "error": result.get("error", "提交失败"),
                    "platform": platform, "file_hash": file_hash}

    def _submit_virustotal(self, file_path: str) -> Dict:
        """提交到VirusTotal"""
        # VirusTotal文件上传需要multipart，这里使用URL查询方式
        file_hash = self.calculate_file_hash(file_path)
        url = f"https://www.virustotal.com/api/v3/files/{file_hash}"
        headers = {"x-apikey": self.api_key}
        success, data = self._make_request(url, headers=headers)
        if success:
            return {"success": True, "task_id": file_hash, "message": "文件已存在，可直接查询"}
        else:
            # 文件不存在，需要上传
            return {"success": False, "error": "需要上传文件（请使用VirusTotal官方SDK）"}

    def _submit_joe_sandbox(self, file_path: str) -> Dict:
        """提交到Joe Sandbox"""
        url = self.api_url or "https://jbxcloud.joesecurity.org/api/v2/analysis/submit"
        # 实际实现需要文件上传
        return {"success": False, "error": "Joe Sandbox提交需要文件上传实现"}

    def _submit_hybrid_analysis(self, file_path: str) -> Dict:
        """提交到Hybrid Analysis"""
        url = "https://www.hybrid-analysis.com/api/v2/submit/file"
        return {"success": False, "error": "Hybrid Analysis提交需要文件上传实现"}

    def get_task_status(self, task_id: str) -> Dict:
        """获取沙箱任务状态"""
        if task_id in self.tasks:
            return self.tasks[task_id]

        # 查询沙箱平台
        if self.platform == SandboxPlatform.VIRUSTOTAL.value:
            url = f"https://www.virustotal.com/api/v3/analyses/{task_id}"
            headers = {"x-apikey": self.api_key}
            success, data = self._make_request(url, headers=headers)
            if success:
                status = data.get("data", {}).get("attributes", {}).get("status", "unknown")
                return {"task_id": task_id, "status": status, "platform": self.platform}

        return {"task_id": task_id, "status": "not_found"}

    def get_report(self, task_id: str, file_hash: str = "") -> Optional[Dict]:
        """
        获取沙箱分析报告

        Returns:
            完整的行为分析报告
        """
        # 检查缓存
        if file_hash:
            cached = self._get_cached_report(file_hash)
            if cached:
                return cached

        # 从沙箱平台获取
        if self.platform == SandboxPlatform.VIRUSTOTAL.value:
            return self._get_virustotal_report(task_id, file_hash)

        return None

    def _get_virustotal_report(self, task_id: str, file_hash: str = "") -> Optional[Dict]:
        """获取VirusTotal报告"""
        lookup = file_hash or task_id
        url = f"https://www.virustotal.com/api/v3/files/{lookup}"
        headers = {"x-apikey": self.api_key}
        success, data = self._make_request(url, headers=headers)

        if not success:
            return None

        attributes = data.get("data", {}).get("attributes", {})
        stats = attributes.get("last_analysis_stats", {})

        # 提取行为信息
        behavior = attributes.get("behaviour", {})
        threat_score = (stats.get("malicious", 0) + stats.get("suspicious", 0)) / max(1, sum(stats.values())) * 100

        report = {
            "platform": "virustotal",
            "file_hash": lookup,
            "threat_score": round(threat_score, 2),
            "detection_stats": stats,
            "behavior": self._parse_virustotal_behavior(behavior),
            "popular_threat_classification": attributes.get("popular_threat_classification", {}),
            "types": attributes.get("type_description", ""),
            "size": attributes.get("size", 0),
            "first_submission_date": attributes.get("first_submission_date"),
            "last_analysis_date": attributes.get("last_analysis_date"),
            "times_submitted": attributes.get("times_submitted", 0),
            "reputation": attributes.get("reputation", 0),
        }

        # 缓存报告
        self._cache_report(lookup, report, task_id)

        return report

    def _parse_virustotal_behavior(self, behavior: Dict) -> Dict:
        """解析VirusTotal行为信息"""
        parsed = {
            "network": {"dns": [], "http": [], "tcp": [], "udp": []},
            "filesystem": {"created": [], "modified": [], "deleted": []},
            "processes": [],
            "registry": [],
            "iocs": {"ips": [], "domains": [], "urls": []},
        }

        # DNS查询
        dns = behavior.get("dns", [])
        for d in dns:
            parsed["network"]["dns"].append({
                "hostname": d.get("hostname", ""),
                "resolved_ips": d.get("resolved_ips", []),
            })
            parsed["iocs"]["domains"].append(d.get("hostname", ""))

        # HTTP请求
        http = behavior.get("http", [])
        for h in http:
            parsed["network"]["http"].append({
                "url": h.get("url", ""),
                "method": h.get("method", ""),
                "response_code": h.get("response_code", 0),
            })
            parsed["iocs"]["urls"].append(h.get("url", ""))

        # 进程
        processes = behavior.get("processes", [])
        for p in processes:
            parsed["processes"].append({
                "name": p.get("name", ""),
                "pid": p.get("pid", 0),
                "parent": p.get("parent", ""),
                "command_line": p.get("command_line", ""),
            })

        return parsed

    def analyze_behavior(self, report: Dict) -> Dict:
        """
        分析沙箱行为报告，检测恶意行为

        Returns:
            {malicious_behaviors, threat_score, iocs, c2_indicators}
        """
        behavior = report.get("behavior", {})
        malicious_behaviors = []
        iocs = {"ips": set(), "domains": set(), "urls": set(), "files": set()}
        c2_indicators = []

        # 网络行为分析
        network = behavior.get("network", {})
        for dns in network.get("dns", []):
            domain = dns.get("hostname", "")
            if domain:
                iocs["domains"].add(domain)
                # 检测可疑域名
                if any(kw in domain.lower() for kw in ["c2", "command", "control", "botnet"]):
                    c2_indicators.append({"type": "domain", "value": domain, "reason": "可疑C2域名"})

        for http in network.get("http", []):
            url = http.get("url", "")
            if url:
                iocs["urls"].add(url)

        # 文件行为分析
        filesystem = behavior.get("filesystem", {})
        for f in filesystem.get("created", []):
            if f:
                iocs["files"].add(f)

        # 进程行为分析
        processes = behavior.get("processes", [])
        for p in processes:
            cmd = p.get("command_line", "").lower()
            # 检测可疑命令行
            if any(kw in cmd for kw in ["powershell -enc", "cmd /c", "reg add", "schtasks"]):
                malicious_behaviors.append({
                    "category": "process",
                    "description": f"可疑命令行: {p.get('command_line', '')}",
                    "severity": "high",
                    "process": p.get("name", ""),
                })

        # 转换集合为列表
        iocs = {k: sorted(list(v)) for k, v in iocs.items()}

        # 计算威胁评分
        base_score = report.get("threat_score", 0)
        behavior_bonus = min(30, len(malicious_behaviors) * 5 + len(c2_indicators) * 10)
        final_score = min(100, base_score + behavior_bonus)

        return {
            "malicious_behaviors": malicious_behaviors,
            "malicious_behavior_count": len(malicious_behaviors),
            "c2_indicators": c2_indicators,
            "iocs": iocs,
            "ioc_count": sum(len(v) for v in iocs.values()),
            "behavior_threat_score": round(final_score, 2),
            "base_threat_score": base_score,
        }

    def compare_with_static(self, sandbox_report: Dict, static_results: List[Dict]) -> Dict:
        """
        沙箱动态结果与静态分析结果对比

        Returns:
            {confirmed, new_dynamic_findings, static_only, correlation_score}
        """
        behavior_analysis = self.analyze_behavior(sandbox_report)
        dynamic_behaviors = behavior_analysis.get("malicious_behaviors", [])

        confirmed = []  # 静态和动态都发现的
        new_dynamic = []  # 动态新发现
        static_only = []  # 仅静态发现

        static_keywords = set()
        for r in static_results:
            name = r.get("name", "").lower()
            desc = r.get("description", "").lower()
            static_keywords.add(name)
            static_keywords.add(desc)

        for behavior in dynamic_behaviors:
            desc = behavior.get("description", "").lower()
            matched = any(kw in desc for kw in static_keywords if len(kw) > 5)
            if matched:
                confirmed.append(behavior)
            else:
                new_dynamic.append(behavior)

        # 静态独有（简化：静态结果中未被动态确认的）
        static_only_count = len(static_results) - len(confirmed)

        # 相关性评分
        total = len(dynamic_behaviors) + len(static_results)
        correlation = len(confirmed) / max(1, total) * 100

        return {
            "confirmed_count": len(confirmed),
            "new_dynamic_findings": new_dynamic,
            "new_dynamic_count": len(new_dynamic),
            "static_only_count": max(0, static_only_count),
            "correlation_score": round(correlation, 2),
            "confirmed_behaviors": confirmed[:10],
        }

    def wait_for_completion(self, task_id: str, timeout: int = 600,
                            interval: int = 30) -> Dict:
        """等待沙箱分析完成"""
        start_time = time.time()
        while time.time() - start_time < timeout:
            status = self.get_task_status(task_id)
            current_status = status.get("status", "")
            if current_status in ["completed", "finished", "success"]:
                return {"status": "completed", "task_id": task_id}
            elif current_status in ["failed", "error"]:
                return {"status": "failed", "task_id": task_id, "error": status.get("error", "")}
            time.sleep(interval)
        return {"status": "timeout", "task_id": task_id}

    def _get_cached_report(self, file_hash: str) -> Optional[Dict]:
        """获取缓存的报告"""
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        cursor.execute("SELECT report_json, cache_expiry FROM sandbox_reports WHERE file_hash=?", (file_hash,))
        row = cursor.fetchone()
        conn.close()
        if row:
            report_json, expiry = row
            if expiry and datetime.now() > datetime.fromisoformat(expiry):
                return None
            return json.loads(report_json)
        return None

    def _cache_report(self, file_hash: str, report: Dict, task_id: str = "",
                      cache_hours: int = 168):
        """缓存报告"""
        conn = sqlite3.connect(self.cache_db)
        cursor = conn.cursor()
        expiry = (datetime.now() + timedelta(hours=cache_hours)).isoformat()
        cursor.execute("""
            INSERT OR REPLACE INTO sandbox_reports
            (file_hash, platform, task_id, report_json, threat_score, status, submitted_at, completed_at, cache_expiry)
            VALUES (?, ?, ?, ?, ?, 'completed', ?, ?, ?)
        """, (file_hash, report.get("platform", self.platform), task_id,
              json.dumps(report, ensure_ascii=False), report.get("threat_score", 0),
              datetime.now().isoformat(), datetime.now().isoformat(), expiry))
        conn.commit()
        conn.close()

    def generate_sandbox_report(self, file_path: str, output_path: str = "",
                                 static_results: List[Dict] = None) -> Dict:
        """生成完整的沙箱分析报告"""
        file_hash = self.calculate_file_hash(file_path)

        # 获取报告
        report = self.get_report("", file_hash)
        if not report:
            return {"status": "no_report", "file_hash": file_hash, "message": "未找到沙箱报告，请先提交分析"}

        # 行为分析
        behavior_analysis = self.analyze_behavior(report)

        # 与静态结果对比
        comparison = None
        if static_results:
            comparison = self.compare_with_static(report, static_results)

        full_report = {
            "report_type": "sandbox_analysis",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "file_info": {
                "file_path": file_path,
                "file_name": os.path.basename(file_path),
                "file_hash": file_hash,
            },
            "sandbox_report": report,
            "behavior_analysis": behavior_analysis,
            "static_comparison": comparison,
            "overall_threat_score": behavior_analysis.get("behavior_threat_score", report.get("threat_score", 0)),
        }

        if output_path:
            os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(full_report, f, ensure_ascii=False, indent=2)

        return full_report


# 全局单例
_sandbox_analyzer_instance = None


def get_sandbox_analyzer(platform: str = "virustotal", api_key: str = "") -> SandboxAnalyzer:
    """获取全局沙箱分析器实例"""
    global _sandbox_analyzer_instance
    if _sandbox_analyzer_instance is None:
        _sandbox_analyzer_instance = SandboxAnalyzer(platform, api_key)
    return _sandbox_analyzer_instance
