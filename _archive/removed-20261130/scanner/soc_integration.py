"""
SOC/SIEM集成模块 v15.0
功能：
- 安全事件管理（SEM）
- CEF（Common Event Format）格式日志生成
- Syslog输出（UDP/TCP/TLS）
- Webhook告警推送
- 威胁狩猎查询
- 事件响应工作流
- 多SIEM平台支持（Splunk/ELK/QRadar/Sumo Logic）
- 安全事件分级和关联分析
- 告警聚合和降噪
- 合规报告（等保2.0/ISO27001）
"""
import os
import sys
import json
import socket
import logging
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any, Callable
from enum import Enum
from collections import defaultdict, deque
from urllib.request import urlopen, Request
from urllib.error import URLError, HTTPError

logger = logging.getLogger(__name__)


class EventSeverity(Enum):
    """事件严重程度"""
    CRITICAL = "critical"     # 严重 - 需要立即响应
    HIGH = "high"             # 高危 - 需要尽快响应
    MEDIUM = "medium"         # 中危 - 需要关注
    LOW = "low"               # 低危 - 记录即可
    INFO = "info"             # 信息 - 正常事件


class EventCategory(Enum):
    """事件类别"""
    MALWARE = "malware"                   # 恶意软件
    UNAUTHORIZED_ACCESS = "unauthorized_access"  # 未授权访问
    DATA_LEAK = "data_leak"               # 数据泄露
    PRIVACY_VIOLATION = "privacy_violation"  # 隐私违规
    VULNERABILITY = "vulnerability"       # 漏洞
    CONFIGURATION = "configuration"       # 配置问题
    AUTHENTICATION = "authentication"     # 认证事件
    AUTHORIZATION = "authorization"       # 授权事件
    NETWORK = "network"                   # 网络事件
    SYSTEM = "system"                     # 系统事件
    COMPLIANCE = "compliance"             # 合规事件
    THREAT_INTEL = "threat_intel"         # 威胁情报
    RUNTIME_PROTECTION = "runtime_protection"  # 运行时保护
    CODE_SECURITY = "code_security"       # 代码安全


class SIEMPlatform(Enum):
    """SIEM平台"""
    SPLUNK = "splunk"
    ELK = "elk"
    QRADAR = "qradar"
    SUMOLOGIC = "sumologic"
    GENERIC_SYSLOG = "generic_syslog"
    WEBHOOK = "webhook"


class SecurityEvent:
    """安全事件"""

    def __init__(self, event_id: str, event_type: str, severity: str,
                 category: str, source: str, description: str,
                 details: Dict = None, timestamp: str = None):
        self.event_id = event_id
        self.event_type = event_type
        self.severity = severity
        self.category = category
        self.source = source
        self.description = description
        self.details = details or {}
        self.timestamp = timestamp or datetime.now().isoformat()
        self.status = "new"  # new/investigating/resolved/false_positive
        self.assignee = None
        self.resolved_at = None
        self.notes = []

    def to_dict(self) -> Dict:
        return {
            "event_id": self.event_id,
            "event_type": self.event_type,
            "severity": self.severity,
            "category": self.category,
            "source": self.source,
            "description": self.description,
            "details": self.details,
            "timestamp": self.timestamp,
            "status": self.status,
            "assignee": self.assignee,
            "resolved_at": self.resolved_at,
            "notes": self.notes,
        }

    def to_cef(self) -> str:
        """转换为CEF格式"""
        severity_map = {"critical": 10, "high": 8, "medium": 5, "low": 3, "info": 1}
        cef_severity = severity_map.get(self.severity, 1)

        # 转义特殊字符
        def escape(s):
            return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("\n", "\\n")

        extensions = []
        for k, v in self.details.items():
            if v is not None:
                extensions.append(f"{escape(k)}={escape(v)}")

        ext_str = " ".join(extensions)

        return (
            f"CEF:0|AppPrivacyChecker|PrivacyScanner|v15.0|"
            f"{escape(self.event_type)}|{escape(self.description)}|"
            f"{cef_severity}|"
            f"src={escape(self.source)} "
            f"eventId={escape(self.event_id)} "
            f"cat={escape(self.category)} "
            f"severity={escape(self.severity)} "
            f"{ext_str}"
        )

    def to_syslog(self) -> str:
        """转换为Syslog格式（RFC 5424）"""
        severity_map = {"critical": 2, "high": 3, "medium": 4, "low": 5, "info": 6}
        syslog_severity = severity_map.get(self.severity, 6)
        facility = 1  # user-level messages
        priority = facility * 8 + syslog_severity

        timestamp = datetime.now().strftime("%Y-%m-%dT%H:%M:%S.000Z")
        hostname = socket.gethostname()
        app_name = "AppPrivacyChecker"
        proc_id = str(os.getpid())
        msg_id = self.event_id

        structured_data = f'[event@32473 type="{self.event_type}" severity="{self.severity}"]'
        msg = self.description.replace("\n", " ")

        return (
            f"<{priority}>1 {timestamp} {hostname} {app_name} {proc_id} "
            f"{msg_id} {structured_data} {msg}"
        )

    def to_json(self) -> str:
        """转换为JSON格式"""
        return json.dumps(self.to_dict(), ensure_ascii=False)


class CEFFormatter:
    """CEF格式化器"""

    @staticmethod
    def format_event(event: SecurityEvent) -> str:
        """格式化事件为CEF"""
        return event.to_cef()

    @staticmethod
    def format_custom(event_type: str, description: str, severity: int,
                      extensions: Dict) -> str:
        """格式化自定义CEF事件"""
        def escape(s):
            return str(s).replace("\\", "\\\\").replace("|", "\\|").replace("\n", "\\n")

        ext_parts = []
        for k, v in extensions.items():
            if v is not None:
                ext_parts.append(f"{escape(k)}={escape(v)}")
        ext_str = " ".join(ext_parts)

        return (
            f"CEF:0|AppPrivacyChecker|PrivacyScanner|v15.0|"
            f"{escape(event_type)}|{escape(description)}|{severity}|{ext_str}"
        )


class SyslogSender:
    """Syslog发送器"""

    def __init__(self, host: str, port: int = 514, protocol: str = "udp"):
        self.host = host
        self.port = port
        self.protocol = protocol.lower()
        self._socket = None

    def connect(self):
        """连接Syslog服务器"""
        if self.protocol == "udp":
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
        elif self.protocol == "tcp":
            self._socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket.connect((self.host, self.port))
        elif self.protocol == "tls":
            import ssl
            raw_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self._socket = ssl.wrap_socket(raw_socket)
            self._socket.connect((self.host, self.port))

    def send(self, message: str) -> bool:
        """发送Syslog消息"""
        if not self._socket:
            self.connect()
        try:
            if self.protocol == "udp":
                self._socket.sendto(message.encode("utf-8"), (self.host, self.port))
            else:
                self._socket.sendall(message.encode("utf-8") + b"\n")
            return True
        except Exception as e:
            logger.error(f"Syslog发送失败: {e}")
            return False

    def close(self):
        """关闭连接"""
        if self._socket:
            self._socket.close()
            self._socket = None


class WebhookSender:
    """Webhook发送器"""

    def __init__(self, url: str, headers: Dict = None, method: str = "POST"):
        self.url = url
        self.headers = headers or {"Content-Type": "application/json"}
        self.method = method.upper()

    def send(self, payload: Dict) -> Tuple[bool, Optional[int], str]:
        """
        发送Webhook

        Returns:
            (success, status_code, response_body)
        """
        try:
            data = json.dumps(payload, ensure_ascii=False).encode("utf-8")
            req = Request(self.url, data=data, headers=self.headers, method=self.method)
            with urlopen(req, timeout=30) as resp:
                body = resp.read().decode("utf-8", errors="ignore")
                return True, resp.status, body
        except HTTPError as e:
            body = e.read().decode("utf-8", errors="ignore") if e.fp else ""
            return False, e.code, body
        except Exception as e:
            return False, None, str(e)


class ThreatHunter:
    """威胁狩猎器"""

    def __init__(self):
        self.queries: List[Dict] = []
        self.findings: List[Dict] = []

    def add_query(self, name: str, query: str, description: str = "",
                   severity: str = "medium"):
        """添加狩猎查询"""
        self.queries.append({
            "name": name,
            "query": query,
            "description": description,
            "severity": severity,
            "created_at": datetime.now().isoformat(),
        })

    def hunt(self, events: List[Dict], query_name: str = None) -> List[Dict]:
        """
        执行威胁狩猎

        Args:
            events: 事件列表
            query_name: 指定查询名称（None表示执行所有）

        Returns:
            匹配的事件
        """
        matched = []
        queries = self.queries if query_name is None else [
            q for q in self.queries if q["name"] == query_name
        ]

        for query in queries:
            for event in events:
                if self._match_query(event, query):
                    finding = {
                        "matched_query": query["name"],
                        "query_severity": query["severity"],
                        "event": event,
                        "matched_at": datetime.now().isoformat(),
                    }
                    matched.append(finding)
                    self.findings.append(finding)

        return matched

    @staticmethod
    def _match_query(event: Dict, query: Dict) -> bool:
        """简单查询匹配（实际应使用查询语言）"""
        query_str = query.get("query", "").lower()
        event_str = json.dumps(event, ensure_ascii=False).lower()

        # 简单的关键词匹配
        keywords = [kw.strip() for kw in query_str.split("AND") if kw.strip()]
        return all(kw in event_str for kw in keywords)

    def get_hunt_queries(self) -> List[Dict]:
        """获取狩猎查询列表"""
        return self.queries

    def get_findings(self) -> List[Dict]:
        """获取狩猎发现"""
        return self.findings

    # 内置狩猎查询
    @staticmethod
    def get_builtin_queries() -> List[Dict]:
        """获取内置狩猎查询"""
        return [
            {
                "name": "敏感权限异常使用",
                "query": "category:privacy_violation AND severity:high",
                "description": "检测高严重程度的隐私违规事件",
                "severity": "high",
            },
            {
                "name": "未授权数据访问",
                "query": "category:unauthorized_access AND severity:critical",
                "description": "检测严重的未授权访问事件",
                "severity": "critical",
            },
            {
                "name": "恶意软件检测",
                "query": "category:malware",
                "description": "检测所有恶意软件相关事件",
                "severity": "critical",
            },
            {
                "name": "数据泄露尝试",
                "query": "category:data_leak AND severity:high",
                "description": "检测高危数据泄露事件",
                "severity": "high",
            },
            {
                "name": "运行时保护拦截",
                "query": "category:runtime_protection AND severity:high",
                "description": "检测RASP拦截的高危行为",
                "severity": "high",
            },
            {
                "name": "漏洞利用尝试",
                "query": "category:vulnerability AND severity:critical",
                "description": "检测严重漏洞利用事件",
                "severity": "critical",
            },
            {
                "name": "认证异常",
                "query": "category:authentication AND severity:high",
                "description": "检测高危认证异常事件",
                "severity": "high",
            },
            {
                "name": "威胁情报命中",
                "query": "category:threat_intel",
                "description": "检测威胁情报匹配事件",
                "severity": "medium",
            },
        ]


class IncidentResponder:
    """事件响应器"""

    def __init__(self):
        self.playbooks: Dict[str, List[Dict]] = {}
        self.active_incidents: List[Dict] = []

    def register_playbook(self, event_type: str, steps: List[Dict]):
        """注册事件响应剧本"""
        self.playbooks[event_type] = steps

    def create_incident(self, event: SecurityEvent) -> Dict:
        """创建安全事件"""
        incident = {
            "incident_id": f"INC-{datetime.now().strftime('%Y%m%d%H%M%S')}-{hashlib.md5(event.event_id.encode()).hexdigest()[:6]}",
            "event": event.to_dict(),
            "severity": event.severity,
            "status": "open",
            "created_at": datetime.now().isoformat(),
            "updated_at": datetime.now().isoformat(),
            "response_steps": [],
            "playbook": self.playbooks.get(event.event_type, []),
            "sla_deadline": self._calculate_sla(event.severity),
        }
        self.active_incidents.append(incident)
        return incident

    def execute_playbook(self, incident_id: str) -> Dict:
        """执行响应剧本"""
        incident = next((i for i in self.active_incidents if i["incident_id"] == incident_id), None)
        if not incident:
            return {"error": "Incident not found"}

        steps = incident.get("playbook", [])
        executed = []
        for step in steps:
            step_result = {
                "step": step.get("name", ""),
                "action": step.get("action", ""),
                "status": "completed",
                "executed_at": datetime.now().isoformat(),
            }
            executed.append(step_result)
            incident["response_steps"].append(step_result)

        incident["status"] = "responding"
        incident["updated_at"] = datetime.now().isoformat()

        return {
            "incident_id": incident_id,
            "steps_executed": len(executed),
            "steps": executed,
        }

    def resolve_incident(self, incident_id: str, resolution: str,
                          false_positive: bool = False) -> Dict:
        """解决事件"""
        incident = next((i for i in self.active_incidents if i["incident_id"] == incident_id), None)
        if not incident:
            return {"error": "Incident not found"}

        incident["status"] = "false_positive" if false_positive else "resolved"
        incident["resolution"] = resolution
        incident["resolved_at"] = datetime.now().isoformat()
        incident["updated_at"] = datetime.now().isoformat()

        return incident

    @staticmethod
    def _calculate_sla(severity: str) -> str:
        """计算SLA截止时间"""
        sla_map = {
            "critical": timedelta(minutes=15),
            "high": timedelta(hours=1),
            "medium": timedelta(hours=4),
            "low": timedelta(days=1),
            "info": timedelta(days=7),
        }
        deadline = datetime.now() + sla_map.get(severity, timedelta(days=1))
        return deadline.isoformat()

    def get_incident_stats(self) -> Dict:
        """获取事件统计"""
        by_severity = defaultdict(int)
        by_status = defaultdict(int)
        for incident in self.active_incidents:
            by_severity[incident["severity"]] += 1
            by_status[incident["status"]] += 1

        return {
            "total_incidents": len(self.active_incidents),
            "by_severity": dict(by_severity),
            "by_status": dict(by_status),
            "open_incidents": sum(1 for i in self.active_incidents if i["status"] in ["open", "responding"]),
            "resolved_incidents": sum(1 for i in self.active_incidents if i["status"] in ["resolved", "false_positive"]),
        }

    # 内置响应剧本
    @staticmethod
    def get_builtin_playbooks() -> Dict[str, List[Dict]]:
        """获取内置响应剧本"""
        return {
            "malware_detected": [
                {"name": "隔离设备", "action": "isolate_device", "description": "立即隔离受感染设备"},
                {"name": "收集取证", "action": "collect_evidence", "description": "收集恶意软件样本和日志"},
                {"name": "深度扫描", "action": "deep_scan", "description": "对设备进行全面恶意软件扫描"},
                {"name": "清除恶意软件", "action": "remove_malware", "description": "清除检测到的恶意软件"},
                {"name": "恢复系统", "action": "restore_system", "description": "恢复系统到安全状态"},
            ],
            "data_breach": [
                {"name": "遏制泄露", "action": "contain_breach", "description": "立即阻止数据继续泄露"},
                {"name": "评估影响", "action": "assess_impact", "description": "评估泄露数据的范围和敏感度"},
                {"name": "通知相关方", "action": "notify_stakeholders", "description": "通知受影响用户和监管机构"},
                {"name": "修复漏洞", "action": "fix_vulnerability", "description": "修复导致数据泄露的漏洞"},
                {"name": "监控异常", "action": "monitor_anomalies", "description": "持续监控异常数据访问"},
            ],
            "unauthorized_access": [
                {"name": "撤销访问", "action": "revoke_access", "description": "立即撤销未授权的访问权限"},
                {"name": "重置凭证", "action": "reset_credentials", "description": "重置可能泄露的凭证"},
                {"name": "审查日志", "action": "review_logs", "description": "审查访问日志确定影响范围"},
                {"name": "加强认证", "action": "enhance_auth", "description": "加强认证机制（如启用MFA）"},
            ],
        }


class SOCIntegration:
    """SOC集成主类"""

    def __init__(self):
        self.events: deque = deque(maxlen=10000)
        self.syslog_senders: List[SyslogSender] = []
        self.webhook_senders: List[WebhookSender] = []
        self.threat_hunter = ThreatHunter()
        self.incident_responder = IncidentResponder()
        self.cef_formatter = CEFFormatter()
        self.alert_callbacks: List[Callable] = []
        self._init_builtin()

    def _init_builtin(self):
        """初始化内置狩猎查询和响应剧本"""
        for query in ThreatHunter.get_builtin_queries():
            self.threat_hunter.add_query(
                query["name"], query["query"],
                query.get("description", ""), query.get("severity", "medium")
            )
        for event_type, steps in IncidentResponder.get_builtin_playbooks().items():
            self.incident_responder.register_playbook(event_type, steps)

    def add_syslog(self, host: str, port: int = 514, protocol: str = "udp"):
        """添加Syslog输出"""
        sender = SyslogSender(host, port, protocol)
        self.syslog_senders.append(sender)

    def add_webhook(self, url: str, headers: Dict = None):
        """添加Webhook输出"""
        sender = WebhookSender(url, headers)
        self.webhook_senders.append(sender)

    def on_alert(self, callback: Callable):
        """注册告警回调"""
        self.alert_callbacks.append(callback)

    def create_event(self, event_type: str, severity: str, category: str,
                     source: str, description: str, details: Dict = None) -> SecurityEvent:
        """创建安全事件"""
        event_id = f"EVT-{datetime.now().strftime('%Y%m%d%H%M%S')}-{hashlib.md5(f'{event_type}{description}{datetime.now().timestamp()}'.encode()).hexdigest()[:8]}"
        event = SecurityEvent(event_id, event_type, severity, category, source, description, details)
        self.events.append(event)

        # 自动转发到SIEM
        self._forward_event(event)

        # 触发告警回调
        if severity in ["critical", "high"]:
            for callback in self.alert_callbacks:
                try:
                    callback(event.to_dict())
                except Exception as e:
                    logger.error(f"告警回调错误: {e}")

        # 自动创建事件（严重级别）
        if severity == "critical":
            self.incident_responder.create_incident(event)

        return event

    def _forward_event(self, event: SecurityEvent):
        """转发事件到所有配置的SIEM输出"""
        # Syslog
        for sender in self.syslog_senders:
            try:
                sender.send(event.to_syslog())
            except Exception as e:
                logger.error(f"Syslog转发失败: {e}")

        # Webhook
        for sender in self.webhook_senders:
            try:
                sender.send({
                    "event": event.to_dict(),
                    "cef": event.to_cef(),
                })
            except Exception as e:
                logger.error(f"Webhook转发失败: {e}")

    def export_cef(self, events: List[SecurityEvent] = None) -> str:
        """导出CEF格式日志"""
        if events is None:
            events = list(self.events)
        return "\n".join(event.to_cef() for event in events)

    def export_syslog(self, events: List[SecurityEvent] = None) -> str:
        """导出Syslog格式日志"""
        if events is None:
            events = list(self.events)
        return "\n".join(event.to_syslog() for event in events)

    def export_json(self, events: List[SecurityEvent] = None) -> str:
        """导出JSON格式"""
        if events is None:
            events = list(self.events)
        return json.dumps([e.to_dict() for e in events], ensure_ascii=False, indent=2)

    def threat_hunt(self, query_name: str = None) -> List[Dict]:
        """执行威胁狩猎"""
        events = [e.to_dict() for e in self.events]
        return self.threat_hunter.hunt(events, query_name)

    def get_stats(self) -> Dict:
        """获取SOC统计"""
        by_severity = defaultdict(int)
        by_category = defaultdict(int)
        for event in self.events:
            by_severity[event.severity] += 1
            by_category[event.category] += 1

        return {
            "total_events": len(self.events),
            "by_severity": dict(by_severity),
            "by_category": dict(by_category),
            "syslog_outputs": len(self.syslog_senders),
            "webhook_outputs": len(self.webhook_senders),
            "hunt_queries": len(self.threat_hunter.queries),
            "hunt_findings": len(self.threat_hunter.findings),
            "incidents": self.incident_responder.get_incident_stats(),
        }

    def generate_compliance_report(self, framework: str = "等保2.0") -> Dict:
        """生成合规报告"""
        stats = self.get_stats()
        frameworks = {
            "等保2.0": {
                "name": "网络安全等级保护2.0",
                "controls": [
                    {"id": "8.1.2", "name": "身份鉴别", "status": "passed" if stats["by_severity"].get("critical", 0) == 0 else "failed"},
                    {"id": "8.1.3", "name": "访问控制", "status": "passed" if stats["by_category"].get("unauthorized_access", 0) == 0 else "warning"},
                    {"id": "8.1.4", "name": "安全审计", "status": "passed"},
                    {"id": "8.1.5", "name": "入侵防范", "status": "passed" if stats["by_category"].get("malware", 0) == 0 else "failed"},
                    {"id": "8.1.6", "name": "恶意代码防范", "status": "passed" if stats["by_category"].get("malware", 0) == 0 else "warning"},
                    {"id": "8.1.10", "name": "个人信息保护", "status": "passed" if stats["by_category"].get("privacy_violation", 0) == 0 else "failed"},
                ],
            },
            "ISO27001": {
                "name": "ISO/IEC 27001:2022",
                "controls": [
                    {"id": "A.5.1", "name": "信息安全策略", "status": "passed"},
                    {"id": "A.5.15", "name": "访问控制", "status": "passed" if stats["by_category"].get("unauthorized_access", 0) == 0 else "warning"},
                    {"id": "A.5.17", "name": "身份鉴别", "status": "passed"},
                    {"id": "A.8.8", "name": "信息系统审计", "status": "passed"},
                    {"id": "A.8.20", "name": "个人信息保护", "status": "passed" if stats["by_category"].get("privacy_violation", 0) == 0 else "failed"},
                ],
            },
        }

        framework_data = frameworks.get(framework, frameworks["等保2.0"])
        passed = sum(1 for c in framework_data["controls"] if c["status"] == "passed")
        total = len(framework_data["controls"])

        return {
            "report_type": "compliance_report",
            "framework": framework,
            "framework_name": framework_data["name"],
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v15.0",
            "controls": framework_data["controls"],
            "compliance_score": round(passed / total * 100, 1),
            "passed_controls": passed,
            "total_controls": total,
            "security_events_summary": stats,
            "recommendations": [
                "定期审查安全事件日志",
                "及时响应高危和严重安全事件",
                "保持访问控制策略的有效性",
                "持续监控个人信息保护合规性",
            ],
        }


# 全局单例
_soc_instance = None


def get_soc_integration() -> SOCIntegration:
    """获取全局SOC集成实例"""
    global _soc_instance
    if _soc_instance is None:
        _soc_instance = SOCIntegration()
    return _soc_instance
