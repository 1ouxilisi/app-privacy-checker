"""
运行时应用自我保护(RASP)模块
功能：
- 运行时行为监控规则定义
- 应用行为基线建立和学习
- 异常行为实时检测
- 实时拦截策略（告警/阻断/隔离）
- RASP SDK代码生成（Android Java/iOS Swift）
- 运行时事件收集和处理
- 钩子点定义（敏感API/网络/文件/进程）
- 威胁检测规则引擎
- 运行时保护报告生成
"""
import os
import sys
import json
import hashlib
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any, Callable
from scanner.version import __version__
from enum import Enum
from collections import defaultdict, deque

logger = logging.getLogger(__name__)


class RASPAction(Enum):
    """RASP响应动作"""
    ALLOW = "allow"               # 放行
    LOG = "log"                   # 仅记录
    ALERT = "alert"               # 告警
    BLOCK = "block"               # 阻断
    TERMINATE = "terminate"       # 终止应用
    QUARANTINE = "quarantine"     # 隔离应用
    DEGRADE = "degrade"           # 降级运行


class RASPHookPoint(Enum):
    """RASP钩子点"""
    # 隐私相关
    READ_CONTACTS = "read_contacts"
    READ_SMS = "read_sms"
    READ_CALL_LOG = "read_call_log"
    GET_LOCATION = "get_location"
    ACCESS_CAMERA = "access_camera"
    RECORD_AUDIO = "record_audio"
    READ_CLIPBOARD = "read_clipboard"
    GET_DEVICE_ID = "get_device_id"
    # 网络相关
    HTTP_REQUEST = "http_request"
    HTTPS_REQUEST = "https_request"
    DNS_QUERY = "dns_query"
    SOCKET_CONNECT = "socket_connect"
    # 文件相关
    FILE_READ = "file_read"
    FILE_WRITE = "file_write"
    FILE_DELETE = "file_delete"
    # 进程相关
    PROCESS_EXEC = "process_exec"
    PROCESS_FORK = "process_fork"
    # 系统相关
    ROOT_CHECK = "root_check"
    EMULATOR_CHECK = "emulator_check"
    DEBUGGER_ATTACH = "debugger_attach"
    # 代码相关
    DEX_LOAD = "dex_load"
    NATIVE_LIB_LOAD = "native_lib_load"
    REFLECTION_CALL = "reflection_call"


class RASPRule:
    """RASP检测规则"""

    def __init__(self, rule_id: str, name: str, hook_point: str,
                 condition: str, action: str, severity: str = "medium",
                 description: str = "", threshold: int = 1,
                 time_window: int = 60):
        self.rule_id = rule_id
        self.name = name
        self.hook_point = hook_point
        self.condition = condition  # 条件表达式
        self.action = action
        self.severity = severity
        self.description = description
        self.threshold = threshold
        self.time_window = time_window  # 秒


# 内置RASP规则
BUILTIN_RASP_RULES = [
    RASPRule(
        rule_id="RASP_001",
        name="高频读取通讯录",
        hook_point=RASPHookPoint.READ_CONTACTS.value,
        condition="count > 5",
        action=RASPAction.ALERT.value,
        severity="high",
        description="短时间内频繁读取通讯录，可能存在数据窃取行为",
        threshold=5,
        time_window=60,
    ),
    RASPRule(
        rule_id="RASP_002",
        name="后台读取短信",
        hook_point=RASPHookPoint.READ_SMS.value,
        condition="app_state == background",
        action=RASPAction.BLOCK.value,
        severity="high",
        description="应用在后台状态读取短信，存在恶意行为风险",
        threshold=1,
        time_window=10,
    ),
    RASPRule(
        rule_id="RASP_003",
        name="异常网络连接",
        hook_point=RASPHookPoint.SOCKET_CONNECT.value,
        condition="ip in suspicious_ips OR port in suspicious_ports",
        action=RASPAction.ALERT.value,
        severity="high",
        description="连接到可疑IP或端口，可能存在C2通信",
        threshold=1,
        time_window=30,
    ),
    RASPRule(
        rule_id="RASP_004",
        name="动态加载DEX",
        hook_point=RASPHookPoint.DEX_LOAD.value,
        condition="source == external",
        action=RASPAction.BLOCK.value,
        severity="critical",
        description="从外部来源动态加载DEX，可能存在恶意代码加载",
        threshold=1,
        time_window=10,
    ),
    RASPRule(
        rule_id="RASP_005",
        name="调试器附加",
        hook_point=RASPHookPoint.DEBUGGER_ATTACH.value,
        condition="debugger_attached == true",
        action=RASPAction.TERMINATE.value,
        severity="critical",
        description="检测到调试器附加，应用可能被逆向分析",
        threshold=1,
        time_window=5,
    ),
    RASPRule(
        rule_id="RASP_006",
        name="高频剪贴板读取",
        hook_point=RASPHookPoint.READ_CLIPBOARD.value,
        condition="count > 10",
        action=RASPAction.ALERT.value,
        severity="medium",
        description="频繁读取剪贴板，可能窃取用户敏感信息",
        threshold=10,
        time_window=60,
    ),
    RASPRule(
        rule_id="RASP_007",
        name="Root检测绕过",
        hook_point=RASPHookPoint.ROOT_CHECK.value,
        condition="root_detected == true AND bypass_attempted == true",
        action=RASPAction.QUARANTINE.value,
        severity="high",
        description="检测到Root环境且尝试绕过检测，存在安全风险",
        threshold=1,
        time_window=10,
    ),
    RASPRule(
        rule_id="RASP_008",
        name="敏感文件删除",
        hook_point=RASPHookPoint.FILE_DELETE.value,
        condition="path matches sensitive_paths",
        action=RASPAction.BLOCK.value,
        severity="high",
        description="尝试删除敏感文件，可能存在销毁证据行为",
        threshold=1,
        time_window=10,
    ),
    RASPRule(
        rule_id="RASP_009",
        name="HTTP明文传输敏感数据",
        hook_point=RASPHookPoint.HTTP_REQUEST.value,
        condition="contains_sensitive_data == true",
        action=RASPAction.ALERT.value,
        severity="high",
        description="通过HTTP明文传输敏感数据，存在数据泄露风险",
        threshold=1,
        time_window=10,
    ),
    RASPRule(
        rule_id="RASP_010",
        name="反射调用隐藏API",
        hook_point=RASPHookPoint.REFLECTION_CALL.value,
        condition="target_class in hidden_apis",
        action=RASPAction.ALERT.value,
        severity="medium",
        description="通过反射调用隐藏API，可能存在绕过系统限制行为",
        threshold=3,
        time_window=60,
    ),
]


class BehaviorBaseline:
    """应用行为基线"""

    def __init__(self):
        self.baseline_data = defaultdict(lambda: {"count": 0, "first_seen": None, "last_seen": None})
        self.learning_phase = True
        self.learning_start = None
        self.learning_duration = 86400  # 24小时学习期
        self.event_history = deque(maxlen=10000)

    def start_learning(self):
        """开始学习期"""
        self.learning_phase = True
        self.learning_start = datetime.now()
        self.baseline_data.clear()
        logger.info("行为基线学习期开始")

    def end_learning(self):
        """结束学习期"""
        self.learning_phase = False
        logger.info(f"行为基线学习期结束，学习了 {len(self.baseline_data)} 种行为模式")

    def record_event(self, event_type: str, event_data: Dict = None):
        """记录行为事件"""
        now = datetime.now()
        key = event_type
        if event_data:
            # 对事件数据做哈希，区分不同的行为模式
            data_str = json.dumps(event_data, sort_keys=True)
            key = f"{event_type}:{hashlib.md5(data_str.encode()).hexdigest()[:8]}"

        entry = self.baseline_data[key]
        entry["count"] += 1
        if entry["first_seen"] is None:
            entry["first_seen"] = now.isoformat()
        entry["last_seen"] = now.isoformat()

        self.event_history.append({
            "type": event_type,
            "data": event_data,
            "timestamp": now.isoformat(),
        })

        # 检查学习期是否结束
        if self.learning_phase and self.learning_start:
            if (now - self.learning_start).total_seconds() > self.learning_duration:
                self.end_learning()

    def is_anomalous(self, event_type: str, event_data: Dict = None) -> Tuple[bool, Dict]:
        """
        检测事件是否异常

        Returns:
            (is_anomalous, details)
        """
        if self.learning_phase:
            return False, {"reason": "learning_phase"}

        key = event_type
        if event_data:
            data_str = json.dumps(event_data, sort_keys=True)
            key = f"{event_type}:{hashlib.md5(data_str.encode()).hexdigest()[:8]}"

        if key not in self.baseline_data:
            return True, {
                "reason": "new_behavior",
                "message": f"检测到新的行为模式: {event_type}",
                "event_type": event_type,
            }

        # 检查频率异常
        entry = self.baseline_data[key]
        recent_count = sum(1 for e in self.event_history
                          if e["type"] == event_type
                          and (datetime.now() - datetime.fromisoformat(e["timestamp"])).total_seconds() < 60)
        baseline_avg = entry["count"] / max(1, (datetime.now() - datetime.fromisoformat(entry["first_seen"])).total_seconds() / 60)

        if recent_count > baseline_avg * 5 and recent_count > 10:
            return True, {
                "reason": "frequency_anomaly",
                "message": f"行为频率异常: {event_type}, 近期{recent_count}次/分钟, 基线{baseline_avg:.1f}次/分钟",
                "recent_count": recent_count,
                "baseline_avg": round(baseline_avg, 2),
            }

        return False, {"reason": "normal"}

    def get_baseline_summary(self) -> Dict:
        """获取基线摘要"""
        return {
            "learning_phase": self.learning_phase,
            "learning_start": self.learning_start.isoformat() if self.learning_start else None,
            "behavior_patterns_count": len(self.baseline_data),
            "events_recorded": len(self.event_history),
            "top_behaviors": sorted(
                [{"type": k, "count": v["count"], "first_seen": v["first_seen"]}
                 for k, v in self.baseline_data.items()],
                key=lambda x: x["count"], reverse=True
            )[:10],
        }


def load_rasp_rules(path: str = None) -> List["RASPRule"]:
    """从 data/rasp_rules.json 载入规则；文件缺失或解析失败时回退内置 10 条。

    为什么要有这个函数：data/rasp_rules.json 里本来就有 35 条规则，但引擎一直只用
    代码里的 BUILTIN_RASP_RULES（10 条），对外宣称的"35 RASP 规则"因此站不住。
    现在以文件为准，内置规则只作兜底。
    """
    if path is None:
        here = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
        path = os.path.join(here, "data", "rasp_rules.json")
    try:
        with open(path, encoding="utf-8") as f:
            data = json.load(f)
    except Exception as e:
        logger.warning("RASP 规则文件不可用（%s），回退内置 %d 条", e, len(BUILTIN_RASP_RULES))
        return list(BUILTIN_RASP_RULES)

    rules = []
    for r in (data.get("rules") or []):
        try:
            rules.append(RASPRule(
                rule_id=r.get("rule_id") or "",
                name=r.get("name") or "",
                hook_point=r.get("hook_point") or "",
                condition=r.get("condition") or "",
                action=r.get("action") or "alert",
                severity=r.get("severity") or "medium",
                description=r.get("description") or "",
                threshold=int(r.get("threshold") or 1),
                time_window=int(r.get("time_window") or 60),
            ))
        except Exception as e:
            logger.warning("跳过无效 RASP 规则 %s: %s", r.get("rule_id"), e)
    if not rules:
        logger.warning("RASP 规则文件为空，回退内置 %d 条", len(BUILTIN_RASP_RULES))
        return list(BUILTIN_RASP_RULES)
    return rules


class RASPEngine:
    """RASP引擎"""

    def __init__(self, rules: List[RASPRule] = None):
        # 以 data/rasp_rules.json 为准（35 条），内置规则仅兜底
        self.rules = rules if rules is not None else load_rasp_rules()
        self.baseline = BehaviorBaseline()
        self.event_log: List[Dict] = []
        self.alert_log: List[Dict] = []
        self.blocked_events: List[Dict] = []
        self.event_counters = defaultdict(lambda: deque(maxlen=1000))
        self._callbacks: List[Callable] = []

    def add_rule(self, rule: RASPRule):
        """添加规则"""
        self.rules.append(rule)

    def remove_rule(self, rule_id: str):
        """移除规则"""
        self.rules = [r for r in self.rules if r.rule_id != rule_id]

    def on_event(self, callback: Callable):
        """注册事件回调"""
        self._callbacks.append(callback)

    def process_event(self, event_type: str, event_data: Dict = None,
                      app_state: str = "foreground") -> Dict:
        """
        处理运行时事件

        Args:
            event_type: 事件类型（钩子点）
            event_data: 事件数据
            app_state: 应用状态（foreground/background）

        Returns:
            处理结果（包含动作和详情）
        """
        now = datetime.now()
        event = {
            "type": event_type,
            "data": event_data or {},
            "app_state": app_state,
            "timestamp": now.isoformat(),
        }

        # 记录事件
        self.event_log.append(event)
        self.event_counters[event_type].append(now)
        self.baseline.record_event(event_type, event_data)

        # 匹配规则
        triggered_rules = []
        action = RASPAction.ALLOW.value

        for rule in self.rules:
            if rule.hook_point != event_type:
                continue

            # 检查阈值（时间窗口内的事件数）
            window_start = now - timedelta(seconds=rule.time_window)
            recent_count = sum(1 for t in self.event_counters[event_type] if t > window_start)

            if recent_count >= rule.threshold:
                triggered_rules.append({
                    "rule_id": rule.rule_id,
                    "rule_name": rule.name,
                    "severity": rule.severity,
                    "description": rule.description,
                    "count": recent_count,
                    "threshold": rule.threshold,
                    "time_window": rule.time_window,
                })

                # 确定最终动作（取最高级别）
                action_priority = {
                    RASPAction.ALLOW.value: 0,
                    RASPAction.LOG.value: 1,
                    RASPAction.ALERT.value: 2,
                    RASPAction.BLOCK.value: 3,
                    RASPAction.DEGRADE.value: 4,
                    RASPAction.QUARANTINE.value: 5,
                    RASPAction.TERMINATE.value: 6,
                }
                if action_priority.get(rule.action, 0) > action_priority.get(action, 0):
                    action = rule.action

        # 行为基线异常检测
        baseline_anomaly = self.baseline.is_anomalous(event_type, event_data)
        if baseline_anomaly[0]:
            triggered_rules.append({
                "rule_id": "BASELINE_ANOMALY",
                "rule_name": "行为基线异常",
                "severity": "medium",
                "description": baseline_anomaly[1].get("message", ""),
                "details": baseline_anomaly[1],
            })
            if action == RASPAction.ALLOW.value:
                action = RASPAction.ALERT.value

        # 生成结果
        result = {
            "event": event,
            "action": action,
            "triggered_rules": triggered_rules,
            "rule_count": len(triggered_rules),
            "allowed": action in [RASPAction.ALLOW.value, RASPAction.LOG.value],
            "blocked": action in [RASPAction.BLOCK.value, RASPAction.TERMINATE.value, RASPAction.QUARANTINE.value],
        }

        # 记录告警和阻断
        if triggered_rules:
            self.alert_log.append(result)
        if result["blocked"]:
            self.blocked_events.append(event)

        # 触发回调
        for callback in self._callbacks:
            try:
                callback(result)
            except Exception as e:
                logger.error(f"RASP回调错误: {e}")

        return result

    def generate_rasp_sdk_android(self, package_name: str = "com.example.rasp") -> str:
        """
        生成Android RASP SDK代码（Java）

        Returns:
            Java代码字符串
        """
        return f"""package {package_name};

import android.content.Context;
import android.util.Log;
import java.util.HashMap;
import java.util.Map;

/**
 * RASP - Runtime Application Self-Protection
 * 自动生成 by App隐私合规检测工具 v{__version__}
 */
public class RASPManager {{
    private static final String TAG = "RASP";
    private static RASPManager instance;
    private Context context;
    private Map<String, Integer> eventCounters = new HashMap<>();
    private boolean initialized = false;

    private RASPManager() {{}}

    public static synchronized RASPManager getInstance() {{
        if (instance == null) {{
            instance = new RASPManager();
        }}
        return instance;
    }}

    public void init(Context ctx) {{
        this.context = ctx.getApplicationContext();
        this.initialized = true;
        Log.i(TAG, "RASP initialized");
        startBehaviorMonitoring();
    }}

    private void startBehaviorMonitoring() {{
        // 监控应用状态
        // 注册Activity生命周期回调
        // 监控敏感API调用
    }}

    public RASPResult checkEvent(String eventType, Map<String, Object> eventData) {{
        if (!initialized) {{
            return new RASPResult("allow", false);
        }}

        // 记录事件
        int count = eventCounters.getOrDefault(eventType, 0) + 1;
        eventCounters.put(eventType, count);

        // 规则匹配
        String action = "allow";
        boolean blocked = false;

        // RASP_002: 后台读取短信
        if ("read_sms".equals(eventType) && isBackground()) {{
            action = "block";
            blocked = true;
            Log.w(TAG, "Blocked: background SMS read");
        }}

        // RASP_004: 动态加载DEX
        if ("dex_load".equals(eventType)) {{
            action = "block";
            blocked = true;
            Log.w(TAG, "Blocked: external DEX load");
        }}

        // RASP_005: 调试器附加
        if ("debugger_attach".equals(eventType)) {{
            action = "terminate";
            blocked = true;
            Log.w(TAG, "Terminating: debugger detected");
            android.os.Process.killProcess(android.os.Process.myPid());
        }}

        return new RASPResult(action, blocked);
    }}

    private boolean isBackground() {{
        // 检测应用是否在后台
        android.app.ActivityManager am = (android.app.ActivityManager) context.getSystemService(Context.ACTIVITY_SERVICE);
        if (am != null) {{
            java.util.List<android.app.ActivityManager.RunningAppProcessInfo> processes = am.getRunningAppProcesses();
            if (processes != null) {{
                for (android.app.ActivityManager.RunningAppProcessInfo process : processes) {{
                    if (process.processName.equals(context.getPackageName())) {{
                        return process.importance != android.app.ActivityManager.RunningAppProcessInfo.IMPORTANCE_FOREGROUND;
                    }}
                }}
            }}
        }}
        return false;
    }}

    public static class RASPResult {{
        public String action;
        public boolean blocked;

        public RASPResult(String action, boolean blocked) {{
            this.action = action;
            this.blocked = blocked;
        }}
    }}
}}
"""

    def generate_rasp_sdk_ios(self, module_name: str = "RASP") -> str:
        """
        生成iOS RASP SDK代码（Swift）

        Returns:
            Swift代码字符串
        """
        return f"""//
//  RASPManager.swift
//  Runtime Application Self-Protection
//  自动生成 by App隐私合规检测工具 v{__version__}
//

import Foundation
import UIKit

public class RASPManager {{
    public static let shared = RASPManager()
    private var eventCounters: [String: Int] = [:]
    private var isInitialized = false

    private init() {{}}

    public func initialize() {{
        isInitialized = true
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appDidEnterBackground),
            name: UIApplication.didEnterBackgroundNotification,
            object: nil
        )
        NotificationCenter.default.addObserver(
            self,
            selector: #selector(appWillEnterForeground),
            name: UIApplication.willEnterForegroundNotification,
            object: nil
        )
        NSLog("[RASP] Initialized")
    }}

    @objc private func appDidEnterBackground() {{
        NSLog("[RASP] App entered background")
    }}

    @objc private func appWillEnterForeground() {{
        NSLog("[RASP] App will enter foreground")
    }}

    public func checkEvent(eventType: String, eventData: [String: Any] = [:]) -> RASPResult {{
        guard isInitialized else {{
            return RASPResult(action: .allow, blocked: false)
        }}

        let count = (eventCounters[eventType] ?? 0) + 1
        eventCounters[eventType] = count

        var action: RASPAction = .allow
        var blocked = false

        // RASP_002: 后台读取敏感数据
        if eventType == "read_sms" && isBackground() {{
            action = .block
            blocked = true
            NSLog("[RASP] Blocked: background sensitive data read")
        }}

        // RASP_005: 调试器检测
        if eventType == "debugger_attach" {{
            action = .terminate
            blocked = true
            NSLog("[RASP] Terminating: debugger detected")
            exit(0)
        }}

        // RASP_006: 高频剪贴板读取
        if eventType == "read_clipboard" && count > 10 {{
            action = .alert
            NSLog("[RASP] Alert: high frequency clipboard read")
        }}

        return RASPResult(action: action, blocked: blocked)
    }}

    private func isBackground() -> Bool {{
        return UIApplication.shared.applicationState == .background
    }}
}}

public enum RASPAction: String {{
    case allow = "allow"
    case log = "log"
    case alert = "alert"
    case block = "block"
    case terminate = "terminate"
    case quarantine = "quarantine"
}}

public struct RASPResult {{
    public let action: RASPAction
    public let blocked: Bool
}}
"""

    def get_stats(self) -> Dict:
        """获取RASP引擎统计"""
        return {
            "rules_count": len(self.rules),
            "events_processed": len(self.event_log),
            "alerts_generated": len(self.alert_log),
            "events_blocked": len(self.blocked_events),
            "baseline": self.baseline.get_baseline_summary(),
            "top_event_types": sorted(
                [(k, len(v)) for k, v in self.event_counters.items()],
                key=lambda x: x[1], reverse=True
            )[:10],
        }

    def generate_report(self) -> Dict:
        """生成RASP保护报告"""
        stats = self.get_stats()
        return {
            "report_type": "rasp_protection",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "protection_stats": stats,
            "active_rules": [
                {"id": r.rule_id, "name": r.name, "hook_point": r.hook_point,
                 "action": r.action, "severity": r.severity}
                for r in self.rules
            ],
            "recent_alerts": self.alert_log[-20:],
            "recent_blocked": self.blocked_events[-10:],
            "recommendations": self._generate_recommendations(stats),
        }

    @staticmethod
    def _generate_recommendations(stats: Dict) -> List[str]:
        """生成安全建议"""
        recommendations = []
        if stats["alerts_generated"] > 0:
            recommendations.append(f"检测到 {stats['alerts_generated']} 次告警，建议审查告警详情")
        if stats["events_blocked"] > 0:
            recommendations.append(f"已阻断 {stats['events_blocked']} 次恶意行为，RASP保护生效中")
        if stats["baseline"]["learning_phase"]:
            recommendations.append("行为基线正在学习中，建议保持应用正常运行24小时以完成学习")
        if not recommendations:
            recommendations.append("RASP运行正常，未检测到异常行为")
        return recommendations


# 全局单例
_rasp_engine_instance = None


def get_rasp_engine() -> RASPEngine:
    """获取全局RASP引擎实例"""
    global _rasp_engine_instance
    if _rasp_engine_instance is None:
        _rasp_engine_instance = RASPEngine()
    return _rasp_engine_instance
