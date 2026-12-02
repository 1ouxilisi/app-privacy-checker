"""
动态分析引擎
基于 Frida 的运行时动态分析框架，支持：
- Frida 设备连接和管理
- 运行时 API 调用监控（隐私相关 API）
- 网络请求拦截和分析
- 文件系统访问监控
- 数据库操作监控
- 动态分析结果与静态分析结果对比
- Hook 脚本管理和自定义脚本
- 动态分析报告生成

注意：实际运行需要：
1. 已 root 的 Android 设备或越狱的 iOS 设备
2. 设备上已安装 Frida Server
3. 电脑上已安装 frida-tools: pip install frida-tools
"""
import os
import sys
import json
import time
import logging
from datetime import datetime
from typing import List, Dict, Optional, Any, Callable
from scanner.version import __version__
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)

# 尝试导入 Frida
try:
    import frida
    FRIDA_AVAILABLE = True
except ImportError:
    FRIDA_AVAILABLE = False
    logger.warning("Frida 未安装，动态分析功能不可用。安装: pip install frida-tools")


class AnalysisStatus(Enum):
    """分析状态"""
    IDLE = "idle"
    CONNECTING = "connecting"
    ATTACHED = "attached"
    RUNNING = "running"
    PAUSED = "paused"
    COMPLETED = "completed"
    FAILED = "failed"
    DETACHED = "detached"


class HookCategory(Enum):
    """Hook 类别"""
    PRIVACY_API = "privacy_api"       # 隐私相关 API
    NETWORK = "network"               # 网络请求
    FILESYSTEM = "filesystem"         # 文件系统
    DATABASE = "database"             # 数据库
    CRYPTO = "crypto"                 # 加密操作
    CLIPBOARD = "clipboard"           # 剪贴板
    CONTACTS = "contacts"             # 通讯录
    LOCATION = "location"             # 位置信息
    CAMERA_MIC = "camera_mic"         # 相机麦克风
    CUSTOM = "custom"                 # 自定义


# 内置 Hook 脚本（JavaScript）
BUILTIN_HOOK_SCRIPTS = {
    "privacy_api": """
// 隐私相关 API 监控
Java.perform(function() {
    // 设备信息
    var Build = Java.use("android.os.Build");
    Build.SERIAL.value = function() {
        send({type: "privacy_api", api: "Build.SERIAL", args: [], stack: Java.use("android.util.Log").getStackTraceString(Java.use("java.lang.Exception").$new())});
        return this.SERIAL.value();
    };

    // Android ID
    var Settings = Java.use("android.provider.Settings$Secure");
    Settings.getString.overload('android.content.ContentResolver', 'java.lang.String').implementation = function(resolver, name) {
        var result = this.getString(resolver, name);
        if (name === "android_id") {
            send({type: "privacy_api", api: "Settings.Secure.getString(android_id)", value: result});
        }
        return result;
    };

    // IMEI / 手机号
    try {
        var TelephonyManager = Java.use("android.telephony.TelephonyManager");
        TelephonyManager.getDeviceId.implementation = function() {
            var result = this.getDeviceId();
            send({type: "privacy_api", api: "TelephonyManager.getDeviceId(IMEI)", value: result});
            return result;
        };
        TelephonyManager.getLine1Number.implementation = function() {
            var result = this.getLine1Number();
            send({type: "privacy_api", api: "TelephonyManager.getLine1Number(phone)", value: result});
            return result;
        };
    } catch(e) {}
});
""",

    "network": """
// 网络请求监控
Java.perform(function() {
    // HttpURLConnection
    try {
        var URL = Java.use("java.net.URL");
        URL.openConnection.overload().implementation = function() {
            var conn = this.openConnection();
            send({type: "network", api: "URL.openConnection", url: this.toString()});
            return conn;
        };
    } catch(e) {}

    // OkHttp
    try {
        var OkHttpClient = Java.use("okhttp3.OkHttpClient");
        OkHttpClient.newCall.implementation = function(request) {
            send({type: "network", api: "OkHttpClient.newCall", url: request.url().toString(), method: request.method()});
            return this.newCall(request);
        };
    } catch(e) {}
});
""",

    "filesystem": """
// 文件系统访问监控
Java.perform(function() {
    var File = Java.use("java.io.File");
    File.<init>.overload('java.lang.String').implementation = function(path) {
        this.<init>(path);
        if (path.indexOf("/sdcard") !== -1 || path.indexOf("/storage") !== -1) {
            send({type: "filesystem", api: "File(path)", path: path});
        }
    };
});
""",

    "clipboard": """
// 剪贴板监控
Java.perform(function() {
    try {
        var ClipboardManager = Java.use("android.content.ClipboardManager");
        ClipboardManager.getText.implementation = function() {
            var result = this.getText();
            send({type: "clipboard", api: "ClipboardManager.getText", value: result ? result.toString() : "null"});
            return result;
        };
        ClipboardManager.setPrimaryClip.implementation = function(clip) {
            send({type: "clipboard", api: "ClipboardManager.setPrimaryClip"});
            this.setPrimaryClip(clip);
        };
    } catch(e) {}
});
""",

    "location": """
// 位置信息监控
Java.perform(function() {
    try {
        var LocationManager = Java.use("android.location.LocationManager");
        LocationManager.getLastKnownLocation.implementation = function(provider) {
            var result = this.getLastKnownLocation(provider);
            send({type: "location", api: "LocationManager.getLastKnownLocation", provider: provider});
            return result;
        };
        LocationManager.requestLocationUpdates.overload('java.lang.String', 'long', 'float', 'android.location.LocationListener').implementation = function(provider, minTime, minDistance, listener) {
            send({type: "location", api: "LocationManager.requestLocationUpdates", provider: provider, minTime: minTime, minDistance: minDistance});
            this.requestLocationUpdates(provider, minTime, minDistance, listener);
        };
    } catch(e) {}
});
""",
}


class DynamicAnalyzer:
    """动态分析器"""

    def __init__(self):
        self.device = None
        self.session = None
        self.script = None
        self.status = AnalysisStatus.IDLE
        self.results: Dict[str, List[Dict]] = defaultdict(list)
        self.hooks_enabled: Dict[str, bool] = {}
        self.custom_scripts: List[str] = []
        self.start_time = None
        self.duration = 0
        self._message_callbacks: List[Callable] = []

        # 默认启用所有内置 Hook
        for category in HookCategory:
            if category != HookCategory.CUSTOM:
                self.hooks_enabled[category.value] = True

    def is_available(self) -> bool:
        """检查动态分析是否可用"""
        return FRIDA_AVAILABLE

    def list_devices(self) -> List[Dict]:
        """列出已连接的设备"""
        if not FRIDA_AVAILABLE:
            return []
        try:
            devices = frida.enumerate_devices()
            return [
                {"id": d.id, "name": d.name, "type": d.type}
                for d in devices
            ]
        except Exception as e:
            logger.error(f"枚举设备失败: {e}")
            return []

    def connect_device(self, device_id: str = None) -> bool:
        """连接设备"""
        if not FRIDA_AVAILABLE:
            logger.error("Frida 未安装")
            return False

        try:
            self.status = AnalysisStatus.CONNECTING
            if device_id:
                self.device = frida.get_device(device_id)
            else:
                self.device = frida.get_usb_device()
            logger.info(f"已连接设备: {self.device.name}")
            return True
        except Exception as e:
            logger.error(f"连接设备失败: {e}")
            self.status = AnalysisStatus.FAILED
            return False

    def spawn_and_attach(self, package_name: str) -> bool:
        """启动应用并附加"""
        if not self.device:
            logger.error("未连接设备")
            return False

        try:
            pid = self.device.spawn([package_name])
            self.session = self.device.attach(pid)
            self.device.resume(pid)
            self.status = AnalysisStatus.ATTACHED
            logger.info(f"已附加到应用: {package_name} (PID: {pid})")
            return True
        except Exception as e:
            logger.error(f"附加应用失败: {e}")
            self.status = AnalysisStatus.FAILED
            return False

    def attach_to_running(self, package_name: str) -> bool:
        """附加到已运行的应用"""
        if not self.device:
            return False
        try:
            processes = self.device.enumerate_processes()
            target = next((p for p in processes if p.name == package_name), None)
            if not target:
                logger.error(f"未找到运行中的进程: {package_name}")
                return False
            self.session = self.device.attach(target.pid)
            self.status = AnalysisStatus.ATTACHED
            logger.info(f"已附加到运行中的应用: {package_name} (PID: {target.pid})")
            return True
        except Exception as e:
            logger.error(f"附加失败: {e}")
            return False

    def _build_hook_script(self) -> str:
        """构建完整的 Hook 脚本"""
        scripts = []
        for category, enabled in self.hooks_enabled.items():
            if enabled and category in BUILTIN_HOOK_SCRIPTS:
                scripts.append(BUILTIN_HOOK_SCRIPTS[category])
        scripts.extend(self.custom_scripts)
        return "\n".join(scripts)

    def start_analysis(self, duration: int = 60) -> bool:
        """
        开始动态分析

        Args:
            duration: 分析持续时间（秒）
        """
        if not self.session:
            logger.error("未附加到应用")
            return False

        try:
            hook_code = self._build_hook_script()
            self.script = self.session.create_script(hook_code)
            self.script.on("message", self._on_message)
            self.script.load()

            self.status = AnalysisStatus.RUNNING
            self.start_time = time.time()
            self.results.clear()

            logger.info(f"动态分析已启动，持续 {duration} 秒...")

            # 等待指定时间
            time.sleep(duration)

            self.stop_analysis()
            return True
        except Exception as e:
            logger.error(f"启动分析失败: {e}")
            self.status = AnalysisStatus.FAILED
            return False

    def _on_message(self, message, data):
        """处理 Frida 消息"""
        if message["type"] == "send":
            payload = message["payload"]
            category = payload.get("type", "unknown")
            self.results[category].append({
                **payload,
                "timestamp": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            })
            # 触发回调
            for callback in self._message_callbacks:
                try:
                    callback(payload)
                except Exception:
                    pass
        elif message["type"] == "error":
            logger.error(f"Frida 脚本错误: {message.get('description', '')}")

    def stop_analysis(self):
        """停止分析"""
        if self.script:
            try:
                self.script.unload()
            except Exception:
                pass
            self.script = None
        if self.start_time:
            self.duration = time.time() - self.start_time
        self.status = AnalysisStatus.COMPLETED
        logger.info(f"动态分析已停止，持续 {self.duration:.1f} 秒")

    def detach(self):
        """分离"""
        if self.session:
            try:
                self.session.detach()
            except Exception:
                pass
            self.session = None
        self.status = AnalysisStatus.DETACHED

    def add_message_callback(self, callback: Callable):
        """添加消息回调"""
        self._message_callbacks.append(callback)

    def add_custom_script(self, script: str):
        """添加自定义 Hook 脚本"""
        self.custom_scripts.append(script)

    def enable_hook(self, category: str):
        """启用指定类别的 Hook"""
        self.hooks_enabled[category] = True

    def disable_hook(self, category: str):
        """禁用指定类别的 Hook"""
        self.hooks_enabled[category] = False

    def get_results(self) -> Dict:
        """获取分析结果"""
        return {
            "status": self.status.value,
            "duration": round(self.duration, 2),
            "total_events": sum(len(v) for v in self.results.values()),
            "categories": {k: len(v) for k, v in self.results.items()},
            "events": dict(self.results),
            "hooks_enabled": dict(self.hooks_enabled),
        }

    def compare_with_static(self, static_results: List[Dict]) -> Dict:
        """
        动态分析结果与静态分析结果对比

        Returns:
            {"confirmed": [...], "new_findings": [...], "static_only": [...]}
        """
        dynamic_apis = set()
        for category, events in self.results.items():
            for event in events:
                api = event.get("api", "")
                if api:
                    dynamic_apis.add(api.lower())

        confirmed = []  # 静态和动态都发现的
        new_findings = []  # 动态发现但静态没发现的
        static_only = []  # 静态发现但动态没触发的

        for result in static_results:
            rule_id = result.get("id", "").lower()
            name = result.get("name", "").lower()
            # 简单匹配：检查规则名称或ID是否出现在动态API中
            matched = any(rule_id in api or name in api or api in name for api in dynamic_apis)
            if matched:
                confirmed.append(result)
            else:
                static_only.append(result)

        # 动态发现的新问题
        for category, events in self.results.items():
            for event in events:
                api = event.get("api", "")
                if api and not any(api.lower() in r.get("name", "").lower() for r in static_results):
                    new_findings.append(event)

        return {
            "confirmed_count": len(confirmed),
            "new_findings_count": len(new_findings),
            "static_only_count": len(static_only),
            "confirmed": confirmed[:20],
            "new_findings": new_findings[:20],
            "static_only": static_only[:20],
        }

    def generate_report(self, output_path: str) -> str:
        """生成动态分析报告"""
        results = self.get_results()
        report = {
            "report_type": "dynamic_analysis",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            **results,
        }
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return output_path


# 全局单例
_dynamic_analyzer_instance = None


def get_dynamic_analyzer() -> DynamicAnalyzer:
    """获取全局动态分析器实例"""
    global _dynamic_analyzer_instance
    if _dynamic_analyzer_instance is None:
        _dynamic_analyzer_instance = DynamicAnalyzer()
    return _dynamic_analyzer_instance
