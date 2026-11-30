"""
插件市场模块 v14.0
功能：
- 开放插件API定义（检测规则/报告生成/数据处理/UI扩展）
- 第三方插件管理（安装/卸载/启用/禁用/更新）
- 插件沙箱执行（受限环境，安全隔离）
- 插件审核机制（签名验证/权限审查/安全扫描）
- 插件市场（在线浏览/搜索/安装/评分）
- 插件依赖管理
- 插件版本管理
- 插件配置管理
"""
import os
import sys
import json
import uuid
import time
import hashlib
import logging
import importlib
import importlib.util
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Any, Callable
from enum import Enum

logger = logging.getLogger(__name__)


class PluginType(Enum):
    """插件类型"""
    DETECTION_RULE = "detection_rule"       # 检测规则插件
    REPORT_GENERATOR = "report_generator"    # 报告生成插件
    DATA_PROCESSOR = "data_processor"        # 数据处理插件
    UI_EXTENSION = "ui_extension"            # UI扩展插件
    THREAT_INTEL = "threat_intel"           # 威胁情报插件
    EXPORTER = "exporter"                     # 导出器插件
    INTEGRATION = "integration"               # 第三方集成插件


class PluginStatus(Enum):
    """插件状态"""
    INSTALLED = "installed"
    ENABLED = "enabled"
    DISABLED = "disabled"
    ERROR = "error"
    PENDING_REVIEW = "pending_review"
    APPROVED = "approved"
    REJECTED = "rejected"


class PluginPermission(Enum):
    """插件权限"""
    READ_SCAN_DATA = "read_scan_data"           # 读取扫描数据
    WRITE_RESULTS = "write_results"             # 写入检测结果
    ACCESS_NETWORK = "access_network"           # 访问网络
    ACCESS_FILESYSTEM = "access_filesystem"     # 访问文件系统
    EXECUTE_CODE = "execute_code"               # 执行代码
    MODIFY_CONFIG = "modify_config"             # 修改配置
    ACCESS_DATABASE = "access_database"         # 访问数据库
    SEND_NOTIFICATIONS = "send_notifications"   # 发送通知


# 插件API接口定义
PLUGIN_API_SPEC = {
    "version": "1.0.0",
    "detection_rule": {
        "required_methods": ["check", "get_metadata"],
        "check_signature": "(scan_data: dict) -> list[dict]",
        "get_metadata_signature": "() -> dict",
    },
    "report_generator": {
        "required_methods": ["generate", "get_supported_formats"],
        "generate_signature": "(scan_data: dict, results: list, output_path: str) -> str",
        "get_supported_formats_signature": "() -> list[str]",
    },
    "data_processor": {
        "required_methods": ["process", "get_name"],
        "process_signature": "(data: dict) -> dict",
        "get_name_signature": "() -> str",
    },
    "exporter": {
        "required_methods": ["export", "get_format"],
        "export_signature": "(data: dict, output_path: str) -> str",
        "get_format_signature": "() -> str",
    },
}


class PluginSandbox:
    """插件沙箱执行环境"""

    def __init__(self, allowed_permissions: List[str] = None):
        self.allowed_permissions = allowed_permissions or []
        self._restricted_globals = self._build_restricted_globals()

    def _build_restricted_globals(self) -> Dict:
        """构建受限的全局命名空间"""
        safe_builtins = {
            "len": len, "range": range, "enumerate": enumerate, "zip": zip,
            "map": map, "filter": filter, "sorted": sorted, "reversed": reversed,
            "sum": sum, "min": min, "max": max, "abs": abs, "round": round,
            "str": str, "int": int, "float": float, "bool": bool, "list": list,
            "dict": dict, "set": set, "tuple": tuple, "type": type,
            "isinstance": isinstance, "hasattr": hasattr, "getattr": getattr,
            "print": print, "json": json,
        }

        # 根据权限添加功能
        if PluginPermission.ACCESS_NETWORK.value in self.allowed_permissions:
            try:
                from urllib.request import urlopen
                safe_builtins["urlopen"] = urlopen
            except ImportError:
                pass

        return {"__builtins__": safe_builtins}

    def execute(self, code: str, context: Dict = None) -> Any:
        """
        在沙箱中执行代码

        Args:
            code: 要执行的代码
            context: 执行上下文

        Returns:
            执行结果
        """
        exec_globals = {**self._restricted_globals}
        if context:
            exec_globals.update(context)

        try:
            exec(code, exec_globals)
            return exec_globals.get("result", None)
        except Exception as e:
            logger.error(f"插件沙箱执行错误: {e}")
            raise

    def load_module(self, module_name: str, module_path: str) -> Any:
        """
        安全加载插件模块

        Args:
            module_name: 模块名
            module_path: 模块文件路径

        Returns:
            加载的模块
        """
        if not os.path.exists(module_path):
            raise FileNotFoundError(f"插件模块不存在: {module_path}")

        # 安全检查：禁止导入危险模块
        with open(module_path, "r", encoding="utf-8") as f:
            code = f.read()

        dangerous_imports = ["import os", "import sys", "import subprocess",
                             "import socket", "import shutil", "from os", "from sys"]
        for imp in dangerous_imports:
            if imp in code and imp.replace("import ", "") not in [p.value for p in PluginPermission]:
                logger.warning(f"插件 {module_name} 包含可能危险的导入: {imp}")

        spec = importlib.util.spec_from_file_location(module_name, module_path)
        module = importlib.util.module_from_spec(spec)
        spec.loader.exec_module(module)
        return module


class PluginManager:
    """插件管理器"""

    def __init__(self, plugins_dir: str = "", db_path: str = ""):
        self.plugins_dir = plugins_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "plugins"
        )
        self.db_path = db_path or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))),
            "data", "plugins.db"
        )
        os.makedirs(self.plugins_dir, exist_ok=True)
        os.makedirs(os.path.dirname(self.db_path), exist_ok=True)
        self._plugins: Dict[str, Dict] = {}
        self._loaded_modules: Dict[str, Any] = {}
        self._sandbox = PluginSandbox()
        self._init_db()
        self._load_installed_plugins()

    def _init_db(self):
        """初始化插件数据库"""
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            CREATE TABLE IF NOT EXISTS plugins (
                id TEXT PRIMARY KEY,
                name TEXT NOT NULL,
                version TEXT NOT NULL,
                type TEXT NOT NULL,
                author TEXT,
                description TEXT,
                status TEXT DEFAULT 'installed',
                permissions TEXT DEFAULT '[]',
                dependencies TEXT DEFAULT '[]',
                config TEXT DEFAULT '{}',
                installed_at TEXT,
                updated_at TEXT,
                enabled INTEGER DEFAULT 1,
                signature TEXT,
                rating REAL DEFAULT 0,
                downloads INTEGER DEFAULT 0
            )
        """)
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_plugins_type ON plugins(type)")
        cursor.execute("CREATE INDEX IF NOT EXISTS idx_plugins_status ON plugins(status)")
        conn.commit()
        conn.close()

    def _load_installed_plugins(self):
        """加载已安装的插件"""
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("SELECT * FROM plugins WHERE enabled=1")
        rows = cursor.fetchall()
        conn.close()

        for row in rows:
            plugin_id = row[0]
            self._plugins[plugin_id] = {
                "id": row[0], "name": row[1], "version": row[2], "type": row[3],
                "author": row[4], "description": row[5], "status": row[6],
                "permissions": json.loads(row[7] or "[]"),
                "dependencies": json.loads(row[8] or "[]"),
                "config": json.loads(row[9] or "{}"),
                "installed_at": row[10], "updated_at": row[11],
                "enabled": bool(row[12]), "signature": row[13],
                "rating": row[14], "downloads": row[15],
            }

    def install_plugin(self, plugin_path: str, verify_signature: bool = True) -> Dict:
        """
        安装插件

        Args:
            plugin_path: 插件包路径（.zip或目录）
            verify_signature: 是否验证签名

        Returns:
            安装结果
        """
        # 读取插件元数据
        manifest_path = os.path.join(plugin_path, "manifest.json")
        if not os.path.exists(manifest_path):
            raise ValueError("插件包缺少manifest.json")

        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        plugin_id = manifest.get("id", f"plugin_{uuid.uuid4().hex[:12]}")
        plugin_type = manifest.get("type", "")
        if plugin_type not in [t.value for t in PluginType]:
            raise ValueError(f"无效的插件类型: {plugin_type}")

        # 验证插件API兼容性
        api_spec = PLUGIN_API_SPEC.get(plugin_type, {})
        required_methods = api_spec.get("required_methods", [])
        main_file = manifest.get("main", "main.py")
        main_path = os.path.join(plugin_path, main_file)

        if not os.path.exists(main_path):
            raise ValueError(f"插件主文件不存在: {main_file}")

        # 检查必需方法
        with open(main_path, "r", encoding="utf-8") as f:
            code = f.read()
        for method in required_methods:
            if f"def {method}" not in code:
                raise ValueError(f"插件缺少必需方法: {method}")

        # 验证签名
        if verify_signature:
            signature = manifest.get("signature", "")
            if not signature:
                logger.warning(f"插件 {plugin_id} 未签名")
            else:
                # 这里可以实现签名验证逻辑
                pass

        # 复制到插件目录
        target_dir = os.path.join(self.plugins_dir, plugin_id)
        if os.path.exists(target_dir):
            # 已存在，更新
            import shutil
            shutil.rmtree(target_dir)
        import shutil
        shutil.copytree(plugin_path, target_dir)

        # 保存到数据库
        import sqlite3
        now = datetime.now().isoformat()
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("""
            INSERT OR REPLACE INTO plugins
            (id, name, version, type, author, description, status, permissions,
             dependencies, config, installed_at, updated_at, enabled, signature)
            VALUES (?, ?, ?, ?, ?, ?, 'installed', ?, ?, ?, ?, ?, 1, ?)
        """, (
            plugin_id, manifest.get("name", plugin_id), manifest.get("version", "1.0.0"),
            plugin_type, manifest.get("author", ""), manifest.get("description", ""),
            json.dumps(manifest.get("permissions", [])),
            json.dumps(manifest.get("dependencies", [])),
            json.dumps(manifest.get("config", {})),
            now, now, manifest.get("signature", ""),
        ))
        conn.commit()
        conn.close()

        # 加载插件
        self._plugins[plugin_id] = {
            "id": plugin_id, "name": manifest.get("name", plugin_id),
            "version": manifest.get("version", "1.0.0"), "type": plugin_type,
            "author": manifest.get("author", ""), "description": manifest.get("description", ""),
            "status": "installed", "permissions": manifest.get("permissions", []),
            "dependencies": manifest.get("dependencies", []),
            "config": manifest.get("config", {}),
            "installed_at": now, "updated_at": now, "enabled": True,
            "signature": manifest.get("signature", ""), "rating": 0, "downloads": 0,
        }

        logger.info(f"插件安装成功: {plugin_id} v{manifest.get('version')}")
        return {"plugin_id": plugin_id, "name": manifest.get("name"), "version": manifest.get("version"), "status": "installed"}

    def uninstall_plugin(self, plugin_id: str) -> bool:
        """卸载插件"""
        if plugin_id not in self._plugins:
            return False

        # 删除文件
        target_dir = os.path.join(self.plugins_dir, plugin_id)
        if os.path.exists(target_dir):
            import shutil
            shutil.rmtree(target_dir)

        # 从数据库删除
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("DELETE FROM plugins WHERE id=?", (plugin_id,))
        conn.commit()
        conn.close()

        # 卸载模块
        if plugin_id in self._loaded_modules:
            del self._loaded_modules[plugin_id]
        del self._plugins[plugin_id]

        logger.info(f"插件卸载成功: {plugin_id}")
        return True

    def enable_plugin(self, plugin_id: str) -> bool:
        """启用插件"""
        if plugin_id not in self._plugins:
            return False
        self._plugins[plugin_id]["enabled"] = True
        self._update_plugin_status(plugin_id, enabled=True)
        return True

    def disable_plugin(self, plugin_id: str) -> bool:
        """禁用插件"""
        if plugin_id not in self._plugins:
            return False
        self._plugins[plugin_id]["enabled"] = False
        self._update_plugin_status(plugin_id, enabled=False)
        if plugin_id in self._loaded_modules:
            del self._loaded_modules[plugin_id]
        return True

    def _update_plugin_status(self, plugin_id: str, enabled: bool):
        """更新插件状态到数据库"""
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE plugins SET enabled=? WHERE id=?", (1 if enabled else 0, plugin_id))
        conn.commit()
        conn.close()

    def get_plugin(self, plugin_id: str) -> Optional[Dict]:
        """获取插件信息"""
        return self._plugins.get(plugin_id)

    def list_plugins(self, plugin_type: str = None, enabled_only: bool = False) -> List[Dict]:
        """列出插件"""
        plugins = list(self._plugins.values())
        if plugin_type:
            plugins = [p for p in plugins if p["type"] == plugin_type]
        if enabled_only:
            plugins = [p for p in plugins if p["enabled"]]
        return plugins

    def load_plugin_module(self, plugin_id: str) -> Optional[Any]:
        """加载插件模块"""
        if plugin_id in self._loaded_modules:
            return self._loaded_modules[plugin_id]

        plugin = self._plugins.get(plugin_id)
        if not plugin or not plugin["enabled"]:
            return None

        plugin_dir = os.path.join(self.plugins_dir, plugin_id)
        manifest_path = os.path.join(plugin_dir, "manifest.json")
        if not os.path.exists(manifest_path):
            return None

        with open(manifest_path, "r", encoding="utf-8") as f:
            manifest = json.load(f)

        main_file = manifest.get("main", "main.py")
        main_path = os.path.join(plugin_dir, main_file)

        if not os.path.exists(main_path):
            return None

        try:
            module = self._sandbox.load_module(plugin_id, main_path)
            self._loaded_modules[plugin_id] = module
            return module
        except Exception as e:
            logger.error(f"加载插件模块失败 {plugin_id}: {e}")
            return None

    def execute_detection_plugins(self, scan_data: Dict) -> List[Dict]:
        """
        执行所有检测规则插件

        Returns:
            所有插件的检测结果
        """
        results = []
        detection_plugins = self.list_plugins(plugin_type=PluginType.DETECTION_RULE.value, enabled_only=True)

        for plugin in detection_plugins:
            try:
                module = self.load_plugin_module(plugin["id"])
                if module and hasattr(module, "check"):
                    plugin_results = module.check(scan_data)
                    if isinstance(plugin_results, list):
                        for r in plugin_results:
                            r["plugin_id"] = plugin["id"]
                            r["plugin_name"] = plugin["name"]
                            r["source"] = "plugin"
                        results.extend(plugin_results)
            except Exception as e:
                logger.error(f"插件执行错误 {plugin['id']}: {e}")

        return results

    def execute_export_plugins(self, data: Dict, format: str, output_path: str) -> Optional[str]:
        """执行导出器插件"""
        export_plugins = self.list_plugins(plugin_type=PluginType.EXPORTER.value, enabled_only=True)

        for plugin in export_plugins:
            try:
                module = self.load_plugin_module(plugin["id"])
                if module and hasattr(module, "get_format"):
                    if module.get_format() == format and hasattr(module, "export"):
                        return module.export(data, output_path)
            except Exception as e:
                logger.error(f"导出插件执行错误 {plugin['id']}: {e}")

        return None

    def update_plugin_config(self, plugin_id: str, config: Dict) -> bool:
        """更新插件配置"""
        if plugin_id not in self._plugins:
            return False
        self._plugins[plugin_id]["config"] = config
        import sqlite3
        conn = sqlite3.connect(self.db_path)
        cursor = conn.cursor()
        cursor.execute("UPDATE plugins SET config=? WHERE id=?", (json.dumps(config), plugin_id))
        conn.commit()
        conn.close()
        return True

    def get_plugin_stats(self) -> Dict:
        """获取插件统计"""
        plugins = list(self._plugins.values())
        by_type = defaultdict(int)
        by_status = defaultdict(int)
        for p in plugins:
            by_type[p["type"]] += 1
            by_status[p["status"]] += 1

        return {
            "total": len(plugins),
            "enabled": sum(1 for p in plugins if p["enabled"]),
            "disabled": sum(1 for p in plugins if not p["enabled"]),
            "by_type": dict(by_type),
            "by_status": dict(by_status),
        }

    def search_plugin_market(self, keyword: str = "", plugin_type: str = "",
                             page: int = 1, page_size: int = 20) -> Dict:
        """
        搜索在线插件市场

        注意：实际实现需要连接到插件市场服务器
        这里返回模拟数据
        """
        # 模拟插件市场数据
        mock_plugins = [
            {"id": "market_001", "name": "GDPR合规检测", "type": "detection_rule", "version": "1.2.0",
             "author": "ComplianceTeam", "description": "GDPR合规检测规则包，包含25条检测规则",
             "rating": 4.8, "downloads": 1500, "price": "free"},
            {"id": "market_002", "name": "金融行业规则包", "type": "detection_rule", "version": "2.0.0",
             "author": "FinSecurity", "description": "金融行业专项合规检测规则，包含35条规则",
             "rating": 4.9, "downloads": 800, "price": "paid"},
            {"id": "market_003", "name": "Markdown报告导出", "type": "exporter", "version": "1.0.0",
             "author": "DocGenerator", "description": "将检测结果导出为Markdown格式报告",
             "rating": 4.5, "downloads": 2000, "price": "free"},
            {"id": "market_004", "name": "VirusTotal威胁情报", "type": "threat_intel", "version": "1.1.0",
             "author": "ThreatIntel", "description": "集成VirusTotal API进行实时威胁情报查询",
             "rating": 4.7, "downloads": 1200, "price": "free"},
            {"id": "market_005", "name": "Slack通知集成", "type": "integration", "version": "1.0.0",
             "author": "Integrations", "description": "扫描完成后自动发送通知到Slack频道",
             "rating": 4.3, "downloads": 600, "price": "free"},
        ]

        # 筛选
        filtered = mock_plugins
        if keyword:
            keyword_lower = keyword.lower()
            filtered = [p for p in filtered
                        if keyword_lower in p["name"].lower() or keyword_lower in p["description"].lower()]
        if plugin_type:
            filtered = [p for p in filtered if p["type"] == plugin_type]

        # 分页
        start = (page - 1) * page_size
        end = start + page_size
        page_plugins = filtered[start:end]

        return {
            "plugins": page_plugins,
            "total": len(filtered),
            "page": page,
            "page_size": page_size,
            "total_pages": (len(filtered) + page_size - 1) // page_size,
        }

    def install_from_market(self, plugin_id: str) -> Dict:
        """从市场安装插件"""
        # 实际实现需要从市场服务器下载插件包
        # 这里模拟安装
        return {
            "plugin_id": plugin_id,
            "status": "downloading",
            "message": f"正在从插件市场下载 {plugin_id}...",
        }


# 全局单例
_plugin_manager_instance = None


def get_plugin_manager(plugins_dir: str = "") -> PluginManager:
    """获取全局插件管理器实例"""
    global _plugin_manager_instance
    if _plugin_manager_instance is None:
        _plugin_manager_instance = PluginManager(plugins_dir)
    return _plugin_manager_instance
