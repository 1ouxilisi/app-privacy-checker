"""
插件机制 v7.0
支持第三方检测插件热插拔：
- 插件基类定义
- 插件加载器（从指定目录加载Python插件）
- 插件管理器（注册、执行、管理插件）
"""
import os
import sys
import importlib.util
from typing import List, Dict, Any, Optional, Callable
from abc import ABC, abstractmethod


class PluginBase(ABC):
    """插件基类 - 所有检测插件必须继承此类"""

    # 插件元数据（子类必须设置）
    PLUGIN_NAME = "BasePlugin"
    PLUGIN_VERSION = "1.0.0"
    PLUGIN_AUTHOR = ""
    PLUGIN_DESCRIPTION = ""
    PLUGIN_CATEGORY = "detection"  # detection / report / analysis / export

    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.enabled = True

    @abstractmethod
    def run(self, scan_data: Dict, results: List[Dict], **kwargs) -> Dict:
        """
        执行插件检测逻辑
        参数:
            scan_data: 扫描数据（包含权限、类、方法、字符串等）
            results: 已有的检测结果列表
            **kwargs: 额外参数
        返回:
            Dict: 插件执行结果，格式:
            {
                "findings": [...],  # 新发现的问题列表
                "modified_results": [...],  # 修改后的结果列表（可选）
                "summary": {...},  # 插件执行摘要
            }
        """
        pass

    def get_info(self) -> Dict:
        """获取插件信息"""
        return {
            "name": self.PLUGIN_NAME,
            "version": self.PLUGIN_VERSION,
            "author": self.PLUGIN_AUTHOR,
            "description": self.PLUGIN_DESCRIPTION,
            "category": self.PLUGIN_CATEGORY,
            "enabled": self.enabled,
        }

    def on_load(self):
        """插件加载时调用（可选）"""
        pass

    def on_unload(self):
        """插件卸载时调用（可选）"""
        pass


class PluginLoader:
    """插件加载器 - 从指定目录加载Python插件"""

    def __init__(self, plugin_dir: str = ""):
        self.plugin_dir = plugin_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "plugins"
        )
        self.loaded_plugins: Dict[str, PluginBase] = {}

    def ensure_plugin_dir(self):
        """确保插件目录存在"""
        if not os.path.exists(self.plugin_dir):
            os.makedirs(self.plugin_dir, exist_ok=True)
            # 创建示例插件
            self._create_example_plugin()

    def _create_example_plugin(self):
        """创建示例插件"""
        example_path = os.path.join(self.plugin_dir, "example_plugin.py")
        if not os.path.exists(example_path):
            example_code = '''"""
示例插件 - 检测硬编码的测试URL
将此文件复制并重命名，修改 PLUGIN_NAME 和 run() 方法即可创建自定义检测插件。
"""
import sys
import os
sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.plugin_manager import PluginBase


class ExamplePlugin(PluginBase):
    PLUGIN_NAME = "示例插件-测试URL检测"
    PLUGIN_VERSION = "1.0.0"
    PLUGIN_AUTHOR = "系统"
    PLUGIN_DESCRIPTION = "检测代码中是否包含测试环境URL（如 localhost、127.0.0.1、test.）"
    PLUGIN_CATEGORY = "detection"

    def run(self, scan_data, results, **kwargs):
        strings = scan_data.get("all_strings", [])
        test_urls = []
        test_patterns = ["localhost", "127.0.0.1", "0.0.0.0", "test.", "staging.", "dev.", "sandbox."]
        for s in strings:
            for p in test_patterns:
                if p in s.lower() and len(s) < 100:
                    test_urls.append(s)
                    break

        findings = []
        if test_urls:
            findings.append({
                "id": "EXAMPLE-001",
                "name": "检测到测试环境URL",
                "risk_level": "low",
                "risk_level_cn": "低风险",
                "description": "代码中包含测试环境URL，发布版本应移除",
                "suggestion": "发布前应移除所有测试环境URL，使用配置管理区分测试和生产环境",
                "match_count": len(test_urls),
                "matched_items": list(set(test_urls))[:10],
            })

        return {
            "findings": findings,
            "summary": {"test_urls_found": len(test_urls)},
        }
'''
            with open(example_path, "w", encoding="utf-8") as f:
                f.write(example_code)

    def load_plugin(self, plugin_path: str) -> Optional[PluginBase]:
        """加载单个插件"""
        if not os.path.exists(plugin_path):
            return None

        plugin_name = os.path.splitext(os.path.basename(plugin_path))[0]
        if plugin_name.startswith("_") or plugin_name == "__init__":
            return None

        try:
            spec = importlib.util.spec_from_file_location(plugin_name, plugin_path)
            if spec is None or spec.loader is None:
                return None
            module = importlib.util.module_from_spec(spec)
            sys.modules[plugin_name] = module
            spec.loader.exec_module(module)

            # 查找插件类（继承 PluginBase 的类）
            for attr_name in dir(module):
                attr = getattr(module, attr_name)
                if (isinstance(attr, type) and
                    issubclass(attr, PluginBase) and
                    attr is not PluginBase):
                    plugin = attr()
                    plugin.on_load()
                    self.loaded_plugins[plugin.PLUGIN_NAME] = plugin
                    return plugin
        except Exception as e:
            print(f"[插件加载失败] {plugin_path}: {e}")
        return None

    def load_all(self) -> List[PluginBase]:
        """加载目录下所有插件"""
        self.ensure_plugin_dir()
        plugins = []
        if os.path.exists(self.plugin_dir):
            for filename in os.listdir(self.plugin_dir):
                if filename.endswith(".py"):
                    plugin_path = os.path.join(self.plugin_dir, filename)
                    plugin = self.load_plugin(plugin_path)
                    if plugin:
                        plugins.append(plugin)
        return plugins

    def unload_plugin(self, plugin_name: str):
        """卸载插件"""
        if plugin_name in self.loaded_plugins:
            plugin = self.loaded_plugins[plugin_name]
            plugin.on_unload()
            del self.loaded_plugins[plugin_name]


class PluginManager:
    """插件管理器 - 统一管理和执行插件"""

    def __init__(self, plugin_dir: str = ""):
        self.loader = PluginLoader(plugin_dir)
        self.plugins: Dict[str, PluginBase] = {}
        self.execution_log: List[Dict] = []

    def initialize(self):
        """初始化插件管理器，加载所有插件"""
        loaded = self.loader.load_all()
        for plugin in loaded:
            self.plugins[plugin.PLUGIN_NAME] = plugin
        return len(self.plugins)

    def register_plugin(self, plugin: PluginBase):
        """手动注册插件"""
        self.plugins[plugin.PLUGIN_NAME] = plugin

    def unregister_plugin(self, plugin_name: str):
        """注销插件"""
        if plugin_name in self.plugins:
            self.plugins[plugin_name].on_unload()
            del self.plugins[plugin_name]

    def run_all(self, scan_data: Dict, results: List[Dict], category: str = "detection") -> Dict:
        """
        执行所有指定类别的插件
        返回: {"new_findings": [...], "all_results": [...], "plugin_reports": [...]}
        """
        new_findings = []
        plugin_reports = []
        all_results = list(results)

        for name, plugin in self.plugins.items():
            if not plugin.enabled:
                continue
            if category and plugin.PLUGIN_CATEGORY != category:
                continue

            try:
                result = plugin.run(scan_data, all_results)
                plugin_reports.append({
                    "plugin": name,
                    "version": plugin.PLUGIN_VERSION,
                    "success": True,
                    "findings_count": len(result.get("findings", [])),
                    "summary": result.get("summary", {}),
                })
                # 合并新发现
                new_findings.extend(result.get("findings", []))
                # 如果插件修改了结果列表，使用修改后的
                if "modified_results" in result:
                    all_results = result["modified_results"]
            except Exception as e:
                plugin_reports.append({
                    "plugin": name,
                    "version": plugin.PLUGIN_VERSION,
                    "success": False,
                    "error": str(e),
                })

        # 合并新发现到结果列表
        all_results.extend(new_findings)

        return {
            "new_findings": new_findings,
            "all_results": all_results,
            "plugin_reports": plugin_reports,
        }

    def get_plugin_list(self) -> List[Dict]:
        """获取所有插件信息"""
        return [plugin.get_info() for plugin in self.plugins.values()]

    def get_plugin_dir(self) -> str:
        """获取插件目录"""
        return self.loader.plugin_dir
