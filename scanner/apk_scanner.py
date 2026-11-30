"""
APK 静态扫描核心模块
负责解析 APK 文件，提取权限、组件、SDK、敏感 API 调用等信息
"""
import os
import re
import sys
import zipfile
import logging

# 抑制 androguard 内部 DEBUG/INFO 噪音（axml/资源维度告警），只保留 WARNING 及以上
for _ag_logger in ("androguard", "androguard.core", "androguard.core.axml", "androguard.core.resources"):
    logging.getLogger(_ag_logger).setLevel(logging.WARNING)
# androguard 4.x 混用 loguru，logging 级别管不到，单独把 loguru 提到 WARNING
try:
    from loguru import logger as _loguru_logger
    _loguru_logger.remove()
    _loguru_logger.add(sys.stderr, level="WARNING")
except Exception:
    pass

from androguard.core.apk import APK
from androguard.core.dex import DEX


class APKScanner:
    """APK 静态扫描器"""

    def __init__(self, apk_path):
        self.apk_path = apk_path
        self.apk = None
        self.dex_list = []
        self.all_strings = []
        self.all_classes = []
        self.all_methods = []
        self._parse()

    def _parse(self):
        """解析 APK 文件"""
        if not os.path.exists(self.apk_path):
            raise FileNotFoundError(f"APK 文件不存在: {self.apk_path}")

        self.apk = APK(self.apk_path)

        # 解析所有 DEX 文件
        try:
            for dex_name in self.apk.get_dex_names():
                dex_data = self.apk.get_file(dex_name)
                dex = DEX(dex_data)
                self.dex_list.append(dex)
                self._extract_dex_info(dex)
        except Exception as e:
            print(f"[警告] DEX 解析部分失败: {e}")

    def _extract_dex_info(self, dex):
        """从 DEX 中提取类、方法、字符串"""
        # 提取所有字符串
        try:
            for s in dex.get_strings():
                self.all_strings.append(str(s))
        except Exception:
            pass

        # 提取所有类名
        try:
            for cls in dex.get_classes():
                class_name = cls.get_name()
                self.all_classes.append(class_name)
                # 提取方法
                for method in cls.get_methods():
                    method_name = method.get_name()
                    class_desc = method.get_class_name()
                    self.all_methods.append(f"{class_desc}->{method_name}")
        except Exception:
            pass

    def get_basic_info(self):
        """获取应用基本信息"""
        return {
            "package_name": self.apk.get_package(),
            "app_name": self.apk.get_app_name(),
            "version_name": self.apk.get_androidversion_name(),
            "version_code": self.apk.get_androidversion_code(),
            "min_sdk": self.apk.get_min_sdk_version(),
            "target_sdk": self.apk.get_target_sdk_version(),
            "main_activity": self.apk.get_main_activity(),
        }

    def get_permissions(self):
        """获取所有声明的权限"""
        return self.apk.get_permissions()

    def get_activities(self):
        """获取所有 Activity"""
        return self.apk.get_activities()

    def get_services(self):
        """获取所有 Service"""
        return self.apk.get_services()

    def get_receivers(self):
        """获取所有 BroadcastReceiver"""
        return self.apk.get_receivers()

    def get_providers(self):
        """获取所有 ContentProvider"""
        return self.apk.get_providers()

    def search_strings(self, pattern):
        """在字符串池中搜索匹配的内容"""
        regex = re.compile(pattern, re.IGNORECASE)
        return [s for s in self.all_strings if regex.search(s)]

    def search_classes(self, pattern):
        """搜索匹配的类名"""
        regex = re.compile(pattern, re.IGNORECASE)
        return [c for c in self.all_classes if regex.search(c)]

    def search_methods(self, pattern):
        """搜索匹配的方法调用"""
        regex = re.compile(pattern, re.IGNORECASE)
        return [m for m in self.all_methods if regex.search(m)]

    def detect_sdk(self, sdk_patterns):
        """
        根据包名模式检测集成的第三方 SDK
        sdk_patterns: dict, {sdk_name: regex_pattern}
        """
        detected = {}
        for sdk_name, pattern in sdk_patterns.items():
            matches = self.search_classes(pattern)
            if matches:
                detected[sdk_name] = {
                    "count": len(matches),
                    "sample_classes": matches[:5],
                }
        return detected

    def detect_sensitive_api(self, api_patterns):
        """
        检测敏感 API 调用
        api_patterns: dict, {category: [method_patterns]}
        """
        results = {}
        for category, patterns in api_patterns.items():
            found = []
            for pat in patterns:
                matches = self.search_methods(pat)
                if matches:
                    found.extend(matches[:10])
            if found:
                results[category] = list(set(found))
        return results

    def check_privacy_policy(self):
        """检查是否包含隐私政策文件"""
        privacy_patterns = [
            r"privacy",
            r"隐私",
            r"privacy_policy",
            r"privacypolicy",
            r"user_agreement",
            r"用户协议",
        ]
        found_files = []
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                for name in zf.namelist():
                    for pat in privacy_patterns:
                        if re.search(pat, name, re.IGNORECASE):
                            found_files.append(name)
                            break
        except Exception:
            pass
        return found_files

    def check_native_libs(self):
        """检查原生库文件"""
        native_libs = []
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                for name in zf.namelist():
                    if name.startswith("lib/") and name.endswith(".so"):
                        native_libs.append(name)
        except Exception:
            pass
        return native_libs

    def get_full_report_data(self):
        """获取完整的扫描数据，供规则引擎使用"""
        return {
            "basic_info": self.get_basic_info(),
            "permissions": self.get_permissions(),
            "activities": self.get_activities(),
            "services": self.get_services(),
            "receivers": self.get_receivers(),
            "providers": self.get_providers(),
            "all_strings": self.all_strings,
            "all_classes": self.all_classes,
            "all_methods": self.all_methods,
            "privacy_policy_files": self.check_privacy_policy(),
            "native_libs": self.check_native_libs(),
        }
