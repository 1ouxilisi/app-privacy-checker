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

from scanner.ruleset import ruleset_info
from scanner import privacy_channels


def file_artifact(path):
    """检测对象指纹：报告要能回答「你扫的确实是这个文件吗」。

    只用标准库，分块读，几十上百 MB 的包也不吃内存；读不了就返回 None 字段而不抛。
    """
    import hashlib
    import os as _os

    out = {"sha256": "", "size_bytes": 0, "file_name": _os.path.basename(path or "")}
    try:
        h = hashlib.sha256()
        with open(path, "rb") as f:
            for chunk in iter(lambda: f.read(1024 * 1024), b""):
                h.update(chunk)
        out["sha256"] = h.hexdigest()
        out["size_bytes"] = _os.path.getsize(path)
    except Exception:
        pass
    return out


class APKScanner:
    """APK 静态扫描器"""

    def __init__(self, apk_path, filters=None, large_mb=40):
        self.apk_path = apk_path
        self.filters = filters          # (api_regex, string_regex)，由 RuleEngine.match_filters() 生成
        self.large_mb = large_mb
        self.scan_mode = "standard"
        self.apk = None
        self.dex_list = []
        self.all_strings = []
        self.all_classes = []
        self.all_methods = []
        self.parse_errors = 0        # 解析过程中单条失败次数（不再静默丢数据）
        self.parse_notes = []        # 中断原因，进报告供人工判断
        self.call_sites = None       # 被调用系统 API -> 调用方类（见 call_sites.py）
        self.ref_sites = None        # 被引用的类型/字段所属类 -> 调用方类
        self.perm_requests = None    # 具体权限名 -> 申请它的应用自有类（同一方法体内）
        self.perm_class_requests = None  # 具体权限名 -> 引用它的类（该类同时申请权限）
        self.class_supers = None     # 混淆类 -> 敏感基类（TLS/WebView），用于判性质
        self.empty_trust_managers = None  # 空实现的证书校验（checkServerTrusted 全空）
        self.call_site_stats = None
        self._parse()

    def _parse(self):
        """解析 APK 文件"""
        if not os.path.exists(self.apk_path):
            raise FileNotFoundError(f"APK 文件不存在: {self.apk_path}")

        self.apk = APK(self.apk_path)

        # 大包走快速索引：androguard 全量建对象在 89MB / 9 万类上会吃满内存并卡死
        try:
            from scanner.dex_fast import is_large_apk, build_index
            if self.filters and is_large_apk(self.apk_path, size_mb=self.large_mb):
                api_re, str_re = self.filters[0], self.filters[1]
                api_pats = self.filters[3] if len(self.filters) > 3 else None
                # 方法名预筛不用"上百条模式合成的大正则"：实测 6.5 万方法要 30 秒，
                # 换成"最长字面量先过 in、命中再跑正则"后同一批数据 6.5 秒，结果一致。
                api_flt = api_re
                if api_pats:
                    try:
                        from scanner.call_sites import _ApiMatcher
                        api_flt = _ApiMatcher(api_pats)
                    except Exception:
                        api_flt = api_re
                idx = build_index(self.apk_path, string_filter=str_re, api_filter=api_flt)
                self.all_classes = idx["all_classes"]
                self.all_methods = idx["all_methods"]
                self.all_strings = idx["all_strings"]
                self.scan_mode = "fast-large"
                self.fast_stats = idx["stats"]
                for _ in range(idx["stats"].get("dex_files", 0)):
                    self.dex_list.append(None)   # 仅用于计数，快速模式不持有 DEX 对象
                self.parse_notes.append(
                    "大包模式：仅索引类/方法/字符串三张表，未解析字节码与注解")
                self._build_call_sites()
                return
        except Exception as e:
            self.parse_notes.append("大包快速索引失败，回退标准解析: %s" % e)

        # 解析所有 DEX 文件
        try:
            for dex_name in self.apk.get_dex_names():
                dex_data = self.apk.get_file(dex_name)
                dex = DEX(dex_data)
                self.dex_list.append(dex)
                self._extract_dex_info(dex)
        except Exception as e:
            print(f"[警告] DEX 解析部分失败: {e}")

        self._build_call_sites()

    def _build_call_sites(self):
        """扫 invoke 指令，建立"被调用系统 API -> 调用方类"索引。

        这是"高风险必须有调用点"的数据来源：method_ids 只能证明"引用过"，
        区分不了应用自有代码与依赖库。失败不影响主流程，规则引擎会退回旧口径。
        可用环境变量 PRIVACY_CHECKER_NO_CALLSITE=1 关闭（仅用于压测/排障）。
        """
        if not self.filters:
            return
        if os.environ.get("PRIVACY_CHECKER_NO_CALLSITE"):
            self.parse_notes.append("调用点索引已按环境变量关闭")
            return
        try:
            from scanner.call_sites import build_call_site_index
            class_filter = self.filters[2] if len(self.filters) > 2 else None
            api_patterns = self.filters[3] if len(self.filters) > 3 else None
            res = build_call_site_index(self.apk_path, api_filter=self.filters[0],
                                        class_filter=class_filter,
                                        api_patterns=api_patterns)
            self.call_sites = res.get("call_sites") or {}
            self.ref_sites = res.get("ref_sites") or {}
            self.perm_requests = res.get("perm_requests") or {}
            self.perm_class_requests = res.get("perm_class_requests") or {}
            self.class_supers = res.get("class_supers") or {}
            self.empty_trust_managers = res.get("empty_trust_managers") or []
            self.call_site_stats = res.get("stats") or {}
        except Exception as e:
            self.parse_notes.append("调用点索引失败，按旧口径判定: %s" % e)

    def _extract_dex_info(self, dex):
        """从 DEX 中提取类、方法、字符串

        关键点：异常必须收敛到"单条"，不能整段 try 包住循环。
        早期版本用一个 try 包住整个 DEX，一旦中途某个类解码失败，
        后面的类和方法会被整体跳过且无任何提示——同一份 APK 多次扫描
        会得到 34 / 27 / 16 项不同的结果，报告数字不可复现。
        """
        # 字符串表
        try:
            for s in dex.get_strings():
                try:
                    self.all_strings.append(str(s))
                except Exception:
                    self.parse_errors += 1
        except Exception as e:
            self.parse_errors += 1
            self.parse_notes.append("字符串表读取中断: %s" % e)

        try:
            classes = list(dex.get_classes())
        except Exception as e:
            self.parse_errors += 1
            self.parse_notes.append("类列表读取中断: %s" % e)
            classes = []

        for cls in classes:
            try:
                class_name = cls.get_name()
            except Exception:
                self.parse_errors += 1
                continue
            self.all_classes.append(class_name)

            try:
                methods = list(cls.get_methods())
            except Exception:
                self.parse_errors += 1
                continue

            for method in methods:
                try:
                    self.all_methods.append("%s->%s" % (method.get_class_name(), method.get_name()))
                except Exception:
                    self.parse_errors += 1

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
        """检查是否包含隐私政策文件

        判据在 scanner/privacy_channels.py，与 iOS 共用一套（文件名关键词
        privacy / agreement / terms / xcprivacy / 隐私 / 协议）。
        """
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                return privacy_channels.files_from_names(zf.namelist())
        except Exception:
            return []

    def check_privacy_urls(self):
        """DEX 字符串里的隐私政策 / 协议链接（只认 http(s)，裸 user 不算）。"""
        return privacy_channels.urls_from(self.all_strings)

    def check_privacy_mentions(self):
        """DEX 字符串里出现「隐私政策 / 用户协议 / 个人信息保护」的文本。"""
        return privacy_channels.mentions_from(self.all_strings)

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

    def get_packer_info(self):
        """加固（壳）识别：决定这次静态结论是否完整

        加固包的真实 DEX 是加密的，规则扫到的只有壳。这里不做脱壳，
        只把"结论不完整"这件事变成报告里的一等公民，避免出一个假干净的结论。
        """
        cached = getattr(self, "_packer_info", None)
        if cached is not None:
            return cached

        app_class = None
        try:
            app_class = self.apk.get_attribute_value("application", "name")
        except Exception:
            app_class = None

        try:
            from scanner.packer_detector import analyze
            info = analyze(self.apk_path, classes=self.all_classes, app_class=app_class)
        except Exception as e:
            info = {
                "detected": False, "packer": "", "confidence": "unknown", "score": 0,
                "evidence": [], "static_complete": None,
                "note": "加固识别失败（%s），本次未评估代码完整度" % e, "metrics": {},
            }
        self._packer_info = info
        return info

    def get_full_report_data(self):
        """获取完整的扫描数据，供规则引擎使用"""
        return {
            "basic_info": self.get_basic_info(),
            "artifact": file_artifact(self.apk_path),
            "ruleset": ruleset_info(),
            "permissions": self.get_permissions(),
            "activities": self.get_activities(),
            "services": self.get_services(),
            "receivers": self.get_receivers(),
            "providers": self.get_providers(),
            "all_strings": self.all_strings,
            "all_classes": self.all_classes,
            "all_methods": self.all_methods,
            "call_sites": self.call_sites or {},
            "ref_sites": self.ref_sites or {},
            "perm_requests": self.perm_requests or {},
            "perm_class_requests": self.perm_class_requests or {},
            "class_supers": self.class_supers or {},
            "empty_trust_managers": self.empty_trust_managers or [],
            "call_site_stats": self.call_site_stats or {},
            "privacy_policy_files": self.check_privacy_policy(),
            "privacy_policy_urls": self.check_privacy_urls(),
            "privacy_policy_mentions": self.check_privacy_mentions(),
            "native_libs": self.check_native_libs(),
            "packer": self.get_packer_info(),
            "scan_mode": self.scan_mode,
            "fast_index": getattr(self, "fast_stats", None),
            "parse_diagnostics": {
                "classes": len(self.all_classes),
                "methods": len(self.all_methods),
                "strings": len(self.all_strings),
                "dex_files": len(self.dex_list),
                "parse_errors": self.parse_errors,
                "notes": self.parse_notes[:10],
            },
        }
