"""
iOS IPA 静态扫描模块
解析 IPA 文件，提取权限、SDK、敏感 API 等信息
仅限检测自己拥有或已获授权的 iOS 应用
"""
import os
import re
import zipfile
import plistlib
import tempfile
import shutil


class IPAScanner:
    """iOS IPA 静态扫描器"""

    # iOS 权限键映射
    PERMISSION_KEYS = {
        "NSCameraUsageDescription": "相机权限",
        "NSMicrophoneUsageDescription": "麦克风权限",
        "NSPhotoLibraryUsageDescription": "相册权限",
        "NSPhotoLibraryAddUsageDescription": "保存到相册权限",
        "NSLocationWhenInUseUsageDescription": "使用时定位权限",
        "NSLocationAlwaysAndWhenInUseUsageDescription": "始终定位权限",
        "NSLocationAlwaysUsageDescription": "始终定位权限（旧版）",
        "NSContactsUsageDescription": "通讯录权限",
        "NSCalendarsUsageDescription": "日历权限",
        "NSRemindersUsageDescription": "提醒事项权限",
        "NSMotionUsageDescription": "运动与健身权限",
        "NSHealthShareUsageDescription": "健康数据分享权限",
        "NSHealthUpdateUsageDescription": "健康数据更新权限",
        "NSBluetoothAlwaysUsageDescription": "蓝牙权限",
        "NSBluetoothPeripheralUsageDescription": "蓝牙外设权限",
        "NSSpeechRecognitionUsageDescription": "语音识别权限",
        "NSSiriUsageDescription": "Siri 权限",
        "NSFaceIDUsageDescription": "FaceID 权限",
        "NSAppleMusicUsageDescription": "媒体与Apple Music权限",
        "NSHomeKitUsageDescription": "HomeKit 权限",
        "NSUserTrackingUsageDescription": "用户追踪权限（ATT）",
        "NSLocalNetworkUsageDescription": "本地网络权限",
        "NSNearbyInteractionUsageDescription": "近距离交互权限",
        "NSFallDetectionUsageDescription": "跌倒检测权限",
        "NSSensorUsageDescription": "传感器权限",
        "NSFileProviderDomainUsageDescription": "文件提供者权限",
        "NSDesktopFolderUsageDescription": "桌面文件夹权限",
        "NSDocumentsFolderUsageDescription": "文稿文件夹权限",
        "NSDownloadsFolderUsageDescription": "下载文件夹权限",
        "NSNetworkVolumesUsageDescription": "网络卷宗权限",
        "NSRemovableVolumesUsageDescription": "可移动卷宗权限",
    }

    # 常见 iOS SDK 框架/类名前缀
    SDK_PATTERNS = {
        "微信SDK": ["WXApi", "WechatOpenSDK", "WXApiObject"],
        "支付宝SDK": ["AlipaySDK", "APayAuthInfo"],
        "QQ/腾讯SDK": ["TencentOAuth", "QQApiInterface", "TencentShare"],
        "微博SDK": ["WeiboSDK", "WBHttpRequest"],
        "抖音SDK": ["DouyinOpenSDK", "BDOpenPlatform"],
        "快手SDK": ["KSApi", "KSShare"],
        "小红书SDK": ["XHSShare", "XHSApi"],
        "B站SDK": ["BiliOpenAPI", "BilibiliSDK"],
        "友盟统计": ["MobClick", "UMAnalytics", "UMConfigure"],
        "极光推送": ["JPUSHService", "JPUSHRegisterEntity"],
        "个推": ["GeTuiSdk", "GTSdk"],
        "百度地图": ["BMKMapManager", "BMKMapView"],
        "高德地图": ["MAMapView", "AMapSearchAPI"],
        "腾讯地图": ["QMapView", "TencentMapSDK"],
        "百度统计": ["BaiduMobStat", "BaiduMobStatTracker"],
        "Firebase": ["FIRApp", "FIROptions", "GULAppDelegateSwizzler"],
        "Google分析": ["GAITracker", "GAI"],
        "AppsFlyer": ["AppsFlyerLib", "AppsFlyerTracker"],
        "Adjust": ["Adjust", "ADJConfig"],
        "Bugly": ["Bugly", "CrashReporter"],
        "Fabric/Crashlytics": ["Crashlytics", "CLSManager"],
        "Sentry": ["SentryClient", "SentrySDK"],
        "融云IM": ["RCIM", "RongIMClient"],
        "环信IM": ["EMClient", "Hyphenate"],
        "网易云信": ["NIMSDK", "NIMSession"],
        "声网Agora": ["AgoraRtcEngineKit", "AgoraRtcEngine"],
        "腾讯云TRTC": ["TRTCCloud", "TXLivePush"],
        "七牛云": ["QNUploadManager", "Qiniu"],
        "阿里云OSS": ["OSSClient", "OSSTask"],
        "腾讯云COS": ["COSService", "COSXML"],
    }

    def __init__(self, ipa_path):
        self.ipa_path = ipa_path
        self.temp_dir = None
        self.app_dir = None
        self.info_plist = {}
        self.all_strings = []
        self.frameworks = []
        self.binary_path = None
        self._parse()

    def __del__(self):
        """清理临时目录。

        用 getattr 兜底：测试里会用 object.__new__ 绕过构造函数注入内存状态，
        这时没有 temp_dir；解释器退出阶段 __del__ 抛异常只会污染日志。
        """
        temp_dir = getattr(self, "temp_dir", None)
        if temp_dir and os.path.exists(temp_dir):
            try:
                shutil.rmtree(temp_dir, ignore_errors=True)
            except Exception:
                pass

    def _parse(self):
        """解析 IPA 文件"""
        if not os.path.exists(self.ipa_path):
            raise FileNotFoundError(f"IPA 文件不存在: {self.ipa_path}")

        # 创建临时目录解压
        self.temp_dir = tempfile.mkdtemp(prefix="ipa_scan_")

        try:
            with zipfile.ZipFile(self.ipa_path, 'r') as zf:
                zf.extractall(self.temp_dir)

            # 找到 .app 目录
            payload_dir = os.path.join(self.temp_dir, "Payload")
            if not os.path.exists(payload_dir):
                raise ValueError("IPA 格式错误：未找到 Payload 目录")

            app_dirs = [d for d in os.listdir(payload_dir) if d.endswith(".app")]
            if not app_dirs:
                raise ValueError("IPA 格式错误：未找到 .app 目录")

            self.app_dir = os.path.join(payload_dir, app_dirs[0])

            # 解析 Info.plist
            plist_path = os.path.join(self.app_dir, "Info.plist")
            if os.path.exists(plist_path):
                with open(plist_path, "rb") as f:
                    self.info_plist = plistlib.load(f)

            # 找到可执行文件
            executable_name = self.info_plist.get("CFBundleExecutable", "")
            if executable_name:
                self.binary_path = os.path.join(self.app_dir, executable_name)
                if os.path.exists(self.binary_path):
                    self._extract_strings(self.binary_path)

            # 扫描 Frameworks
            frameworks_dir = os.path.join(self.app_dir, "Frameworks")
            if os.path.exists(frameworks_dir):
                for item in os.listdir(frameworks_dir):
                    if item.endswith(".framework"):
                        self.frameworks.append(item)

            # 扫描 PlugIns（扩展）
            plugins_dir = os.path.join(self.app_dir, "PlugIns")
            self.plugins = []
            if os.path.exists(plugins_dir):
                for item in os.listdir(plugins_dir):
                    if item.endswith(".appex"):
                        self.plugins.append(item)

        except Exception as e:
            # 清理并重新抛出
            if self.temp_dir and os.path.exists(self.temp_dir):
                shutil.rmtree(self.temp_dir, ignore_errors=True)
            raise e

    def _extract_strings(self, binary_path, min_length=4):
        """从二进制文件中提取可打印字符串。

        两路：ASCII 段（与 `strings` 默认行为一致，产出与早先完全一样）+
        UTF-8 段（含中文的文案）。只做 ASCII 时「请阅读并同意《隐私政策》」
        整句会被高位字节切断、长度不足被丢掉，报告就会写「没有政策提及」——
        那是提取口径造成的假阴性，不是包里真没有。
        """
        try:
            with open(binary_path, "rb") as f:
                data = f.read()

            # 第一路：连续可打印 ASCII（不变）
            current = []
            for byte in data:
                if 32 <= byte <= 126:
                    current.append(chr(byte))
                else:
                    if len(current) >= min_length:
                        self.all_strings.append("".join(current))
                    current = []
            if len(current) >= min_length:
                self.all_strings.append("".join(current))

            # 第二路：UTF-8 段，只收"含非 ASCII 字符"的串，避免与第一路重复
            self.all_strings.extend(self._utf8_strings(data))
        except Exception as e:
            print(f"[警告] 字符串提取失败: {e}")

    @staticmethod
    def _utf8_strings(data, min_length=4, max_length=300):
        """按控制字符切段，解出含中文等非 ASCII 字符的 UTF-8 串。"""
        out = []
        buf = bytearray()

        def flush():
            if len(buf) < min_length:
                return
            try:
                text = bytes(buf).decode("utf-8").strip()
            except UnicodeDecodeError:
                return
            if len(text) < min_length or len(text) > max_length:
                return
            if any(ord(c) > 127 for c in text):
                out.append(text)

        for byte in data:
            if byte >= 0x20 and byte != 0x7F:
                buf.append(byte)
            else:
                flush()
                buf.clear()
        flush()
        return out

    def _artifact(self):
        """检测对象指纹（IPA 与 APK 同口径，见 apk_scanner.file_artifact）。"""
        from scanner.apk_scanner import file_artifact
        return file_artifact(self.ipa_path)

    def _ruleset(self):
        """规则集指纹（与 APK 同口径，见 scanner.ruleset）。"""
        from scanner.ruleset import ruleset_info
        return ruleset_info()

    def get_basic_info(self):
        """获取应用基本信息"""
        return {
            "app_name": self.info_plist.get("CFBundleDisplayName",
                        self.info_plist.get("CFBundleName", "未知")),
            "bundle_id": self.info_plist.get("CFBundleIdentifier", "未知"),
            "version": self.info_plist.get("CFBundleShortVersionString", "未知"),
            "build": self.info_plist.get("CFBundleVersion", "未知"),
            "min_ios": self.info_plist.get("MinimumOSVersion", "未知"),
            "platform": self.info_plist.get("DTPlatformName", "iOS"),
            "executable": self.info_plist.get("CFBundleExecutable", "未知"),
            "url_schemes": self._get_url_schemes(),
            "frameworks_count": len(self.frameworks),
            "plugins_count": len(getattr(self, 'plugins', [])),
        }

    def _get_url_schemes(self):
        """获取 URL Schemes"""
        schemes = []
        url_types = self.info_plist.get("CFBundleURLTypes", [])
        for url_type in url_types:
            for scheme in url_type.get("CFBundleURLSchemes", []):
                schemes.append(scheme)
        return schemes

    def get_permissions(self):
        """获取声明的权限（Info.plist 中的 usage description）"""
        permissions = {}
        for key, desc in self.PERMISSION_KEYS.items():
            if key in self.info_plist:
                permissions[key] = {
                    "name": desc,
                    "description": self.info_plist[key],
                }
        return permissions

    def get_permission_list(self):
        """获取权限名称列表（兼容规则引擎格式）"""
        perms = self.get_permissions()
        return [f"{key} ({info['name']})" for key, info in perms.items()]

    def detect_sdk(self):
        """检测集成的第三方 SDK"""
        detected = {}
        for sdk_name, patterns in self.SDK_PATTERNS.items():
            found = []
            for pat in patterns:
                for s in self.all_strings:
                    if pat in s:
                        found.append(s)
                        break
            if found:
                detected[sdk_name] = {
                    "count": len(found),
                    "samples": found[:3],
                }
        return detected

    def search_strings(self, pattern):
        """在字符串池中搜索"""
        regex = re.compile(pattern, re.IGNORECASE)
        return [s for s in self.all_strings if regex.search(s)]

    # 隐私政策相关：URL 只认真正的政策/协议链接；中文关键词单独记成"文本提及"。
    # 早先把 `user` 当 URL 关键词，`http://api.demo.com/user/profile` 会被当成隐私政策
    # 链接印进报告——那不是政策，是接口。
    PRIVACY_URL_PATTERNS = [
        r"https?://[^\s\"'<>]+privacy[^\s\"'<>]*",
        r"https?://[^\s\"'<>]+agreement[^\s\"'<>]*",
        r"https?://[^\s\"'<>]+terms[^\s\"'<>]*",
        r"https?://[^\s\"'<>]+user[_-](?:agreement|privacy|terms)[^\s\"'<>]*",
    ]
    PRIVACY_MENTION_PATTERNS = [
        r"隐私政策", r"用户协议", r"个人信息保护", r"privacy\s*policy",
    ]
    PRIVACY_FILE_HINTS = ("privacy", "agreement", "terms", "xcprivacy")
    PRIVACY_FILE_HINTS_CN = ("隐私", "协议")

    def check_privacy_policy(self):
        """包内字符串里的隐私政策 / 协议链接（只返回 http(s) URL）。"""
        found = []
        for pat in self.PRIVACY_URL_PATTERNS:
            found.extend(self.search_strings(pat)[:5])
        return sorted(set(found))

    def check_privacy_mentions(self):
        """出现「隐私政策 / 用户协议 / 个人信息保护」的文本，截断后返回。

        这类命中不能当链接用，但能回答「包里到底有没有提过政策」——
        报告里单独一栏，不与链接混在一起。
        """
        found = []
        for pat in self.PRIVACY_MENTION_PATTERNS:
            for s in self.search_strings(pat)[:5]:
                text = s.strip()
                if text and text not in found:
                    found.append(text[:80])
        return found[:10]

    def _scan_privacy_files(self):
        """包内文件名含 privacy / agreement / terms / xcprivacy / 隐私 / 协议 的文件。"""
        names = []
        if not self.app_dir:
            return names
        try:
            for root, _dirs, files in os.walk(self.app_dir):
                for fn in files:
                    low = fn.lower()
                    if (any(k in low for k in self.PRIVACY_FILE_HINTS)
                            or any(k in fn for k in self.PRIVACY_FILE_HINTS_CN)):
                        names.append(os.path.relpath(os.path.join(root, fn), self.app_dir)
                                     .replace(os.sep, "/"))
        except Exception:
            return names
        return sorted(names)[:20]

    def check_app_transport_security(self):
        """检查 App Transport Security (ATS) 配置"""
        ats = self.info_plist.get("NSAppTransportSecurity", {})
        if not ats:
            return {"ats_enabled": True, "allows_arbitrary": False, "details": "默认启用 ATS"}

        allows_arbitrary = ats.get("NSAllowsArbitraryLoads", False)
        exception_domains = ats.get("NSExceptionDomains", {})

        return {
            "ats_enabled": not allows_arbitrary,
            "allows_arbitrary": allows_arbitrary,
            "exception_domains": list(exception_domains.keys()),
            "details": "允许任意HTTP连接" if allows_arbitrary else "ATS已配置",
        }

    def get_full_report_data(self):
        """获取完整扫描数据"""
        return {
            "platform": "ios",
            "basic_info": self.get_basic_info(),
            "artifact": self._artifact(),
            "ruleset": self._ruleset(),
            "permissions": self.get_permission_list(),
            "permission_details": self.get_permissions(),
            "url_schemes": self._get_url_schemes(),
            "frameworks": self.frameworks,
            "plugins": getattr(self, 'plugins', []),
            "all_strings": self.all_strings,
            "all_classes": [],  # iOS 不直接提供类列表
            "all_methods": [],
            "detected_sdks": self.detect_sdk(),
            "ats_config": self.check_app_transport_security(),
            "privacy_policy_urls": self.check_privacy_policy(),
            "privacy_policy_mentions": self.check_privacy_mentions(),
            "privacy_policy_files": self._scan_privacy_files(),
            "activities": [],  # 兼容字段
            "services": [],
            "receivers": [],
            "providers": [],
            "native_libs": self.frameworks,
        }
