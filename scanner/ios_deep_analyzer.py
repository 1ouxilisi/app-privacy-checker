"""
iOS Mach-O 二进制深度分析器 v6.0
从 Info.plist 解析升级到二进制级分析：
- 提取 Mach-O 二进制中的可打印字符串
- 提取 Objective-C 类名
- 提取 ObjC 方法名（选择器）
- 基于二进制内容做 SDK 指纹匹配
- 敏感 API 调用检测
- URL/域名提取
"""
import os
import re
import zipfile
import struct
import plistlib
from typing import List, Dict, Set, Optional


class MachOAnalyzer:
    """Mach-O 二进制分析器"""

    # Mach-O 魔术数
    MH_MAGIC = 0xFEEDFACE
    MH_CIGAM = 0xCEFAEDFE
    MH_MAGIC_64 = 0xFEEDFACF
    MH_CIGAM_64 = 0xCFFAEDFE

    # Load Command 类型
    LC_SEGMENT = 0x1
    LC_SYMTAB = 0x2
    LC_DYSYMTAB = 0xB
    LC_LOAD_DYLIB = 0xC
    LC_ID_DYLIB = 0xD
    LC_LOAD_WEAK_DYLIB = 0x80000018
    LC_REEXPORT_DYLIB = 0x8000001F
    LC_SEGMENT_64 = 0x19

    def __init__(self, binary_data: bytes):
        self.data = binary_data
        self.is_64bit = False
        self.is_swapped = False
        self.strings: List[str] = []
        self.objc_classes: List[str] = []
        self.objc_methods: List[str] = []
        self.dylibs: List[str] = []
        self.urls: List[str] = []
        self.domains: List[str] = []
        self._analyze()

    def _read_uint32(self, offset: int) -> int:
        """读取32位无符号整数"""
        val = struct.unpack_from('<I', self.data, offset)[0]
        if self.is_swapped:
            val = struct.unpack('>I', struct.pack('<I', val))[0]
        return val

    def _read_uint64(self, offset: int) -> int:
        """读取64位无符号整数"""
        if self.is_swapped:
            return struct.unpack_from('>Q', self.data, offset)[0]
        return struct.unpack_from('<Q', self.data, offset)[0]

    def _analyze(self):
        """分析 Mach-O 文件"""
        if len(self.data) < 4:
            return

        magic = struct.unpack_from('<I', self.data, 0)[0]

        if magic == self.MH_MAGIC:
            self.is_64bit = False
            self.is_swapped = False
        elif magic == self.MH_CIGAM:
            self.is_64bit = False
            self.is_swapped = True
        elif magic == self.MH_MAGIC_64:
            self.is_64bit = True
            self.is_swapped = False
        elif magic == self.MH_CIGAM_64:
            self.is_64bit = True
            self.is_swapped = True
        else:
            # 不是标准 Mach-O，仍然提取字符串
            self._extract_strings()
            return

        self._parse_load_commands()
        self._extract_strings()
        self._extract_objc_classes()
        self._extract_urls()

    def _parse_load_commands(self):
        """解析 Load Commands，提取动态库依赖"""
        try:
            if self.is_64bit:
                header_size = 32
                ncmds_offset = 16
            else:
                header_size = 28
                ncmds_offset = 16

            ncmds = self._read_uint32(ncmds_offset)
            offset = header_size

            for _ in range(ncmds):
                if offset + 8 > len(self.data):
                    break
                cmd = self._read_uint32(offset)
                cmdsize = self._read_uint32(offset + 4)

                if cmd in (self.LC_LOAD_DYLIB, self.LC_ID_DYLIB,
                           self.LC_LOAD_WEAK_DYLIB, self.LC_REEXPORT_DYLIB):
                    # dylib 命令结构: cmd(4) + cmdsize(4) + name.offset(4) + timestamp(4) + current_version(4) + compatibility_version(4)
                    name_offset = self._read_uint32(offset + 8)
                    name_start = offset + name_offset
                    name_end = self.data.find(b'\x00', name_start)
                    if name_end > name_start and name_end < offset + cmdsize:
                        dylib_name = self.data[name_start:name_end].decode('utf-8', errors='ignore')
                        if dylib_name and not dylib_name.startswith('/usr/lib/'):
                            self.dylibs.append(dylib_name)

                offset += cmdsize
        except Exception:
            pass

    def _extract_strings(self):
        """提取可打印字符串（类似 strings 命令）"""
        # 匹配至少4个连续可打印ASCII字符
        pattern = rb'[\x20-\x7e]{4,}'
        matches = re.findall(pattern, self.data)
        self.strings = [m.decode('ascii', errors='ignore') for m in matches]

        # 去重并保持顺序
        seen = set()
        unique = []
        for s in self.strings:
            if s not in seen:
                seen.add(s)
                unique.append(s)
        self.strings = unique

    def _extract_objc_classes(self):
        """提取 Objective-C 类名"""
        # ObjC 类名通常出现在 __objc_classname 段
        # 也可以通过常见模式匹配：类名通常以大写字母开头，包含字母数字
        class_pattern = re.compile(r'^[A-Z][A-Za-z0-9_]{2,}$')

        for s in self.strings:
            if class_pattern.match(s):
                # 过滤掉常见的非类名字符串
                if not any(kw in s for kw in ['HTTP', 'URL', 'JSON', 'XML', 'API', 'SDK', 'UI', 'VC']):
                    if len(s) <= 50:
                        self.objc_classes.append(s)

        # 去重
        self.objc_classes = list(set(self.objc_classes))

        # 提取 ObjC 方法名（选择器）
        # 方法名通常包含冒号，或以小写字母开头
        method_pattern = re.compile(r'^[a-z][a-zA-Z0-9_]*:$')
        for s in self.strings:
            if method_pattern.match(s) or (':' in s and len(s) > 3 and s[0].islower()):
                if len(s) <= 60 and ' ' not in s:
                    self.objc_methods.append(s)
        self.objc_methods = list(set(self.objc_methods))

    def _extract_urls(self):
        """从二进制中提取 URL 和域名"""
        url_pattern = re.compile(r'https?://[a-zA-Z0-9\-\.]+\.[a-zA-Z]{2,}(?:/[^\s]*)?')
        domain_pattern = re.compile(r'\b(?:[a-zA-Z0-9](?:[a-zA-Z0-9\-]{0,61}[a-zA-Z0-9])?\.)+[a-zA-Z]{2,}\b')

        for s in self.strings:
            urls = url_pattern.findall(s)
            self.urls.extend(urls)
            domains = domain_pattern.findall(s)
            self.domains.extend(domains)

        self.urls = list(set(self.urls))
        self.domains = list(set(self.domains))

    def get_summary(self) -> Dict:
        """获取分析摘要"""
        return {
            "is_macho": self.is_64bit or not self.is_swapped,
            "is_64bit": self.is_64bit,
            "strings_count": len(self.strings),
            "objc_classes_count": len(self.objc_classes),
            "objc_methods_count": len(self.objc_methods),
            "dylibs_count": len(self.dylibs),
            "urls_count": len(self.urls),
            "domains_count": len(self.domains),
            "dylibs": self.dylibs[:20],
            "urls": self.urls[:30],
            "domains": self.domains[:30],
        }


class IOSDeepAnalyzer:
    """iOS 深度分析器 - 整合 Info.plist + Mach-O 二进制分析"""

    # 第三方 SDK 类名指纹（基于 Mach-O 类名匹配）
    SDK_CLASS_PATTERNS = {
        "友盟": ["MobClick", "UMAnalytics", "UMPush", "UMSocial"],
        "极光推送": ["JPUSH", "JCORE", "JPushService"],
        "个推": ["GeTuiSdk", "GTSdk"],
        "百度地图": ["BMKMapView", "BMKLocationManager", "BMapKit"],
        "高德地图": ["MAMapView", "MALocationManager", "AMapFoundationKit"],
        "腾讯地图": ["QMapView", "QLocationManager"],
        "微信SDK": ["WXApi", "WechatAuthSDK", "WXApiObject"],
        "支付宝SDK": ["AlipaySDK", "APayAuth"],
        "QQSDK": ["TencentOAuth", "QQApiInterface"],
        "微博SDK": ["WeiboSDK", "WBHttpRequest"],
        "钉钉SDK": ["DTShareKit", "DingTalkOpenAPI"],
        "飞书SDK": ["LarkOpenPlatform", "FeishuSDK"],
        "Bugly": ["Bugly", "CrashReporter"],
        "Firebase": ["FIRApp", "FIRAnalytics", "FIRMessaging", "GULAppDelegate"],
        "GoogleAnalytics": ["GAITracker", "GAIDictionaryBuilder"],
        "AppsFlyer": ["AppsFlyerTracker", "AppsFlyerLib"],
        "Adjust": ["ADJAdjust", "Adjust"],
        "Branch": ["Branch", "BNC"],
        "Mixpanel": ["Mixpanel", "MPAnalytics"],
        "Segment": ["SEGAnalytics", "Segment"],
        "Sentry": ["SentryClient", "SentrySDK"],
        "Crashlytics": ["Crashlytics", "CLS"],
        "OneSignal": ["OneSignal", "OSNotification"],
        "LeanCloud": ["AVOSCloud", "AVObject", "AVQuery"],
        "Bmob": ["Bmob", "BmobObject"],
        "环信": ["EMClient", "EaseMob"],
        "融云": ["RongIM", "RCIM"],
        "网易云信": ["NIMSDK", "NIMSession"],
        "声网Agora": ["AgoraRtcEngineKit", "AgoraAudio"],
        "腾讯云TRTC": ["TRTCCloud", "TXLive"],
        "阿里云": ["Aliyun", "OSSClient", "ALBB"],
        "腾讯云": ["QCloud", "TencentCloud", "COSClient"],
        "七牛云": ["Qiniu", "QNUploadManager"],
        "又拍云": ["UPYUN", "UpYun"],
    }

    # 敏感 API 类名/方法指纹
    SENSITIVE_API_PATTERNS = {
        "通讯录": ["ABAddressBook", "CNContactStore", "Contacts"],
        "位置": ["CLLocationManager", "CoreLocation"],
        "相机": ["AVCaptureDevice", "UIImagePickerController", "AVFoundation"],
        "麦克风": ["AVAudioRecorder", "AVAudioSession"],
        "相册": ["PHPhotoLibrary", "ALAssetsLibrary", "Photos"],
        "日历": ["EKEventStore", "EventKit"],
        "提醒事项": ["EKReminder"],
        "健康": ["HKHealthStore", "HealthKit"],
        "HomeKit": ["HMHomeManager", "HomeKit"],
        "运动": ["CMPedometer", "CMMotionManager", "CoreMotion"],
        "蓝牙": ["CBCentralManager", "CBPeripheralManager", "CoreBluetooth"],
        "NFC": ["NFCNDEFReaderSession", "CoreNFC"],
        "语音识别": ["SFSpeechRecognizer", "Speech"],
        "本地网络": ["NWListener", "Network"],
        "广告标识符": ["ASIdentifierManager", "AdSupport"],
        "钥匙串": ["Keychain", "SecItem"],
        "生物识别": ["LAContext", "LocalAuthentication", "FaceID", "TouchID"],
        "支付": ["PKPayment", "PassKit", "StoreKit"],
        "推送": ["UNUserNotificationCenter", "UIApplication", "registerForRemoteNotifications"],
        "剪贴板": ["UIPasteboard"],
        "屏幕录制": ["UIScreen", "captured"],
    }

    def __init__(self, ipa_path: str):
        self.ipa_path = ipa_path
        self.app_name = ""
        self.bundle_id = ""
        self.version = ""
        self.info_plist: Dict = {}
        self.macho_analyzer: Optional[MachOAnalyzer] = None
        self.detected_sdks: List[str] = []
        self.detected_sensitive_apis: Dict[str, List[str]] = {}
        self._analyze()

    def _analyze(self):
        """分析 IPA 文件"""
        try:
            with zipfile.ZipFile(self.ipa_path, 'r') as zf:
                # 查找 Info.plist
                plist_path = None
                binary_path = None
                for name in zf.namelist():
                    if name.endswith('.app/Info.plist') and 'PlugIns' not in name:
                        plist_path = name
                        # 推断二进制路径
                        app_dir = os.path.dirname(name)
                        app_name = os.path.basename(app_dir).replace('.app', '')
                        binary_candidate = f"{app_dir}/{app_name}"
                        if binary_candidate in zf.namelist():
                            binary_path = binary_candidate
                        break

                if plist_path:
                    plist_data = zf.read(plist_path)
                    try:
                        self.info_plist = plistlib.loads(plist_data)
                        self.app_name = self.info_plist.get('CFBundleDisplayName',
                                                              self.info_plist.get('CFBundleName', ''))
                        self.bundle_id = self.info_plist.get('CFBundleIdentifier', '')
                        self.version = self.info_plist.get('CFBundleShortVersionString', '')
                    except Exception:
                        pass

                # 分析 Mach-O 二进制
                if binary_path:
                    binary_data = zf.read(binary_path)
                    self.macho_analyzer = MachOAnalyzer(binary_data)
                    self._detect_sdks()
                    self._detect_sensitive_apis()

        except Exception as e:
            self._error = str(e)

    def _detect_sdks(self):
        """基于 Mach-O 类名和字符串检测第三方 SDK"""
        if not self.macho_analyzer:
            return

        all_classes = set(self.macho_analyzer.objc_classes)
        all_strings = set(self.macho_analyzer.strings)

        for sdk_name, patterns in self.SDK_CLASS_PATTERNS.items():
            for pattern in patterns:
                # 检查类名匹配
                if any(pattern in cls for cls in all_classes):
                    self.detected_sdks.append(sdk_name)
                    break
                # 检查字符串匹配（SDK 特有的字符串）
                if any(pattern in s for s in all_strings if len(s) < 50):
                    # 字符串匹配需要更严格，避免误报
                    if any(pattern in cls for cls in all_classes) or sdk_name in ["Firebase", "Bugly"]:
                        self.detected_sdks.append(sdk_name)
                        break

        self.detected_sdks = list(set(self.detected_sdks))

    def _detect_sensitive_apis(self):
        """检测敏感 API 调用"""
        if not self.macho_analyzer:
            return

        all_classes = set(self.macho_analyzer.objc_classes)
        all_strings = set(self.macho_analyzer.strings)
        all_methods = set(self.macho_analyzer.objc_methods)

        for category, patterns in self.SENSITIVE_API_PATTERNS.items():
            matched = []
            for pattern in patterns:
                for cls in all_classes:
                    if pattern in cls:
                        matched.append(cls)
                for s in all_strings:
                    if pattern in s and len(s) < 60:
                        matched.append(s)
            if matched:
                self.detected_sensitive_apis[category] = list(set(matched))[:10]

    def get_full_report(self) -> Dict:
        """获取完整分析报告"""
        report = {
            "app_name": self.app_name,
            "bundle_id": self.bundle_id,
            "version": self.version,
            "info_plist": self.info_plist,
            "macho_analysis": self.macho_analyzer.get_summary() if self.macho_analyzer else None,
            "detected_sdks": self.detected_sdks,
            "detected_sensitive_apis": self.detected_sensitive_apis,
            "permissions": self._extract_permissions(),
            "ats_config": self._extract_ats(),
            "url_schemes": self._extract_url_schemes(),
        }
        return report

    def _extract_permissions(self) -> Dict[str, str]:
        """从 Info.plist 提取权限声明"""
        permission_keys = {
            'NSCameraUsageDescription': '相机',
            'NSMicrophoneUsageDescription': '麦克风',
            'NSPhotoLibraryUsageDescription': '相册',
            'NSPhotoLibraryAddUsageDescription': '相册写入',
            'NSLocationWhenInUseUsageDescription': '位置(使用时)',
            'NSLocationAlwaysAndWhenInUseUsageDescription': '位置(始终)',
            'NSLocationAlwaysUsageDescription': '位置(始终)',
            'NSContactsUsageDescription': '通讯录',
            'NSCalendarsUsageDescription': '日历',
            'NSRemindersUsageDescription': '提醒事项',
            'NSMotionUsageDescription': '运动',
            'NSHealthShareUsageDescription': '健康(分享)',
            'NSHealthUpdateUsageDescription': '健康(更新)',
            'NSBluetoothAlwaysUsageDescription': '蓝牙(始终)',
            'NSBluetoothPeripheralUsageDescription': '蓝牙',
            'NSNearbyInteractionUsageDescription': '附近交互',
            'NSFaceIDUsageDescription': 'FaceID',
            'NSSpeechRecognitionUsageDescription': '语音识别',
            'NSLocalNetworkUsageDescription': '本地网络',
            'NSUserTrackingUsageDescription': '跟踪',
            'NFCReaderUsageDescription': 'NFC',
        }
        permissions = {}
        for key, name in permission_keys.items():
            if key in self.info_plist:
                permissions[name] = str(self.info_plist[key])
        return permissions

    def _extract_ats(self) -> Dict:
        """提取 App Transport Security 配置"""
        ats = self.info_plist.get('NSAppTransportSecurity', {})
        return {
            "allows_arbitrary_loads": ats.get('NSAllowsArbitraryLoads', False),
            "allows_arbitrary_loads_in_media": ats.get('NSAllowsArbitraryLoadsInMedia', False),
            "allows_arbitrary_loads_in_web_content": ats.get('NSAllowsArbitraryLoadsInWebContent', False),
            "allows_local_networking": ats.get('NSAllowsLocalNetworking', False),
            "exception_domains": list(ats.get('NSExceptionDomains', {}).keys()),
        }

    def _extract_url_schemes(self) -> List[str]:
        """提取 URL Schemes"""
        schemes = []
        url_types = self.info_plist.get('CFBundleURLTypes', [])
        for url_type in url_types:
            for scheme in url_type.get('CFBundleURLSchemes', []):
                schemes.append(scheme)
        return schemes

    def get_basic_info(self) -> Dict:
        """获取基本信息"""
        return {
            "应用名称": self.app_name,
            "Bundle ID": self.bundle_id,
            "版本": self.version,
            "检测SDK数": len(self.detected_sdks),
            "敏感API类别数": len(self.detected_sensitive_apis),
            "权限声明数": len(self._extract_permissions()),
            "Mach-O字符串数": self.macho_analyzer.get_summary()["strings_count"] if self.macho_analyzer else 0,
            "URL数": self.macho_analyzer.get_summary()["urls_count"] if self.macho_analyzer else 0,
        }
