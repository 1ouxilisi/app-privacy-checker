"""
隐私政策-代码一致性检测引擎 v6.0
核心功能：交叉验证隐私政策声明与代码实际行为
- 声明了但实际没使用（过度声明，中风险）
- 实际使用了但没声明（未声明收集，高风险）
- 声明与实际一致（合规）
"""
import re
from typing import List, Dict, Set, Tuple, Optional


class ConsistencyChecker:
    """隐私政策-代码一致性检测器"""

    # 数据收集项映射：代码特征 -> 隐私政策应声明的数据类型
    DATA_COLLECTION_MAP = {
        "位置信息": {
            "permissions": [
                "ACCESS_FINE_LOCATION", "ACCESS_COARSE_LOCATION",
                "ACCESS_BACKGROUND_LOCATION",
            ],
            "ios_permissions": ["位置", "位置(使用时)", "位置(始终)"],
            "classes": ["LocationManager", "CLLocationManager", "FusedLocation", "Geocoder"],
            "sdk_keywords": ["地图", "定位", "LBS", "高德", "百度地图", "腾讯地图"],
            "policy_keywords": ["位置", "定位", "GPS", "地理位置", "经纬度", "所在地"],
        },
        "相机/摄像头": {
            "permissions": ["CAMERA"],
            "ios_permissions": ["相机"],
            "classes": ["Camera", "Camera2", "CameraX", "AVCaptureDevice", "UIImagePickerController"],
            "sdk_keywords": ["相机", "拍照", "扫码", "AR"],
            "policy_keywords": ["相机", "摄像头", "拍照", "拍摄", "照片", "扫码"],
        },
        "麦克风/音频": {
            "permissions": ["RECORD_AUDIO", "MODIFY_AUDIO_SETTINGS"],
            "ios_permissions": ["麦克风"],
            "classes": ["MediaRecorder", "AudioRecord", "AVAudioRecorder", "AudioManager"],
            "sdk_keywords": ["语音", "录音", "音频", "麦克风", "声纹"],
            "policy_keywords": ["麦克风", "录音", "音频", "语音", "声音"],
        },
        "相册/照片": {
            "permissions": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "READ_MEDIA_IMAGES"],
            "ios_permissions": ["相册", "相册写入"],
            "classes": ["MediaStore", "Photos", "ALAssetsLibrary", "PHPhotoLibrary"],
            "sdk_keywords": ["相册", "图片", "照片", "图库"],
            "policy_keywords": ["相册", "照片", "图片", "图库", "媒体"],
        },
        "通讯录": {
            "permissions": ["READ_CONTACTS", "WRITE_CONTACTS", "GET_ACCOUNTS"],
            "ios_permissions": ["通讯录"],
            "classes": ["ContactsContract", "ContentResolver", "ABAddressBook", "CNContactStore"],
            "sdk_keywords": ["通讯录", "联系人", "好友"],
            "policy_keywords": ["通讯录", "联系人", "电话簿", "好友列表"],
        },
        "短信/通话记录": {
            "permissions": ["READ_SMS", "SEND_SMS", "READ_CALL_LOG", "WRITE_CALL_LOG", "PROCESS_OUTGOING_CALLS"],
            "ios_permissions": [],
            "classes": ["SmsManager", "Telephony", "CallLog"],
            "sdk_keywords": ["短信", "通话"],
            "policy_keywords": ["短信", "通话记录", "电话号码", "呼叫"],
        },
        "日历/日程": {
            "permissions": ["READ_CALENDAR", "WRITE_CALENDAR"],
            "ios_permissions": ["日历"],
            "classes": ["CalendarContract", "EKEventStore"],
            "sdk_keywords": ["日历", "日程", "提醒"],
            "policy_keywords": ["日历", "日程", "提醒事项", "约会"],
        },
        "设备信息/IMEI": {
            "permissions": ["READ_PHONE_STATE", "READ_PRIVILEGED_PHONE_STATE"],
            "ios_permissions": [],
            "classes": ["TelephonyManager", "Build", "Settings", "DeviceInfo"],
            "sdk_keywords": ["设备", "IMEI", "MAC", "AndroidID", "IDFA", "IDFV"],
            "policy_keywords": ["设备信息", "IMEI", "设备型号", "操作系统", "唯一标识", "设备ID"],
        },
        "存储/文件": {
            "permissions": ["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "MANAGE_EXTERNAL_STORAGE"],
            "ios_permissions": [],
            "classes": ["File", "FileOutputStream", "FileInputStream", "Environment"],
            "sdk_keywords": ["存储", "文件", "缓存"],
            "policy_keywords": ["存储", "文件", "缓存", "本地存储"],
        },
        "网络状态/WiFi": {
            "permissions": ["ACCESS_WIFI_STATE", "ACCESS_NETWORK_STATE", "CHANGE_WIFI_STATE"],
            "ios_permissions": ["本地网络"],
            "classes": ["WifiManager", "ConnectivityManager", "NetworkInfo"],
            "sdk_keywords": ["WiFi", "网络", "蓝牙", "NFC"],
            "policy_keywords": ["网络状态", "WiFi", "IP地址", "网络信息"],
        },
        "蓝牙": {
            "permissions": ["BLUETOOTH", "BLUETOOTH_ADMIN", "BLUETOOTH_SCAN", "BLUETOOTH_CONNECT"],
            "ios_permissions": ["蓝牙", "蓝牙(始终)"],
            "classes": ["BluetoothAdapter", "BluetoothDevice", "CBCentralManager"],
            "sdk_keywords": ["蓝牙", "BLE", "Beacon"],
            "policy_keywords": ["蓝牙", "BLE", "低功耗蓝牙"],
        },
        "传感器/运动": {
            "permissions": ["BODY_SENSORS", "ACTIVITY_RECOGNITION"],
            "ios_permissions": ["运动", "FaceID"],
            "classes": ["SensorManager", "Sensor", "CMMotionManager", "CMPedometer"],
            "sdk_keywords": ["传感器", "运动", "计步", "加速度", "陀螺仪"],
            "policy_keywords": ["传感器", "运动", "计步", "加速度", "陀螺仪", "健康"],
        },
        "生物识别": {
            "permissions": ["USE_BIOMETRIC", "USE_FINGERPRINT"],
            "ios_permissions": ["FaceID"],
            "classes": ["BiometricPrompt", "FingerprintManager", "LAContext"],
            "sdk_keywords": ["指纹", "人脸", "生物识别", "FaceID", "TouchID"],
            "policy_keywords": ["指纹", "人脸", "生物识别", "FaceID", "TouchID", "面容"],
        },
        "健康数据": {
            "permissions": ["BODY_SENSORS", "ACTIVITY_RECOGNITION"],
            "ios_permissions": ["健康(分享)", "健康(更新)"],
            "classes": ["HealthKit", "HKHealthStore", "GoogleFit"],
            "sdk_keywords": ["健康", "心率", "血压", "血糖", "睡眠"],
            "policy_keywords": ["健康", "心率", "血压", "血糖", "睡眠", "医疗", "运动数据"],
        },
        "NFC": {
            "permissions": ["NFC"],
            "ios_permissions": ["NFC"],
            "classes": ["NfcAdapter", "NfcManager", "NFCNDEFReaderSession"],
            "sdk_keywords": ["NFC", "近场通信"],
            "policy_keywords": ["NFC", "近场通信"],
        },
        "通知/推送": {
            "permissions": ["POST_NOTIFICATIONS", "VIBRATE"],
            "ios_permissions": [],
            "classes": ["NotificationManager", "FirebaseMessaging", "JPushInterface", "UNUserNotificationCenter"],
            "sdk_keywords": ["推送", "通知", "JPush", "个推", "FCM", "APNs"],
            "policy_keywords": ["推送", "通知", "消息"],
        },
        "剪贴板": {
            "permissions": [],
            "ios_permissions": [],
            "classes": ["ClipboardManager", "UIPasteboard"],
            "sdk_keywords": ["剪贴板", "复制"],
            "policy_keywords": ["剪贴板", "复制", "粘贴"],
        },
        "应用列表/已安装应用": {
            "permissions": ["QUERY_ALL_PACKAGES"],
            "ios_permissions": [],
            "classes": ["PackageManager", "getInstalledPackages"],
            "sdk_keywords": ["应用列表", "已安装"],
            "policy_keywords": ["应用列表", "已安装应用", "其他应用"],
        },
    }

    def __init__(self):
        self.policy_text = ""
        self.code_permissions: Set[str] = set()
        self.code_ios_permissions: Set[str] = set()
        self.code_classes: Set[str] = set()
        self.code_sdks: Set[str] = set()
        self.code_strings: Set[str] = set()

    def set_policy_text(self, text: str):
        """设置隐私政策文本"""
        self.policy_text = text or ""

    def set_code_data(self, permissions: List[str] = None, ios_permissions: List[str] = None,
                      classes: List[str] = None, sdks: List[str] = None, strings: List[str] = None):
        """设置代码扫描数据"""
        self.code_permissions = set(permissions or [])
        self.code_ios_permissions = set(ios_permissions or [])
        self.code_classes = set(classes or [])
        self.code_sdks = set(sdks or [])
        self.code_strings = set(strings or [])

    def _is_declared_in_policy(self, data_type: str) -> bool:
        """检查某数据类型是否在隐私政策中声明"""
        if not self.policy_text:
            return False
        info = self.DATA_COLLECTION_MAP.get(data_type, {})
        keywords = info.get("policy_keywords", [])
        for kw in keywords:
            if kw.lower() in self.policy_text.lower():
                return True
        return False

    def _is_used_in_code(self, data_type: str) -> Tuple[bool, List[str]]:
        """检查某数据类型是否在代码中实际使用，返回(是否使用, 匹配证据)"""
        info = self.DATA_COLLECTION_MAP.get(data_type, {})
        evidence = []

        # 检查 Android 权限
        for perm in info.get("permissions", []):
            if perm in self.code_permissions:
                evidence.append(f"权限: {perm}")

        # 检查 iOS 权限
        for perm in info.get("ios_permissions", []):
            if perm in self.code_ios_permissions:
                evidence.append(f"iOS权限: {perm}")

        # 检查类名
        for cls in info.get("classes", []):
            for code_cls in self.code_classes:
                if cls.lower() in code_cls.lower():
                    evidence.append(f"类: {code_cls}")
                    break

        # 检查 SDK
        for kw in info.get("sdk_keywords", []):
            for sdk in self.code_sdks:
                if kw.lower() in sdk.lower():
                    evidence.append(f"SDK: {sdk}")
                    break

        # 检查字符串
        for kw in info.get("sdk_keywords", []):
            for s in self.code_strings:
                if kw.lower() in s.lower() and len(s) < 50:
                    evidence.append(f"字符串: {s}")
                    break

        return (len(evidence) > 0, evidence[:5])

    def check_consistency(self) -> Dict:
        """执行一致性检测，返回完整报告"""
        results = {
            "consistent": [],      # 声明且使用
            "undeclared": [],      # 使用了但没声明（高风险）
            "over_declared": [],   # 声明了但没使用（中风险）
            "not_involved": [],    # 既没声明也没使用
        }

        for data_type in self.DATA_COLLECTION_MAP:
            declared = self._is_declared_in_policy(data_type)
            used, evidence = self._is_used_in_code(data_type)

            item = {
                "data_type": data_type,
                "declared": declared,
                "used": used,
                "evidence": evidence,
            }

            if declared and used:
                results["consistent"].append(item)
            elif used and not declared:
                results["undeclared"].append(item)
            elif declared and not used:
                results["over_declared"].append(item)
            else:
                results["not_involved"].append(item)

        # 计算一致性评分
        total_involved = len(results["consistent"]) + len(results["undeclared"]) + len(results["over_declared"])
        if total_involved > 0:
            consistency_score = int((len(results["consistent"]) / total_involved) * 100)
        else:
            consistency_score = 100

        results["consistency_score"] = consistency_score
        results["total_data_types"] = len(self.DATA_COLLECTION_MAP)
        results["involved_count"] = total_involved

        return results

    def get_risk_summary(self, results: Dict) -> Dict:
        """获取风险摘要"""
        return {
            "高风险_未声明收集": len(results["undeclared"]),
            "中风险_过度声明": len(results["over_declared"]),
            "合规_一致": len(results["consistent"]),
            "未涉及": len(results["not_involved"]),
            "一致性评分": f"{results['consistency_score']}/100",
        }

    def generate_report_text(self, results: Dict) -> str:
        """生成文本格式的一致性检测报告"""
        lines = []
        lines.append("=" * 60)
        lines.append("  隐私政策-代码一致性检测报告")
        lines.append("=" * 60)
        lines.append(f"  一致性评分: {results['consistency_score']}/100")
        lines.append(f"  涉及数据类型: {results['involved_count']}/{results['total_data_types']}")
        lines.append("")

        if results["undeclared"]:
            lines.append("【高风险】实际使用但未在隐私政策中声明:")
            for item in results["undeclared"]:
                lines.append(f"  - {item['data_type']}")
                for ev in item["evidence"]:
                    lines.append(f"    证据: {ev}")
            lines.append("")

        if results["over_declared"]:
            lines.append("【中风险】隐私政策声明但代码中未实际使用:")
            for item in results["over_declared"]:
                lines.append(f"  - {item['data_type']}")
            lines.append("")

        if results["consistent"]:
            lines.append("【合规】声明与实际使用一致:")
            for item in results["consistent"]:
                lines.append(f"  - {item['data_type']}")
            lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)
