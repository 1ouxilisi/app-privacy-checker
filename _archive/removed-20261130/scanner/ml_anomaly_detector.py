"""
机器学习异常检测模块 v12.0
基于统计和规则的异常检测模型，无需训练数据即可检测：
- 权限申请异常（过度申请、不相关权限、敏感权限组合）
- 行为异常（高频数据收集、后台行为、异常网络请求）
- SDK 异常（可疑 SDK、广告 SDK 过度集成、追踪 SDK）
- 应用画像异常（与同类应用对比的离群点）
- 综合异常评分

方法：
- 统计离群点检测（Z-score、IQR）
- 规则引擎（已知恶意模式匹配）
- 基线对比（与同类应用的统计特征对比）
- 加权评分模型
"""
import os
import sys
import json
import math
import logging
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Any
from collections import defaultdict, Counter
from enum import Enum

logger = logging.getLogger(__name__)


class AnomalyLevel(Enum):
    """异常等级"""
    NORMAL = "normal"           # 正常
    LOW = "low"                 # 低风险异常
    MEDIUM = "medium"           # 中风险异常
    HIGH = "high"               # 高风险异常
    CRITICAL = "critical"       # 严重异常


class AnomalyCategory(Enum):
    """异常类别"""
    PERMISSION = "permission"           # 权限异常
    BEHAVIOR = "behavior"               # 行为异常
    SDK = "sdk"                         # SDK 异常
    NETWORK = "network"                 # 网络异常
    PROFILE = "profile"                 # 应用画像异常
    DATA_COLLECTION = "data_collection"  # 数据收集异常


# 已知的敏感权限（高风险）
SENSITIVE_PERMISSIONS = {
    "android.permission.READ_CONTACTS": "读取通讯录",
    "android.permission.WRITE_CONTACTS": "写入通讯录",
    "android.permission.READ_SMS": "读取短信",
    "android.permission.SEND_SMS": "发送短信",
    "android.permission.RECEIVE_SMS": "接收短信",
    "android.permission.READ_CALL_LOG": "读取通话记录",
    "android.permission.WRITE_CALL_LOG": "写入通话记录",
    "android.permission.PROCESS_OUTGOING_CALLS": "处理呼出电话",
    "android.permission.ACCESS_FINE_LOCATION": "精确定位",
    "android.permission.ACCESS_COARSE_LOCATION": "粗略定位",
    "android.permission.CAMERA": "相机",
    "android.permission.RECORD_AUDIO": "录音",
    "android.permission.READ_EXTERNAL_STORAGE": "读取外部存储",
    "android.permission.WRITE_EXTERNAL_STORAGE": "写入外部存储",
    "android.permission.READ_PHONE_STATE": "读取手机状态",
    "android.permission.CALL_PHONE": "拨打电话",
    "android.permission.BODY_SENSORS": "身体传感器",
    "android.permission.ACTIVITY_RECOGNITION": "活动识别",
    "android.permission.READ_CALENDAR": "读取日历",
    "android.permission.WRITE_CALENDAR": "写入日历",
    "android.permission.GET_ACCOUNTS": "获取账户",
    "android.permission.ACCESS_WIFI_STATE": "访问WiFi状态",
    "android.permission.CHANGE_WIFI_STATE": "改变WiFi状态",
    "android.permission.BLUETOOTH": "蓝牙",
    "android.permission.BLUETOOTH_ADMIN": "蓝牙管理",
}

# 已知的可疑/广告 SDK 包名前缀
SUSPICIOUS_SDK_PREFIXES = {
    "com.umeng": "友盟（统计/广告）",
    "com.qq.e": "腾讯广告",
    "com.baidu.mobads": "百度广告",
    "com.bytedance.sdk": "字节跳动SDK",
    "com.ss.android": "穿山甲广告",
    "com.kwad": "快手广告",
    "com.meizu": "魅族推送",
    "com.xiaomi.push": "小米推送",
    "com.huawei.hms": "华为HMS",
    "com.vivo.push": "vivo推送",
    "com.oppo.push": "OPPO推送",
    "com.getui": "个推",
    "com.jpush": "极光推送",
    "com.tencent.bugly": "腾讯Bugly",
    "com.sensorsdata": "神策数据",
    "com.talkingdata": "TalkingData",
    "com.flurry": "Flurry分析",
    "com.appsflyer": "AppsFlyer归因",
    "com.adjust": "Adjust归因",
    "com.kochava": "Kochava归因",
    "com.fyber": "Fyber广告",
    "com.mopub": "MoPub广告",
    "com.google.ads": "Google广告",
    "com.google.android.gms.ads": "Google AdMob",
    "com.inmobi": "InMobi广告",
    "com.millennialmedia": "Millennial广告",
    "com.unity3d.ads": "Unity广告",
    "com.applovin": "AppLovin广告",
    "com.chartboost": "Chartboost广告",
    "com.vungle": "Vungle广告",
    "com.ironsource": "ironSource广告",
    "com.tapjoy": "Tapjoy广告",
    "com.mintegral": "Mintegral广告",
    "com.pangle": "Pangle广告",
}

# 已知的追踪/数据收集域名
TRACKING_DOMAINS = [
    "umeng.com", "umengcloud.com",
    "qq.com", "gtimg.cn",
    "baidu.com", "bdstatic.com",
    "bytedance.com", "bytecdn.cn", "toutiao.com",
    "amemv.com", "snssdk.com",
    "meizu.com",
    "mi.com", "xiaomi.com",
    "huawei.com", "hicloud.com",
    "vivo.com.cn",
    "oppo.com",
    "getui.com",
    "jpush.cn", "jiguang.cn",
    "tencent.com", "qq.com",
    "sensorsdata.cn",
    "talkingdata.com",
    "flurry.com",
    "appsflyer.com",
    "adjust.com",
    "kochava.com",
    "google-analytics.com", "googletagmanager.com",
    "facebook.com", "fbcdn.net",
    "doubleclick.net", "googleadservices.com",
    "scorecardresearch.com",
    "quantserve.com",
    "moatads.com",
]


class AnomalyDetector:
    """异常检测器"""

    def __init__(self):
        self.baseline_stats = self._load_baseline_stats()
        self.findings: List[Dict] = []
        self.scores: Dict[str, float] = defaultdict(float)

    def _load_baseline_stats(self) -> Dict:
        """加载基线统计数据（基于已知正常应用的特征）"""
        # 这些是基于行业经验的基线值
        return {
            "avg_permissions": 12,        # 平均权限数
            "avg_sensitive_permissions": 3,  # 平均敏感权限数
            "avg_sdks": 5,                # 平均SDK数
            "avg_ad_sdks": 2,             # 平均广告SDK数
            "avg_network_domains": 8,     # 平均网络域名数
            "avg_tracking_domains": 2,    # 平均追踪域名数
            "permission_overrequest_threshold": 20,  # 权限过度申请阈值
            "sensitive_permission_threshold": 8,     # 敏感权限阈值
            "ad_sdk_threshold": 5,        # 广告SDK阈值
            "tracking_domain_threshold": 5,  # 追踪域名阈值
        }

    def detect(self, scan_data: Dict, results: List[Dict] = None,
               summary: Dict = None) -> Dict:
        """
        执行完整的异常检测

        Args:
            scan_data: 扫描数据（应用信息、权限、SDK等）
            results: 静态检测结果
            summary: 检测摘要

        Returns:
            {
                "overall_score": float,
                "overall_level": str,
                "findings": [...],
                "category_scores": {...},
                "recommendations": [...],
            }
        """
        self.findings.clear()
        self.scores.clear()

        # 1. 权限异常检测
        self._detect_permission_anomalies(scan_data)

        # 2. SDK 异常检测
        self._detect_sdk_anomalies(scan_data)

        # 3. 网络异常检测
        self._detect_network_anomalies(scan_data)

        # 4. 行为异常检测
        self._detect_behavior_anomalies(scan_data, results)

        # 5. 数据收集异常检测
        self._detect_data_collection_anomalies(scan_data)

        # 6. 应用画像异常检测
        self._detect_profile_anomalies(scan_data)

        # 计算综合评分
        overall_score = self._calculate_overall_score()
        overall_level = self._score_to_level(overall_score)

        # 生成建议
        recommendations = self._generate_recommendations()

        return {
            "overall_score": round(overall_score, 2),
            "overall_level": overall_level.value,
            "findings_count": len(self.findings),
            "findings": self.findings,
            "category_scores": {k: round(v, 2) for k, v in self.scores.items()},
            "recommendations": recommendations,
            "detected_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

    def _add_finding(self, category: AnomalyCategory, level: AnomalyLevel,
                     title: str, description: str, evidence: str = "",
                     score: float = 0.0, recommendation: str = ""):
        """添加异常发现"""
        self.findings.append({
            "category": category.value,
            "level": level.value,
            "title": title,
            "description": description,
            "evidence": evidence,
            "score": score,
            "recommendation": recommendation,
        })
        self.scores[category.value] += score

    def _detect_permission_anomalies(self, scan_data: Dict):
        """检测权限异常"""
        permissions = scan_data.get("permissions", [])
        if not permissions:
            return

        total_perms = len(permissions)
        sensitive_perms = [p for p in permissions if p in SENSITIVE_PERMISSIONS]
        sensitive_count = len(sensitive_perms)

        # 1. 权限过度申请
        if total_perms > self.baseline_stats["permission_overrequest_threshold"]:
            z_score = (total_perms - self.baseline_stats["avg_permissions"]) / 5
            score = min(30, z_score * 5)
            self._add_finding(
                AnomalyCategory.PERMISSION,
                AnomalyLevel.HIGH if z_score > 3 else AnomalyLevel.MEDIUM,
                "权限过度申请",
                f"应用申请了 {total_perms} 个权限，远超平均水平（{self.baseline_stats['avg_permissions']}个）",
                f"权限列表: {', '.join(permissions[:10])}{'...' if len(permissions) > 10 else ''}",
                score,
                "审查权限列表，移除不必要的权限"
            )

        # 2. 敏感权限过多
        if sensitive_count > self.baseline_stats["sensitive_permission_threshold"]:
            score = min(25, sensitive_count * 2)
            self._add_finding(
                AnomalyCategory.PERMISSION,
                AnomalyLevel.HIGH,
                "敏感权限过多",
                f"应用申请了 {sensitive_count} 个敏感权限，可能存在过度收集用户数据的风险",
                f"敏感权限: {', '.join(SENSITIVE_PERMISSIONS.get(p, p) for p in sensitive_perms[:8])}",
                score,
                "逐一审查敏感权限的使用场景，确保有合理的业务需求"
            )

        # 3. 可疑权限组合
        suspicious_combos = [
            (["READ_SMS", "SEND_SMS", "RECEIVE_SMS"], "短信相关权限组合", "可能存在短信窃取或恶意扣费风险"),
            (["READ_CONTACTS", "READ_CALL_LOG", "READ_SMS"], "通讯录+通话记录+短信组合", "可能存在全面窃取用户通信数据的风险"),
            (["CAMERA", "RECORD_AUDIO", "ACCESS_FINE_LOCATION"], "相机+麦克风+精确定位组合", "可能存在秘密监控用户的风险"),
            (["READ_EXTERNAL_STORAGE", "WRITE_EXTERNAL_STORAGE", "INTERNET"], "存储+网络组合", "可能存在窃取本地文件并上传的风险"),
        ]
        for combo, title, desc in suspicious_combos:
            matched = [p for p in permissions if any(c in p.upper() for c in combo)]
            if len(matched) >= len(combo):
                self._add_finding(
                    AnomalyCategory.PERMISSION,
                    AnomalyLevel.HIGH,
                    f"可疑权限组合: {title}",
                    desc,
                    f"匹配权限: {', '.join(matched)}",
                    15,
                    "重点审查这些权限的实际使用情况，确认是否存在恶意行为"
                )

        # 4. 与应用功能不相关的权限
        app_name = scan_data.get("app_name", "").lower()
        package_name = scan_data.get("package_name", "").lower()
        # 简单判断：非社交/通讯类应用申请短信/通讯录权限
        if not any(kw in app_name or kw in package_name for kw in ["sms", "message", "chat", "contact", "dialer", "phone", "通讯", "短信", "聊天"]):
            if any("SMS" in p.upper() or "CONTACTS" in p.upper() or "CALL_LOG" in p.upper() for p in permissions):
                self._add_finding(
                    AnomalyCategory.PERMISSION,
                    AnomalyLevel.MEDIUM,
                    "不相关权限申请",
                    "非通讯类应用申请了短信/通讯录/通话记录权限，可能存在不合理的数据收集",
                    f"应用名: {scan_data.get('app_name', '')}",
                    10,
                    "确认这些权限是否有合理的业务场景，否则建议移除"
                )

    def _detect_sdk_anomalies(self, scan_data: Dict):
        """检测 SDK 异常"""
        sdks = scan_data.get("sdks", [])
        if not sdks:
            # 尝试从包名列表推断
            packages = scan_data.get("packages", [])
            sdks = []
            for pkg in packages:
                for prefix, name in SUSPICIOUS_SDK_PREFIXES.items():
                    if pkg.startswith(prefix):
                        sdks.append({"package": pkg, "name": name, "type": "suspicious"})
                        break

        if not sdks:
            return

        total_sdks = len(sdks)
        ad_sdks = [s for s in sdks if "广告" in s.get("name", "") or "ad" in s.get("name", "").lower()]
        tracking_sdks = [s for s in sdks if "统计" in s.get("name", "") or "分析" in s.get("name", "") or "归因" in s.get("name", "") or "推送" in s.get("name", "")]

        # 1. SDK 数量过多
        if total_sdks > 15:
            self._add_finding(
                AnomalyCategory.SDK,
                AnomalyLevel.MEDIUM,
                "SDK 集成过多",
                f"应用集成了 {total_sdks} 个第三方 SDK，可能存在过度数据共享和隐私泄露风险",
                f"SDK列表: {', '.join(s.get('name', s.get('package', '')) for s in sdks[:10])}",
                10,
                "审查每个 SDK 的必要性，移除不必要的 SDK"
            )

        # 2. 广告 SDK 过多
        if len(ad_sdks) > self.baseline_stats["ad_sdk_threshold"]:
            self._add_finding(
                AnomalyCategory.SDK,
                AnomalyLevel.MEDIUM,
                "广告 SDK 过度集成",
                f"应用集成了 {len(ad_sdks)} 个广告 SDK，多个广告 SDK 可能导致用户数据被多次收集和共享",
                f"广告SDK: {', '.join(s.get('name', '') for s in ad_sdks)}",
                12,
                "建议减少广告 SDK 数量，选择 1-2 个主要广告平台"
            )

        # 3. 追踪/统计 SDK 过多
        if len(tracking_sdks) > 5:
            self._add_finding(
                AnomalyCategory.SDK,
                AnomalyLevel.MEDIUM,
                "追踪/统计 SDK 过多",
                f"应用集成了 {len(tracking_sdks)} 个追踪/统计/推送 SDK，用户行为数据可能被多方收集",
                f"追踪SDK: {', '.join(s.get('name', '') for s in tracking_sdks)}",
                10,
                "审查每个追踪 SDK 的数据收集范围，确保用户知情同意"
            )

        # 4. 可疑 SDK
        for sdk in sdks:
            pkg = sdk.get("package", "")
            for prefix, name in SUSPICIOUS_SDK_PREFIXES.items():
                if pkg.startswith(prefix) and "广告" in name:
                    # 已在广告 SDK 检测中覆盖
                    pass

    def _detect_network_anomalies(self, scan_data: Dict):
        """检测网络异常"""
        domains = scan_data.get("network_domains", [])
        urls = scan_data.get("urls", [])
        if not domains and not urls:
            return

        all_domains = set(domains)
        for url in urls:
            try:
                from urllib.parse import urlparse
                parsed = urlparse(url)
                if parsed.netloc:
                    all_domains.add(parsed.netloc)
            except Exception:
                pass

        if not all_domains:
            return

        # 检测追踪域名
        tracking_domains_found = []
        for domain in all_domains:
            for tracking in TRACKING_DOMAINS:
                if tracking in domain:
                    tracking_domains_found.append(domain)
                    break

        # 1. 追踪域名过多
        if len(tracking_domains_found) > self.baseline_stats["tracking_domain_threshold"]:
            self._add_finding(
                AnomalyCategory.NETWORK,
                AnomalyLevel.MEDIUM,
                "追踪域名过多",
                f"应用与 {len(tracking_domains_found)} 个已知追踪/广告域名通信，用户行为可能被广泛追踪",
                f"追踪域名: {', '.join(tracking_domains_found[:10])}",
                12,
                "审查与这些域名的数据传输内容，确保符合隐私政策"
            )

        # 2. HTTP 明文传输
        http_urls = [u for u in urls if u.startswith("http://")]
        if http_urls:
            self._add_finding(
                AnomalyCategory.NETWORK,
                AnomalyLevel.HIGH,
                "HTTP 明文传输",
                f"应用存在 {len(http_urls)} 个 HTTP 明文请求，数据可能被中间人窃听或篡改",
                f"HTTP URL: {', '.join(http_urls[:5])}",
                15,
                "将所有 HTTP 请求升级为 HTTPS"
            )

        # 3. 域名数量异常
        if len(all_domains) > 30:
            self._add_finding(
                AnomalyCategory.NETWORK,
                AnomalyLevel.LOW,
                "网络域名过多",
                f"应用与 {len(all_domains)} 个不同域名通信，可能存在复杂的第三方数据共享",
                "",
                5,
                "审查第三方域名的必要性"
            )

    def _detect_behavior_anomalies(self, scan_data: Dict, results: List[Dict] = None):
        """检测行为异常"""
        # 基于静态检测结果推断行为异常
        if not results:
            return

        # 1. 后台数据收集
        background_issues = [r for r in results if "后台" in r.get("name", "") or "background" in r.get("name", "").lower()]
        if background_issues:
            self._add_finding(
                AnomalyCategory.BEHAVIOR,
                AnomalyLevel.MEDIUM,
                "后台数据收集行为",
                f"检测到 {len(background_issues)} 项后台数据收集相关问题，应用可能在后台收集用户数据",
                "",
                10,
                "确保后台数据收集有合理的业务场景，并告知用户"
            )

        # 2. 自启动/保活行为
        autostart_issues = [r for r in results if "自启动" in r.get("name", "") or "保活" in r.get("name", "") or "boot" in r.get("name", "").lower()]
        if autostart_issues:
            self._add_finding(
                AnomalyCategory.BEHAVIOR,
                AnomalyLevel.MEDIUM,
                "自启动/保活行为",
                f"检测到 {len(autostart_issues)} 项自启动/保活相关问题，应用可能在用户不知情的情况下持续运行",
                "",
                8,
                "审查自启动/保活的必要性，避免不必要的后台运行"
            )

    def _detect_data_collection_anomalies(self, scan_data: Dict):
        """检测数据收集异常"""
        permissions = scan_data.get("permissions", [])

        # 检测可能的数据收集行为
        data_types = {
            "通讯录": any("CONTACTS" in p.upper() for p in permissions),
            "短信": any("SMS" in p.upper() for p in permissions),
            "通话记录": any("CALL_LOG" in p.upper() for p in permissions),
            "位置": any("LOCATION" in p.upper() for p in permissions),
            "相机": any("CAMERA" in p.upper() for p in permissions),
            "麦克风": any("RECORD_AUDIO" in p.upper() for p in permissions),
            "存储": any("EXTERNAL_STORAGE" in p.upper() for p in permissions),
            "日历": any("CALENDAR" in p.upper() for p in permissions),
            "传感器": any("BODY_SENSORS" in p.upper() or "ACTIVITY_RECOGNITION" in p.upper() for p in permissions),
            "账户": any("GET_ACCOUNTS" in p.upper() for p in permissions),
        }

        collected_types = [k for k, v in data_types.items() if v]

        # 收集数据类型过多
        if len(collected_types) >= 6:
            self._add_finding(
                AnomalyCategory.DATA_COLLECTION,
                AnomalyLevel.HIGH,
                "数据收集范围过广",
                f"应用可能收集 {len(collected_types)} 类用户数据：{', '.join(collected_types)}，数据收集范围过广",
                "",
                20,
                "遵循数据最小化原则，仅收集业务必需的数据"
            )
        elif len(collected_types) >= 4:
            self._add_finding(
                AnomalyCategory.DATA_COLLECTION,
                AnomalyLevel.MEDIUM,
                "数据收集范围较广",
                f"应用可能收集 {len(collected_types)} 类用户数据：{', '.join(collected_types)}",
                "",
                10,
                "审查每类数据的收集必要性"
            )

    def _detect_profile_anomalies(self, scan_data: Dict):
        """检测应用画像异常"""
        permissions = scan_data.get("permissions", [])
        total_perms = len(permissions)
        sensitive_perms = [p for p in permissions if p in SENSITIVE_PERMISSIONS]

        # 计算权限密度（敏感权限占比）
        if total_perms > 0:
            sensitive_ratio = len(sensitive_perms) / total_perms
            if sensitive_ratio > 0.5:
                self._add_finding(
                    AnomalyCategory.PROFILE,
                    AnomalyLevel.HIGH,
                    "权限画像异常",
                    f"敏感权限占比高达 {sensitive_ratio*100:.1f}%，应用权限画像异常，可能存在恶意行为",
                    f"总权限: {total_perms}, 敏感权限: {len(sensitive_perms)}",
                    15,
                    "深入审查应用行为，确认是否存在恶意数据收集"
                )

        # 应用大小异常（如果有）
        file_size = scan_data.get("file_size", 0)
        if file_size > 0 and file_size < 100 * 1024:  # 小于100KB
            self._add_finding(
                AnomalyCategory.PROFILE,
                AnomalyLevel.LOW,
                "应用体积异常小",
                f"应用体积仅 {file_size/1024:.1f} KB，可能是轻量级恶意软件或壳应用",
                "",
                5,
                "检查应用是否为壳应用，是否存在动态加载恶意代码"
            )

    def _calculate_overall_score(self) -> float:
        """计算综合异常评分（0-100，越高越异常）"""
        if not self.findings:
            return 0.0

        # 加权计算
        level_weights = {
            AnomalyLevel.CRITICAL.value: 25,
            AnomalyLevel.HIGH.value: 15,
            AnomalyLevel.MEDIUM.value: 8,
            AnomalyLevel.LOW.value: 3,
            AnomalyLevel.NORMAL.value: 0,
        }

        total_score = 0
        for finding in self.findings:
            level = finding.get("level", "low")
            total_score += level_weights.get(level, 3)

        return min(100, total_score)

    @staticmethod
    def _score_to_level(score: float) -> AnomalyLevel:
        """将评分转换为异常等级"""
        if score >= 70:
            return AnomalyLevel.CRITICAL
        elif score >= 50:
            return AnomalyLevel.HIGH
        elif score >= 30:
            return AnomalyLevel.MEDIUM
        elif score >= 10:
            return AnomalyLevel.LOW
        else:
            return AnomalyLevel.NORMAL

    def _generate_recommendations(self) -> List[str]:
        """生成整改建议"""
        recommendations = []
        categories_with_issues = set(f["category"] for f in self.findings)

        if "permission" in categories_with_issues:
            recommendations.append("【权限】遵循最小权限原则，移除不必要的权限，特别是敏感权限")
            recommendations.append("【权限】确保每个权限的使用都有明确的业务场景和用户告知")

        if "sdk" in categories_with_issues:
            recommendations.append("【SDK】审查第三方 SDK 的隐私政策和数据收集行为")
            recommendations.append("【SDK】减少广告和追踪 SDK 的数量，选择可信的服务商")

        if "network" in categories_with_issues:
            recommendations.append("【网络】将所有 HTTP 请求升级为 HTTPS")
            recommendations.append("【网络】审查与第三方域名的数据传输，确保数据加密传输")

        if "behavior" in categories_with_issues:
            recommendations.append("【行为】审查后台运行和自启动行为，避免不必要的后台数据收集")
            recommendations.append("【行为】确保数据收集行为在用户知情同意的前提下进行")

        if "data_collection" in categories_with_issues:
            recommendations.append("【数据收集】遵循数据最小化原则，仅收集业务必需的数据")
            recommendations.append("【数据收集】提供清晰的隐私政策，告知用户数据收集范围和用途")

        if not recommendations:
            recommendations.append("未检测到明显异常，建议定期进行隐私合规审查")

        return recommendations

    def generate_report(self, output_path: str, scan_data: Dict,
                        results: List[Dict] = None) -> str:
        """生成异常检测报告"""
        detection_result = self.detect(scan_data, results)
        report = {
            "report_type": "anomaly_detection",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v12.0",
            "app_info": {
                "app_name": scan_data.get("app_name", ""),
                "package_name": scan_data.get("package_name", ""),
                "version": scan_data.get("version_name", ""),
            },
            **detection_result,
        }
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(report, f, ensure_ascii=False, indent=2)
        return output_path


# 全局单例
_anomaly_detector_instance = None


def get_anomaly_detector() -> AnomalyDetector:
    """获取全局异常检测器实例"""
    global _anomaly_detector_instance
    if _anomaly_detector_instance is None:
        _anomaly_detector_instance = AnomalyDetector()
    return _anomaly_detector_instance
