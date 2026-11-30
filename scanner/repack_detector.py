"""
APK 重打包/篡改检测模块 v4.0
检测应用是否被重打包、签名是否匹配、文件是否被篡改
"""
import os
import re
import zipfile
import hashlib


class RepackDetector:
    """APK 重打包/篡改检测器"""

    # 已知重打包工具特征
    REPACK_SIGNATURES = {
        "apktool": ["apktool", "APKTOOL", "brut.androlib"],
        "dex2jar": ["dex2jar", "com.googlecode.dex2jar"],
        "jadx": ["jadx", "jadx.gui"],
        "androidmultitool": ["AndroidMultiTool", "android-multitool"],
        "apkeditor": ["APKEditor", "apk-editor"],
        "mt管理器": ["MTManager", "mt管理器", "bin.mt.plus"],
        "np管理器": ["NPManager", "np管理器"],
    }

    # 合法签名者特征（可扩展）
    KNOWN_PUBLISHERS = [
        "Android", "Google", "Huawei", "Xiaomi", "OPPO", "vivo",
        "Samsung", "Tencent", "Alibaba", "Baidu", "ByteDance",
    ]

    def __init__(self, apk_path, all_strings=None, all_classes=None):
        self.apk_path = apk_path
        self.all_strings = all_strings or []
        self.all_classes = all_classes or []
        self.file_list = []
        self._load_file_list()

    def _load_file_list(self):
        """加载 APK 内文件列表"""
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                self.file_list = zf.namelist()
        except Exception:
            self.file_list = []

    def detect_repack_tools(self):
        """检测重打包工具残留"""
        detected = []
        all_text = " ".join(self.all_strings) + " " + " ".join(self.all_classes)

        for tool_name, patterns in self.REPACK_SIGNATURES.items():
            for pat in patterns:
                if pat.lower() in all_text.lower():
                    detected.append(tool_name)
                    break

        # 检查文件中是否有重打包工具残留
        for f in self.file_list:
            fl = f.lower()
            if "apktool" in fl or "repack" in fl or "crack" in fl:
                if "apktool" not in detected:
                    detected.append("apktool(文件残留)")
                break

        return detected

    def calculate_file_hashes(self):
        """计算关键文件的哈希值"""
        hashes = {}
        key_files = ["classes.dex", "AndroidManifest.xml", "resources.arsc"]
        for i in range(2, 10):
            key_files.append(f"classes{i}.dex")

        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                for f in self.file_list:
                    if f in key_files or f.endswith(".dex"):
                        try:
                            data = zf.read(f)
                            hashes[f] = {
                                "md5": hashlib.md5(data).hexdigest(),
                                "sha1": hashlib.sha1(data).hexdigest(),
                                "size": len(data),
                            }
                        except Exception:
                            pass
        except Exception:
            pass
        return hashes

    def check_signature_consistency(self):
        """检查签名文件一致性"""
        result = {
            "has_signature": False,
            "signature_files": [],
            "v1_signing": False,
            "multiple_signatures": False,
            "signature_issue": "",
        }

        sig_files = [f for f in self.file_list if f.startswith("META-INF/")]
        rsa_files = [f for f in sig_files if f.endswith((".RSA", ".DSA", ".EC"))]
        sf_files = [f for f in sig_files if f.endswith(".SF")]

        result["signature_files"] = sig_files
        result["has_signature"] = len(rsa_files) > 0
        result["v1_signing"] = len(rsa_files) > 0 and len(sf_files) > 0

        # 多个签名文件可能表示被重签
        if len(rsa_files) > 1:
            result["multiple_signatures"] = True
            result["signature_issue"] = f"检测到 {len(rsa_files)} 个签名文件，可能被重签名"

        # 检查 META-INF 中是否有异常文件
        suspicious = [f for f in sig_files if not f.endswith((".RSA", ".DSA", ".EC", ".SF", ".MF"))
                      and f != "META-INF/MANIFEST.MF" and not f.endswith("/")]
        if suspicious:
            result["signature_issue"] = f"META-INF 中存在异常文件: {suspicious[:3]}"

        return result

    def check_manifest_tampering(self):
        """检测 AndroidManifest 是否被篡改"""
        result = {
            "debuggable": False,
            "allow_backup": None,
            "suspicious_permissions": [],
            "tampering_indicators": [],
        }

        manifest_str = " ".join([s for s in self.all_strings if "manifest" in s.lower() or "android" in s.lower()])

        # 调试模式
        if "debuggable" in manifest_str.lower():
            result["debuggable"] = True
            result["tampering_indicators"].append("Manifest 中存在 debuggable 属性")

        # 可疑权限
        suspicious_perms = [
            "INSTALL_PACKAGES", "DELETE_PACKAGES", "MOUNT_FORMAT_FILESYSTEMS",
            "INSTALL_LOCATION_PROVIDER", "ACCESS_SUPERUSER", "ROOT",
        ]
        for perm in suspicious_perms:
            if perm.lower() in " ".join(self.all_strings).lower():
                result["suspicious_permissions"].append(perm)

        if result["suspicious_permissions"]:
            result["tampering_indicators"].append(f"存在可疑权限: {result['suspicious_permissions']}")

        return result

    def check_dex_integrity(self):
        """检测 DEX 文件完整性"""
        result = {
            "dex_count": 0,
            "dex_files": [],
            "has_multidex": False,
            "suspicious_dex": [],
        }

        dex_files = [f for f in self.file_list if f.endswith(".dex")]
        result["dex_count"] = len(dex_files)
        result["dex_files"] = dex_files
        result["has_multidex"] = len(dex_files) > 1

        # 检查是否有异常命名的 DEX
        for f in dex_files:
            basename = os.path.basename(f)
            if not re.match(r"classes\d*\.dex", basename):
                result["suspicious_dex"].append(f)

        return result

    def get_full_report(self):
        """获取完整的重打包检测报告"""
        repack_tools = self.detect_repack_tools()
        signature = self.check_signature_consistency()
        manifest = self.check_manifest_tampering()
        dex = self.check_dex_integrity()

        # 风险评分
        risk_score = 0
        risk_factors = []

        if repack_tools:
            risk_score += 40
            risk_factors.append(f"检测到重打包工具残留: {repack_tools}")
        if signature["multiple_signatures"]:
            risk_score += 30
            risk_factors.append("多个签名文件，可能被重签名")
        if signature["signature_issue"]:
            risk_score += 15
            risk_factors.append(signature["signature_issue"])
        if manifest["debuggable"]:
            risk_score += 10
            risk_factors.append("调试模式开启")
        if manifest["suspicious_permissions"]:
            risk_score += 15
            risk_factors.append("存在可疑权限")
        if dex["suspicious_dex"]:
            risk_score += 10
            risk_factors.append(f"异常 DEX 文件: {dex['suspicious_dex']}")

        risk_score = min(risk_score, 100)

        if risk_score >= 60:
            verdict = "高风险 - 极有可能被重打包或篡改"
        elif risk_score >= 30:
            verdict = "中风险 - 存在重打包或篡改迹象"
        elif risk_score > 0:
            verdict = "低风险 - 存在少量可疑特征"
        else:
            verdict = "安全 - 未检测到重打包或篡改迹象"

        return {
            "repack_tools": repack_tools,
            "signature": signature,
            "manifest": manifest,
            "dex": dex,
            "risk_score": risk_score,
            "verdict": verdict,
            "risk_factors": risk_factors,
        }
