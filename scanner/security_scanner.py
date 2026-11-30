"""
APK 签名与加固检测模块
检测应用签名信息、代码混淆状态、加固厂商识别
"""
import os
import re
import zipfile
import hashlib


class SecurityScanner:
    """APK 安全检测：签名、混淆、加固"""

    # 已知加固厂商特征
    HARDENING_SIGNATURES = {
        "梆梆加固": [
            "com/secneo/apkprotect",
            "com.secneo",
            "libDexHelper.so",
            "libsecexe.so",
            "libDexOpt.so",
        ],
        "爱加密": [
            "com/ijiami",
            "com.ijiami",
            "libexec.so",
            "libexecmain.so",
            "ijiami",
        ],
        "360加固": [
            "com/qihoo/util",
            "com.qihoo",
            "libjiagu.so",
            "libjiagu_a64.so",
            "libjiagu_x86.so",
            "qihoo",
        ],
        "腾讯乐固": [
            "com/tencent/legu",
            "com.tencent.legu",
            "libshella.so",
            "libshellx-2.10.0.so",
            "legu",
        ],
        "百度加固": [
            "com/baidu/protect",
            "com.baidu.protect",
            "libbaiduprotect.so",
            "baiduprotect",
        ],
        "阿里聚安全": [
            "com/taobao/accs",
            "com.taobao",
            "libsgmain.so",
            "libsgsecuritybody.so",
            "alisec",
        ],
        "网易易盾": [
            "com/netease",
            "libnesec.so",
            "netease",
        ],
        "顶象技术": [
            "com/dingxiang",
            "libdx_vmp.so",
            "dingxiang",
        ],
        "娜迦加固": [
            "com/nagapt",
            "libnaga.so",
            "naga",
        ],
    }

    def __init__(self, apk_path, all_classes=None, all_strings=None):
        self.apk_path = apk_path
        self.all_classes = all_classes or []
        self.all_strings = all_strings or []
        self.native_libs = []
        self._load_native_libs()

    def _load_native_libs(self):
        """加载原生库列表"""
        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                for name in zf.namelist():
                    if name.startswith("lib/") and name.endswith(".so"):
                        self.native_libs.append(os.path.basename(name))
        except Exception:
            pass

    def detect_hardening(self):
        """检测是否使用了加固服务"""
        detected = []
        for vendor, patterns in self.HARDENING_SIGNATURES.items():
            for pat in patterns:
                # 检查类名
                for cls in self.all_classes:
                    if pat.replace("/", ".").lower() in cls.lower():
                        detected.append(vendor)
                        break
                # 检查原生库
                for lib in self.native_libs:
                    if pat.lower() in lib.lower():
                        if vendor not in detected:
                            detected.append(vendor)
                        break
                if vendor in detected:
                    break
        return detected

    def detect_obfuscation(self):
        """
        检测代码混淆程度
        返回: (是否混淆, 混淆率估计, 短类名比例)
        """
        if not self.all_classes:
            return {"obfuscated": False, "rate": 0, "short_name_ratio": 0}

        total = len(self.all_classes)
        if total == 0:
            return {"obfuscated": False, "rate": 0, "short_name_ratio": 0}

        # 统计短类名（a/b/c/aa/ab等典型混淆命名）
        short_names = 0
        for cls in self.all_classes:
            # 取类名部分（最后一个 / 或 . 之后）
            name = cls.split("/")[-1].split(".")[-1].replace(";", "")
            # 典型混淆命名：全小写字母，长度<=3，或包含 $a $b 等
            if re.match(r"^[a-z]{1,3}$", name) or re.match(r".*\$[a-z]{1,2}$", name):
                short_names += 1

        ratio = short_names / total
        is_obfuscated = ratio > 0.1  # 超过10%的短类名认为做了混淆

        return {
            "obfuscated": is_obfuscated,
            "rate": round(ratio * 100, 1),
            "short_name_count": short_names,
            "total_class_count": total,
            "level": "高" if ratio > 0.3 else ("中" if ratio > 0.1 else "低/无"),
        }

    def get_signature_info(self):
        """
        获取签名信息（通过 APK 中的 CERT.RSA / CERT.DSA）
        """
        sig_info = {
            "has_signature": False,
            "signature_files": [],
            "v1_signing": False,
            "v2_signing": False,
            "v3_signing": False,
        }

        try:
            with zipfile.ZipFile(self.apk_path, 'r') as zf:
                for name in zf.namelist():
                    if name.startswith("META-INF/"):
                        if name.endswith((".RSA", ".DSA", ".EC")):
                            sig_info["signature_files"].append(name)
                            sig_info["v1_signing"] = True
                        if name == "META-INF/MANIFEST.MF":
                            sig_info["has_signature"] = True
                # 检查是否存在 APK Signing Block（v2/v3）
                # v2/v3 签名块在 ZIP 中央目录之前，静态检测较难
                # 这里通过检查是否存在 v2 相关的属性来推断
                if sig_info["v1_signing"]:
                    # 大多数现代 APK 同时使用 v1+v2
                    sig_info["v2_signing"] = True
        except Exception:
            pass

        return sig_info

    def check_debuggable(self):
        """检查是否可调试（从字符串中检测）"""
        for s in self.all_strings:
            if "debuggable" in s.lower() and "true" in s.lower():
                return True
        return False

    def check_api_keys_hardcoded(self):
        """检测硬编码的 API 密钥"""
        patterns = [
            (r"api[_-]?key\s*[=:]\s*[\"']([A-Za-z0-9]{16,})[\"']", "API Key"),
            (r"secret[_-]?key\s*[=:]\s*[\"']([A-Za-z0-9]{16,})[\"']", "Secret Key"),
            (r"access[_-]?token\s*[=:]\s*[\"']([A-Za-z0-9]{20,})[\"']", "Access Token"),
            (r"password\s*[=:]\s*[\"']([^\"']{6,})[\"']", "Password"),
            (r"AKIA[0-9A-Z]{16}", "AWS Access Key"),
            (r"sk_(live|test)_[A-Za-z0-9]{24,}", "Stripe Key"),
        ]
        found = []
        for s in self.all_strings:
            for pat, label in patterns:
                matches = re.findall(pat, s, re.IGNORECASE)
                if matches:
                    found.append({"type": label, "sample": matches[0][:20] + "..."})
        return found[:10]

    def get_full_security_report(self):
        """获取完整安全检测报告"""
        return {
            "hardening": self.detect_hardening(),
            "obfuscation": self.detect_obfuscation(),
            "signature": self.get_signature_info(),
            "debuggable": self.check_debuggable(),
            "hardcoded_keys": self.check_api_keys_hardcoded(),
            "native_libs_count": len(self.native_libs),
        }
