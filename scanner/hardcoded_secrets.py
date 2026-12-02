"""
硬编码敏感信息检测模块
功能：
- 硬编码密钥/密码/证书/Token检测
- 多种敏感信息模式匹配（30+种）
- 熵值分析检测高熵随机字符串（API Key/密钥）
- 文件批量扫描
- 误报过滤（白名单/上下文分析）
- 敏感信息分类和严重程度评级
- 扫描报告生成
- 支持多种文件类型（Java/Kotlin/Swift/JS/Python/XML/JSON/Properties等）
"""
import os
import sys
import re
import math
import json
import logging
import hashlib
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Any
from enum import Enum
from collections import defaultdict
from scanner.version import __version__

logger = logging.getLogger(__name__)


class SecretType(Enum):
    """敏感信息类型"""
    PASSWORD = "password"
    API_KEY = "api_key"
    ACCESS_TOKEN = "access_token"
    REFRESH_TOKEN = "refresh_token"
    PRIVATE_KEY = "private_key"
    SECRET_KEY = "secret_key"
    AWS_KEY = "aws_key"
    AWS_SECRET = "aws_secret"
    GCP_KEY = "gcp_key"
    AZURE_KEY = "azure_key"
    GITHUB_TOKEN = "github_token"
    GITLAB_TOKEN = "gitlab_token"
    SLACK_TOKEN = "slack_token"
    STRIPE_KEY = "stripe_key"
    JWT_TOKEN = "jwt_token"
    OAUTH_SECRET = "oauth_secret"
    DATABASE_URL = "database_url"
    CONNECTION_STRING = "connection_string"
    CERTIFICATE = "certificate"
    SSH_KEY = "ssh_key"
    ENCRYPTION_KEY = "encryption_key"
    SMTP_PASSWORD = "smtp_password"
    WEBHOOK_URL = "webhook_url"
    INTERNAL_URL = "internal_url"
    IP_ADDRESS = "ip_address"
    PHONE_NUMBER = "phone_number"
    EMAIL = "email"
    CREDIT_CARD = "credit_card"
    ID_CARD = "id_card"
    HIGH_ENTROPY_STRING = "high_entropy_string"


# 敏感信息检测规则
SECRET_PATTERNS = [
    # 通用密钥/密码
    {
        "type": SecretType.PASSWORD.value,
        "name": "硬编码密码",
        "pattern": r'(?:password|passwd|pwd|pass)\s*[:=]\s*["\']([^"\']{4,})["\']',
        "severity": "high",
        "flags": re.IGNORECASE,
    },
    {
        "type": SecretType.SECRET_KEY.value,
        "name": "硬编码Secret Key",
        "pattern": r'(?:secret[_-]?key|app[_-]?secret|client[_-]?secret)\s*[:=]\s*["\']([^"\']{8,})["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    {
        "type": SecretType.API_KEY.value,
        "name": "硬编码API Key",
        "pattern": r'(?:api[_-]?key|apikey|api[_-]?secret)\s*[:=]\s*["\']([^"\']{8,})["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    {
        "type": SecretType.ACCESS_TOKEN.value,
        "name": "硬编码Access Token",
        "pattern": r'(?:access[_-]?token|auth[_-]?token|bearer[_-]?token)\s*[:=]\s*["\']([^"\']{10,})["\']',
        "severity": "high",
        "flags": re.IGNORECASE,
    },
    {
        "type": SecretType.REFRESH_TOKEN.value,
        "name": "硬编码Refresh Token",
        "pattern": r'(?:refresh[_-]?token)\s*[:=]\s*["\']([^"\']{10,})["\']',
        "severity": "high",
        "flags": re.IGNORECASE,
    },
    # 云服务密钥
    {
        "type": SecretType.AWS_KEY.value,
        "name": "AWS Access Key ID",
        "pattern": r'\b(AKIA[0-9A-Z]{16})\b',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.AWS_SECRET.value,
        "name": "AWS Secret Access Key",
        "pattern": r'(?:aws[_-]?secret[_-]?access[_-]?key|aws[_-]?secret)\s*[:=]\s*["\']([A-Za-z0-9/+=]{40})["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    {
        "type": SecretType.GCP_KEY.value,
        "name": "GCP Service Account Key",
        "pattern": r'"type"\s*:\s*"service_account"',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.AZURE_KEY.value,
        "name": "Azure Storage Key",
        "pattern": r'(?:azure[_-]?storage[_-]?key|account[_-]?key)\s*[:=]\s*["\']([A-Za-z0-9+/=]{86})["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    # 第三方平台Token
    {
        "type": SecretType.GITHUB_TOKEN.value,
        "name": "GitHub Personal Access Token",
        "pattern": r'\b(ghp_[A-Za-z0-9]{36})\b',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.GITHUB_TOKEN.value,
        "name": "GitHub OAuth Token",
        "pattern": r'\b(gho_[A-Za-z0-9]{36})\b',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.GITLAB_TOKEN.value,
        "name": "GitLab Personal Access Token",
        "pattern": r'\b(glpat-[A-Za-z0-9_-]{20})\b',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.SLACK_TOKEN.value,
        "name": "Slack Token",
        "pattern": r'\b(xox[baprs]-[A-Za-z0-9-]{10,})\b',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.STRIPE_KEY.value,
        "name": "Stripe Secret Key",
        "pattern": r'\b(sk_(?:live|test)_[A-Za-z0-9]{24,})\b',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.STRIPE_KEY.value,
        "name": "Stripe Publishable Key",
        "pattern": r'\b(pk_(?:live|test)_[A-Za-z0-9]{24,})\b',
        "severity": "medium",
        "flags": 0,
    },
    # JWT
    {
        "type": SecretType.JWT_TOKEN.value,
        "name": "JWT Token",
        "pattern": r'\b(eyJ[A-Za-z0-9_-]+\.eyJ[A-Za-z0-9_-]+\.[A-Za-z0-9_-]+)\b',
        "severity": "high",
        "flags": 0,
    },
    # 私钥/证书
    {
        "type": SecretType.PRIVATE_KEY.value,
        "name": "RSA Private Key",
        "pattern": r'-----BEGIN (?:RSA |EC |DSA |OPENSSH )?PRIVATE KEY-----',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.SSH_KEY.value,
        "name": "SSH Private Key",
        "pattern": r'-----BEGIN OPENSSH PRIVATE KEY-----',
        "severity": "critical",
        "flags": 0,
    },
    {
        "type": SecretType.CERTIFICATE.value,
        "name": "SSL/TLS Certificate",
        "pattern": r'-----BEGIN CERTIFICATE-----',
        "severity": "medium",
        "flags": 0,
    },
    # 数据库连接
    {
        "type": SecretType.DATABASE_URL.value,
        "name": "数据库连接URL（含密码）",
        "pattern": r'(?:mysql|postgres|postgresql|mongodb|redis|mssql)://[^\s:]+:[^\s@]+@[^\s/]+',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    {
        "type": SecretType.CONNECTION_STRING.value,
        "name": "数据库连接字符串",
        "pattern": r'(?:connection[_-]?string|jdbc[_-]?url)\s*[:=]\s*["\']([^"\']*password=[^"\']*)["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    # SMTP
    {
        "type": SecretType.SMTP_PASSWORD.value,
        "name": "SMTP密码",
        "pattern": r'(?:smtp[_-]?password|mail[_-]?password)\s*[:=]\s*["\']([^"\']{4,})["\']',
        "severity": "high",
        "flags": re.IGNORECASE,
    },
    # Webhook
    {
        "type": SecretType.WEBHOOK_URL.value,
        "name": "Webhook URL（含Token）",
        "pattern": r'https?://[^\s"\']*(?:webhook|hooks)[^\s"\']*/[A-Za-z0-9_-]{10,}',
        "severity": "medium",
        "flags": re.IGNORECASE,
    },
    # 加密密钥
    {
        "type": SecretType.ENCRYPTION_KEY.value,
        "name": "加密密钥",
        "pattern": r'(?:encryption[_-]?key|encrypt[_-]?key|aes[_-]?key|cipher[_-]?key)\s*[:=]\s*["\']([A-Fa-f0-9]{16,64})["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    # OAuth
    {
        "type": SecretType.OAUTH_SECRET.value,
        "name": "OAuth Client Secret",
        "pattern": r'(?:oauth[_-]?secret|client[_-]?secret)\s*[:=]\s*["\']([^"\']{8,})["\']',
        "severity": "critical",
        "flags": re.IGNORECASE,
    },
    # 内部URL
    {
        "type": SecretType.INTERNAL_URL.value,
        "name": "内部服务URL",
        "pattern": r'https?://(?:localhost|127\.0\.0\.1|10\.\d+\.\d+\.\d+|192\.168\.\d+\.\d+|172\.(?:1[6-9]|2\d|3[01])\.\d+\.\d+)[^\s"\']*',
        "severity": "low",
        "flags": 0,
    },
    # 个人信息
    {
        "type": SecretType.PHONE_NUMBER.value,
        "name": "手机号码",
        "pattern": r'\b(1[3-9]\d{9})\b',
        "severity": "medium",
        "flags": 0,
    },
    {
        "type": SecretType.EMAIL.value,
        "name": "邮箱地址",
        "pattern": r'\b([a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,})\b',
        "severity": "low",
        "flags": 0,
    },
    {
        "type": SecretType.ID_CARD.value,
        "name": "身份证号",
        "pattern": r'\b([1-9]\d{5}(18|19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx])\b',
        "severity": "high",
        "flags": 0,
    },
]

# 误报白名单（常见的测试值/占位符）
FALSE_POSITIVE_WHITELIST = [
    "password", "passwd", "pwd", "secret", "token", "key",
    "your_password", "your_secret", "your_token", "your_key",
    "example", "test", "demo", "sample", "placeholder",
    "changeme", "default", "admin", "root",
    "xxxx", "xxxxxx", "********", "......",
    "null", "none", "nil", "undefined",
    "123456", "12345678", "password123", "admin123",
    "abcdef", "abcdefgh", "aaaaaaaa", "bbbbbbbb",
]

# 支持的文件扩展名
SUPPORTED_EXTENSIONS = {
    ".java", ".kt", ".kts", ".swift", ".m", ".mm",
    ".js", ".jsx", ".ts", ".tsx", ".py", ".rb", ".go",
    ".php", ".cs", ".cpp", ".c", ".h", ".hpp",
    ".xml", ".json", ".yaml", ".yml", ".properties",
    ".ini", ".cfg", ".conf", ".env", ".gradle",
    ".plist", ".strings",
}


class EntropyAnalyzer:
    """熵值分析器"""

    @staticmethod
    def shannon_entropy(s: str) -> float:
        """计算香农熵"""
        if not s:
            return 0.0
        freq = defaultdict(int)
        for c in s:
            freq[c] += 1
        length = len(s)
        entropy = 0.0
        for count in freq.values():
            p = count / length
            entropy -= p * math.log2(p)
        return entropy

    @staticmethod
    def is_high_entropy(s: str, threshold: float = 4.0, min_length: int = 20) -> bool:
        """
        判断是否为高熵字符串（可能是密钥/Token）

        Args:
            s: 字符串
            threshold: 熵阈值
            min_length: 最小长度

        Returns:
            是否为高熵字符串
        """
        if len(s) < min_length:
            return False
        # 只包含字母数字和常见密钥字符
        if not re.match(r'^[A-Za-z0-9+/=_\-]+$', s):
            return False
        entropy = EntropyAnalyzer.shannon_entropy(s)
        return entropy >= threshold


class HardcodedSecretDetector:
    """硬编码敏感信息检测器"""

    def __init__(self):
        self.findings: List[Dict] = []
        self.entropy_analyzer = EntropyAnalyzer()
        self.scan_stats = defaultdict(int)

    def scan_file(self, file_path: str) -> List[Dict]:
        """
        扫描单个文件

        Args:
            file_path: 文件路径

        Returns:
            发现的敏感信息列表
        """
        findings = []

        # 检查文件扩展名
        ext = os.path.splitext(file_path)[1].lower()
        if ext not in SUPPORTED_EXTENSIONS:
            return findings

        try:
            with open(file_path, "r", encoding="utf-8", errors="ignore") as f:
                content = f.read()
        except Exception as e:
            logger.error(f"读取文件失败 {file_path}: {e}")
            return findings

        lines = content.split("\n")

        # 1. 模式匹配
        for pattern_info in SECRET_PATTERNS:
            pattern = pattern_info["pattern"]
            flags = pattern_info.get("flags", 0)
            try:
                for match in re.finditer(pattern, content, flags):
                    line_num = content[:match.start()].count("\n") + 1
                    line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""

                    # 提取匹配值
                    matched_value = match.group(1) if match.groups() else match.group(0)

                    # 误报过滤
                    if self._is_false_positive(matched_value, line_content, pattern_info["type"]):
                        continue

                    finding = {
                        "type": pattern_info["type"],
                        "name": pattern_info["name"],
                        "severity": pattern_info["severity"],
                        "file": file_path,
                        "line": line_num,
                        "code": line_content,
                        "matched_value": self._mask_value(matched_value),
                        "value_length": len(matched_value),
                        "entropy": round(EntropyAnalyzer.shannon_entropy(matched_value), 2),
                        "detected_at": datetime.now().isoformat(),
                    }
                    findings.append(finding)
                    self.scan_stats[pattern_info["type"]] += 1
            except re.error as e:
                logger.error(f"正则表达式错误 {pattern}: {e}")

        # 2. 高熵字符串检测（可能是未标注的密钥）
        entropy_findings = self._scan_high_entropy_strings(content, lines, file_path)
        findings.extend(entropy_findings)

        self.findings.extend(findings)
        return findings

    def scan_directory(self, dir_path: str, recursive: bool = True) -> Dict:
        """
        扫描目录

        Args:
            dir_path: 目录路径
            recursive: 是否递归

        Returns:
            扫描结果
        """
        self.findings.clear()
        self.scan_stats.clear()

        files_scanned = 0
        files_with_secrets = set()

        if recursive:
            for root, dirs, files in os.walk(dir_path):
                # 跳过常见的不需要扫描的目录
                dirs[:] = [d for d in dirs if d not in
                           [".git", "node_modules", "build", "dist", "target",
                            ".idea", ".vscode", "__pycache__", ".gradle", "venv"]]
                for file in files:
                    file_path = os.path.join(root, file)
                    findings = self.scan_file(file_path)
                    files_scanned += 1
                    if findings:
                        files_with_secrets.add(file_path)
        else:
            for file in os.listdir(dir_path):
                file_path = os.path.join(dir_path, file)
                if os.path.isfile(file_path):
                    findings = self.scan_file(file_path)
                    files_scanned += 1
                    if findings:
                        files_with_secrets.add(file_path)

        # 汇总
        severity_counts = defaultdict(int)
        for f in self.findings:
            severity_counts[f["severity"]] += 1

        return {
            "scan_type": "hardcoded_secrets",
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "directory": dir_path,
            "files_scanned": files_scanned,
            "files_with_secrets": len(files_with_secrets),
            "total_findings": len(self.findings),
            "by_severity": dict(severity_counts),
            "by_type": dict(self.scan_stats),
            "findings": self.findings,
            "critical_findings": [f for f in self.findings if f["severity"] == "critical"],
            "risk_score": self._calculate_risk_score(),
            "recommendations": self._generate_recommendations(),
        }

    def scan_code(self, code: str, file_name: str = "inline") -> List[Dict]:
        """扫描代码字符串"""
        self.findings.clear()
        self.scan_stats.clear()

        lines = code.split("\n")
        findings = []

        # 模式匹配
        for pattern_info in SECRET_PATTERNS:
            pattern = pattern_info["pattern"]
            flags = pattern_info.get("flags", 0)
            try:
                for match in re.finditer(pattern, code, flags):
                    line_num = code[:match.start()].count("\n") + 1
                    line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""
                    matched_value = match.group(1) if match.groups() else match.group(0)

                    if self._is_false_positive(matched_value, line_content, pattern_info["type"]):
                        continue

                    findings.append({
                        "type": pattern_info["type"],
                        "name": pattern_info["name"],
                        "severity": pattern_info["severity"],
                        "file": file_name,
                        "line": line_num,
                        "code": line_content,
                        "matched_value": self._mask_value(matched_value),
                        "value_length": len(matched_value),
                        "entropy": round(EntropyAnalyzer.shannon_entropy(matched_value), 2),
                    })
                    self.scan_stats[pattern_info["type"]] += 1
            except re.error:
                pass

        # 高熵字符串
        entropy_findings = self._scan_high_entropy_strings(code, lines, file_name)
        findings.extend(entropy_findings)

        self.findings = findings
        return findings

    def _scan_high_entropy_strings(self, content: str, lines: List[str],
                                     file_path: str) -> List[Dict]:
        """扫描高熵字符串"""
        findings = []

        # 匹配字符串字面量
        string_pattern = r'["\']([A-Za-z0-9+/=_\-]{20,80})["\']'
        for match in re.finditer(string_pattern, content):
            value = match.group(1)
            # 跳过常见的非密钥字符串
            if self._is_likely_not_secret(value):
                continue
            if EntropyAnalyzer.is_high_entropy(value, threshold=4.2, min_length=20):
                line_num = content[:match.start()].count("\n") + 1
                line_content = lines[line_num - 1].strip() if line_num <= len(lines) else ""

                # 检查上下文是否有密钥相关关键词
                context = line_content.lower()
                is_key_context = any(kw in context for kw in
                    ["key", "secret", "token", "password", "auth", "credential", "api"])

                if is_key_context:
                    findings.append({
                        "type": SecretType.HIGH_ENTROPY_STRING.value,
                        "name": "高熵字符串（疑似密钥）",
                        "severity": "medium",
                        "file": file_path,
                        "line": line_num,
                        "code": line_content,
                        "matched_value": self._mask_value(value),
                        "value_length": len(value),
                        "entropy": round(EntropyAnalyzer.shannon_entropy(value), 2),
                        "note": "高熵字符串且上下文中包含密钥相关关键词，建议人工确认",
                    })
                    self.scan_stats[SecretType.HIGH_ENTROPY_STRING.value] += 1

        return findings

    @staticmethod
    def _is_likely_not_secret(value: str) -> bool:
        """判断是否可能不是密钥"""
        # 常见的非密钥高熵字符串
        if value.startswith(("data:", "blob:", "http")):
            return True
        if re.match(r'^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-', value):  # UUID
            return True
        if value.isdigit():
            return True
        if value.lower() in FALSE_POSITIVE_WHITELIST:
            return True
        return False

    @staticmethod
    def _is_false_positive(value: str, line: str, secret_type: str) -> bool:
        """误报检测"""
        value_lower = value.lower().strip()
        line_lower = line.lower()

        # 白名单值
        if value_lower in FALSE_POSITIVE_WHITELIST:
            return True

        # 注释行
        if line_lower.strip().startswith(("//", "#", "/*", "*", "<!--")):
            # 注释中的敏感信息也需要报告，但降低严重程度
            return False

        # 示例/文档中的占位符
        if any(kw in line_lower for kw in ["example", "sample", "demo", "placeholder", "todo", "fixme"]):
            if value_lower in ["your_api_key", "your_secret", "your_token", "your_password"]:
                return True

        # 测试文件中的测试值
        if "test" in line_lower and value in ["test123", "test1234", "password123"]:
            return True

        return False

    @staticmethod
    def _mask_value(value: str) -> str:
        """脱敏显示"""
        if len(value) <= 8:
            return "*" * len(value)
        return f"{value[:4]}{'*' * (len(value) - 8)}{value[-4:]}"

    def _calculate_risk_score(self) -> float:
        """计算风险评分"""
        weights = {"critical": 25, "high": 15, "medium": 8, "low": 3}
        score = sum(weights.get(f["severity"], 0) for f in self.findings)
        return min(100, score)

    def _generate_recommendations(self) -> List[str]:
        """生成安全建议"""
        recommendations = []
        types = set(f["type"] for f in self.findings)

        if any(t in types for t in [SecretType.API_KEY.value, SecretType.SECRET_KEY.value,
                                      SecretType.AWS_KEY.value, SecretType.AWS_SECRET.value]):
            recommendations.append("【密钥泄露】立即轮换所有泄露的API Key和Secret Key，使用环境变量或密钥管理服务（KMS/Vault）存储")

        if SecretType.PASSWORD.value in types:
            recommendations.append("【密码泄露】立即修改泄露的密码，使用配置文件或环境变量管理密码，不要硬编码在代码中")

        if SecretType.PRIVATE_KEY.value in types or SecretType.SSH_KEY.value in types:
            recommendations.append("【私钥泄露】立即吊销并重新生成泄露的私钥，私钥不应提交到代码仓库")

        if SecretType.JWT_TOKEN.value in types:
            recommendations.append("【Token泄露】JWT Token不应硬编码，使用短期Token和Refresh Token机制")

        if SecretType.DATABASE_URL.value in types or SecretType.CONNECTION_STRING.value in types:
            recommendations.append("【数据库连接泄露】从代码中移除数据库连接字符串，使用环境变量或配置中心管理")

        if SecretType.GITHUB_TOKEN.value in types:
            recommendations.append("【GitHub Token泄露】立即在GitHub设置中撤销泄露的Token，使用GitHub Secrets管理")

        if not recommendations:
            recommendations.append("未检测到硬编码敏感信息，建议定期扫描并使用pre-commit钩子防止敏感信息提交")

        return recommendations

    def generate_report(self) -> Dict:
        """生成检测报告"""
        severity_counts = defaultdict(int)
        for f in self.findings:
            severity_counts[f["severity"]] += 1

        return {
            "report_type": "hardcoded_secrets_detection",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "total_findings": len(self.findings),
            "by_severity": dict(severity_counts),
            "by_type": dict(self.scan_stats),
            "findings": self.findings,
            "critical_findings": [f for f in self.findings if f["severity"] == "critical"],
            "risk_score": self._calculate_risk_score(),
            "recommendations": self._generate_recommendations(),
        }


# 全局单例
_secret_detector_instance = None


def get_hardcoded_secret_detector() -> HardcodedSecretDetector:
    """获取全局硬编码敏感信息检测器实例"""
    global _secret_detector_instance
    if _secret_detector_instance is None:
        _secret_detector_instance = HardcodedSecretDetector()
    return _secret_detector_instance
