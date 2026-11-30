"""
代码安全审计模块 v7.0
静态代码安全分析，检测常见安全漏洞：
- 硬编码密钥/密码/API Key
- SQL注入风险
- XSS跨站脚本风险
- 不安全加密算法（MD5/SHA1/DES/ECB）
- 不安全随机数
- 命令注入风险
- 路径遍历风险
- 不安全WebView配置
- 日志泄露敏感信息
"""
import re
from typing import List, Dict, Set, Tuple, Optional
from collections import defaultdict


class CodeSecurityAuditor:
    """代码安全审计器"""

    # 硬编码密钥模式
    HARDCODED_SECRET_PATTERNS = [
        {
            "name": "硬编码API Key",
            "risk": "high",
            "patterns": [
                r'(?:api[_-]?key|apikey|api_secret|secret[_-]?key)\s*[=:]\s*["\'][A-Za-z0-9_\-]{16,}["\']',
                r'(?:access[_-]?key|access[_-]?token)\s*[=:]\s*["\'][A-Za-z0-9_\-]{16,}["\']',
                r'AKIA[0-9A-Z]{16}',  # AWS Access Key
                r'AIza[0-9A-Za-z\-_]{35}',  # Google API Key
                r'sk_[A-Za-z0-9]{24,}',  # Stripe Secret Key
                r'ghp_[A-Za-z0-9]{36}',  # GitHub Personal Access Token
                r'xox[baprs]-[A-Za-z0-9-]{10,}',  # Slack Token
            ],
            "description": "代码中硬编码了API密钥或访问令牌，可能被反编译提取后滥用",
            "suggestion": "API密钥应存储在安全的密钥管理服务中，或通过后端服务代理调用；不应硬编码在客户端代码中",
        },
        {
            "name": "硬编码密码",
            "risk": "high",
            "patterns": [
                r'(?:password|passwd|pwd)\s*[=:]\s*["\'][^"\']{6,}["\']',
                r'(?:db[_-]?password|database[_-]?password)\s*[=:]\s*["\'][^"\']{6,}["\']',
                r'(?:ftp[_-]?password|smtp[_-]?password)\s*[=:]\s*["\'][^"\']{6,}["\']',
            ],
            "description": "代码中硬编码了密码，可能被反编译提取",
            "suggestion": "密码不应硬编码在代码中；应使用安全存储机制（如Android Keystore/iOS Keychain）或通过用户输入获取",
        },
        {
            "name": "硬编码加密密钥",
            "risk": "high",
            "patterns": [
                r'(?:encryption[_-]?key|secret[_-]?key|aes[_-]?key|des[_-]?key)\s*[=:]\s*["\'][A-Za-z0-9+/=]{16,}["\']',
                r'(?:private[_-]?key)\s*[=:]\s*["\']-----BEGIN',
            ],
            "description": "代码中硬编码了加密密钥，加密保护将完全失效",
            "suggestion": "加密密钥应使用安全的密钥派生函数（如PBKDF2）从用户密码派生，或存储在硬件安全模块中",
        },
    ]

    # SQL注入模式
    SQL_INJECTION_PATTERNS = [
        {
            "name": "SQL拼接注入风险",
            "risk": "high",
            "patterns": [
                r'rawQuery\s*\(\s*["\'].*?\+',
                r'execSQL\s*\(\s*["\'].*?\+',
                r'Statement.*executeQuery\s*\(\s*["\'].*?\+',
                r'query\s*\([^)]*\+[^)]*\)',
                r'ContentValues.*put\s*\(\s*["\'].*?\+',
            ],
            "description": "使用字符串拼接构建SQL查询，可能导致SQL注入攻击",
            "suggestion": "应使用参数化查询（PreparedStatement）或ORM框架；不要直接拼接用户输入到SQL语句中",
        },
    ]

    # XSS模式
    XSS_PATTERNS = [
        {
            "name": "WebView XSS风险",
            "risk": "high",
            "patterns": [
                r'loadData\s*\([^)]*\+',
                r'loadDataWithBaseURL\s*\([^)]*\+',
                r'evaluateJavascript\s*\([^)]*\+',
                r'addJavascriptInterface\s*\(',
                r'webView\.loadUrl\s*\(\s*["\']javascript:',
            ],
            "description": "WebView中存在XSS风险，可能导致恶意脚本执行",
            "suggestion": "不应在WebView中加载不可信的JavaScript；addJavascriptInterface应谨慎使用；应启用CSP策略",
        },
    ]

    # 不安全加密模式
    INSECURE_CRYPTO_PATTERNS = [
        {
            "name": "不安全哈希算法MD5",
            "risk": "medium",
            "patterns": [
                r'MessageDigest\.getInstance\s*\(\s*["\']MD5["\']',
                r'DigestUtils\.md5',
                r'md5\s*\(',
            ],
            "description": "使用MD5哈希算法，该算法已被证明存在碰撞漏洞，不适合安全场景",
            "suggestion": "应使用SHA-256或更强的哈希算法；密码存储应使用bcrypt/scrypt/Argon2等慢哈希算法",
        },
        {
            "name": "不安全哈希算法SHA1",
            "risk": "medium",
            "patterns": [
                r'MessageDigest\.getInstance\s*\(\s*["\']SHA-?1["\']',
                r'DigestUtils\.sha1',
            ],
            "description": "使用SHA-1哈希算法，该算法已被证明存在碰撞漏洞",
            "suggestion": "应使用SHA-256或更强的哈希算法",
        },
        {
            "name": "不安全加密算法DES",
            "risk": "high",
            "patterns": [
                r'Cipher\.getInstance\s*\(\s*["\']DES',
                r'DESede',
                r'Cipher\.getInstance\s*\(\s*["\']AES/ECB',
            ],
            "description": "使用DES或AES/ECB模式，DES密钥长度不足已被破解，ECB模式不能保证语义安全",
            "suggestion": "应使用AES/GCM或AES/CBC/PKCS7Padding模式；不要使用ECB模式；密钥长度至少128位",
        },
        {
            "name": "不安全随机数",
            "risk": "medium",
            "patterns": [
                r'new\s+Random\s*\(',
                r'Math\.random\s*\(',
                r'Random\.nextInt',
            ],
            "description": "使用非加密安全的随机数生成器，可能被预测",
            "suggestion": "安全场景（如生成密钥、令牌、验证码）应使用SecureRandom；普通随机场景可使用Random",
        },
    ]

    # 命令注入模式
    COMMAND_INJECTION_PATTERNS = [
        {
            "name": "命令注入风险",
            "risk": "high",
            "patterns": [
                r'Runtime\.getRuntime\(\)\.exec\s*\([^)]*\+',
                r'ProcessBuilder\s*\([^)]*\+',
                r'exec\s*\(\s*["\'].*?\+',
                r'Runtime\.exec\s*\([^)]*\+',
            ],
            "description": "使用字符串拼接执行系统命令，可能导致命令注入攻击",
            "suggestion": "应使用参数化的ProcessBuilder；不要将用户输入直接拼接到命令中；如必须执行命令，应严格过滤输入",
        },
    ]

    # 路径遍历模式
    PATH_TRAVERSAL_PATTERNS = [
        {
            "name": "路径遍历风险",
            "risk": "high",
            "patterns": [
                r'new\s+File\s*\([^)]*\+',
                r'FileInputStream\s*\([^)]*\+',
                r'FileOutputStream\s*\([^)]*\+',
                r'getCanonicalPath\s*\(',
                r'\.\./',
            ],
            "description": "文件路径由外部输入拼接，可能导致路径遍历攻击读取任意文件",
            "suggestion": "应校验文件路径，确保在允许的目录范围内；使用getCanonicalPath验证路径；不要直接使用用户输入的路径",
        },
    ]

    # 不安全WebView配置
    INSECURE_WEBVIEW_PATTERNS = [
        {
            "name": "WebView启用JavaScript",
            "risk": "low",
            "patterns": [
                r'setJavaScriptEnabled\s*\(\s*true',
            ],
            "description": "WebView启用了JavaScript，如加载不可信内容可能导致安全风险",
            "suggestion": "如不需要JavaScript应禁用；如必须启用，应确保只加载可信内容",
        },
        {
            "name": "WebView允许文件访问",
            "risk": "medium",
            "patterns": [
                r'setAllowFileAccess\s*\(\s*true',
                r'setAllowUniversalAccessFromFileURLs\s*\(\s*true',
                r'setAllowFileAccessFromFileURLs\s*\(\s*true',
            ],
            "description": "WebView允许文件访问，可能导致本地文件泄露",
            "suggestion": "应禁用setAllowFileAccess和setAllowUniversalAccessFromFileURLs；如必须使用，应严格限制访问范围",
        },
        {
            "name": "WebView忽略SSL错误",
            "risk": "high",
            "patterns": [
                r'onReceivedSslError\s*\([^)]*\)\s*\{[^}]*handler\.proceed',
                r'SslErrorHandler\.proceed\s*\(',
            ],
            "description": "WebView忽略SSL证书错误，可能导致中间人攻击",
            "suggestion": "不应忽略SSL证书错误；如测试环境需要，应在发布版本中移除；应正确处理SSL错误",
        },
    ]

    # 日志泄露
    LOG_LEAK_PATTERNS = [
        {
            "name": "日志泄露敏感信息",
            "risk": "medium",
            "patterns": [
                r'Log\.(?:d|i|v|e|w)\s*\([^)]*(?:password|token|secret|key|credential)',
                r'System\.out\.println\s*\([^)]*(?:password|token|secret|key)',
                r'print\s*\([^)]*(?:password|token|secret|key)',
            ],
            "description": "日志中输出了敏感信息（密码/令牌/密钥），可能被其他应用读取",
            "suggestion": "发布版本应移除或禁用敏感日志；使用ProGuard/R8移除Log调用；不要在日志中输出密码、令牌等敏感信息",
        },
    ]

    # 所有检测规则汇总
    ALL_RULES = (
        HARDCODED_SECRET_PATTERNS +
        SQL_INJECTION_PATTERNS +
        XSS_PATTERNS +
        INSECURE_CRYPTO_PATTERNS +
        COMMAND_INJECTION_PATTERNS +
        PATH_TRAVERSAL_PATTERNS +
        INSECURE_WEBVIEW_PATTERNS +
        LOG_LEAK_PATTERNS
    )

    def __init__(self, strings: List[str] = None, classes: List[str] = None, methods: List[str] = None):
        self.strings = set(strings or [])
        self.classes = set(classes or [])
        self.methods = set(methods or [])
        self.findings: List[Dict] = []
        self._audit()

    def _audit(self):
        """执行安全审计"""
        all_text = "\n".join(self.strings) + "\n" + "\n".join(self.classes) + "\n" + "\n".join(self.methods)

        for rule in self.ALL_RULES:
            matched = []
            for pattern in rule["patterns"]:
                try:
                    matches = re.findall(pattern, all_text, re.IGNORECASE)
                    matched.extend(matches)
                except re.error:
                    continue

            if matched:
                # 去重
                matched = list(set(matched))[:10]
                self.findings.append({
                    "name": rule["name"],
                    "risk": rule["risk"],
                    "risk_label": {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(rule["risk"], rule["risk"]),
                    "description": rule["description"],
                    "suggestion": rule["suggestion"],
                    "match_count": len(matched),
                    "evidence": matched,
                    "category": self._get_category(rule["name"]),
                })

    def _get_category(self, name: str) -> str:
        """获取检测类别"""
        if "密钥" in name or "密码" in name:
            return "硬编码敏感信息"
        elif "SQL" in name:
            return "注入风险"
        elif "XSS" in name:
            return "跨站脚本"
        elif "加密" in name or "哈希" in name or "随机数" in name:
            return "加密安全"
        elif "命令" in name:
            return "注入风险"
        elif "路径" in name:
            return "路径遍历"
        elif "WebView" in name:
            return "WebView安全"
        elif "日志" in name:
            return "信息泄露"
        else:
            return "其他"

    def get_summary(self) -> Dict:
        """获取审计摘要"""
        high = sum(1 for f in self.findings if f["risk"] == "high")
        medium = sum(1 for f in self.findings if f["risk"] == "medium")
        low = sum(1 for f in self.findings if f["risk"] == "low")

        categories = defaultdict(int)
        for f in self.findings:
            categories[f["category"]] += 1

        return {
            "total_findings": len(self.findings),
            "high": high,
            "medium": medium,
            "low": low,
            "categories": dict(categories),
            "risk_score": min(high * 10 + medium * 5 + low * 2, 100),
        }

    def get_findings_by_risk(self, risk: str) -> List[Dict]:
        """按风险等级获取发现"""
        return [f for f in self.findings if f["risk"] == risk]

    def generate_report(self) -> str:
        """生成文本报告"""
        summary = self.get_summary()
        lines = []
        lines.append("=" * 60)
        lines.append("  代码安全审计报告")
        lines.append("=" * 60)
        lines.append(f"  发现总数: {summary['total_findings']}")
        lines.append(f"  高风险: {summary['high']}  中风险: {summary['medium']}  低风险: {summary['low']}")
        lines.append(f"  风险评分: {summary['risk_score']}/100")
        lines.append("")

        if summary["categories"]:
            lines.append("【按类别统计】")
            for cat, count in summary["categories"].items():
                lines.append(f"  {cat}: {count}")
            lines.append("")

        if self.findings:
            lines.append("【发现详情】")
            # 按风险排序
            sorted_findings = sorted(self.findings, key=lambda x: {"high": 0, "medium": 1, "low": 2}.get(x["risk"], 3))
            for f in sorted_findings:
                lines.append(f"  [{f['risk_label']}] {f['name']} (匹配{f['match_count']}次)")
                lines.append(f"    {f['description']}")
                if f.get("evidence"):
                    lines.append(f"    证据: {', '.join(str(e)[:50] for e in f['evidence'][:3])}")
                lines.append(f"    建议: {f['suggestion'][:80]}")
                lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)
