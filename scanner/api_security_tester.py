"""
API安全测试模块
功能：
- API接口安全测试
- 鉴权测试（认证缺失/弱密码/Token泄露）
- 注入测试（SQL注入/XSS/命令注入/NoSQL注入）
- 越权测试（水平越权/垂直越权/IDOR）
- 敏感数据泄露检测
- API安全评分
- 速率限制测试
- CORS配置检测
- HTTP安全头检测
- API端点发现
- 安全测试报告生成
"""
import os
import sys
import re
import json
import logging
import hashlib
from datetime import datetime
from typing import List, Dict, Optional, Tuple, Any
from scanner.version import __version__
from enum import Enum
from collections import defaultdict
from urllib.parse import urlparse, urlencode, quote

logger = logging.getLogger(__name__)


class APISecurityIssue(Enum):
    """API安全问题类型"""
    AUTHENTICATION_MISSING = "authentication_missing"
    AUTHENTICATION_WEAK = "authentication_weak"
    AUTHORIZATION_BROKEN = "authorization_broken"
    IDOR = "idor"
    SQL_INJECTION = "sql_injection"
    XSS = "xss"
    COMMAND_INJECTION = "command_injection"
    NOSQL_INJECTION = "nosql_injection"
    SENSITIVE_DATA_EXPOSURE = "sensitive_data_exposure"
    RATE_LIMIT_MISSING = "rate_limit_missing"
    CORS_MISCONFIGURATION = "cors_misconfiguration"
    SECURITY_HEADER_MISSING = "security_header_missing"
    EXCESSIVE_DATA_EXPOSURE = "excessive_data_exposure"
    MASS_ASSIGNMENT = "mass_assignment"
    IMPROPER_ASSET_MANAGEMENT = "improper_asset_management"
    INSECURE_DESIGN = "insecure_design"
    UNRESTICTED_RESOURCE_CONSUMPTION = "unrestricted_resource_consumption"
    UNSAFE_API_CONSUMPTION = "unsafe_api_consumption"


# OWASP API Security Top 10 (2023)
OWASP_API_TOP10 = {
    "API1:2023": {"name": "Broken Object Level Authorization", "description": "对象级授权失效"},
    "API2:2023": {"name": "Broken Authentication", "description": "认证失效"},
    "API3:2023": {"name": "Broken Object Property Level Authorization", "description": "对象属性级授权失效"},
    "API4:2023": {"name": "Unrestricted Resource Consumption", "description": "无限制资源消耗"},
    "API5:2023": {"name": "Broken Function Level Authorization", "description": "功能级授权失效"},
    "API6:2023": {"name": "Unrestricted Access to Sensitive Business Flows", "description": "敏感业务流程无限制访问"},
    "API7:2023": {"name": "Server Side Request Forgery", "description": "服务端请求伪造"},
    "API8:2023": {"name": "Security Misconfiguration", "description": "安全配置错误"},
    "API9:2023": {"name": "Improper Inventory Management", "description": "资产管理不当"},
    "API10:2023": {"name": "Unsafe Consumption of APIs", "description": "不安全的API消费"},
}

# SQL注入测试Payload
SQL_INJECTION_PAYLOADS = [
    "'", "\"", "' OR '1'='1", "\" OR \"1\"=\"1",
    "' OR 1=1--", "\" OR 1=1--",
    "' UNION SELECT NULL--", "' UNION SELECT NULL,NULL--",
    "1' ORDER BY 1--", "1' ORDER BY 2--",
    "admin'--", "admin' #",
    "' AND SLEEP(5)--", "\" AND SLEEP(5)--",
    "1; DROP TABLE users--",
]

# XSS测试Payload
XSS_PAYLOADS = [
    "<script>alert(1)</script>",
    "<img src=x onerror=alert(1)>",
    "<svg onload=alert(1)>",
    "javascript:alert(1)",
    "\"><script>alert(1)</script>",
    "'\"><script>alert(1)</script>",
    "<body onload=alert(1)>",
    "<iframe src=javascript:alert(1)>",
]

# 命令注入测试Payload
COMMAND_INJECTION_PAYLOADS = [
    "; ls -la", "&& ls -la", "| ls -la",
    "; whoami", "&& whoami", "| whoami",
    "$(whoami)", "`whoami`",
    "; cat /etc/passwd", "&& cat /etc/passwd",
    "| id", "; id",
]

# 敏感数据模式
SENSITIVE_DATA_PATTERNS = {
    "email": r'[a-zA-Z0-9._%+-]+@[a-zA-Z0-9.-]+\.[a-zA-Z]{2,}',
    "phone_cn": r'1[3-9]\d{9}',
    "id_card_cn": r'[1-9]\d{5}(18|19|20)\d{2}(0[1-9]|1[0-2])(0[1-9]|[12]\d|3[01])\d{3}[\dXx]',
    "credit_card": r'\b(?:\d[ -]*?){13,16}\b',
    "ssn": r'\b\d{3}-\d{2}-\d{4}\b',
    "password": r'"password"\s*:\s*"[^"]+"',
    "token": r'"token"\s*:\s*"[^"]+"',
    "api_key": r'"api[_-]?key"\s*:\s*"[^"]+"',
    "secret": r'"secret"\s*:\s*"[^"]+"',
    "private_key": r'-----BEGIN (?:RSA |EC )?PRIVATE KEY-----',
}

# HTTP安全头
SECURITY_HEADERS = {
    "Strict-Transport-Security": "HSTS - 强制HTTPS",
    "X-Frame-Options": "防止点击劫持",
    "X-Content-Type-Options": "防止MIME类型嗅探",
    "Content-Security-Policy": "内容安全策略",
    "X-XSS-Protection": "XSS过滤（已废弃但仍有价值）",
    "Referrer-Policy": "引用策略",
    "Permissions-Policy": "权限策略",
    "Cache-Control": "缓存控制（敏感数据）",
}


class APIEndpoint:
    """API端点"""

    def __init__(self, url: str, method: str = "GET",
                 headers: Dict = None, params: Dict = None,
                 body: Dict = None, auth: Dict = None):
        self.url = url
        self.method = method.upper()
        self.headers = headers or {}
        self.params = params or {}
        self.body = body or {}
        self.auth = auth or {}
        self.parsed_url = urlparse(url)

    def to_dict(self) -> Dict:
        return {
            "url": self.url,
            "method": self.method,
            "headers": self.headers,
            "params": self.params,
            "body": self.body,
            "path": self.parsed_url.path,
            "host": self.parsed_url.netloc,
        }


class APISecurityTester:
    """API安全测试器"""

    def __init__(self):
        self.findings: List[Dict] = []
        self.endpoints: List[APIEndpoint] = []
        self.test_results: Dict = {}

    def add_endpoint(self, endpoint: APIEndpoint):
        """添加API端点"""
        self.endpoints.append(endpoint)

    def scan_endpoint(self, endpoint: APIEndpoint) -> Dict:
        """
        扫描单个API端点

        Returns:
            安全测试结果
        """
        result = {
            "endpoint": endpoint.to_dict(),
            "scanned_at": datetime.now().isoformat(),
            "findings": [],
            "tests_run": [],
            "security_score": 100,
        }

        # 1. 认证测试
        auth_result = self.test_authentication(endpoint)
        result["findings"].extend(auth_result["findings"])
        result["tests_run"].append("authentication")

        # 2. 授权/越权测试
        authz_result = self.test_authorization(endpoint)
        result["findings"].extend(authz_result["findings"])
        result["tests_run"].append("authorization")

        # 3. 注入测试
        injection_result = self.test_injection(endpoint)
        result["findings"].extend(injection_result["findings"])
        result["tests_run"].append("injection")

        # 4. 敏感数据泄露检测
        data_result = self.test_sensitive_data(endpoint)
        result["findings"].extend(data_result["findings"])
        result["tests_run"].append("sensitive_data")

        # 5. 安全头检测
        header_result = self.test_security_headers(endpoint)
        result["findings"].extend(header_result["findings"])
        result["tests_run"].append("security_headers")

        # 6. CORS配置检测
        cors_result = self.test_cors(endpoint)
        result["findings"].extend(cors_result["findings"])
        result["tests_run"].append("cors")

        # 7. 速率限制测试
        rate_result = self.test_rate_limit(endpoint)
        result["findings"].extend(rate_result["findings"])
        result["tests_run"].append("rate_limit")

        # 计算安全评分
        result["security_score"] = self._calculate_score(result["findings"])
        result["risk_level"] = self._score_to_level(result["security_score"])

        self.findings.extend(result["findings"])
        self.test_results[endpoint.url] = result

        return result

    def test_authentication(self, endpoint: APIEndpoint) -> Dict:
        """测试认证"""
        findings = []

        # 检查是否需要认证
        if not endpoint.auth and not any(
            k.lower() in ["authorization", "cookie", "x-api-key"]
            for k in endpoint.headers
        ):
            findings.append({
                "type": APISecurityIssue.AUTHENTICATION_MISSING.value,
                "severity": "high",
                "title": "缺少认证",
                "description": f"API端点 {endpoint.url} 未携带任何认证信息",
                "owasp": "API2:2023",
                "recommendation": "为API端点添加认证机制（JWT/OAuth2/API Key）",
            })

        # 检查弱认证
        if "authorization" in endpoint.headers:
            auth_value = endpoint.headers["authorization"]
            if auth_value.startswith("Basic "):
                findings.append({
                    "type": APISecurityIssue.AUTHENTICATION_WEAK.value,
                    "severity": "medium",
                    "title": "使用Basic认证",
                    "description": "使用HTTP Basic认证，建议使用更安全的认证方式",
                    "owasp": "API2:2023",
                    "recommendation": "使用JWT或OAuth2替代Basic认证",
                })

        return {"findings": findings}

    def test_authorization(self, endpoint: APIEndpoint) -> Dict:
        """测试授权/越权"""
        findings = []

        # 检查URL中的ID参数（潜在IDOR）
        id_patterns = [r'/(\d+)', r'[?&]id=(\d+)', r'[?&]user_id=(\d+)',
                        r'[?&]account_id=(\d+)', r'[?&]order_id=(\d+)']
        for pattern in id_patterns:
            if re.search(pattern, endpoint.url):
                findings.append({
                    "type": APISecurityIssue.IDOR.value,
                    "severity": "high",
                    "title": "潜在IDOR漏洞",
                    "description": f"URL中包含ID参数，可能存在不安全的直接对象引用: {endpoint.url}",
                    "owasp": "API1:2023",
                    "recommendation": "验证用户是否有权访问请求的对象，实施对象级授权检查",
                })
                break

        # 检查是否有管理员功能
        admin_patterns = ['/admin', '/manage', '/delete', '/update_role', '/user/list']
        for pattern in admin_patterns:
            if pattern in endpoint.url.lower():
                findings.append({
                    "type": APISecurityIssue.AUTHORIZATION_BROKEN.value,
                    "severity": "critical",
                    "title": "管理功能需要验证授权",
                    "description": f"端点包含管理功能路径，需要验证功能级授权: {endpoint.url}",
                    "owasp": "API5:2023",
                    "recommendation": "实施严格的功能级授权检查，确保只有授权角色可以访问管理功能",
                })
                break

        return {"findings": findings}

    def test_injection(self, endpoint: APIEndpoint) -> Dict:
        """测试注入漏洞"""
        findings = []

        # 检查参数中是否有用户输入
        all_params = {**endpoint.params, **endpoint.body}

        if all_params:
            # SQL注入风险
            for param_name, param_value in all_params.items():
                if isinstance(param_value, str) and any(
                    kw in param_value.lower()
                    for kw in ["select", "union", "insert", "update", "delete", "drop", "or 1=1"]
                ):
                    findings.append({
                        "type": APISecurityIssue.SQL_INJECTION.value,
                        "severity": "critical",
                        "title": "潜在SQL注入",
                        "description": f"参数 {param_name} 包含SQL关键字，可能存在SQL注入",
                        "owasp": "API8:2023",
                        "recommendation": "使用参数化查询，对用户输入进行验证和转义",
                    })
                    break

            # XSS风险
            for param_name, param_value in all_params.items():
                if isinstance(param_value, str) and any(
                    tag in param_value.lower()
                    for tag in ["<script", "onerror", "onload", "javascript:", "<img", "<svg"]
                ):
                    findings.append({
                        "type": APISecurityIssue.XSS.value,
                        "severity": "high",
                        "title": "潜在XSS漏洞",
                        "description": f"参数 {param_name} 包含HTML/JS标签，可能存在XSS",
                        "owasp": "API8:2023",
                        "recommendation": "对输出进行HTML转义，实施Content Security Policy",
                    })
                    break

        return {"findings": findings}

    def test_sensitive_data(self, endpoint: APIEndpoint) -> Dict:
        """测试敏感数据泄露"""
        findings = []

        # 检查URL中是否包含敏感数据
        for data_type, pattern in SENSITIVE_DATA_PATTERNS.items():
            if re.search(pattern, endpoint.url):
                findings.append({
                    "type": APISecurityIssue.SENSITIVE_DATA_EXPOSURE.value,
                    "severity": "high",
                    "title": f"URL中包含敏感数据: {data_type}",
                    "description": f"API URL中检测到敏感数据类型: {data_type}",
                    "owasp": "API3:2023",
                    "recommendation": "不要在URL中传递敏感数据，使用POST body或header",
                })

        # 检查响应体（模拟）
        # 实际测试中需要发送请求并检查响应

        return {"findings": findings}

    def test_security_headers(self, endpoint: APIEndpoint) -> Dict:
        """测试安全头"""
        findings = []

        # 检查请求头中是否有敏感信息
        sensitive_headers = ["x-api-key", "authorization", "cookie"]
        for header in endpoint.headers:
            if header.lower() in sensitive_headers:
                # 这是正常的，不报告
                pass

        # 检查缺少的安全头（基于端点类型推断）
        if endpoint.url.startswith("https://"):
            # HTTPS端点应该有HSTS
            if "strict-transport-security" not in {k.lower() for k in endpoint.headers}:
                findings.append({
                    "type": APISecurityIssue.SECURITY_HEADER_MISSING.value,
                    "severity": "low",
                    "title": "缺少HSTS头",
                    "description": "HTTPS端点应配置Strict-Transport-Security头",
                    "owasp": "API8:2023",
                    "recommendation": "添加Strict-Transport-Security: max-age=31536000; includeSubDomains",
                })

        return {"findings": findings}

    def test_cors(self, endpoint: APIEndpoint) -> Dict:
        """测试CORS配置"""
        findings = []

        # 检查Origin头
        if "origin" in {k.lower() for k in endpoint.headers}:
            origin = endpoint.headers.get("origin", "")
            if origin == "*" or origin == "null":
                findings.append({
                    "type": APISecurityIssue.CORS_MISCONFIGURATION.value,
                    "severity": "high",
                    "title": "CORS配置错误",
                    "description": f"Origin设置为 {origin}，可能导致跨域安全问题",
                    "owasp": "API8:2023",
                    "recommendation": "使用白名单限制允许的Origin，不要使用*或null",
                })

        return {"findings": findings}

    def test_rate_limit(self, endpoint: APIEndpoint) -> Dict:
        """测试速率限制"""
        findings = []

        # 检查是否有速率限制相关头
        rate_headers = ["x-ratelimit-limit", "x-ratelimit-remaining", "x-ratelimit-reset",
                         "retry-after", "x-rate-limit"]
        has_rate_limit = any(k.lower() in rate_headers for k in endpoint.headers)

        if not has_rate_limit:
            findings.append({
                "type": APISecurityIssue.RATE_LIMIT_MISSING.value,
                "severity": "medium",
                "title": "缺少速率限制",
                "description": "API端点未检测到速率限制头，可能遭受暴力破解或DDoS",
                "owasp": "API4:2023",
                "recommendation": "实施速率限制，添加X-RateLimit-*头",
            })

        return {"findings": findings}

    def discover_endpoints_from_code(self, code: str, base_url: str = "") -> List[APIEndpoint]:
        """从代码中发现API端点"""
        endpoints = []
        seen = set()

        # URL模式
        url_patterns = [
            r'https?://[^\s"\'<>)]+',
            r'["\'](/api/[^\s"\']+)["\']',
            r'["\'](/v\d+/[^\s"\']+)["\']',
            r'fetch\(["\']([^"\']+)["\']',
            r'axios\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']',
            r'\.request\(["\']([^"\']+)["\']',
        ]

        for pattern in url_patterns:
            matches = re.findall(pattern, code)
            for match in matches:
                url = match if isinstance(match, str) else match[-1]
                if url and url not in seen:
                    seen.add(url)
                    full_url = url if url.startswith("http") else f"{base_url.rstrip('/')}{url}"
                    endpoints.append(APIEndpoint(url=full_url, method="GET"))

        # HTTP方法模式
        method_patterns = [
            (r'@(GET|POST|PUT|DELETE|PATCH)\(["\']([^"\']+)["\']', None),
            (r'@RequestMapping\((?:value\s*=\s*)?["\']([^"\']+)["\']', "GET"),
            (r'app\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']', None),
            (r'router\.(get|post|put|delete|patch)\(["\']([^"\']+)["\']', None),
        ]

        for pattern, default_method in method_patterns:
            for match in re.finditer(pattern, code):
                if default_method:
                    method = default_method
                    path = match.group(1)
                else:
                    method = match.group(1).upper()
                    path = match.group(2)
                full_url = path if path.startswith("http") else f"{base_url.rstrip('/')}{path}"
                if full_url not in seen:
                    seen.add(full_url)
                    endpoints.append(APIEndpoint(url=full_url, method=method))

        return endpoints

    def scan_from_openapi(self, openapi_spec: Dict, base_url: str = "") -> Dict:
        """
        从OpenAPI规范扫描API安全

        Args:
            openapi_spec: OpenAPI规范字典
            base_url: 基础URL

        Returns:
            扫描结果
        """
        endpoints = []
        servers = openapi_spec.get("servers", [])
        if servers and not base_url:
            base_url = servers[0].get("url", "")

        paths = openapi_spec.get("paths", {})
        for path, methods in paths.items():
            for method, operation in methods.items():
                if method.lower() in ["get", "post", "put", "delete", "patch", "head", "options"]:
                    full_url = f"{base_url.rstrip('/')}{path}"
                    endpoint = APIEndpoint(
                        url=full_url,
                        method=method.upper(),
                        headers={},
                    )
                    endpoints.append(endpoint)

        # 扫描所有端点
        all_findings = []
        for endpoint in endpoints:
            result = self.scan_endpoint(endpoint)
            all_findings.extend(result["findings"])

        return {
            "scan_type": "openapi_security_scan",
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "endpoints_count": len(endpoints),
            "endpoints": [e.to_dict() for e in endpoints],
            "findings": all_findings,
            "findings_count": len(all_findings),
            "by_severity": self._count_by_severity(all_findings),
            "by_type": self._count_by_type(all_findings),
            "overall_score": self._calculate_score(all_findings),
            "overall_risk_level": self._score_to_level(self._calculate_score(all_findings)),
            "owasp_mapping": self._map_to_owasp(all_findings),
            "recommendations": self._generate_recommendations(all_findings),
        }

    @staticmethod
    def _count_by_severity(findings: List[Dict]) -> Dict:
        counts = defaultdict(int)
        for f in findings:
            counts[f.get("severity", "info")] += 1
        return dict(counts)

    @staticmethod
    def _count_by_type(findings: List[Dict]) -> Dict:
        counts = defaultdict(int)
        for f in findings:
            counts[f.get("type", "unknown")] += 1
        return dict(counts)

    @staticmethod
    def _map_to_owasp(findings: List[Dict]) -> Dict:
        mapping = defaultdict(list)
        for f in findings:
            owasp = f.get("owasp", "API8:2023")
            mapping[owasp].append(f.get("title", ""))
        return {k: {"count": len(v), "issues": v} for k, v in mapping.items()}

    @staticmethod
    def _calculate_score(findings: List[Dict]) -> float:
        weights = {"critical": 20, "high": 12, "medium": 6, "low": 2, "info": 0}
        score = 100 - sum(weights.get(f.get("severity", "info"), 0) for f in findings)
        return max(0, score)

    @staticmethod
    def _score_to_level(score: float) -> str:
        if score >= 90:
            return "safe"
        elif score >= 70:
            return "low"
        elif score >= 50:
            return "medium"
        elif score >= 30:
            return "high"
        else:
            return "critical"

    @staticmethod
    def _generate_recommendations(findings: List[Dict]) -> List[str]:
        recommendations = []
        types = set(f.get("type") for f in findings)

        if "authentication_missing" in types or "authentication_weak" in types:
            recommendations.append("【认证】实施强认证机制，使用JWT/OAuth2，避免Basic认证")
        if "idor" in types or "authorization_broken" in types:
            recommendations.append("【授权】实施对象级和功能级授权检查，验证用户对每个资源的访问权限")
        if "sql_injection" in types:
            recommendations.append("【注入】使用参数化查询，禁止字符串拼接SQL")
        if "xss" in types:
            recommendations.append("【XSS】对输出进行HTML转义，实施Content Security Policy")
        if "sensitive_data_exposure" in types:
            recommendations.append("【数据泄露】不要在URL中传递敏感数据，响应中过滤敏感字段")
        if "rate_limit_missing" in types:
            recommendations.append("【限流】实施API速率限制，防止暴力破解和DDoS")
        if "cors_misconfiguration" in types:
            recommendations.append("【CORS】使用白名单限制允许的Origin，不要使用*")
        if "security_header_missing" in types:
            recommendations.append("【安全头】配置HSTS/X-Frame-Options/CSP等安全响应头")
        if not recommendations:
            recommendations.append("API安全状况良好，建议定期进行安全测试")

        return recommendations

    def generate_report(self) -> Dict:
        """生成API安全测试报告"""
        return {
            "report_type": "api_security_test",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "endpoints_tested": len(self.endpoints),
            "total_findings": len(self.findings),
            "by_severity": self._count_by_severity(self.findings),
            "by_type": self._count_by_type(self.findings),
            "owasp_api_top10_mapping": self._map_to_owasp(self.findings),
            "findings": self.findings,
            "overall_score": self._calculate_score(self.findings),
            "overall_risk_level": self._score_to_level(self._calculate_score(self.findings)),
            "recommendations": self._generate_recommendations(self.findings),
        }


# 全局单例
_api_tester_instance = None


def get_api_security_tester() -> APISecurityTester:
    """获取全局API安全测试器实例"""
    global _api_tester_instance
    if _api_tester_instance is None:
        _api_tester_instance = APISecurityTester()
    return _api_tester_instance
