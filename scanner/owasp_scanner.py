"""
OWASP Mobile Top 10 检测模块 v7.0
基于 OWASP Mobile Top 10 (2024) 标准，将静态扫描结果映射到十大安全风险：
M1: 不当凭证使用
M2: 供应链安全不足
M3: 不安全认证/授权
M4: 输入/输出验证不足
M5: 不安全通信
M6: 不安全数据存储
M7: 隐私控制不足
M8: 安全配置错误
M9: 不安全加密
M10: 二进制保护不足
"""
from typing import List, Dict, Set, Optional
from collections import defaultdict


class OWASPMobileScanner:
    """OWASP Mobile Top 10 检测器"""

    # OWASP Mobile Top 10 (2024) 定义
    TOP10 = {
        "M1": {
            "name": "不当凭证使用",
            "name_en": "Improper Credential Usage",
            "risk": "high",
            "description": "应用在身份验证、会话管理或凭证存储方面存在缺陷，可能导致账户被接管或会话被劫持",
            "impact": "攻击者可能窃取用户凭证、冒充合法用户、访问敏感数据",
            "remediation": "使用安全的认证机制（如OAuth2/OIDC）；凭证应安全存储（Keystore/Keychain）；实施会话超时和令牌轮换；不要在客户端存储密码",
        },
        "M2": {
            "name": "供应链安全不足",
            "name_en": "Inadequate Supply Chain Security",
            "risk": "high",
            "description": "应用使用了存在已知漏洞的第三方库或SDK，或应用本身的更新分发机制不安全",
            "impact": "第三方库漏洞可能被利用；恶意SDK可能收集数据或执行恶意代码；更新机制被篡改可能导致恶意版本分发",
            "remediation": "定期检查第三方库的已知漏洞（CVE）；移除不必要的依赖；使用依赖锁定；验证应用签名；实施安全的更新机制",
        },
        "M3": {
            "name": "不安全认证/授权",
            "name_en": "Insecure Authentication/Authorization",
            "risk": "high",
            "description": "应用的认证或授权机制存在缺陷，可能导致未授权访问或权限提升",
            "impact": "攻击者可能绕过认证、访问其他用户数据、执行未授权操作",
            "remediation": "在服务器端实施严格的认证和授权检查；不要依赖客户端进行权限控制；实施最小权限原则；使用基于角色的访问控制",
        },
        "M4": {
            "name": "输入/输出验证不足",
            "name_en": "Insufficient Input/Output Validation",
            "risk": "high",
            "description": "应用未充分验证输入或输出，可能导致注入攻击、跨站脚本或数据篡改",
            "impact": "SQL注入、命令注入、XSS、路径遍历、数据篡改",
            "remediation": "对所有输入进行验证和净化；使用参数化查询；输出编码；实施白名单验证；不要信任客户端数据",
        },
        "M5": {
            "name": "不安全通信",
            "name_en": "Insecure Communication",
            "risk": "high",
            "description": "应用使用明文传输或不安全的加密协议，可能导致数据被窃听或篡改",
            "impact": "敏感数据泄露、中间人攻击、会话劫持",
            "remediation": "所有通信使用TLS/SSL；禁用弱密码套件；实施证书固定（SSL Pinning）；不要使用明文HTTP；验证服务器证书",
        },
        "M6": {
            "name": "不安全数据存储",
            "name_en": "Insecure Data Storage",
            "risk": "high",
            "description": "应用以不安全的方式存储敏感数据，可能导致数据泄露",
            "impact": "敏感数据（密码、令牌、个人信息）被其他应用或物理攻击者获取",
            "remediation": "敏感数据应加密存储；使用Android Keystore/iOS Keychain；不要在外部存储存储敏感数据；不要在日志中输出敏感数据；实施安全的数据清理",
        },
        "M7": {
            "name": "隐私控制不足",
            "name_en": "Insufficient Privacy Controls",
            "risk": "medium",
            "description": "应用未充分保护用户隐私，可能过度收集数据或未提供数据控制选项",
            "impact": "违反隐私法规（GDPR/个人信息保护法）、用户信任丧失、监管处罚",
            "remediation": "实施数据最小化原则；提供隐私政策；提供数据访问和删除选项；获得用户同意；实施数据脱敏；不要收集不必要的数据",
        },
        "M8": {
            "name": "安全配置错误",
            "name_en": "Security Misconfiguration",
            "risk": "medium",
            "description": "应用存在安全配置错误，如调试模式开启、组件导出、权限过度申请",
            "impact": "攻击者可能利用配置错误获取未授权访问或敏感信息",
            "remediation": "发布版本关闭调试模式；限制组件导出；只申请必要的权限；配置安全的CSP策略；移除默认凭证；定期安全配置审计",
        },
        "M9": {
            "name": "不安全加密",
            "name_en": "Insecure Cryptography",
            "risk": "high",
            "description": "应用使用了不安全的加密算法或错误的加密实现",
            "impact": "加密数据可被破解，敏感数据泄露",
            "remediation": "使用经过验证的加密算法（AES-256-GCM、RSA-2048+、SHA-256+）；不要使用MD5/SHA1/DES/ECB；使用安全的随机数生成器（SecureRandom）；正确处理密钥管理",
        },
        "M10": {
            "name": "二进制保护不足",
            "name_en": "Insufficient Binary Protection",
            "risk": "medium",
            "description": "应用未实施足够的二进制保护，容易被反编译、篡改或重打包",
            "impact": "应用被反编译泄露代码逻辑、被篡改植入恶意代码、被重打包分发",
            "remediation": "实施代码混淆（ProGuard/R8）；使用加固服务；实施签名验证；检测调试器和模拟器；实施完整性校验；不要在二进制中硬编码敏感信息",
        },
    }

    def __init__(self):
        self.findings: Dict[str, Dict] = {}
        self.evidence: Dict[str, List[str]] = defaultdict(list)

    def analyze(self, scan_results: List[Dict], scan_data: Dict = None,
                code_audit_findings: List[Dict] = None,
                network_summary: Dict = None,
                security_info: Dict = None) -> Dict:
        """
        基于扫描结果分析 OWASP Mobile Top 10 风险
        """
        self.findings = {}
        self.evidence = defaultdict(list)

        scan_data = scan_data or {}
        code_audit_findings = code_audit_findings or []
        network_summary = network_summary or {}
        security_info = security_info or {}

        # 收集所有检测结果的关键词
        all_names = " ".join(r.get("name", "") + r.get("description", "") for r in scan_results)
        all_ids = [r.get("id", "") for r in scan_results]

        # M1: 不当凭证使用
        if any(kw in all_names for kw in ["密码", "凭证", "令牌", "Token", "Password", "认证", "登录"]):
            self._add_finding("M1", "检测到凭证/认证相关代码，需确认是否安全存储和传输")
        for f in code_audit_findings:
            if "密码" in f.get("name", "") or "密钥" in f.get("name", ""):
                self._add_finding("M1", f"代码审计发现: {f['name']}")
                self.evidence["M1"].extend(f.get("evidence", [])[:3])

        # M2: 供应链安全不足
        sdk_count = sum(1 for r in scan_results if "SDK" in r.get("id", "") or "SDK" in r.get("name", ""))
        if sdk_count > 0:
            self._add_finding("M2", f"检测到 {sdk_count} 个第三方SDK，需检查是否存在已知漏洞")
        if security_info.get("detected_sdks"):
            self._add_finding("M2", f"二进制分析检测到 {len(security_info['detected_sdks'])} 个第三方SDK")
            self.evidence["M2"].extend(security_info["detected_sdks"][:5])

        # M3: 不安全认证/授权
        if any(kw in all_names for kw in ["认证", "授权", "权限", "登录", "会话"]):
            self._add_finding("M3", "检测到认证/授权相关代码，需确认服务器端是否实施严格检查")

        # M4: 输入/输出验证不足
        for f in code_audit_findings:
            if "注入" in f.get("name", "") or "XSS" in f.get("name", "") or "路径遍历" in f.get("name", ""):
                self._add_finding("M4", f"代码审计发现: {f['name']}")
                self.evidence["M4"].extend(f.get("evidence", [])[:3])
        if any("SQL" in r.get("id", "") for r in scan_results):
            self._add_finding("M4", "检测到SQL相关风险")

        # M5: 不安全通信
        if network_summary.get("http_plain_count", 0) > 0:
            self._add_finding("M5", f"检测到 {network_summary['http_plain_count']} 个HTTP明文请求")
            self.evidence["M5"].append(f"明文HTTP请求: {network_summary['http_plain_count']}个")
        if any("HTTP" in r.get("id", "") or "明文" in r.get("name", "") for r in scan_results):
            self._add_finding("M5", "检测到明文传输相关风险")
        for f in code_audit_findings:
            if "SSL" in f.get("name", "") or "证书" in f.get("name", ""):
                self._add_finding("M5", f"代码审计发现: {f['name']}")

        # M6: 不安全数据存储
        if any(kw in all_names for kw in ["存储", "文件", "数据库", "SharedPreferences", "SQLite"]):
            self._add_finding("M6", "检测到数据存储相关代码，需确认敏感数据是否加密存储")
        for f in code_audit_findings:
            if "日志" in f.get("name", ""):
                self._add_finding("M6", f"代码审计发现: {f['name']}")
        if any("硬编码" in r.get("name", "") for r in scan_results):
            self._add_finding("M6", "检测到硬编码敏感信息")

        # M7: 隐私控制不足
        privacy_issues = sum(1 for r in scan_results if r.get("risk_level") in ["high", "medium"])
        if privacy_issues > 0:
            self._add_finding("M7", f"检测到 {privacy_issues} 个隐私合规问题，需确认是否满足隐私法规要求")
        if any("权限" in r.get("id", "") for r in scan_results):
            perm_count = sum(1 for r in scan_results if "权限" in r.get("id", ""))
            self._add_finding("M7", f"检测到 {perm_count} 个权限相关问题，需确认是否遵循数据最小化原则")

        # M8: 安全配置错误
        if any("调试" in r.get("name", "") or "debug" in r.get("id", "").lower() for r in scan_results):
            self._add_finding("M8", "检测到调试模式相关配置")
        if any("组件" in r.get("id", "") or "导出" in r.get("name", "") for r in scan_results):
            self._add_finding("M8", "检测到组件导出相关风险")
        if any("权限" in r.get("id", "") and r.get("risk_level") == "high" for r in scan_results):
            self._add_finding("M8", "检测到过度权限申请")
        for f in code_audit_findings:
            if "WebView" in f.get("name", ""):
                self._add_finding("M8", f"代码审计发现: {f['name']}")

        # M9: 不安全加密
        for f in code_audit_findings:
            if "加密" in f.get("name", "") or "哈希" in f.get("name", "") or "随机数" in f.get("name", ""):
                self._add_finding("M9", f"代码审计发现: {f['name']}")
                self.evidence["M9"].extend(f.get("evidence", [])[:3])
        if any("加密" in r.get("name", "") or "密钥" in r.get("name", "") for r in scan_results):
            self._add_finding("M9", "检测到加密相关风险")

        # M10: 二进制保护不足
        if security_info.get("obfuscation_level") and security_info["obfuscation_level"] != "high":
            self._add_finding("M10", f"代码混淆程度: {security_info.get('obfuscation_level','未知')}，建议加强混淆")
        if security_info.get("hardened") == False:
            self._add_finding("M10", "未检测到应用加固，建议使用加固服务")
        if security_info.get("repack_detected"):
            self._add_finding("M10", "检测到重打包迹象，应用可能已被篡改")

        return self.get_report()

    def _add_finding(self, owasp_id: str, evidence: str):
        """添加发现"""
        if owasp_id not in self.findings:
            self.findings[owasp_id] = {
                "id": owasp_id,
                "name": self.TOP10[owasp_id]["name"],
                "name_en": self.TOP10[owasp_id]["name_en"],
                "risk": self.TOP10[owasp_id]["risk"],
                "description": self.TOP10[owasp_id]["description"],
                "impact": self.TOP10[owasp_id]["impact"],
                "remediation": self.TOP10[owasp_id]["remediation"],
                "evidence_count": 0,
            }
        self.findings[owasp_id]["evidence_count"] += 1
        self.evidence[owasp_id].append(evidence)

    def get_report(self) -> Dict:
        """获取完整报告"""
        findings_list = []
        for owasp_id in sorted(self.findings.keys()):
            finding = dict(self.findings[owasp_id])
            finding["evidence"] = self.evidence[owasp_id][:10]
            findings_list.append(finding)

        high = sum(1 for f in findings_list if f["risk"] == "high")
        medium = sum(1 for f in findings_list if f["risk"] == "medium")

        # 计算 OWASP 风险评分
        risk_score = min(high * 15 + medium * 8, 100)

        return {
            "total_risks": len(findings_list),
            "high": high,
            "medium": medium,
            "risk_score": risk_score,
            "risk_level": "high" if risk_score >= 60 else ("medium" if risk_score >= 30 else "low"),
            "findings": findings_list,
            "all_top10": list(self.TOP10.keys()),
            "detected": list(self.findings.keys()),
            "not_detected": [k for k in self.TOP10 if k not in self.findings],
        }

    def generate_text_report(self) -> str:
        """生成文本报告"""
        report = self.get_report()
        lines = []
        lines.append("=" * 60)
        lines.append("  OWASP Mobile Top 10 安全风险报告")
        lines.append("=" * 60)
        lines.append(f"  检测到风险: {report['total_risks']}/10")
        lines.append(f"  高风险: {report['high']}  中风险: {report['medium']}")
        lines.append(f"  风险评分: {report['risk_score']}/100 ({report['risk_level']})")
        lines.append("")

        lines.append("【风险概览】")
        for owasp_id in self.TOP10:
            info = self.TOP10[owasp_id]
            status = "✗ 检测到" if owasp_id in self.findings else "✓ 未检测到"
            color = "!" if owasp_id in self.findings else " "
            lines.append(f"  [{color}] {owasp_id}: {info['name']} - {status}")
        lines.append("")

        if report["findings"]:
            lines.append("【风险详情】")
            for f in report["findings"]:
                rl = {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(f["risk"], f["risk"])
                lines.append(f"  [{rl}] {f['id']}: {f['name']}")
                lines.append(f"    {f['description']}")
                lines.append(f"    影响: {f['impact']}")
                if f.get("evidence"):
                    lines.append(f"    证据:")
                    for e in f["evidence"][:5]:
                        lines.append(f"      - {e[:60]}")
                lines.append(f"    修复: {f['remediation'][:80]}")
                lines.append("")

        lines.append("=" * 60)
        return "\n".join(lines)
