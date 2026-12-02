"""
v18.3 场景化报告打包器
监管版/开发版/管理版 3种场景化报告包
"""
import os
import json
from datetime import datetime
from typing import Dict, List
from scanner.version import __version__


class ReportPackager:
    def __init__(self, output_dir: str = ""):
        self.output_dir = output_dir or os.path.join(
            os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'reports'
        )
        os.makedirs(self.output_dir, exist_ok=True)

    def generate_regulatory_package(self, scan_result: Dict) -> Dict:
        scan_id = scan_result.get('scan_id', datetime.now().strftime('%Y%m%d_%H%M%S'))
        package_dir = os.path.join(self.output_dir, f"{scan_id}_regulatory")
        os.makedirs(package_dir, exist_ok=True)
        compliance = self._extract_compliance(scan_result)
        package = {
            "package_type": "regulatory",
            "package_name": "监管版报告包",
            "scan_id": scan_id,
            "generated_at": datetime.now().isoformat(),
            "version": "v" + __version__,
            "contents": {
                "compliance_summary": compliance,
                "permissions": scan_result.get('permissions', []),
                "dengbao_mapping": self._generate_dengbao_mapping(scan_result),
                "remediation": self._generate_remediation(scan_result),
                "declaration": self._generate_declaration(scan_result, compliance),
            },
            "files": [
                {"name": "01_合规评分摘要.pdf", "description": "合规评分及隐私政策分析"},
                {"name": "02_权限清单.pdf", "description": "应用权限申请及使用情况"},
                {"name": "03_等保2.0映射表.pdf", "description": "检测结果与等保2.0映射"},
                {"name": "04_整改建议书.pdf", "description": "合规整改建议及优先级"},
                {"name": "05_合规声明.pdf", "description": "合规声明及签章页"},
                {"name": "raw_data.json", "description": "原始扫描数据"},
            ],
        }
        with open(os.path.join(package_dir, 'package.json'), 'w', encoding='utf-8') as f:
            json.dump(package, f, ensure_ascii=False, indent=2)
        package['package_dir'] = package_dir
        return package

    def generate_developer_package(self, scan_result: Dict) -> Dict:
        scan_id = scan_result.get('scan_id', datetime.now().strftime('%Y%m%d_%H%M%S'))
        package_dir = os.path.join(self.output_dir, f"{scan_id}_developer")
        os.makedirs(package_dir, exist_ok=True)
        vulns = scan_result.get('vulnerabilities', scan_result.get('issues', []))
        package = {
            "package_type": "developer",
            "package_name": "开发版报告包",
            "scan_id": scan_id,
            "generated_at": datetime.now().isoformat(),
            "version": "v" + __version__,
            "contents": {
                "vulnerabilities": vulns,
                "fixes": self._generate_fixes(vulns),
                "cve_references": self._extract_cves(vulns),
                "sbom": self._generate_sbom(scan_result),
                "code_audit": scan_result.get('code_audit', {}),
            },
            "files": [
                {"name": "vulnerabilities.json", "description": "漏洞详情（含代码位置）"},
                {"name": "fix_suggestions.md", "description": "修复建议（按优先级）"},
                {"name": "cve_references.json", "description": "CVE参考及漏洞库链接"},
                {"name": "sbom_cyclonedx.json", "description": "SBOM（CycloneDX）"},
                {"name": "code_audit.json", "description": "代码审计结果"},
            ],
        }
        with open(os.path.join(package_dir, 'package.json'), 'w', encoding='utf-8') as f:
            json.dump(package, f, ensure_ascii=False, indent=2)
        package['package_dir'] = package_dir
        return package

    def generate_manager_package(self, scan_result: Dict) -> Dict:
        scan_id = scan_result.get('scan_id', datetime.now().strftime('%Y%m%d_%H%M%S'))
        package_dir = os.path.join(self.output_dir, f"{scan_id}_manager")
        os.makedirs(package_dir, exist_ok=True)
        package = {
            "package_type": "manager",
            "package_name": "管理版报告包",
            "scan_id": scan_id,
            "generated_at": datetime.now().isoformat(),
            "version": "v" + __version__,
            "contents": {
                "risk_overview": self._generate_risk_overview(scan_result),
                "trend_analysis": {"current_score": scan_result.get('score', 0), "trend": "stable"},
                "remediation_progress": self._generate_progress(scan_result),
                "investment_recommendation": self._generate_investment(scan_result),
            },
            "files": [
                {"name": "dashboard.html", "description": "交互式风险看板"},
                {"name": "risk_summary.xlsx", "description": "风险汇总表"},
                {"name": "executive_summary.pdf", "description": "管理层摘要（一页纸）"},
                {"name": "trend_analysis.pdf", "description": "趋势分析报告"},
                {"name": "investment_recommendation.pdf", "description": "安全投资建议"},
            ],
        }
        with open(os.path.join(package_dir, 'package.json'), 'w', encoding='utf-8') as f:
            json.dump(package, f, ensure_ascii=False, indent=2)
        package['package_dir'] = package_dir
        return package

    def generate_all_packages(self, scan_result: Dict) -> Dict:
        return {
            "regulatory": self.generate_regulatory_package(scan_result),
            "developer": self.generate_developer_package(scan_result),
            "manager": self.generate_manager_package(scan_result),
        }

    def _extract_compliance(self, scan_result: Dict) -> Dict:
        issues = scan_result.get('issues', [])
        high = sum(1 for i in issues if i.get('severity') == 'high')
        medium = sum(1 for i in issues if i.get('severity') == 'medium')
        low = sum(1 for i in issues if i.get('severity') == 'low')
        score = max(0, 100 - high * 10 - medium * 5 - low * 2)
        grade = "A（优秀）" if score >= 90 else "B（良好）" if score >= 80 else "C（一般）" if score >= 70 else "D（较差）" if score >= 60 else "E（危险）"
        return {"score": score, "grade": grade, "high": high, "medium": medium, "low": low, "total": len(issues)}

    def _generate_dengbao_mapping(self, scan_result: Dict) -> List:
        categories = ["身份鉴别", "访问控制", "安全审计", "入侵防范", "数据完整性", "数据保密性", "数据备份恢复", "个人信息保护"]
        return [{"category": c, "compliance_status": "待整改" if scan_result.get('issues') else "符合"} for c in categories]

    def _generate_remediation(self, scan_result: Dict) -> List:
        issues = scan_result.get('issues', [])
        sorted_issues = sorted(issues, key=lambda x: {'critical': 0, 'high': 1, 'medium': 2, 'low': 3}.get(x.get('severity', 'low'), 4))
        return [{"rank": i+1, "issue": iss.get('description', ''), "severity": iss.get('severity', ''), "suggestion": iss.get('suggestion', '建议进一步分析')} for i, iss in enumerate(sorted_issues[:10])]

    def _generate_declaration(self, scan_result: Dict, compliance: Dict) -> Dict:
        return {"declared_at": datetime.now().isoformat(), "app_name": scan_result.get('app_name', '未知应用'), "compliance_score": compliance.get('score', 0), "compliance_grade": compliance.get('grade', ''), "declaration": f"本应用经检测，合规评分为{compliance.get('score', 0)}分（{compliance.get('grade', '')}），检测结果真实有效。"}

    def _generate_fixes(self, vulns: List) -> List:
        return [{"vuln_id": v.get('id', v.get('rule_id', '')), "title": v.get('description', ''), "severity": v.get('severity', ''), "fix": v.get('suggestion', '建议升级到最新版本'), "code_location": v.get('file', '未知')} for v in vulns[:20]]

    def _extract_cves(self, vulns: List) -> List:
        return [{"cve": v.get('cve', ''), "title": v.get('description', ''), "severity": v.get('severity', ''), "nvd_link": f"https://nvd.nist.gov/vuln/detail/{v.get('cve', '')}"} for v in vulns if v.get('cve')]

    def _generate_sbom(self, scan_result: Dict) -> Dict:
        components = scan_result.get('components', scan_result.get('dependencies', []))
        return {"format": "CycloneDX", "version": "1.4", "components": [{"name": c.get('name', ''), "version": c.get('version', '')} for c in components[:50]]}

    def _generate_risk_overview(self, scan_result: Dict) -> Dict:
        issues = scan_result.get('issues', [])
        critical = sum(1 for i in issues if i.get('severity') == 'critical')
        high = sum(1 for i in issues if i.get('severity') == 'high')
        medium = sum(1 for i in issues if i.get('severity') == 'medium')
        low = sum(1 for i in issues if i.get('severity') == 'low')
        risk_score = critical * 25 + high * 15 + medium * 8 + low * 3
        risk_level = "极高" if risk_score > 100 else "高" if risk_score > 50 else "中" if risk_score > 20 else "低"
        return {"risk_score": risk_score, "risk_level": risk_level, "critical": critical, "high": high, "medium": medium, "low": low, "total": len(issues)}

    def _generate_progress(self, scan_result: Dict) -> Dict:
        issues = scan_result.get('issues', [])
        fixed = sum(1 for i in issues if i.get('status') == 'fixed')
        total = len(issues)
        return {"total": total, "fixed": fixed, "pending": total - fixed, "progress_percent": round(fixed / total * 100, 1) if total > 0 else 100}

    def _generate_investment(self, scan_result: Dict) -> Dict:
        risk = self._generate_risk_overview(scan_result)
        if risk['risk_level'] in ['极高', '高']:
            return {"priority": "立即投入", "budget_level": "高", "items": ["紧急漏洞修复", "安全架构升级", "安全团队扩充"]}
        elif risk['risk_level'] == '中':
            return {"priority": "计划投入", "budget_level": "中", "items": ["定期安全培训", "自动化安全测试", "漏洞管理流程"]}
        return {"priority": "维持投入", "budget_level": "低", "items": ["持续监控", "定期审计", "安全文化建设"]}


def get_report_packager(output_dir: str = "") -> ReportPackager:
    return ReportPackager(output_dir)
