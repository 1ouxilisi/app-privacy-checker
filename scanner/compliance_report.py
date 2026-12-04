"""
合规报告自动化模块
功能：
- 多监管框架合规映射（PIPL/网络安全法/数据安全法/GDPR/CCPA）
- 合规审计报告一键生成
- 合规差距分析（Gap Analysis）
- 整改建议和优先级排序
- 风险指数与档位
- 合规检查清单（Checklist）
- 法规条款映射
"""
import os
import sys
import json
import logging
from datetime import datetime
from typing import List, Dict, Optional, Tuple
from scanner.version import __version__
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class ComplianceFramework(Enum):
    """合规框架"""
    PIPL = "pipl"                    # 个人信息保护法
    CYBER_SECURITY_LAW = "csl"      # 网络安全法
    DATA_SECURITY_LAW = "dsl"       # 数据安全法
    GDPR = "gdpr"                    # 通用数据保护条例
    CCPA = "ccpa"                    # 加州消费者隐私法案
    MINISTRY_INDUSTRY = "miit"      # 工信部APP治理
    ALL = "all"                      # 全部框架


class ComplianceLevel(Enum):
    """指数档位（内部口径）"""
    EXCELLENT = "excellent"     # 优秀（90-100）
    GOOD = "good"               # 良好（75-89）
    FAIR = "fair"               # 一般（60-74）
    POOR = "poor"               # 较差（40-59）
    CRITICAL = "critical"       # 严重（0-39）


# 合规检查项定义
COMPLIANCE_CHECKLISTS = {
    ComplianceFramework.PIPL.value: {
        "name": "个人信息保护法（PIPL）",
        "description": "中华人民共和国个人信息保护法合规检查",
        "checks": [
            {
                "id": "pipl_001",
                "category": "告知同意",
                "title": "隐私政策完整性",
                "description": "应用是否提供完整、清晰的隐私政策，告知个人信息处理目的、方式、范围",
                "severity": "high",
                "regulation": "《个人信息保护法》第十七条",
                "check_method": "检查隐私政策文本是否包含必要要素",
            },
            {
                "id": "pipl_002",
                "category": "告知同意",
                "title": "单独同意机制",
                "description": "处理敏感个人信息、向第三方提供、公开个人信息是否取得单独同意",
                "severity": "high",
                "regulation": "《个人信息保护法》第二十九条、第二十三条",
                "check_method": "检查是否有单独同意弹窗或选项",
            },
            {
                "id": "pipl_003",
                "category": "最小必要",
                "title": "权限最小化",
                "description": "申请的权限是否与业务功能直接相关，是否存在过度申请",
                "severity": "high",
                "regulation": "《个人信息保护法》第六条",
                "check_method": "分析权限列表与应用功能的匹配度",
            },
            {
                "id": "pipl_004",
                "category": "数据安全",
                "title": "数据加密传输",
                "description": "个人信息传输是否使用HTTPS等加密方式",
                "severity": "high",
                "regulation": "《个人信息保护法》第五十一条",
                "check_method": "检查是否存在HTTP明文传输",
            },
            {
                "id": "pipl_005",
                "category": "数据安全",
                "title": "数据存储安全",
                "description": "个人信息存储是否采取加密、去标识化等安全措施",
                "severity": "medium",
                "regulation": "《个人信息保护法》第五十一条",
                "check_method": "检查本地存储是否加密",
            },
            {
                "id": "pipl_006",
                "category": "用户权利",
                "title": "个人信息查询权",
                "description": "是否提供用户查询其个人信息的途径",
                "severity": "medium",
                "regulation": "《个人信息保护法》第四十五条",
                "check_method": "检查应用内是否有个人信息管理功能",
            },
            {
                "id": "pipl_007",
                "category": "用户权利",
                "title": "个人信息删除权",
                "description": "是否提供用户删除其个人信息的途径",
                "severity": "medium",
                "regulation": "《个人信息保护法》第四十七条",
                "check_method": "检查应用内是否有注销账号/删除数据功能",
            },
            {
                "id": "pipl_008",
                "category": "敏感信息",
                "title": "敏感个人信息处理",
                "description": "处理生物识别、宗教信仰、特定身份、医疗健康、金融账户等敏感信息是否符合要求",
                "severity": "high",
                "regulation": "《个人信息保护法》第二十八条",
                "check_method": "检查是否申请相关权限及是否有单独同意",
            },
            {
                "id": "pipl_009",
                "category": "第三方共享",
                "title": "第三方数据共享",
                "description": "向第三方提供个人信息是否告知接收方信息并取得单独同意",
                "severity": "high",
                "regulation": "《个人信息保护法》第二十三条",
                "check_method": "检查SDK集成和网络请求中的第三方数据传输",
            },
            {
                "id": "pipl_010",
                "category": "自动化决策",
                "title": "自动化决策透明度",
                "description": "利用个人信息进行自动化决策是否保证决策透明度和结果公平公正",
                "severity": "medium",
                "regulation": "《个人信息保护法》第二十四条",
                "check_method": "检查是否有个性化推荐/算法决策功能",
            },
        ],
    },
    ComplianceFramework.GDPR.value: {
        "name": "通用数据保护条例（GDPR）",
        "description": "欧盟通用数据保护条例合规检查",
        "checks": [
            {
                "id": "gdpr_001",
                "category": "合法性基础",
                "title": "处理合法性基础",
                "description": "个人数据处理是否有合法基础（同意、合同、法律义务、 vital interests、公共任务、合法权益）",
                "severity": "high",
                "regulation": "GDPR Article 6",
                "check_method": "检查隐私政策中是否声明处理合法性基础",
            },
            {
                "id": "gdpr_002",
                "category": "数据主体权利",
                "title": "数据可携权",
                "description": "是否提供数据主体以结构化、通用、机器可读格式接收其个人数据的权利",
                "severity": "medium",
                "regulation": "GDPR Article 20",
                "check_method": "检查是否有数据导出功能",
            },
            {
                "id": "gdpr_003",
                "category": "数据保护",
                "title": "数据保护设计和默认",
                "description": "是否在系统设计阶段融入数据保护，默认设置最严格的隐私选项",
                "severity": "high",
                "regulation": "GDPR Article 25",
                "check_method": "检查默认隐私设置",
            },
            {
                "id": "gdpr_004",
                "category": "数据泄露",
                "title": "数据泄露通知机制",
                "description": "是否建立个人数据泄露通知机制，72小时内通知监管机构",
                "severity": "high",
                "regulation": "GDPR Article 33",
                "check_method": "检查是否有安全事件响应流程",
            },
            {
                "id": "gdpr_005",
                "category": "跨境传输",
                "title": "数据跨境传输",
                "description": "向欧盟以外传输个人数据是否有适当保障措施",
                "severity": "high",
                "regulation": "GDPR Chapter V",
                "check_method": "检查服务器位置和数据传输路径",
            },
        ],
    },
    ComplianceFramework.MINISTRY_INDUSTRY.value: {
        "name": "工信部APP治理",
        "description": "工业和信息化部APP个人信息保护治理规范",
        "checks": [
            {
                "id": "miit_001",
                "category": "违规收集",
                "title": "未告知收集",
                "description": "是否存在未告知用户即收集个人信息的行为",
                "severity": "high",
                "regulation": "《APP违法违规收集使用个人信息行为认定方法》",
                "check_method": "对比隐私政策与实际权限/SDK行为",
            },
            {
                "id": "miit_002",
                "category": "违规使用",
                "title": "超范围收集",
                "description": "是否收集与提供服务无关的个人信息",
                "severity": "high",
                "regulation": "《APP违法违规收集使用个人信息行为认定方法》",
                "check_method": "分析权限与功能的相关性",
            },
            {
                "id": "miit_003",
                "category": "强制授权",
                "title": "强制权限",
                "description": "是否存在拒绝权限后无法使用基本功能的情况",
                "severity": "high",
                "regulation": "《APP违法违规收集使用个人信息行为认定方法》",
                "check_method": "检查权限申请时机和拒绝后的行为",
            },
            {
                "id": "miit_004",
                "category": "账号注销",
                "title": "账号注销难",
                "description": "是否提供便捷的账号注销途径，注销后是否删除个人信息",
                "severity": "medium",
                "regulation": "《APP违法违规收集使用个人信息行为认定方法》",
                "check_method": "检查应用内是否有注销入口",
            },
            {
                "id": "miit_005",
                "category": "开屏弹窗",
                "title": "开屏弹窗骚扰",
                "description": "开屏广告是否有关闭按钮，是否存在误导性点击区域",
                "severity": "low",
                "regulation": "《APP用户权益保护测评规范》",
                "check_method": "检查开屏广告实现",
            },
        ],
    },
}


class ComplianceReportGenerator:
    """合规报告生成器"""

    def __init__(self):
        self.frameworks = COMPLIANCE_CHECKLISTS

    def generate_report(self, scan_data: Dict, results: List[Dict],
                        frameworks: List[str] = None, app_info: Dict = None) -> Dict:
        """
        生成合规审计报告

        Args:
            scan_data: 扫描数据
            results: 检测结果
            frameworks: 要检查的合规框架列表
            app_info: 应用信息

        Returns:
            完整的合规审计报告
        """
        if frameworks is None or "all" in frameworks:
            frameworks = list(self.frameworks.keys())

        report = {
            "report_type": "compliance_audit",
            "generated_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "app_info": app_info or {
                "app_name": scan_data.get("app_name", ""),
                "package_name": scan_data.get("package_name", ""),
                "version": scan_data.get("version_name", ""),
                "platform": scan_data.get("platform", "android"),
            },
            "frameworks_checked": frameworks,
            "framework_results": {},
            "overall_score": 0,
            "overall_level": "",
            "summary": {},
            "gap_analysis": [],
            "remediation_plan": [],
            "checklist": [],
        }

        # 对每个框架进行检查
        framework_scores = []
        all_findings = []
        all_gaps = []

        for fw in frameworks:
            if fw not in self.frameworks:
                continue
            fw_result = self._check_framework(fw, scan_data, results)
            report["framework_results"][fw] = fw_result
            framework_scores.append(fw_result["score"])
            all_findings.extend(fw_result["findings"])
            all_gaps.extend(fw_result["gaps"])

        # 计算总体评分
        if framework_scores:
            report["overall_score"] = round(sum(framework_scores) / len(framework_scores), 2)
            report["overall_level"] = self._score_to_level(report["overall_score"]).value

        # 汇总
        high_count = sum(1 for f in all_findings if f["severity"] == "high" and f["status"] == "non_compliant")
        medium_count = sum(1 for f in all_findings if f["severity"] == "medium" and f["status"] == "non_compliant")
        low_count = sum(1 for f in all_findings if f["severity"] == "low" and f["status"] == "non_compliant")
        compliant_count = sum(1 for f in all_findings if f["status"] == "compliant")
        total_count = len(all_findings)

        report["summary"] = {
            "total_checks": total_count,
            "compliant": compliant_count,
            "non_compliant": total_count - compliant_count,
            "high_risk": high_count,
            "medium_risk": medium_count,
            "low_risk": low_count,
            "compliance_rate": round(compliant_count / total_count * 100, 2) if total_count > 0 else 0,
        }

        report["gap_analysis"] = all_gaps
        report["remediation_plan"] = self._generate_remediation_plan(all_findings)
        report["checklist"] = all_findings

        return report

    def _check_framework(self, framework: str, scan_data: Dict,
                         results: List[Dict]) -> Dict:
        """检查单个合规框架"""
        fw_info = self.frameworks[framework]
        checks = fw_info["checks"]
        findings = []
        gaps = []
        compliant_count = 0

        for check in checks:
            status, evidence = self._evaluate_check(check, scan_data, results)
            finding = {
                "id": check["id"],
                "framework": framework,
                "category": check["category"],
                "title": check["title"],
                "description": check["description"],
                "severity": check["severity"],
                "regulation": check["regulation"],
                "status": status,
                "evidence": evidence,
                "check_method": check["check_method"],
            }
            findings.append(finding)

            if status == "compliant":
                compliant_count += 1
            elif status == "non_compliant":
                gaps.append({
                    "check_id": check["id"],
                    "title": check["title"],
                    "severity": check["severity"],
                    "description": check["description"],
                    "regulation": check["regulation"],
                    "impact": self._assess_impact(check["severity"]),
                })

        score = round(compliant_count / len(checks) * 100, 2) if checks else 100

        return {
            "framework": framework,
            "name": fw_info["name"],
            "description": fw_info["description"],
            "total_checks": len(checks),
            "compliant": compliant_count,
            "non_compliant": len(checks) - compliant_count,
            "score": score,
            "level": self._score_to_level(score).value,
            "findings": findings,
            "gaps": gaps,
        }

    def _evaluate_check(self, check: Dict, scan_data: Dict,
                        results: List[Dict]) -> Tuple[str, str]:
        """
        评估单个检查项

        Returns:
            (status, evidence)
            status: compliant / non_compliant / needs_review / not_applicable
        """
        check_id = check["id"]
        permissions = scan_data.get("permissions", [])
        urls = scan_data.get("urls", [])
        sdks = scan_data.get("sdks", [])
        packages = scan_data.get("packages", [])

        # 基于检测结果和扫描数据进行评估
        # 这里使用简化的规则匹配，实际应用中可以更复杂

        # 隐私政策相关检查
        if "privacy_policy" in check_id or "pipl_001" in check_id:
            has_policy = any("privacy" in r.get("id", "").lower() or "隐私政策" in r.get("name", "") for r in results)
            if has_policy:
                return "compliant", "检测到隐私政策相关内容"
            else:
                return "needs_review", "未检测到明确的隐私政策内容，需人工确认"

        # 权限最小化检查
        if "pipl_003" in check_id or "miit_002" in check_id:
            over_requested = any(r.get("level") == "high" and "权限" in r.get("name", "") for r in results)
            if over_requested:
                return "non_compliant", f"检测到可能存在过度权限申请，共 {len(permissions)} 个权限"
            elif len(permissions) > 20:
                return "needs_review", f"申请了 {len(permissions)} 个权限，建议审查是否全部必要"
            else:
                return "compliant", f"权限数量合理（{len(permissions)}个）"

        # 数据加密传输检查
        if "pipl_004" in check_id:
            http_urls = [u for u in urls if u.startswith("http://")]
            if http_urls:
                return "non_compliant", f"检测到 {len(http_urls)} 个HTTP明文请求"
            else:
                return "compliant", "未检测到HTTP明文传输"

        # 敏感信息处理检查
        if "pipl_008" in check_id:
            sensitive_perms = [p for p in permissions if any(
                kw in p.upper() for kw in ["BIOMETRIC", "HEALTH", "FINANCIAL", "BODY_SENSORS"]
            )]
            if sensitive_perms:
                return "needs_review", f"检测到敏感权限: {', '.join(sensitive_perms)}，需确认是否有单独同意机制"
            else:
                return "compliant", "未检测到敏感个人信息处理权限"

        # 第三方数据共享检查
        if "pipl_009" in check_id or "gdpr" in check_id:
            third_party_sdks = [s for s in sdks if s.get("type") == "third_party"]
            if third_party_sdks:
                return "needs_review", f"检测到 {len(third_party_sdks)} 个第三方SDK，需确认数据共享告知和同意机制"
            else:
                return "compliant", "未检测到明显的第三方SDK集成"

        # 强制权限检查
        if "miit_003" in check_id:
            return "needs_review", "需要人工测试拒绝权限后的应用行为"

        # 账号注销检查
        if "pipl_007" in check_id or "miit_004" in check_id:
            return "needs_review", "需要人工确认应用内是否提供账号注销功能"

        # 默认返回需要人工审查
        return "needs_review", "该检查项需要人工审查确认"

    @staticmethod
    def _assess_impact(severity: str) -> str:
        """评估不合规项的影响"""
        impacts = {
            "high": "可能导致监管处罚、用户投诉、应用下架，需立即整改",
            "medium": "可能影响用户信任和合规评级，建议尽快整改",
            "low": "影响较小，可在后续版本中优化",
        }
        return impacts.get(severity, "影响待评估")

    @staticmethod
    def _score_to_level(score: float) -> ComplianceLevel:
        """将评分转换为合规等级"""
        if score >= 90:
            return ComplianceLevel.EXCELLENT
        elif score >= 75:
            return ComplianceLevel.GOOD
        elif score >= 60:
            return ComplianceLevel.FAIR
        elif score >= 40:
            return ComplianceLevel.POOR
        else:
            return ComplianceLevel.CRITICAL

    def _generate_remediation_plan(self, findings: List[Dict]) -> List[Dict]:
        """生成整改计划"""
        non_compliant = [f for f in findings if f["status"] == "non_compliant"]
        needs_review = [f for f in findings if f["status"] == "needs_review"]

        plan = []
        priority_order = {"high": 1, "medium": 2, "low": 3}

        # 高优先级：不合规项
        for finding in sorted(non_compliant, key=lambda x: priority_order.get(x["severity"], 4)):
            plan.append({
                "priority": "P0" if finding["severity"] == "high" else "P1",
                "check_id": finding["id"],
                "title": finding["title"],
                "severity": finding["severity"],
                "regulation": finding["regulation"],
                "current_status": finding["status"],
                "evidence": finding["evidence"],
                "remediation": self._get_remediation_advice(finding),
                "estimated_effort": self._estimate_effort(finding["severity"]),
                "deadline": self._suggest_deadline(finding["severity"]),
            })

        # 中优先级：需要审查项
        for finding in sorted(needs_review, key=lambda x: priority_order.get(x["severity"], 4)):
            plan.append({
                "priority": "P2",
                "check_id": finding["id"],
                "title": finding["title"],
                "severity": finding["severity"],
                "regulation": finding["regulation"],
                "current_status": finding["status"],
                "evidence": finding["evidence"],
                "remediation": "安排人工审查确认合规状态",
                "estimated_effort": "2-4小时",
                "deadline": "2周内",
            })

        return plan

    @staticmethod
    def _get_remediation_advice(finding: Dict) -> str:
        """获取整改建议"""
        check_id = finding["id"]
        advice_map = {
            "pipl_001": "完善隐私政策，确保包含处理目的、方式、范围、保存期限等必要要素",
            "pipl_002": "为敏感个人信息处理、第三方数据共享等场景添加单独同意机制",
            "pipl_003": "审查权限列表，移除与业务功能无关的权限，遵循最小必要原则",
            "pipl_004": "将所有HTTP请求升级为HTTPS，确保数据传输加密",
            "pipl_005": "对本地存储的个人信息进行加密或去标识化处理",
            "pipl_006": "在应用内添加个人信息查询和管理功能",
            "pipl_007": "提供便捷的账号注销入口，注销后删除用户个人信息",
            "pipl_008": "敏感个人信息处理需取得单独同意，并在隐私政策中明确说明",
            "pipl_009": "向第三方提供个人信息前，告知用户接收方信息并取得单独同意",
            "miit_001": "确保所有个人信息收集行为都在隐私政策中明确告知",
            "miit_002": "移除与提供服务无关的权限和数据收集行为",
            "miit_003": "优化权限申请流程，拒绝非必要权限后仍可使用基本功能",
            "miit_004": "在应用设置中添加账号注销入口，简化注销流程",
        }
        return advice_map.get(check_id, "根据法规要求进行整改，确保符合相关规定")

    @staticmethod
    def _estimate_effort(severity: str) -> str:
        """估算整改工作量"""
        efforts = {"high": "1-3天", "medium": "4-8小时", "low": "1-2小时"}
        return efforts.get(severity, "待评估")

    @staticmethod
    def _suggest_deadline(severity: str) -> str:
        """建议整改期限"""
        deadlines = {"high": "立即整改（7天内）", "medium": "2周内", "low": "1个月内"}
        return deadlines.get(severity, "待评估")

    def generate_checklist(self, framework: str = "all") -> List[Dict]:
        """生成合规检查清单"""
        if framework == "all":
            all_checks = []
            for fw in self.frameworks.values():
                all_checks.extend(fw["checks"])
            return all_checks
        elif framework in self.frameworks:
            return self.frameworks[framework]["checks"]
        return []

    def list_frameworks(self) -> List[Dict]:
        """列出所有支持的合规框架"""
        return [
            {"id": fw, "name": info["name"], "description": info["description"],
             "checks_count": len(info["checks"])}
            for fw, info in self.frameworks.items()
        ]

    def export_report(self, report: Dict, output_path: str, format: str = "json") -> str:
        """导出合规报告"""
        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)

        if format == "json":
            with open(output_path, "w", encoding="utf-8") as f:
                json.dump(report, f, ensure_ascii=False, indent=2)
        elif format == "markdown":
            md = self._report_to_markdown(report)
            with open(output_path, "w", encoding="utf-8") as f:
                f.write(md)
        else:
            raise ValueError(f"不支持的格式: {format}")

        return output_path

    def _report_to_markdown(self, report: Dict) -> str:
        """将报告转换为Markdown格式"""
        lines = []
        lines.append(f"# 合规审计报告")
        lines.append(f"")
        lines.append(f"**生成时间**: {report['generated_at']}")
        lines.append(f"**工具版本**: {report['tool_version']}")
        lines.append(f"")

        app = report["app_info"]
        lines.append(f"## 应用信息")
        lines.append(f"- 应用名称: {app.get('app_name', '-')}")
        lines.append(f"- 包名: {app.get('package_name', '-')}")
        lines.append(f"- 版本: {app.get('version', '-')}")
        lines.append(f"- 平台: {app.get('platform', '-')}")
        lines.append(f"")

        lines.append(f"## 总体评分")
        lines.append(f"- **风险指数（内部口径）**: {report['overall_score']}/100")
        lines.append(f"- **指数档位**: {report['overall_level']}")
        lines.append(f"")

        summary = report["summary"]
        lines.append(f"## 检查汇总")
        lines.append(f"| 指标 | 数量 |")
        lines.append(f"|------|------|")
        lines.append(f"| 总检查项 | {summary['total_checks']} |")
        lines.append(f"| 合规 | {summary['compliant']} |")
        lines.append(f"| 不合规 | {summary['non_compliant']} |")
        lines.append(f"| 高风险 | {summary['high_risk']} |")
        lines.append(f"| 中风险 | {summary['medium_risk']} |")
        lines.append(f"| 低风险 | {summary['low_risk']} |")
        lines.append(f"| 合规率 | {summary['compliance_rate']}% |")
        lines.append(f"")

        lines.append(f"## 整改计划")
        for item in report["remediation_plan"][:10]:
            lines.append(f"### [{item['priority']}] {item['title']}")
            lines.append(f"- 严重程度: {item['severity']}")
            lines.append(f"- 法规依据: {item['regulation']}")
            lines.append(f"- 当前状态: {item['current_status']}")
            lines.append(f"- 证据: {item['evidence']}")
            lines.append(f"- 整改建议: {item['remediation']}")
            lines.append(f"- 预计工作量: {item['estimated_effort']}")
            lines.append(f"- 建议期限: {item['deadline']}")
            lines.append(f"")

        return "\n".join(lines)


# 全局单例
_compliance_report_instance = None


def get_compliance_report_generator() -> ComplianceReportGenerator:
    """获取全局合规报告生成器实例"""
    global _compliance_report_instance
    if _compliance_report_instance is None:
        _compliance_report_instance = ComplianceReportGenerator()
    return _compliance_report_instance
