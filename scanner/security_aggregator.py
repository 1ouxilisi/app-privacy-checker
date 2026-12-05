"""
统一安全扫描聚合器
功能：
- 整合全部6大安全能力
- 一键执行全维度安全扫描
- 统一的安全评分和风险评级
- 多维度安全报告生成
- 扫描任务调度和进度跟踪
- 安全趋势分析
- 与现有扫描流程无缝集成
"""
import os
import sys
import json
import logging
import hashlib
from datetime import datetime, timedelta
from typing import List, Dict, Optional, Tuple, Any
from scanner.version import __version__
from enum import Enum
from collections import defaultdict

logger = logging.getLogger(__name__)


class ScanDimension(Enum):
    """扫描维度"""
    STATIC = "static"                   # 静态检测（原有）
    RUNTIME_PROTECTION = "rasp"        # RASP运行时保护
    CODE_AUDIT = "code_audit"          # 深度代码审计
    VULNERABILITY = "vulnerability"    # 漏洞扫描
    API_SECURITY = "api_security"      # API安全测试
    HARDCODED_SECRETS = "secrets"      # 硬编码敏感信息
    SOC_INTEGRATION = "soc"            # SOC/SIEM集成


class SecurityLevel(Enum):
    """安全等级"""
    EXCELLENT = "excellent"   # 优秀 90-100
    GOOD = "good"             # 良好 75-89
    FAIR = "fair"             # 一般 60-74
    POOR = "poor"             # 较差 40-59
    CRITICAL = "critical"     # 危险 0-39


class SecurityAggregator:
    """安全扫描聚合器"""

    # 每个维度的真实身份（2026-12-05 补）：页面上把 7 个维度都写成"六大安全能力，一键全维度"，
    # 实际只有 3 个维度是拿输入真跑的，其余是自报分、示意分、无输入跳过、根本没有模块。
    # mode: scan=真跑；user_input=分数来自用户输入；heuristic=推算示意分；
    #       needs_input=本页不提供所需输入，恒跳过；unavailable=没有该模块
    DIMENSION_MODES = {
        "static": ("user_input", "分数取自你填的 compliance_score（不填按 80），不是本工具算的"),
        "rasp": ("heuristic", "未接入运行时，按静态条目数与本地规则条数推算示意分，不计入实测分"),
        "code_audit": ("scan", "真跑：对提交的源码做规则审计"),
        "vulnerability": ("scan", "真跑：按包名查本地漏洞库"),
        "api_security": ("needs_input", "本页不收 API 端点，选择即跳过"),
        "secrets": ("scan", "真跑：对提交的源码扫凭据模式"),
        "soc": ("unavailable", "没有 SOC/SIEM 模块，不计分"),
    }

    MODE_LABELS = {
        "scan": "真扫描",
        "user_input": "自报分",
        "heuristic": "示意分",
        "needs_input": "需外部输入",
        "unavailable": "未接入",
    }

    def __init__(self):
        self.dimensions = {
            ScanDimension.STATIC.value: {"name": "静态隐私合规检测", "weight": 20, "enabled": True},
            ScanDimension.RUNTIME_PROTECTION.value: {"name": "RASP运行时保护", "weight": 15, "enabled": True},
            ScanDimension.CODE_AUDIT.value: {"name": "深度代码审计", "weight": 20, "enabled": True},
            ScanDimension.VULNERABILITY.value: {"name": "组件漏洞扫描", "weight": 15, "enabled": True},
            ScanDimension.API_SECURITY.value: {"name": "API安全测试", "weight": 10, "enabled": True},
            ScanDimension.HARDCODED_SECRETS.value: {"name": "硬编码敏感信息", "weight": 15, "enabled": True},
            ScanDimension.SOC_INTEGRATION.value: {"name": "SOC安全运营", "weight": 5, "enabled": True},
        }
        for key, dim in self.dimensions.items():
            mode, note = self.DIMENSION_MODES.get(key, ("scan", ""))
            dim["mode"] = mode
            dim["mode_label"] = self.MODE_LABELS.get(mode, mode)
            dim["note"] = note
        self.scan_history: List[Dict] = []
        self._init_modules()

    def _init_modules(self):
        """初始化各安全模块（延迟导入）"""
        self._modules = {}
        try:
            from scanner.runtime_protection import get_rasp_engine
            self._modules['rasp'] = get_rasp_engine()
        except Exception as e:
            logger.warning(f"RASP模块初始化失败: {e}")

        try:
            from scanner.code_audit_deep import get_deep_code_auditor
            self._modules['code_audit'] = get_deep_code_auditor()
        except Exception as e:
            logger.warning(f"深度代码审计模块初始化失败: {e}")

        try:
            from scanner.vulnerability_scanner import get_vulnerability_scanner
            self._modules['vulnerability'] = get_vulnerability_scanner()
        except Exception as e:
            logger.warning(f"漏洞扫描模块初始化失败: {e}")

        try:
            from scanner.api_security_tester import get_api_security_tester
            self._modules['api_security'] = get_api_security_tester()
        except Exception as e:
            logger.warning(f"API安全测试模块初始化失败: {e}")

        try:
            from scanner.hardcoded_secrets import get_hardcoded_secret_detector
            self._modules['secrets'] = get_hardcoded_secret_detector()
        except Exception as e:
            logger.warning(f"硬编码检测模块初始化失败: {e}")

    def full_security_scan(self, scan_data: Dict, code: str = "",
                            packages: List[str] = None,
                            api_endpoints: List[Dict] = None,
                            file_path: str = "",
                            progress_callback=None) -> Dict:
        """
        执行全维度安全扫描

        Args:
            scan_data: 静态扫描数据
            code: 源代码（用于代码审计和硬编码检测）
            packages: 包名列表（用于漏洞扫描）
            api_endpoints: API端点列表（用于API安全测试）
            file_path: 文件路径
            progress_callback: 进度回调函数

        Returns:
            完整安全扫描报告
        """
        results = {}
        total_dimensions = sum(1 for d in self.dimensions.values() if d['enabled'])
        completed = 0

        def update_progress(dim_name, status):
            nonlocal completed
            completed += 1
            if progress_callback:
                progress = int(completed / total_dimensions * 100)
                progress_callback(progress, f"{dim_name}: {status}")

        # 1. 静态检测（使用传入的scan_data）
        if self.dimensions[ScanDimension.STATIC.value]['enabled']:
            results['static'] = self._scan_static(scan_data)
            update_progress("静态检测", "完成")

        # 2. RASP运行时保护评估
        if self.dimensions[ScanDimension.RUNTIME_PROTECTION.value]['enabled']:
            results['rasp'] = self._assess_rasp(scan_data)
            update_progress("RASP运行时保护", "完成")

        # 3. 深度代码审计
        if self.dimensions[ScanDimension.CODE_AUDIT.value]['enabled'] and code:
            results['code_audit'] = self._scan_code_audit(code, file_path)
            update_progress("深度代码审计", "完成")
        else:
            results['code_audit'] = {"skipped": True, "reason": "未提供源代码"}
            update_progress("深度代码审计", "跳过")

        # 4. 漏洞扫描
        if self.dimensions[ScanDimension.VULNERABILITY.value]['enabled'] and packages:
            results['vulnerability'] = self._scan_vulnerabilities(scan_data, packages)
            update_progress("漏洞扫描", "完成")
        else:
            results['vulnerability'] = {"skipped": True, "reason": "未提供包名列表"}
            update_progress("漏洞扫描", "跳过")

        # 5. API安全测试
        if self.dimensions[ScanDimension.API_SECURITY.value]['enabled'] and api_endpoints:
            results['api_security'] = self._scan_api_security(api_endpoints)
            update_progress("API安全测试", "完成")
        else:
            results['api_security'] = {"skipped": True, "reason": "未提供API端点"}
            update_progress("API安全测试", "跳过")

        # 6. 硬编码敏感信息检测
        if self.dimensions[ScanDimension.HARDCODED_SECRETS.value]['enabled'] and code:
            results['secrets'] = self._scan_hardcoded_secrets(code, file_path)
            update_progress("硬编码检测", "完成")
        else:
            results['secrets'] = {"skipped": True, "reason": "未提供源代码"}
            update_progress("硬编码检测", "跳过")

        # 7. SOC安全运营评估
        if self.dimensions[ScanDimension.SOC_INTEGRATION.value]['enabled']:
            results['soc'] = self._assess_soc(results)
            update_progress("SOC安全运营", "完成")

        # 计算综合安全评分
        overall_score = self._calculate_overall_score(results)
        measured = self._calculate_measured_score(results)
        security_level = self._score_to_level(overall_score)

        # 汇总所有发现
        all_findings = self._aggregate_findings(results)

        # 生成报告
        report = {
            "scan_type": "full_security_scan",
            "scanned_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + __version__,
            "dimensions_scanned": total_dimensions,
            "dimensions_completed": completed,
            "overall_security_score": overall_score,
            "measured_security_score": measured["score"],
            "score_scope": {
                "measured_dimensions": measured["dimensions"],
                "excluded_dimensions": measured["excluded"],
                "note": "measured_security_score 只统计真跑维度；overall_security_score 另含"
                        "自报分（static）与示意分（rasp）维度，两者不可混用、不可对外当作同一口径",
            },
            "security_level": security_level.value,
            "dimension_scores": self._calculate_dimension_scores(results),
            "results": results,
            "total_findings": len(all_findings),
            "findings_by_severity": self._count_by_severity(all_findings),
            "top_findings": sorted(
                all_findings,
                key=lambda x: {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}.get(x.get("severity", "info"), 5)
            )[:20],
            "recommendations": self._generate_recommendations(results, overall_score),
            "improvement_plan": self._generate_improvement_plan(results),
        }

        self.scan_history.append({
            "timestamp": report["scanned_at"],
            "score": overall_score,
            "level": security_level.value,
            "findings": len(all_findings),
        })

        return report

    def _scan_static(self, scan_data: Dict) -> Dict:
        """静态检测结果处理"""
        issues = scan_data.get("issues", [])
        by_severity = defaultdict(int)
        for issue in issues:
            by_severity[issue.get("severity", "low")] += 1

        score = scan_data.get("compliance_score", 80)
        if isinstance(score, str):
            try:
                score = float(score)
            except:
                score = 80

        return {
            "score": min(100, score),
            "measured": False,
            "score_source": "compliance_score(user input, default 80)",
            "issues_count": len(issues),
            "by_severity": dict(by_severity),
            "platform": scan_data.get("platform", "unknown"),
            "app_name": scan_data.get("app_name", ""),
        }

    def _assess_rasp(self, scan_data: Dict) -> Dict:
        """RASP 示意分（不是运行时实测）"""
        rasp = self._modules.get('rasp')
        if not rasp:
            return {"score": None, "measured": False, "skipped": True,
                    "reason": "RASP 模块不可用"}

        # 基于静态扫描结果评估RASP需求
        issues = scan_data.get("issues", [])
        high_risk_behaviors = sum(1 for i in issues if i.get("severity") in ["high", "critical"])

        # 评估RASP规则覆盖
        rules_count = len(rasp.rules) if hasattr(rasp, 'rules') else 10

        # 计算RASP保护评分
        base_score = 70
        if high_risk_behaviors > 5:
            base_score -= 10  # 高危行为多，需要更强的RASP
        if rules_count >= 10:
            base_score += 10  # 规则覆盖充分

        return {
            "score": min(100, base_score),
            "measured": False,
            "method": "heuristic_from_findings",
            "basis": "按传入静态结果的高危条目数与本地 RASP 规则条数推算，未接入目标应用的运行时数据",
            "rules_count": rules_count,
            "high_risk_behaviors": high_risk_behaviors,
            "recommendation": "建议集成RASP SDK到应用中，实现运行时自我保护",
            "supported_platforms": ["Android", "iOS"],
        }

    def _scan_code_audit(self, code: str, file_path: str) -> Dict:
        """深度代码审计"""
        auditor = self._modules.get('code_audit')
        if not auditor:
            return {"score": 50, "error": "代码审计模块不可用"}

        result = auditor.audit(code, "java", file_path or "inline")
        risk_score = result.get("summary", {}).get("risk_score", 0)
        if not isinstance(risk_score, (int, float)):
            risk_score = 0
        return {
            # 审计模块给的是"风险分"（越高越危险），这里是"安全分"（越高越安全），方向必须反过来。
            # 2026-12-05 前这里直接把 risk_score 当 score 用，等于越危险分越高。
            "score": max(0.0, min(100.0, 100 - risk_score)),
            "risk_score": risk_score,
            "vulnerabilities_count": len(result.get("vulnerabilities", [])),
            "by_severity": result.get("summary", {}).get("by_severity", {}),
            "by_type": result.get("summary", {}).get("by_type", {}),
            "taint_flows": result.get("taint_analysis", {}).get("taint_flows_count", 0),
            "vulnerabilities": result.get("vulnerabilities", [])[:10],
        }

    def _scan_vulnerabilities(self, scan_data: Dict, packages: List[str]) -> Dict:
        """漏洞扫描"""
        scanner = self._modules.get('vulnerability')
        if not scanner:
            return {"score": 50, "error": "漏洞扫描模块不可用"}

        result = scanner.scan(scan_data, packages)
        return {
            "score": 100 - result.get("risk_score", 0),
            "vulnerabilities_count": result.get("vulnerabilities_count", 0),
            "by_severity": result.get("by_severity", {}),
            "components_count": result.get("components_count", 0),
            "vulnerable_components": result.get("vulnerable_components", []),
            "vulnerabilities": result.get("vulnerabilities", [])[:10],
        }

    def _scan_api_security(self, api_endpoints: List[Dict]) -> Dict:
        """API安全测试"""
        tester = self._modules.get('api_security')
        if not tester:
            return {"score": 50, "error": "API安全测试模块不可用"}

        all_findings = []
        total_score = 0
        for ep_data in api_endpoints:
            from scanner.api_security_tester import APIEndpoint
            endpoint = APIEndpoint(
                url=ep_data.get("url", ""),
                method=ep_data.get("method", "GET"),
                headers=ep_data.get("headers", {}),
            )
            result = tester.scan_endpoint(endpoint)
            all_findings.extend(result.get("findings", []))
            total_score += result.get("security_score", 80)

        avg_score = total_score / len(api_endpoints) if api_endpoints else 80
        by_severity = defaultdict(int)
        for f in all_findings:
            by_severity[f.get("severity", "info")] += 1

        return {
            "score": avg_score,
            "endpoints_tested": len(api_endpoints),
            "findings_count": len(all_findings),
            "by_severity": dict(by_severity),
            "owasp_api_top10": tester.test_results if hasattr(tester, 'test_results') else {},
        }

    def _scan_hardcoded_secrets(self, code: str, file_path: str) -> Dict:
        """硬编码敏感信息检测"""
        detector = self._modules.get('secrets')
        if not detector:
            return {"score": 50, "error": "硬编码检测模块不可用"}

        findings = detector.scan_code(code, file_path or "inline")
        critical_count = sum(1 for f in findings if f.get("severity") == "critical")
        high_count = sum(1 for f in findings if f.get("severity") == "high")

        # 计算评分：每个critical扣15分，high扣8分
        score = 100 - critical_count * 15 - high_count * 8
        score = max(0, score)

        by_severity = defaultdict(int)
        for f in findings:
            by_severity[f.get("severity", "info")] += 1

        return {
            "score": score,
            "findings_count": len(findings),
            "by_severity": dict(by_severity),
            "by_type": dict(detector.scan_stats),
            "findings": findings[:10],
        }

    def _assess_soc(self, results: Dict) -> Dict:
        """SOC 就绪度评估。

        本工具没有 SOC/SIEM 对接模块（`_init_modules` 从未注册 'soc'），所以不再给出
        任何"能力已具备"的布尔值。2026-12-05 之前这里写死了 cef_export / syslog_export /
        webhook_alerts / incident_response / compliance_reporting = True，代码里一个都没实现。
        """
        soc = self._modules.get('soc')
        if not soc:
            return {
                "score": None, "measured": False, "skipped": True,
                "reason": "未接入 SOC/SIEM（本工具无该模块）",
                "capabilities_implemented": False,
            }

        # 基于其他维度的结果评估 SOC 需求（仍是推算，不是实测）
        total_critical = 0
        total_high = 0
        for dim, result in results.items():
            if isinstance(result, dict):
                by_sev = result.get("by_severity", {})
                total_critical += by_sev.get("critical", 0)
                total_high += by_sev.get("high", 0)

        base_score = 60
        if total_critical > 0:
            base_score -= 15
        if total_high > 5:
            base_score -= 10

        stats = soc.get_stats() if hasattr(soc, 'get_stats') else {}
        if stats.get("syslog_outputs", 0) > 0:
            base_score += 10
        if stats.get("webhook_outputs", 0) > 0:
            base_score += 5
        if stats.get("hunt_queries", 0) > 0:
            base_score += 10

        caps = {}
        for name in ("cef_export", "syslog_export", "webhook_alerts",
                     "incident_response", "compliance_reporting", "threat_hunting"):
            caps[name] = bool(getattr(soc, name, False) or stats.get(name, False))

        return {
            "score": min(100, base_score),
            "measured": False,
            "method": "readiness_from_findings",
            "critical_findings": total_critical,
            "high_findings": total_high,
            "soc_capabilities": caps,
            "capabilities_implemented": any(caps.values()),
            "recommendation": "建议配置Syslog/Webhook输出到SIEM平台，建立安全运营流程",
        }

    def _calculate_dimension_scores(self, results: Dict) -> Dict:
        """计算各维度评分（带 mode：真扫描 / 自报分 / 示意分 / 需外部输入 / 未接入）"""
        scores = {}
        for dim_key, dim_info in self.dimensions.items():
            result = results.get(dim_key, {})
            if isinstance(result, dict):
                score = result.get("score")
                if isinstance(score, (int, float)):
                    scores[dim_key] = {
                        "name": dim_info["name"],
                        "score": round(score, 1),
                        "weight": dim_info["weight"],
                        "enabled": dim_info["enabled"],
                        "mode": dim_info.get("mode", "scan"),
                        "mode_label": dim_info.get("mode_label", "真扫描"),
                        "measured": result.get("measured", True) is not False,
                    }
        return scores

    def _calculate_overall_score(self, results: Dict) -> float:
        """计算综合安全评分（加权平均）"""
        total_weight = 0
        weighted_sum = 0

        for dim_key, dim_info in self.dimensions.items():
            if not dim_info['enabled']:
                continue
            result = results.get(dim_key, {})
            if isinstance(result, dict) and not result.get("skipped", False):
                score = result.get("score", 0)
                if isinstance(score, (int, float)):
                    total_weight += dim_info['weight']
                    weighted_sum += score * dim_info['weight']

        if total_weight == 0:
            return 0
        return round(weighted_sum / total_weight, 1)

    def _calculate_measured_score(self, results: Dict) -> Dict:
        """只统计"真跑"的维度：measured 不为 False、且未跳过。

        对外讲"安全评分"应当只引这个数；overall_security_score 里掺着自报分与示意分。
        """
        total_weight = 0
        weighted_sum = 0
        used: List[str] = []
        excluded: List[str] = []
        for dim_key, dim_info in self.dimensions.items():
            if not dim_info['enabled']:
                continue
            result = results.get(dim_key, {})
            if (not isinstance(result, dict) or result.get("skipped", False)
                    or result.get("measured") is False):
                excluded.append(dim_key)
                continue
            score = result.get("score")
            if isinstance(score, (int, float)):
                total_weight += dim_info['weight']
                weighted_sum += score * dim_info['weight']
                used.append(dim_key)
            else:
                excluded.append(dim_key)
        if total_weight == 0:
            return {"score": None, "dimensions": [], "excluded": excluded, "weight": 0}
        return {
            "score": round(weighted_sum / total_weight, 1),
            "dimensions": used,
            "excluded": excluded,
            "weight": total_weight,
        }

    @staticmethod
    def _score_to_level(score: float) -> SecurityLevel:
        if score >= 90:
            return SecurityLevel.EXCELLENT
        elif score >= 75:
            return SecurityLevel.GOOD
        elif score >= 60:
            return SecurityLevel.FAIR
        elif score >= 40:
            return SecurityLevel.POOR
        else:
            return SecurityLevel.CRITICAL

    def _aggregate_findings(self, results: Dict) -> List[Dict]:
        """聚合所有维度的发现"""
        all_findings = []
        for dim_key, result in results.items():
            if not isinstance(result, dict):
                continue
            # 从各维度提取发现
            for key in ["vulnerabilities", "findings", "issues"]:
                items = result.get(key, [])
                if isinstance(items, list):
                    for item in items:
                        if isinstance(item, dict):
                            item['dimension'] = dim_key
                            all_findings.append(item)
        return all_findings

    @staticmethod
    def _count_by_severity(findings: List[Dict]) -> Dict:
        counts = defaultdict(int)
        for f in findings:
            counts[f.get("severity", "info")] += 1
        return dict(counts)

    def _generate_recommendations(self, results: Dict, overall_score: float) -> List[str]:
        """生成安全建议"""
        recommendations = []

        # 基于各维度评分生成建议
        dim_scores = self._calculate_dimension_scores(results)
        for dim_key, dim_info in dim_scores.items():
            if dim_info['score'] < 60:
                recommendations.append(f"【{dim_info['name']}】评分仅{dim_info['score']}分，需要重点改进")

        # 通用建议
        if overall_score < 75:
            recommendations.append("【整体】综合安全评分较低，建议制定系统性的安全改进计划")
        elif overall_score < 90:
            recommendations.append("【整体】安全状况良好，建议持续关注高危问题并定期扫描")
        else:
            recommendations.append("【整体】安全状况优秀，建议保持现有安全实践并定期复扫")

        return recommendations

    def _generate_improvement_plan(self, results: Dict) -> List[Dict]:
        """生成改进计划"""
        plan = []
        dim_scores = self._calculate_dimension_scores(results)

        # 按评分从低到高排序，优先改进低分维度
        sorted_dims = sorted(dim_scores.items(), key=lambda x: x[1]['score'])

        for priority, (dim_key, dim_info) in enumerate(sorted_dims, 1):
            if dim_info['score'] >= 80:
                continue  # 高分维度不需要改进计划

            actions = {
                "static": "修复静态检测发现的隐私合规问题，重点关注高危权限和敏感数据收集",
                "rasp": "集成RASP SDK到应用中，配置运行时保护规则，实现实时行为监控和拦截",
                "code_audit": "修复深度代码审计发现的漏洞，重点关注注入类漏洞和硬编码凭证",
                "vulnerability": "升级存在已知漏洞的第三方组件，建立SBOM和组件漏洞监控机制",
                "api_security": "修复API安全问题，实施认证授权、输入验证、速率限制和安全头",
                "secrets": "移除代码中的硬编码敏感信息，使用密钥管理服务或环境变量管理凭证",
                "soc": "配置Syslog/Webhook输出到SIEM平台，建立威胁狩猎和事件响应流程",
            }

            plan.append({
                "priority": priority,
                "dimension": dim_key,
                "dimension_name": dim_info['name'],
                "current_score": dim_info['score'],
                "target_score": 80,
                "action": actions.get(dim_key, "改进该维度的安全状况"),
                "estimated_effort": "高" if dim_info['score'] < 40 else ("中" if dim_info['score'] < 60 else "低"),
            })

        return plan

    def get_trend_analysis(self) -> Dict:
        """获取安全趋势分析"""
        if len(self.scan_history) < 2:
            return {"trend": "insufficient_data", "message": "需要至少2次扫描才能分析趋势"}

        first = self.scan_history[0]
        last = self.scan_history[-1]
        score_change = last['score'] - first['score']

        if score_change > 5:
            trend = "improving"
            description = f"安全评分提升了{score_change:.1f}分，安全状况在改善"
        elif score_change < -5:
            trend = "declining"
            description = f"安全评分下降了{abs(score_change):.1f}分，需要关注安全状况"
        else:
            trend = "stable"
            description = "安全评分基本稳定"

        return {
            "trend": trend,
            "description": description,
            "score_change": round(score_change, 1),
            "first_scan": first,
            "last_scan": last,
            "total_scans": len(self.scan_history),
            "history": self.scan_history,
        }

    def get_dimension_config(self) -> Dict:
        """获取维度配置（含真实身份 mode，页面据此标注三态）"""
        return {dim: {"name": info["name"], "weight": info["weight"], "enabled": info["enabled"],
                      "mode": info.get("mode", "scan"),
                      "mode_label": info.get("mode_label", "真扫描"),
                      "note": info.get("note", "")}
                for dim, info in self.dimensions.items()}

    def configure_dimension(self, dim_key: str, enabled: bool = None, weight: int = None):
        """配置扫描维度"""
        if dim_key in self.dimensions:
            if enabled is not None:
                self.dimensions[dim_key]['enabled'] = enabled
            if weight is not None:
                self.dimensions[dim_key]['weight'] = weight


# 全局单例
_aggregator_instance = None


def get_security_aggregator() -> SecurityAggregator:
    """获取全局安全聚合器实例"""
    global _aggregator_instance
    if _aggregator_instance is None:
        _aggregator_instance = SecurityAggregator()
    return _aggregator_instance
