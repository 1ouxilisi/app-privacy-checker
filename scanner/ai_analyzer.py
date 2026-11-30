#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v18 AI智能分析引擎
功能：扫描结果智能解读、风险优先级排序、整改建议生成、合规趋势分析、报告摘要
设计原则：离线可用（基于规则+模板），可选接入大模型API获得更智能分析
"""
import os
import sys
import json
import re
import logging
from datetime import datetime
from typing import Dict, List, Optional, Tuple
from collections import defaultdict

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
logger = logging.getLogger(__name__)


class AIAnalyzer:
    """AI智能分析器"""

    def __init__(self, config: Dict = None):
        self.config = config or {}
        self.llm_enabled = self.config.get("llm_enabled", False)
        self.llm_provider = self.config.get("llm_provider", "doubao")
        self.llm_api_key = self.config.get("llm_api_key", "")
        self.llm_model = self.config.get("llm_model", "doubao-pro")
        self._cache = {}

    # ==================== 核心分析入口 ====================

    def analyze(self, scan_result: Dict) -> Dict:
        """
        对扫描结果进行完整AI分析
        :param scan_result: 完整扫描结果（含scan_data/results/summary）
        :return: AI分析结果
        """
        scan_id = scan_result.get("scan_id", "unknown")
        if scan_id in self._cache:
            return self._cache[scan_id]

        logger.info(f"[AI分析] 开始分析: {scan_id}")

        results = scan_result.get("results", [])
        summary = scan_result.get("summary", {})
        scan_data = scan_result.get("scan_data", {})
        basic_info = scan_data.get("basic_info", {})

        analysis = {
            "scan_id": scan_id,
            "app_name": basic_info.get("app_name", basic_info.get("package_name", "未知应用")),
            "package_name": basic_info.get("package_name", ""),
            "version": basic_info.get("version_name", ""),
            "analyzed_at": datetime.now().isoformat(),
            "overall_assessment": self._generate_overall_assessment(summary, results),
            "risk_priority": self._prioritize_risks(results),
            "remediation_plan": self._generate_remediation_plan(results),
            "compliance_trend": self._analyze_compliance_trend(results, summary),
            "executive_summary": self._generate_executive_summary(summary, results, basic_info),
            "category_analysis": self._analyze_by_category(results),
            "llm_enhanced": False
        }

        # 如果启用了大模型，进行增强分析
        if self.llm_enabled and self.llm_api_key:
            try:
                llm_analysis = self._llm_enhanced_analysis(scan_result)
                if llm_analysis:
                    analysis["llm_enhanced"] = True
                    analysis["llm_insights"] = llm_analysis
                    logger.info(f"[AI分析] 大模型增强分析完成")
            except Exception as e:
                logger.warning(f"[AI分析] 大模型增强分析失败，使用离线分析: {e}")

        self._cache[scan_id] = analysis
        logger.info(f"[AI分析] 分析完成: {scan_id}, 风险项{len(analysis['risk_priority'])}个")
        return analysis

    # ==================== 整体评估 ====================

    def _generate_overall_assessment(self, summary: Dict, results: List) -> Dict:
        """生成整体合规评估"""
        total = summary.get("total", len(results))
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)

        # 计算合规得分（0-100，问题越少分越高）
        if total == 0:
            score = 95
            level = "优秀"
            verdict = "该应用隐私合规状况优秀，未检测到明显的隐私合规问题。"
        else:
            # 加权扣分：高危扣10分，中危扣5分，低危扣2分
            deduction = high * 10 + medium * 5 + low * 2
            score = max(0, 100 - deduction)
            if score >= 85:
                level = "良好"
                verdict = "该应用隐私合规状况良好，存在少量中低风险问题，建议逐步整改。"
            elif score >= 60:
                level = "一般"
                verdict = "该应用存在较多隐私合规问题，需要重点整改高危和中风险项。"
            else:
                level = "较差"
                verdict = "该应用存在严重隐私合规风险，必须立即整改高危问题，否则可能面临监管处罚。"

        return {
            "score": score,
            "level": level,
            "verdict": verdict,
            "total_issues": total,
            "high_risk": high,
            "medium_risk": medium,
            "low_risk": low,
            "recommendation": self._get_score_recommendation(score)
        }

    def _get_score_recommendation(self, score: int) -> str:
        """根据得分给出建议"""
        if score >= 85:
            return "保持现有合规水平，定期复查，关注最新监管要求变化。"
        elif score >= 70:
            return "建议在1个月内完成中风险项整改，低风险项可纳入日常迭代优化。"
        elif score >= 50:
            return "建议在2周内完成高危项整改，1个月内完成中风险项整改，安排专项合规审查。"
        else:
            return "立即暂停应用更新或上架，3个工作日内完成高危项整改，聘请专业合规顾问进行全面审查。"

    # ==================== 风险优先级排序 ====================

    def _prioritize_risks(self, results: List) -> List[Dict]:
        """
        风险优先级排序
        排序依据：严重度 > 法律风险 > 影响范围 > 修复难度
        """
        scored = []
        for issue in results:
            priority_score = self._calculate_priority_score(issue)
            scored.append({
                "id": issue.get("id"),
                "name": issue.get("name"),
                "risk_level": issue.get("risk_level"),
                "risk_level_cn": issue.get("risk_level_cn", issue.get("risk_level")),
                "type": issue.get("type"),
                "priority_score": priority_score,
                "priority_level": self._score_to_priority(priority_score),
                "estimated_fix_time": self._estimate_fix_time(issue),
                "legal_risk": self._assess_legal_risk(issue),
                "description": issue.get("description", "")[:200]
            })

        # 按优先级分数降序排列
        scored.sort(key=lambda x: x["priority_score"], reverse=True)
        return scored

    def _calculate_priority_score(self, issue: Dict) -> int:
        """计算单条问题的优先级分数（0-100）"""
        score = 0
        risk_level = issue.get("risk_level", "low")

        # 严重度权重（0-50分）
        level_weights = {"critical": 50, "high": 40, "medium": 25, "low": 10, "info": 5}
        score += level_weights.get(risk_level, 10)

        # 法律风险权重（0-30分）
        legal_basis = issue.get("legal_basis", "")
        if any(kw in legal_basis for kw in ["个人信息保护法", "第五十五条", "第六十六条"]):
            score += 30  # 个保法核心条款，罚款最高5000万
        elif any(kw in legal_basis for kw in ["数据安全法", "网络安全法"]):
            score += 20
        elif legal_basis:
            score += 10

        # 影响范围权重（0-20分）
        issue_type = issue.get("type", "")
        if issue_type == "permission":
            score += 20  # 权限问题影响所有用户
        elif issue_type == "api":
            score += 15
        elif issue_type == "string":
            score += 10
        else:
            score += 5

        return min(100, score)

    def _score_to_priority(self, score: int) -> str:
        """分数转优先级等级"""
        if score >= 80:
            return "P0-紧急"
        elif score >= 60:
            return "P1-高"
        elif score >= 40:
            return "P2-中"
        else:
            return "P3-低"

    def _estimate_fix_time(self, issue: Dict) -> str:
        """估算修复时间"""
        risk_level = issue.get("risk_level", "low")
        issue_type = issue.get("type", "")

        if risk_level == "critical":
            return "1-3天"
        elif risk_level == "high":
            if issue_type == "permission":
                return "3-5天"
            elif issue_type == "api":
                return "5-7天"
            else:
                return "3-7天"
        elif risk_level == "medium":
            return "1-2周"
        else:
            return "纳入日常迭代"

    def _assess_legal_risk(self, issue: Dict) -> str:
        """评估法律风险"""
        legal_basis = issue.get("legal_basis", "")
        risk_level = issue.get("risk_level", "low")

        if risk_level == "critical" or "第六十六条" in legal_basis:
            return "极高 - 可能面临5000万元以下或上一年度营业额5%罚款"
        elif risk_level == "high":
            return "高 - 可能面临监管约谈、责令整改、应用下架"
        elif risk_level == "medium":
            return "中 - 可能面临用户投诉、监管关注"
        else:
            return "低 - 合规优化建议，无直接法律风险"

    # ==================== 整改计划 ====================

    def _generate_remediation_plan(self, results: List) -> Dict:
        """生成整改计划"""
        # 按优先级分组
        phases = {"立即整改（P0）": [], "短期整改（P1）": [], "中期整改（P2）": [], "长期优化（P3）": []}

        for issue in results:
            priority_score = self._calculate_priority_score(issue)
            priority = self._score_to_priority(priority_score)

            remediation = {
                "id": issue.get("id"),
                "name": issue.get("name"),
                "risk_level": issue.get("risk_level_cn", issue.get("risk_level")),
                "suggestion": issue.get("suggestion", "建议参考相关法律法规要求进行整改。")[:300],
                "estimated_time": self._estimate_fix_time(issue)
            }

            if priority.startswith("P0"):
                phases["立即整改（P0）"].append(remediation)
            elif priority.startswith("P1"):
                phases["短期整改（P1）"].append(remediation)
            elif priority.startswith("P2"):
                phases["中期整改（P2）"].append(remediation)
            else:
                phases["长期优化（P3）"].append(remediation)

        # 生成整改时间线
        timeline = []
        if phases["立即整改（P0）"]:
            timeline.append({"phase": "第一阶段（立即-1周内）", "focus": "高危紧急问题",
                             "count": len(phases["立即整改（P0）"]),
                             "deliverable": "完成所有P0级问题整改，提交整改报告"})
        if phases["短期整改（P1）"]:
            timeline.append({"phase": "第二阶段（1-4周）", "focus": "高风险问题",
                             "count": len(phases["短期整改（P1）"]),
                             "deliverable": "完成所有P1级问题整改，更新隐私政策"})
        if phases["中期整改（P2）"]:
            timeline.append({"phase": "第三阶段（1-3个月）", "focus": "中风险问题",
                             "count": len(phases["中期整改（P2）"]),
                             "deliverable": "完成所有P2级问题整改，建立合规自查机制"})
        if phases["长期优化（P3）"]:
            timeline.append({"phase": "第四阶段（持续）", "focus": "低风险优化",
                             "count": len(phases["长期优化（P3）"]),
                             "deliverable": "纳入日常迭代，持续优化合规水平"})

        return {
            "phases": phases,
            "timeline": timeline,
            "total_items": len(results),
            "estimated_total_effort": self._estimate_total_effort(results)
        }

    def _estimate_total_effort(self, results: List) -> str:
        """估算总整改工作量"""
        high = sum(1 for r in results if r.get("risk_level") == "high")
        medium = sum(1 for r in results if r.get("risk_level") == "medium")
        low = sum(1 for r in results if r.get("risk_level") == "low")

        # 估算人天：高危2天/个，中危0.5天/个，低危0.1天/个
        days = high * 2 + medium * 0.5 + low * 0.1
        if days < 1:
            return "小于1人天"
        elif days < 5:
            return f"约{days:.1f}人天（1周内）"
        elif days < 20:
            return f"约{days:.1f}人天（1个月内）"
        else:
            return f"约{days:.1f}人天（需专项团队）"

    # ==================== 合规趋势分析 ====================

    def _analyze_compliance_trend(self, results: List, summary: Dict) -> Dict:
        """分析合规趋势和薄弱环节"""
        # 按类型统计
        by_type = defaultdict(int)
        by_category = defaultdict(int)

        for issue in results:
            itype = issue.get("type", "unknown")
            by_type[itype] += 1

            # 分类
            name = issue.get("name", "")
            if any(kw in name for kw in ["权限", "permission", "收集"]):
                by_category["个人信息收集"] += 1
            elif any(kw in name for kw in ["存储", "保存", "加密"]):
                by_category["数据存储安全"] += 1
            elif any(kw in name for kw in ["传输", "网络", "http"]):
                by_category["数据传输安全"] += 1
            elif any(kw in name for kw in ["共享", "提供", "第三方", "SDK"]):
                by_category["第三方数据共享"] += 1
            elif any(kw in name for kw in ["删除", "注销", "撤回"]):
                by_category["用户权利保障"] += 1
            elif any(kw in name for kw in ["政策", "告知", "同意"]):
                by_category["知情同意"] += 1
            else:
                by_category["其他"] += 1

        # 找出最薄弱的3个环节
        weakest = sorted(by_category.items(), key=lambda x: -x[1])[:3]

        # 行业对标（模拟数据）
        total = summary.get("total", len(results))
        high = summary.get("high", 0)
        high_ratio = high / total if total > 0 else 0

        if high_ratio < 0.1:
            industry_position = "优于行业平均水平（行业平均高危占比约15-20%）"
        elif high_ratio < 0.2:
            industry_position = "接近行业平均水平"
        else:
            industry_position = "低于行业平均水平，需重点改进"

        return {
            "by_type": dict(by_type),
            "by_category": dict(by_category),
            "weakest_links": [{"category": k, "count": v} for k, v in weakest],
            "high_risk_ratio": round(high_ratio, 4),
            "industry_position": industry_position,
            "improvement_direction": self._get_improvement_direction(by_category)
        }

    def _get_improvement_direction(self, by_category: Dict) -> List[str]:
        """给出改进方向建议"""
        directions = []
        if by_category.get("个人信息收集", 0) > 0:
            directions.append("精简权限申请，遵循最小必要原则，移除与功能无关的权限")
        if by_category.get("数据存储安全", 0) > 0:
            directions.append("对存储的个人信息进行加密，建立数据访问审计日志")
        if by_category.get("数据传输安全", 0) > 0:
            directions.append("全部使用HTTPS加密传输，禁用明文HTTP接口")
        if by_category.get("第三方数据共享", 0) > 0:
            directions.append("梳理第三方SDK数据共享情况，在隐私政策中明确披露")
        if by_category.get("用户权利保障", 0) > 0:
            directions.append("完善用户个人信息查询、更正、删除、注销账号功能")
        if by_category.get("知情同意", 0) > 0:
            directions.append("更新隐私政策，确保告知充分、同意明确，避免默认勾选")
        if not directions:
            directions.append("保持现有合规水平，定期进行合规自查")
        return directions

    # ==================== 高管摘要 ====================

    def _generate_executive_summary(self, summary: Dict, results: List, basic_info: Dict) -> Dict:
        """生成高管可读的执行摘要"""
        total = summary.get("total", len(results))
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)
        app_name = basic_info.get("app_name", basic_info.get("package_name", "该应用"))

        # 生成一句话摘要
        if total == 0:
            one_liner = f"{app_name}隐私合规状况优秀，未检测到隐私合规问题。"
        elif high == 0 and medium == 0:
            one_liner = f"{app_name}未发现高危和中风险问题，仅存在{low}项低风险优化建议。"
        elif high > 0:
            one_liner = f"{app_name}存在{high}项高危隐私合规问题，需立即整改，否则可能面临监管处罚风险。"
        else:
            one_liner = f"{app_name}存在{medium}项中风险和{low}项低风险问题，建议在1个月内完成整改。"

        # 关键数据
        key_metrics = [
            {"label": "合规评分", "value": f"{max(0, 100 - high*10 - medium*5 - low*2)}/100"},
            {"label": "问题总数", "value": str(total)},
            {"label": "高危问题", "value": str(high)},
            {"label": "中危问题", "value": str(medium)},
            {"label": "低危问题", "value": str(low)},
            {"label": "预估整改工作量", "value": self._estimate_total_effort(results)}
        ]

        # 决策建议
        if high > 0:
            decision = "建议立即启动专项整改，优先处理高危问题，整改完成后重新检测。"
        elif medium > 3:
            decision = "建议安排合规专项整改，1个月内完成中风险项处理。"
        elif total > 0:
            decision = "建议将低风险项纳入日常产品迭代，持续优化合规水平。"
        else:
            decision = "建议保持现有合规管理机制，每季度进行一次合规复查。"

        return {
            "one_liner": one_liner,
            "key_metrics": key_metrics,
            "decision_recommendation": decision,
            "target_audience": "产品负责人/合规负责人/管理层"
        }

    # ==================== 分类分析 ====================

    def _analyze_by_category(self, results: List) -> List[Dict]:
        """按合规维度分类分析"""
        categories = {
            "个人信息收集": {"keywords": ["权限", "收集", "permission", "最小必要"], "items": []},
            "知情同意": {"keywords": ["政策", "告知", "同意", "privacy"], "items": []},
            "数据存储安全": {"keywords": ["存储", "保存", "加密", "encrypt"], "items": []},
            "数据传输安全": {"keywords": ["传输", "网络", "http", "ssl", "tls"], "items": []},
            "第三方数据共享": {"keywords": ["共享", "提供", "第三方", "sdk", "分享"], "items": []},
            "用户权利保障": {"keywords": ["删除", "注销", "撤回", "查询", "更正"], "items": []},
            "安全漏洞": {"keywords": ["漏洞", "硬编码", "密钥", "密码", "vuln"], "items": []},
            "其他合规要求": {"keywords": [], "items": []}
        }

        for issue in results:
            name = issue.get("name", "") + issue.get("description", "")
            matched = False
            for cat_name, cat_info in categories.items():
                if cat_name == "其他合规要求":
                    continue
                if any(kw.lower() in name.lower() for kw in cat_info["keywords"]):
                    cat_info["items"].append({"id": issue.get("id"), "name": issue.get("name"),
                                               "risk_level": issue.get("risk_level_cn", issue.get("risk_level"))})
                    matched = True
                    break
            if not matched:
                categories["其他合规要求"]["items"].append({"id": issue.get("id"), "name": issue.get("name"),
                                                              "risk_level": issue.get("risk_level_cn", issue.get("risk_level"))})

        # 生成摘要
        category_summary = []
        for cat_name, cat_info in categories.items():
            items = cat_info["items"]
            if not items:
                continue
            high_count = sum(1 for i in items if i["risk_level"] in ["高危", "high", "critical"])
            category_summary.append({
                "category": cat_name,
                "count": len(items),
                "high_count": high_count,
                "risk_level": "高" if high_count > 0 else ("中" if len(items) > 3 else "低"),
                "items": items[:5]  # 最多显示5个
            })

        category_summary.sort(key=lambda x: x["count"], reverse=True)
        return category_summary

    # ==================== 大模型增强分析（可选） ====================

    def _llm_enhanced_analysis(self, scan_result: Dict) -> Optional[Dict]:
        """
        使用大模型进行增强分析
        支持豆包/OpenAI/通义千问等
        """
        if not self.llm_api_key:
            return None

        # 构建提示词
        results = scan_result.get("results", [])
        summary = scan_result.get("summary", {})
        basic_info = scan_result.get("scan_data", {}).get("basic_info", {})

        # 精简数据，避免超出token限制
        simplified_results = []
        for r in results[:30]:  # 最多取30条
            simplified_results.append({
                "id": r.get("id"),
                "name": r.get("name"),
                "risk_level": r.get("risk_level"),
                "description": r.get("description", "")[:200],
                "legal_basis": r.get("legal_basis", "")[:100]
            })

        prompt = f"""
你是一位资深的移动应用隐私合规专家，请对以下App扫描结果进行深度分析。

应用信息：
- 名称：{basic_info.get('app_name', '未知')}
- 包名：{basic_info.get('package_name', '未知')}
- 版本：{basic_info.get('version_name', '未知')}

扫描结果摘要：
- 总问题数：{summary.get('total', len(results))}
- 高危：{summary.get('high', 0)}
- 中危：{summary.get('medium', 0)}
- 低危：{summary.get('low', 0)}

问题清单：
{json.dumps(simplified_results, ensure_ascii=False, indent=2)}

请输出以下分析（JSON格式）：
1. overall_verdict: 一句话整体评价（50字以内）
2. key_risks: 3个最关键的风险点及原因
3. legal_exposure: 法律风险评估（可能面临的处罚类型和金额范围）
4. remediation_priority: 按优先级排序的Top5整改建议
5. industry_benchmark: 与同类应用相比的合规水平判断
6. long_term_strategy: 长期合规管理建议

请只输出JSON，不要输出其他内容。
"""

        try:
            # 调用大模型API（这里以豆包为例，实际使用时根据provider选择）
            response = self._call_llm_api(prompt)
            if response:
                # 尝试解析JSON
                try:
                    # 提取JSON部分（大模型可能输出markdown包裹的JSON）
                    json_match = re.search(r'\{[\s\S]*\}', response)
                    if json_match:
                        return json.loads(json_match.group())
                    return json.loads(response)
                except json.JSONDecodeError:
                    return {"raw_response": response[:2000]}
        except Exception as e:
            logger.warning(f"[AI分析] 大模型调用失败: {e}")
        return None

    def _call_llm_api(self, prompt: str) -> Optional[str]:
        """调用大模型API"""
        try:
            import urllib.request
            import urllib.error

            if self.llm_provider == "doubao":
                # 豆包API（火山引擎）
                url = "https://ark.cn-beijing.volces.com/api/v3/chat/completions"
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.llm_api_key}"
                }
                data = json.dumps({
                    "model": self.llm_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.3,
                    "max_tokens": 2000
                }).encode('utf-8')

                req = urllib.request.Request(url, data=data, headers=headers, method='POST')
                with urllib.request.urlopen(req, timeout=30) as resp:
                    result = json.loads(resp.read().decode('utf-8'))
                    return result.get("choices", [{}])[0].get("message", {}).get("content", "")

            elif self.llm_provider == "openai":
                url = "https://api.openai.com/v1/chat/completions"
                headers = {
                    "Content-Type": "application/json",
                    "Authorization": f"Bearer {self.llm_api_key}"
                }
                data = json.dumps({
                    "model": self.llm_model,
                    "messages": [{"role": "user", "content": prompt}],
                    "temperature": 0.3,
                    "max_tokens": 2000
                }).encode('utf-8')

                req = urllib.request.Request(url, data=data, headers=headers, method='POST')
                with urllib.request.urlopen(req, timeout=30) as resp:
                    result = json.loads(resp.read().decode('utf-8'))
                    return result.get("choices", [{}])[0].get("message", {}).get("content", "")

        except Exception as e:
            logger.warning(f"[AI分析] LLM API调用失败: {e}")
        return None


# 单例
_ai_analyzer = None


def get_ai_analyzer(config: Dict = None) -> AIAnalyzer:
    """获取AI分析器单例"""
    global _ai_analyzer
    if _ai_analyzer is None:
        _ai_analyzer = AIAnalyzer(config)
    return _ai_analyzer
