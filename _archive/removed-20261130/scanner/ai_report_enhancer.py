#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
v18 AI增强报告生成器
在现有报告基础上增加AI智能分析章节
支持Markdown/HTML/纯文本格式
"""
import os
import sys
import json
from datetime import datetime
from typing import Dict, Optional

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


class AIReportEnhancer:
    """AI增强报告生成器"""

    def __init__(self, config: Dict = None):
        self.config = config or {}

    def enhance_report(self, scan_result: Dict, format: str = "markdown") -> str:
        """
        生成AI增强报告
        :param scan_result: 完整扫描结果（含ai_analysis）
        :param format: 输出格式（markdown/html/text）
        :return: 增强报告内容
        """
        ai_analysis = scan_result.get("ai_analysis", {})
        if not ai_analysis:
            return ""

        if format == "markdown":
            return self._generate_markdown(ai_analysis, scan_result)
        elif format == "html":
            return self._generate_html(ai_analysis, scan_result)
        else:
            return self._generate_text(ai_analysis, scan_result)

    def _generate_markdown(self, ai: Dict, scan_result: Dict) -> str:
        """生成Markdown格式报告"""
        lines = []
        oa = ai.get("overall_assessment", {})

        lines.append("# AI智能分析报告")
        lines.append("")
        lines.append(f"> 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"> 应用：{ai.get('app_name', '未知')} ({ai.get('package_name', '')})")
        lines.append(f"> 版本：{ai.get('version', '未知')}")
        lines.append("")

        # 一、整体评估
        lines.append("## 一、整体合规评估")
        lines.append("")
        lines.append(f"**AI合规评分：{oa.get('score', '-')}/100**")
        lines.append(f"**合规等级：{oa.get('level', '-')}**")
        lines.append("")
        lines.append(f"{oa.get('verdict', '')}")
        lines.append("")
        lines.append(f"**整改建议：** {oa.get('recommendation', '')}")
        lines.append("")

        # 问题统计
        lines.append("| 风险等级 | 数量 |")
        lines.append("|----------|------|")
        lines.append(f"| 高危 | {oa.get('high_risk', 0)} |")
        lines.append(f"| 中危 | {oa.get('medium_risk', 0)} |")
        lines.append(f"| 低危 | {oa.get('low_risk', 0)} |")
        lines.append(f"| 总计 | {oa.get('total_issues', 0)} |")
        lines.append("")

        # 二、风险优先级
        rp = ai.get("risk_priority", [])
        if rp:
            lines.append("## 二、风险优先级排序")
            lines.append("")
            lines.append("| 优先级 | 规则ID | 问题名称 | 风险等级 | 预估修复时间 | 法律风险 |")
            lines.append("|--------|--------|----------|----------|-------------|----------|")
            for r in rp[:15]:
                lines.append(f"| {r.get('priority_level', '-')} | {r.get('id', '-')} | "
                             f"{r.get('name', '-')} | {r.get('risk_level_cn', r.get('risk_level', '-'))} | "
                             f"{r.get('estimated_fix_time', '-')} | {r.get('legal_risk', '-')[:50]} |")
            lines.append("")

        # 三、整改计划
        rp_plan = ai.get("remediation_plan", {})
        if rp_plan:
            lines.append("## 三、AI整改计划")
            lines.append("")
            lines.append(f"**预估总工作量：** {rp_plan.get('estimated_total_effort', '-')}")
            lines.append("")
            timeline = rp_plan.get("timeline", [])
            if timeline:
                lines.append("### 整改时间线")
                lines.append("")
                for phase in timeline:
                    lines.append(f"#### {phase.get('phase', '-')}")
                    lines.append(f"- **重点：** {phase.get('focus', '-')}（{phase.get('count', 0)}项）")
                    lines.append(f"- **交付物：** {phase.get('deliverable', '-')}")
                    lines.append("")

            phases = rp_plan.get("phases", {})
            if phases:
                lines.append("### 分阶段整改清单")
                lines.append("")
                for phase_name, items in phases.items():
                    if items:
                        lines.append(f"#### {phase_name}（{len(items)}项）")
                        lines.append("")
                        for item in items[:10]:
                            lines.append(f"- **{item.get('name', '-')}**（{item.get('risk_level', '-')}）："
                                         f"{item.get('suggestion', '')[:100]}")
                        lines.append("")

        # 四、合规趋势分析
        ct = ai.get("compliance_trend", {})
        if ct:
            lines.append("## 四、合规趋势与薄弱环节")
            lines.append("")
            lines.append(f"**行业对标：** {ct.get('industry_position', '-')}")
            lines.append(f"**高危问题占比：** {ct.get('high_risk_ratio', 0)*100:.1f}%")
            lines.append("")

            weakest = ct.get("weakest_links", [])
            if weakest:
                lines.append("### 最薄弱环节（Top 3）")
                lines.append("")
                for w in weakest:
                    lines.append(f"- **{w.get('category', '-')}**：{w.get('count', 0)}项问题")
                lines.append("")

            directions = ct.get("improvement_direction", [])
            if directions:
                lines.append("### 改进方向建议")
                lines.append("")
                for d in directions:
                    lines.append(f"- {d}")
                lines.append("")

        # 五、高管摘要
        es = ai.get("executive_summary", {})
        if es:
            lines.append("## 五、高管摘要")
            lines.append("")
            lines.append(f"> {es.get('one_liner', '-')}")
            lines.append("")

            metrics = es.get("key_metrics", [])
            if metrics:
                lines.append("### 关键指标")
                lines.append("")
                for m in metrics:
                    lines.append(f"- **{m.get('label', '-')}：** {m.get('value', '-')}")
                lines.append("")

            lines.append(f"**决策建议：** {es.get('decision_recommendation', '-')}")
            lines.append("")

        # 六、分类分析
        ca = ai.get("category_analysis", [])
        if ca:
            lines.append("## 六、合规维度分类分析")
            lines.append("")
            lines.append("| 合规维度 | 问题数 | 高危数 | 风险等级 |")
            lines.append("|----------|--------|--------|----------|")
            for c in ca:
                lines.append(f"| {c.get('category', '-')} | {c.get('count', 0)} | "
                             f"{c.get('high_count', 0)} | {c.get('risk_level', '-')} |")
            lines.append("")

        # 误报过滤
        fp = scan_result.get("fp_filter", {})
        if fp:
            lines.append("## 七、AI误报过滤")
            lines.append("")
            lines.append(f"{fp.get('summary', '-')}")
            lines.append("")
            stats = fp.get("stats", {})
            if stats:
                lines.append(f"- 高置信度检测结果：{stats.get('high_confidence', 0)}项")
                lines.append(f"- 可能误报：{stats.get('possible_fp', 0)}项")
                lines.append(f"- 疑似误报：{stats.get('likely_fp', 0)}项")
                lines.append("")

        lines.append("---")
        lines.append("")
        lines.append("*本报告由AI智能分析引擎自动生成，仅供参考，不构成法律意见。*")

        return "\n".join(lines)

    def _generate_html(self, ai: Dict, scan_result: Dict) -> str:
        """生成HTML格式报告（简化版）"""
        md_content = self._generate_markdown(ai, scan_result)
        # 简单的Markdown转HTML（实际使用时建议用markdown库）
        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <title>AI智能分析报告 - {ai.get('app_name', '')}</title>
    <style>
        body {{ font-family: -apple-system, sans-serif; max-width: 900px; margin: 0 auto; padding: 20px; line-height: 1.6; }}
        h1 {{ color: #667eea; border-bottom: 2px solid #667eea; padding-bottom: 10px; }}
        h2 {{ color: #764ba2; margin-top: 30px; }}
        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: left; }}
        th {{ background: #667eea; color: white; }}
        tr:nth-child(even) {{ background: #f9f9f9; }}
        blockquote {{ border-left: 4px solid #667eea; padding-left: 15px; color: #666; margin: 15px 0; }}
        .footer {{ margin-top: 40px; padding-top: 20px; border-top: 1px solid #ddd; color: #999; font-size: 12px; }}
    </style>
</head>
<body>
<pre style="white-space: pre-wrap; font-family: inherit;">{md_content}</pre>
</body>
</html>"""
        return html

    def _generate_text(self, ai: Dict, scan_result: Dict) -> str:
        """生成纯文本格式报告"""
        md = self._generate_markdown(ai, scan_result)
        # 简单去除Markdown标记
        import re
        text = re.sub(r'[#*>|]', '', md)
        text = re.sub(r'\n{3,}', '\n\n', text)
        return text


# 单例
_report_enhancer = None


def get_ai_report_enhancer(config: Dict = None) -> AIReportEnhancer:
    """获取AI报告增强器单例"""
    global _report_enhancer
    if _report_enhancer is None:
        _report_enhancer = AIReportEnhancer(config)
    return _report_enhancer
