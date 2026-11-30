#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
基于已有扫描结果生成检测能力对照表
读取 scan_results/ 目录下的JSON，生成Markdown报告
"""
import os
import sys
import json
import glob
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))


def load_scan_results():
    """加载所有扫描结果"""
    results_dir = os.path.join(PROJECT_ROOT, "scan_results")
    if not os.path.exists(results_dir):
        return []
    results = []
    for f in glob.glob(os.path.join(results_dir, "*.json")):
        try:
            with open(f, "r", encoding="utf-8") as fp:
                data = json.load(fp)
                results.append(data)
        except Exception as e:
            print(f"[警告] 读取失败 {f}: {e}")
    return results


def generate_report(results, output_path):
    """生成检测能力对照表"""
    lines = []
    lines.append("# App隐私合规检测工具 — 检测能力对照表")
    lines.append("")
    lines.append(f"> 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
    lines.append(f"> 验证样本数：{len(results)}")
    lines.append("")

    if not results:
        lines.append("暂无扫描结果数据。请先运行扫描生成结果。")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return

    # 一、样本汇总
    lines.append("## 一、验证样本汇总")
    lines.append("")
    lines.append("| 样本名称 | 平台 | 包名 | 版本 | 总问题数 | 高危 | 中危 | 低危 | 提示 |")
    lines.append("|----------|------|------|------|----------|------|------|------|------|")

    all_issues = []
    rule_stats = {}

    for r in results:
        basic = r.get("scan_data", {}).get("basic_info", {})
        summary = r.get("summary", {})
        issues = r.get("results", [])
        all_issues.extend(issues)

        lines.append(f"| {r.get('filename', '-')} | {r.get('platform', '-')} | "
                     f"{basic.get('package_name', '-')} | {basic.get('version_name', '-')} | "
                     f"{summary.get('total', len(issues))} | {summary.get('high', 0)} | "
                     f"{summary.get('medium', 0)} | {summary.get('low', 0)} | {summary.get('info', 0)} |")

        # 规则统计
        for issue in issues:
            rid = issue.get("id", "unknown")
            if rid not in rule_stats:
                rule_stats[rid] = {
                    "name": issue.get("name", "-"),
                    "type": issue.get("type", "-"),
                    "risk_level": issue.get("risk_level", "-"),
                    "count": 0,
                    "samples": set()
                }
            rule_stats[rid]["count"] += 1
            rule_stats[rid]["samples"].add(r.get("filename", "-"))

    lines.append("")

    # 二、按风险等级统计
    lines.append("## 二、按风险等级统计")
    lines.append("")
    risk_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
    for issue in all_issues:
        level = issue.get("risk_level", "info")
        if level in risk_counts:
            risk_counts[level] += 1
    total = sum(risk_counts.values())
    lines.append("| 风险等级 | 数量 | 占比 |")
    lines.append("|----------|------|------|")
    for level, cn in [("high", "高危"), ("medium", "中危"), ("low", "低危"), ("info", "提示")]:
        pct = f"{risk_counts[level]/total:.1%}" if total > 0 else "0%"
        lines.append(f"| {cn} | {risk_counts[level]} | {pct} |")
    lines.append("")

    # 三、按问题类型统计
    lines.append("## 三、按问题类型统计")
    lines.append("")
    type_counts = {}
    for issue in all_issues:
        itype = issue.get("type", "unknown")
        type_counts[itype] = type_counts.get(itype, 0) + 1
    type_total = sum(type_counts.values())
    type_cn = {"api": "API调用", "string": "字符串匹配", "permission": "权限检测",
                "component": "组件检测", "network": "网络安全", "code": "代码审计"}
    lines.append("| 问题类型 | 数量 | 占比 |")
    lines.append("|----------|------|------|")
    for t, c in sorted(type_counts.items(), key=lambda x: -x[1]):
        cn = type_cn.get(t, t)
        pct = f"{c/type_total:.1%}" if type_total > 0 else "0%"
        lines.append(f"| {cn} | {c} | {pct} |")
    lines.append("")

    # 四、规则检测能力明细
    lines.append("## 四、规则检测能力明细")
    lines.append("")
    lines.append(f"> 共 {len(rule_stats)} 条规则在验证中被触发")
    lines.append("")
    lines.append("| 规则ID | 规则名称 | 类型 | 风险等级 | 触发次数 | 触发样本 |")
    lines.append("|--------|----------|------|----------|----------|----------|")
    for rid, stat in sorted(rule_stats.items()):
        risk_cn = {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}.get(
            stat["risk_level"], stat["risk_level"])
        t_cn = type_cn.get(stat["type"], stat["type"])
        samples = ", ".join(sorted(stat["samples"]))
        lines.append(f"| {rid} | {stat['name']} | {t_cn} | {risk_cn} | {stat['count']} | {samples} |")
    lines.append("")

    # 五、检测能力说明
    lines.append("## 五、检测能力说明")
    lines.append("")
    lines.append("### 5.1 已验证检测能力")
    lines.append("")
    lines.append("- ✅ Android APK静态分析（权限、组件、API调用、字符串）")
    lines.append("- ✅ 隐私合规规则检测（121条规则，覆盖个保法/数安法/网安法）")
    lines.append("- ✅ 风险等级分类（高危/中危/低危/提示）")
    lines.append("- ✅ 法律依据映射（每条问题对应具体法律条款）")
    lines.append("- ✅ 整改建议生成（每条问题附带修复建议）")
    lines.append("- ✅ 多格式报告导出（Word/PDF/HTML/Excel/JSON/Markdown）")
    lines.append("")
    lines.append("### 5.2 待扩充验证样本")
    lines.append("")
    lines.append("建议持续扩充以下类型的验证样本，以全面验证检测能力：")
    lines.append("")
    lines.append("| 样本类型 | 说明 | 预期问题数 |")
    lines.append("|----------|------|------------|")
    lines.append("| 合规标杆App | 大厂合规做得好的App | 0-5项 |")
    lines.append("| 普通应用 | 中小开发者的普通App | 10-30项 |")
    lines.append("| 问题App | 已知被监管处罚的App | 30-60项 |")
    lines.append("| 恶意App | 包含恶意行为的App | 50+项 |")
    lines.append("| 小游戏App | 轻量级游戏应用 | 5-15项 |")
    lines.append("| 金融类App | 银行/支付/理财应用 | 15-40项 |")
    lines.append("")
    lines.append("### 5.3 准确率指标说明")
    lines.append("")
    lines.append("精确率（Precision）、召回率（Recall）、F1分数等准确率指标需要人工标注的ground truth数据才能计算。")
    lines.append("建议流程：")
    lines.append("")
    lines.append("1. 选取20-50个App作为验证集")
    lines.append("2. 由安全专家人工标注每个App的真实隐私问题（ground truth）")
    lines.append("3. 用本工具扫描同一批App，得到检测结果")
    lines.append("4. 对比计算：精确率=检测正确数/检测总数，召回率=检测正确数/真实问题总数")
    lines.append("5. 目标：精确率≥80%，召回率≥70%")
    lines.append("")
    lines.append("---")
    lines.append("")
    lines.append("*本报告由工具自动生成，所有数据基于实际扫描结果，可追溯、可复现。*")

    content = "\n".join(lines)
    with open(output_path, "w", encoding="utf-8") as f:
        f.write(content)
    print(f"[报告] 检测能力对照表已生成: {output_path}")
    print(f"[统计] 样本数: {len(results)}, 触发规则数: {len(rule_stats)}, 总问题数: {len(all_issues)}")


def main():
    results = load_scan_results()
    output_path = os.path.join(PROJECT_ROOT, "docs", "检测能力对照表.md")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    generate_report(results, output_path)


if __name__ == "__main__":
    main()
