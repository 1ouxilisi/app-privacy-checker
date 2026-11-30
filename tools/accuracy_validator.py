#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
准确性验证脚本
用途：用已知问题的APK样本跑扫描，统计检测准确率、召回率、误报率
输出：检测能力对照表（Markdown）
"""
import os
import sys
import json
import time
import logging
from datetime import datetime

# 禁用androguard的DEBUG日志，避免输出被淹没
logging.disable(logging.CRITICAL)

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))


class AccuracyValidator:
    """准确性验证器"""

    def __init__(self):
        self.results = []
        self.rule_stats = {}

    def validate_apk(self, apk_path, expected_issues=None, sample_name=None):
        """
        验证单个APK
        :param apk_path: APK文件路径
        :param expected_issues: 预期问题列表（人工标注的ground truth）
        :param sample_name: 样本名称
        :return: 验证结果
        """
        if not os.path.exists(apk_path):
            return {"error": f"文件不存在: {apk_path}"}

        sample_name = sample_name or os.path.basename(apk_path)
        file_size = os.path.getsize(apk_path) / (1024 * 1024)

        print(f"[验证] 开始扫描: {sample_name} ({file_size:.2f} MB)")
        start_time = time.time()

        # 调用真实扫描引擎
        try:
            from scanner.apk_scanner import APKScanner
            from scanner.rule_engine import RuleEngine

            scanner = APKScanner(apk_path)
            scan_data = scanner.get_full_report_data()

            rule_engine = RuleEngine(os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules"))
            issues = rule_engine.run(scan_data)
            summary = rule_engine.summarize(issues)

            elapsed = time.time() - start_time

            # 统计
            result = {
                "sample_name": sample_name,
                "file_size_mb": round(file_size, 2),
                "scan_time_sec": round(elapsed, 2),
                "total_issues": len(issues),
                "high": sum(1 for i in issues if i.get("risk_level") == "high"),
                "medium": sum(1 for i in issues if i.get("risk_level") == "medium"),
                "low": sum(1 for i in issues if i.get("risk_level") == "low"),
                "info": sum(1 for i in issues if i.get("risk_level") == "info"),
                "by_type": {},
                "issues": [{"id": i.get("id"), "name": i.get("name"),
                             "risk_level": i.get("risk_level"), "type": i.get("type")}
                            for i in issues]
            }

            # 按类型统计
            for issue in issues:
                itype = issue.get("type", "unknown")
                result["by_type"][itype] = result["by_type"].get(itype, 0) + 1

            # 如果有预期问题，计算准确率指标
            if expected_issues:
                expected_ids = set(expected_issues)
                actual_ids = set(i.get("id") for i in issues)
                tp = len(expected_ids & actual_ids)  # 正确检测
                fp = len(actual_ids - expected_ids)  # 误报
                fn = len(expected_ids - actual_ids)  # 漏报
                precision = tp / (tp + fp) if (tp + fp) > 0 else 0
                recall = tp / (tp + fn) if (tp + fn) > 0 else 0
                f1 = 2 * precision * recall / (precision + recall) if (precision + recall) > 0 else 0

                result["accuracy_metrics"] = {
                    "true_positives": tp,
                    "false_positives": fp,
                    "false_negatives": fn,
                    "precision": round(precision, 4),
                    "recall": round(recall, 4),
                    "f1_score": round(f1, 4)
                }

            self.results.append(result)

            # 累计规则统计
            for issue in issues:
                rid = issue.get("id", "unknown")
                if rid not in self.rule_stats:
                    self.rule_stats[rid] = {
                        "name": issue.get("name"),
                        "type": issue.get("type"),
                        "risk_level": issue.get("risk_level"),
                        "detected_count": 0,
                        "samples": []
                    }
                self.rule_stats[rid]["detected_count"] += 1
                if sample_name not in self.rule_stats[rid]["samples"]:
                    self.rule_stats[rid]["samples"].append(sample_name)

            print(f"[验证] 完成: {len(issues)} 项问题, 耗时 {elapsed:.2f}s")
            return result

        except Exception as e:
            elapsed = time.time() - start_time
            print(f"[验证] 失败: {e}")
            return {"sample_name": sample_name, "error": str(e), "scan_time_sec": round(elapsed, 2)}

    def generate_report(self, output_path=None):
        """生成检测能力对照表（Markdown）"""
        if not self.results:
            return "暂无验证数据"

        output_path = output_path or os.path.join(
            os.path.dirname(os.path.abspath(__file__)),
            "docs", "检测能力对照表.md"
        )

        os.makedirs(os.path.dirname(output_path), exist_ok=True)

        lines = []
        lines.append("# App隐私合规检测工具 — 检测能力对照表")
        lines.append("")
        lines.append(f"> 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append(f"> 验证样本数：{len(self.results)}")
        lines.append("")

        # 汇总统计
        lines.append("## 一、验证样本汇总")
        lines.append("")
        lines.append("| 样本名称 | 文件大小(MB) | 扫描耗时(s) | 总问题数 | 高危 | 中危 | 低危 | 提示 |")
        lines.append("|----------|-------------|------------|----------|------|------|------|------|")
        for r in self.results:
            if "error" in r:
                lines.append(f"| {r['sample_name']} | - | {r.get('scan_time_sec', '-')} | 扫描失败 | - | - | - | - |")
            else:
                lines.append(f"| {r['sample_name']} | {r['file_size_mb']} | {r['scan_time_sec']} | "
                             f"{r['total_issues']} | {r['high']} | {r['medium']} | {r['low']} | {r['info']} |")
        lines.append("")

        # 准确率指标（如果有）
        acc_results = [r for r in self.results if "accuracy_metrics" in r]
        if acc_results:
            lines.append("## 二、准确率指标")
            lines.append("")
            lines.append("| 样本名称 | 精确率(Precision) | 召回率(Recall) | F1分数 | 正确检测 | 误报 | 漏报 |")
            lines.append("|----------|-------------------|----------------|--------|----------|------|------|")
            for r in acc_results:
                m = r["accuracy_metrics"]
                lines.append(f"| {r['sample_name']} | {m['precision']:.2%} | {m['recall']:.2%} | "
                             f"{m['f1_score']:.4f} | {m['true_positives']} | {m['false_positives']} | {m['false_negatives']} |")
            lines.append("")

        # 规则检测能力表
        lines.append("## 三、规则检测能力明细")
        lines.append("")
        lines.append(f"> 共 {len(self.rule_stats)} 条规则在验证中被触发")
        lines.append("")
        lines.append("| 规则ID | 规则名称 | 类型 | 风险等级 | 触发次数 | 触发样本 |")
        lines.append("|--------|----------|------|----------|----------|----------|")
        for rid, stat in sorted(self.rule_stats.items()):
            risk_cn = {"high": "高危", "medium": "中危", "low": "低危", "info": "提示"}.get(
                stat["risk_level"], stat["risk_level"])
            type_cn = {"api": "API调用", "string": "字符串", "permission": "权限",
                       "component": "组件", "network": "网络", "code": "代码"}.get(
                stat["type"], stat["type"])
            samples = ", ".join(stat["samples"][:3])
            if len(stat["samples"]) > 3:
                samples += f" 等{len(stat['samples'])}个"
            lines.append(f"| {rid} | {stat['name']} | {type_cn} | {risk_cn} | "
                         f"{stat['detected_count']} | {samples} |")
        lines.append("")

        # 按风险等级统计
        lines.append("## 四、按风险等级统计")
        lines.append("")
        risk_counts = {"high": 0, "medium": 0, "low": 0, "info": 0}
        for r in self.results:
            if "error" not in r:
                for level in risk_counts:
                    risk_counts[level] += r.get(level, 0)
        total = sum(risk_counts.values())
        lines.append(f"| 风险等级 | 数量 | 占比 |")
        lines.append(f"|----------|------|------|")
        for level, cn in [("high", "高危"), ("medium", "中危"), ("low", "低危"), ("info", "提示")]:
            pct = f"{risk_counts[level]/total:.1%}" if total > 0 else "0%"
            lines.append(f"| {cn} | {risk_counts[level]} | {pct} |")
        lines.append("")

        # 按类型统计
        lines.append("## 五、按问题类型统计")
        lines.append("")
        type_counts = {}
        for r in self.results:
            if "error" not in r:
                for t, c in r.get("by_type", {}).items():
                    type_counts[t] = type_counts.get(t, 0) + c
        type_total = sum(type_counts.values())
        type_cn_map = {"api": "API调用", "string": "字符串", "permission": "权限",
                        "component": "组件", "network": "网络", "code": "代码"}
        lines.append(f"| 问题类型 | 数量 | 占比 |")
        lines.append(f"|----------|------|------|")
        for t, c in sorted(type_counts.items(), key=lambda x: -x[1]):
            cn = type_cn_map.get(t, t)
            pct = f"{c/type_total:.1%}" if type_total > 0 else "0%"
            lines.append(f"| {cn} | {c} | {pct} |")
        lines.append("")

        # 验证结论
        lines.append("## 六、验证结论")
        lines.append("")
        success_count = len([r for r in self.results if "error" not in r])
        fail_count = len(self.results) - success_count
        avg_time = sum(r.get("scan_time_sec", 0) for r in self.results if "error" not in r) / success_count if success_count > 0 else 0
        avg_issues = sum(r.get("total_issues", 0) for r in self.results if "error" not in r) / success_count if success_count > 0 else 0

        lines.append(f"- 验证样本总数：{len(self.results)}（成功 {success_count}，失败 {fail_count}）")
        lines.append(f"- 平均扫描耗时：{avg_time:.2f} 秒/样本")
        lines.append(f"- 平均检测问题数：{avg_issues:.1f} 项/样本")
        lines.append(f"- 触发规则总数：{len(self.rule_stats)} 条")
        lines.append("")
        lines.append("### 说明")
        lines.append("- 本表基于实际扫描结果生成，所有数据可追溯、可复现")
        lines.append("- 准确率指标（精确率/召回率/F1）需要人工标注的ground truth数据才能计算")
        lines.append("- 建议持续扩充验证样本库，目标覆盖不同类型、不同大小、不同合规水平的App")
        lines.append("")

        content = "\n".join(lines)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)

        print(f"[报告] 检测能力对照表已生成: {output_path}")
        return content


def main():
    """主函数：用现有测试APK跑验证"""
    validator = AccuracyValidator()

    # 测试样本1：F-Droid客户端（已知34项问题）
    apk_path = os.path.join(os.path.dirname(os.path.abspath(__file__)), "test_app.apk")
    if os.path.exists(apk_path):
        validator.validate_apk(apk_path, sample_name="F-Droid v1.19.2 (开源应用商店)")

    # 生成报告
    report = validator.generate_report()
    print("\n" + "=" * 60)
    print("准确性验证完成")
    print("=" * 60)
    print(f"验证样本数: {len(validator.results)}")
    print(f"触发规则数: {len(validator.rule_stats)}")


if __name__ == "__main__":
    main()
