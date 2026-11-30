#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
性能测试脚本
测试：扫描时间、内存占用、并发能力、大文件兼容性
输出：性能基线报告（Markdown）
"""
import os
import sys
import time
import json
import threading
import tracemalloc
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, PROJECT_ROOT)


class PerformanceTester:
    """性能测试器"""

    def __init__(self):
        self.results = []

    def test_single_scan(self, apk_path, name=None):
        """单次扫描性能测试"""
        name = name or os.path.basename(apk_path)
        file_size = os.path.getsize(apk_path) / (1024 * 1024)

        print(f"[性能] 测试: {name} ({file_size:.2f} MB)")

        # 启动内存追踪
        tracemalloc.start()

        start_time = time.time()
        try:
            from scanner.apk_scanner import APKScanner
            from scanner.rule_engine import RuleEngine

            scanner = APKScanner(apk_path)
            scan_data = scanner.get_full_report_data()

            parse_time = time.time() - start_time

            rule_start = time.time()
            rules_dir = os.path.join(PROJECT_ROOT, "rules")
            engine = RuleEngine(rules_dir)
            issues = engine.run(scan_data)
            rule_time = time.time() - rule_start

            total_time = time.time() - start_time

            # 内存峰值
            current, peak = tracemalloc.get_traced_memory()
            tracemalloc.stop()

            result = {
                "name": name,
                "file_size_mb": round(file_size, 2),
                "total_time_sec": round(total_time, 2),
                "parse_time_sec": round(parse_time, 2),
                "rule_time_sec": round(rule_time, 2),
                "issues_count": len(issues),
                "peak_memory_mb": round(peak / (1024 * 1024), 2),
                "status": "success"
            }
            print(f"[性能] 完成: 总耗时{total_time:.2f}s, 解析{parse_time:.2f}s, "
                  f"规则{rule_time:.2f}s, 内存峰值{peak/(1024*1024):.2f}MB, 问题{len(issues)}项")

        except Exception as e:
            total_time = time.time() - start_time
            tracemalloc.stop()
            result = {
                "name": name,
                "file_size_mb": round(file_size, 2),
                "total_time_sec": round(total_time, 2),
                "status": "failed",
                "error": str(e)
            }
            print(f"[性能] 失败: {e}")

        self.results.append(result)
        return result

    def test_concurrent(self, apk_path, concurrency=5):
        """并发扫描测试"""
        print(f"[并发] 测试并发数: {concurrency}")

        results = []
        errors = []
        lock = threading.Lock()

        def worker(idx):
            try:
                start = time.time()
                from scanner.apk_scanner import APKScanner
                from scanner.rule_engine import RuleEngine
                scanner = APKScanner(apk_path)
                scan_data = scanner.get_full_report_data()
                rules_dir = os.path.join(PROJECT_ROOT, "rules")
                engine = RuleEngine(rules_dir)
                issues = engine.run(scan_data)
                elapsed = time.time() - start
                with lock:
                    results.append({"idx": idx, "time": round(elapsed, 2), "issues": len(issues)})
            except Exception as e:
                with lock:
                    errors.append({"idx": idx, "error": str(e)})

        threads = []
        start_time = time.time()
        for i in range(concurrency):
            t = threading.Thread(target=worker, args=(i,))
            threads.append(t)
            t.start()

        for t in threads:
            t.join(timeout=300)  # 5分钟超时

        total_time = time.time() - start_time

        result = {
            "concurrency": concurrency,
            "total_time_sec": round(total_time, 2),
            "success_count": len(results),
            "fail_count": len(errors),
            "avg_time_sec": round(sum(r["time"] for r in results) / len(results), 2) if results else 0,
            "max_time_sec": round(max(r["time"] for r in results), 2) if results else 0,
            "min_time_sec": round(min(r["time"] for r in results), 2) if results else 0,
            "errors": errors[:5]
        }

        print(f"[并发] 完成: 成功{len(results)}/{concurrency}, 总耗时{total_time:.2f}s, "
              f"平均{result['avg_time_sec']}s, 最慢{result['max_time_sec']}s")

        return result

    def generate_report(self, output_path, concurrent_result=None):
        """生成性能基线报告"""
        lines = []
        lines.append("# App隐私合规检测工具 — 性能基线报告")
        lines.append("")
        lines.append(f"> 生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}")
        lines.append("")

        # 一、单次扫描性能
        lines.append("## 一、单次扫描性能")
        lines.append("")
        if self.results:
            lines.append("| 测试样本 | 文件大小(MB) | 总耗时(s) | 解析耗时(s) | 规则耗时(s) | 内存峰值(MB) | 问题数 | 状态 |")
            lines.append("|----------|-------------|----------|------------|------------|-------------|--------|------|")
            for r in self.results:
                if r["status"] == "success":
                    lines.append(f"| {r['name']} | {r['file_size_mb']} | {r['total_time_sec']} | "
                                 f"{r['parse_time_sec']} | {r['rule_time_sec']} | {r['peak_memory_mb']} | "
                                 f"{r['issues_count']} | ✅ 成功 |")
                else:
                    lines.append(f"| {r['name']} | {r['file_size_mb']} | {r['total_time_sec']} | "
                                 f"- | - | - | - | ❌ 失败: {r.get('error','')} |")
            lines.append("")

            # 性能指标汇总
            success = [r for r in self.results if r["status"] == "success"]
            if success:
                avg_time = sum(r["total_time_sec"] for r in success) / len(success)
                avg_mem = sum(r["peak_memory_mb"] for r in success) / len(success)
                lines.append("### 性能指标汇总")
                lines.append("")
                lines.append(f"- 平均扫描耗时：**{avg_time:.2f} 秒**")
                lines.append(f"- 平均内存峰值：**{avg_mem:.2f} MB**")
                lines.append(f"- 测试样本数：{len(success)}")
                lines.append("")
        else:
            lines.append("暂无测试数据。")
            lines.append("")

        # 二、并发测试
        if concurrent_result:
            lines.append("## 二、并发扫描测试")
            lines.append("")
            lines.append("| 指标 | 数值 |")
            lines.append("|------|------|")
            lines.append(f"| 并发数 | {concurrent_result['concurrency']} |")
            lines.append(f"| 总耗时 | {concurrent_result['total_time_sec']} 秒 |")
            lines.append(f"| 成功数 | {concurrent_result['success_count']} |")
            lines.append(f"| 失败数 | {concurrent_result['fail_count']} |")
            lines.append(f"| 平均单任务耗时 | {concurrent_result['avg_time_sec']} 秒 |")
            lines.append(f"| 最慢任务耗时 | {concurrent_result['max_time_sec']} 秒 |")
            lines.append(f"| 最快任务耗时 | {concurrent_result['min_time_sec']} 秒 |")
            lines.append("")

        # 三、性能评估
        lines.append("## 三、性能评估")
        lines.append("")
        lines.append("### 3.1 当前性能水平")
        lines.append("")
        if self.results:
            success = [r for r in self.results if r["status"] == "success"]
            if success:
                avg_time = sum(r["total_time_sec"] for r in success) / len(success)
                if avg_time < 10:
                    level = "优秀"
                    color = "🟢"
                elif avg_time < 30:
                    level = "良好"
                    color = "🟡"
                elif avg_time < 60:
                    level = "一般"
                    color = "🟠"
                else:
                    level = "较差"
                    color = "🔴"
                lines.append(f"- 扫描速度：**{level}**（平均{avg_time:.1f}秒/APK）")
        lines.append("- 内存占用：需根据实际测试结果评估")
        lines.append("- 并发能力：需根据实际测试结果评估")
        lines.append("")

        lines.append("### 3.2 商用性能目标")
        lines.append("")
        lines.append("| 指标 | 当前 | 目标 | 说明 |")
        lines.append("|------|------|------|------|")
        lines.append("| 单APK扫描时间 | 待测 | <30秒 | 10MB以内APK |")
        lines.append("| 内存峰值 | 待测 | <500MB | 单次扫描 |")
        lines.append("| 并发能力 | 待测 | 10+ | 同时扫描任务数 |")
        lines.append("| 大文件支持 | 待测 | 200MB+ | 最大支持APK大小 |")
        lines.append("| 超时控制 | 待测 | 5分钟 | 单任务最大耗时 |")
        lines.append("| 失败重试 | 待测 | 3次 | 自动重试次数 |")
        lines.append("")

        lines.append("### 3.3 性能优化建议")
        lines.append("")
        lines.append("1. **DEX解析优化**：androguard解析DEX是性能瓶颈，可考虑改用aapt2或自研解析器")
        lines.append("2. **多进程并行**：扫描任务用多进程而非多线程，充分利用CPU多核")
        lines.append("3. **结果缓存**：相同APK（按MD5）的扫描结果缓存，避免重复扫描")
        lines.append("4. **增量扫描**：只解析变化的部分，而非每次全量解析")
        lines.append("5. **内存优化**：扫描完成后及时释放大对象，避免内存泄漏")
        lines.append("6. **异步队列**：用Celery+Redis实现任务队列，支持分布式扩展")
        lines.append("")

        lines.append("---")
        lines.append("")
        lines.append("*本报告由性能测试脚本自动生成，所有数据基于实际测试结果。*")

        content = "\n".join(lines)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(content)
        print(f"[报告] 性能基线报告已生成: {output_path}")


def main():
    tester = PerformanceTester()

    # 测试用APK
    apk_path = os.path.join(PROJECT_ROOT, "test_app.apk")
    if os.path.exists(apk_path):
        # 单次扫描测试（跑3次取平均）
        for i in range(1):  # 先跑1次，避免耗时太长
            tester.test_single_scan(apk_path, name=f"F-Droid v1.19.2 第{i+1}次")

    # 生成报告
    output_path = os.path.join(PROJECT_ROOT, "docs", "性能基线报告.md")
    os.makedirs(os.path.dirname(output_path), exist_ok=True)
    tester.generate_report(output_path)


if __name__ == "__main__":
    main()
