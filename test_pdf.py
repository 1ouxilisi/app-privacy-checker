"""PDF 导出测试脚本"""
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.pdf_report import PDFReportGenerator

output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output", "test_scan")
json_files = [f for f in os.listdir(output_dir) if f.endswith('.json')]

if not json_files:
    print("未找到JSON结果文件")
    sys.exit(1)

with open(os.path.join(output_dir, json_files[0]), 'r', encoding='utf-8') as f:
    data = json.load(f)

results = data.get('results', [])
summary = data.get('summary', {})
scan_data = data.get('scan_data') or data.get('app_info') or {}
if isinstance(scan_data, list):
    scan_data = scan_data[0] if scan_data else {}
if not isinstance(scan_data, dict):
    scan_data = {}

print(f"加载结果: {len(results)} 项问题")
print(f"摘要: 高{summary.get('high', 0)} 中{summary.get('medium', 0)} 低{summary.get('low', 0)}")
print(f"应用信息: {scan_data}")

gen = PDFReportGenerator()
output_path = os.path.join(output_dir, "test_app_report.pdf")
# 参数顺序: scan_data, results, summary, output_path
result = gen.generate(scan_data, results, summary, output_path)

if result and os.path.exists(output_path):
    size = os.path.getsize(output_path)
    print(f"PDF 导出成功: {output_path} ({size/1024:.1f} KB)")
else:
    print(f"PDF 导出失败: {result}")
