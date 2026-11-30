"""Word 导出修复验证脚本"""
import sys
import os
import json

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.report_gen import ReportGenerator
from scanner.sanitize import sanitize_results, sanitize_dict, contains_illegal_chars

output_dir = os.path.join(os.path.dirname(os.path.abspath(__file__)), "output", "test_scan")
json_files = [f for f in os.listdir(output_dir) if f.endswith('.json')]

if not json_files:
    print("未找到JSON结果文件")
    sys.exit(1)

with open(os.path.join(output_dir, json_files[0]), 'r', encoding='utf-8') as f:
    data = json.load(f)

results = data.get('results', [])
summary = data.get('summary', {})
app_info = data.get('app_info') or data.get('scan_data') or {}
if isinstance(app_info, list):
    app_info = app_info[0] if app_info else {}
if not isinstance(app_info, dict):
    app_info = {}

# 构造 scan_data 格式（ReportGenerator 期望的格式）
scan_data = {
    "basic_info": app_info,
    "permissions": app_info.get("permissions", []),
    "activities": [],
    "services": [],
    "receivers": [],
    "providers": [],
    "privacy_policy_files": [],
}

print(f"加载结果: {len(results)} 项问题")
print(f"摘要: 高{summary.get('high', 0)} 中{summary.get('medium', 0)} 低{summary.get('low', 0)}")

# 检查原始数据是否包含非法字符
illegal_count = 0
for r in results:
    for key, value in r.items():
        if isinstance(value, str) and contains_illegal_chars(value):
            illegal_count += 1
            print(f"  发现非法字符: 规则 {r.get('id', '')} 字段 {key}")
print(f"原始数据中包含非法字符的字段数: {illegal_count}")

# 生成 Word 报告
print("\n正在生成 Word 报告...")
try:
    gen = ReportGenerator()
    output_path = os.path.join(output_dir, "test_app_report.docx")
    result = gen.generate(scan_data, results, summary, output_path)
    
    if result and os.path.exists(output_path):
        size = os.path.getsize(output_path)
        print(f"Word 导出成功: {output_path} ({size/1024:.1f} KB)")
    else:
        print(f"Word 导出失败: {result}")
except Exception as e:
    print(f"Word 导出异常: {type(e).__name__}: {e}")
    import traceback
    traceback.print_exc()
