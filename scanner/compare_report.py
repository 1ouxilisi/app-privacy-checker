"""
批量对比报告生成器
对多个 App 的扫描结果进行横向对比，生成对比矩阵
"""
import os
from datetime import datetime
from scanner.version import __version__


class CompareReportGenerator:
    """批量对比报告生成器"""

    VERSION = __version__

    def generate(self, scan_results, output_path):
        """
        生成批量对比报告
        scan_results: list of {apk_name, scan_data, results, summary}
        """
        if not scan_results:
            raise ValueError("没有可对比的扫描结果")

        # 收集所有出现的规则 ID
        all_rule_ids = set()
        all_rule_names = {}
        for sr in scan_results:
            for r in sr["results"]:
                all_rule_ids.add(r["id"])
                all_rule_names[r["id"]] = r["name"]

        # 构建对比矩阵
        matrix = []
        for rule_id in sorted(all_rule_ids):
            row = {"rule_id": rule_id, "rule_name": all_rule_names.get(rule_id, "未知")}
            for sr in scan_results:
                found = next((r for r in sr["results"] if r["id"] == rule_id), None)
                row[sr["apk_name"]] = {
                    "found": found is not None,
                    "risk": found.get("risk_level", "") if found else "",
                    "count": found.get("match_count", 0) if found else 0,
                }
            matrix.append(row)

        # 生成 HTML
        html = self._build_html(scan_results, matrix)

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        print(f"[信息] 对比报告已生成: {output_path}")
        return output_path

    def _build_html(self, scan_results, matrix):
        """构建对比报告 HTML"""
        app_names = [sr["apk_name"] for sr in scan_results]

        # 汇总统计
        summary_rows = []
        for sr in scan_results:
            s = sr["summary"]
            summary_rows.append({
                "name": sr["apk_name"],
                "high": s.get("high", 0),
                "medium": s.get("medium", 0),
                "low": s.get("low", 0),
                "info": s.get("info", 0),
                "total": s.get("total", 0),
            })

        # 风险最高的应用
        worst = max(summary_rows, key=lambda x: x["high"] * 100 + x["medium"] * 10 + x["low"])

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>App 隐私合规批量对比报告</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{ font-family: -apple-system, "Microsoft YaHei", sans-serif; background: #f5f7fa; color: #333; line-height: 1.6; }}
.container {{ max-width: 1400px; margin: 0 auto; padding: 20px; }}
.header {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); color: white; padding: 32px; border-radius: 12px; margin-bottom: 24px; }}
.header h1 {{ font-size: 24px; margin-bottom: 8px; }}
.header .sub {{ opacity: 0.9; font-size: 14px; }}
.card {{ background: white; border-radius: 10px; padding: 24px; margin-bottom: 20px; box-shadow: 0 2px 8px rgba(0,0,0,0.06); }}
.card h2 {{ font-size: 18px; margin-bottom: 16px; padding-bottom: 10px; border-bottom: 2px solid #667eea; display: inline-block; }}
table {{ width: 100%; border-collapse: collapse; font-size: 13px; }}
th, td {{ padding: 10px 12px; text-align: center; border-bottom: 1px solid #f0f0f0; }}
th {{ background: #f8f9fa; font-weight: 600; position: sticky; top: 0; }}
td:first-child, th:first-child {{ text-align: left; }}
.risk-high {{ background: #ffebee; color: #c62828; font-weight: bold; }}
.risk-medium {{ background: #fff3e0; color: #e65100; }}
.risk-low {{ background: #e3f2fd; color: #1565c0; }}
.risk-info {{ background: #e8f5e9; color: #2e7d32; }}
.risk-none {{ color: #ccc; }}
.badge {{ display: inline-block; padding: 2px 8px; border-radius: 10px; font-size: 11px; color: white; }}
.badge-high {{ background: #f5576c; }}
.badge-medium {{ background: #fa709a; }}
.badge-low {{ background: #4facfe; }}
.badge-info {{ background: #43e97b; }}
.stats-grid {{ display: grid; grid-template-columns: repeat(auto-fit, minmax(180px, 1fr)); gap: 16px; margin-bottom: 16px; }}
.stat-card {{ padding: 16px; border-radius: 8px; text-align: center; }}
.stat-card .num {{ font-size: 28px; font-weight: bold; }}
.stat-card .lbl {{ font-size: 12px; opacity: 0.8; }}
.alert {{ padding: 14px 18px; border-radius: 8px; margin-top: 16px; font-size: 14px; }}
.alert-warn {{ background: #fff3e0; color: #e65100; border-left: 4px solid #fa709a; }}
.table-wrap {{ overflow-x: auto; }}
.footer {{ text-align: center; padding: 20px; color: #999; font-size: 12px; }}
</style>
</head>
<body>
<div class="container">

<div class="header">
    <h1>App 隐私合规批量对比报告</h1>
    <div class="sub">对比 {len(scan_results)} 个应用 · 生成时间 {datetime.now().strftime('%Y-%m-%d %H:%M')}</div>
</div>

<!-- 汇总统计 -->
<div class="card">
    <h2>风险汇总对比</h2>
    <div class="stats-grid">
        {''.join(f'''<div class="stat-card" style="background: {'#ffebee' if s['name']==worst['name'] else '#f8f9fa'}">
            <div class="num" style="color: {'#c62828' if s['name']==worst['name'] else '#333'}">{s['total']}</div>
            <div class="lbl">{s['name'][:20]}</div>
            <div style="font-size:11px;margin-top:4px;">高{s['high']} 中{s['medium']} 低{s['low']}</div>
        </div>''' for s in summary_rows)}
    </div>
    <div class="alert alert-warn">
        <strong>风险最高：</strong>{worst['name']}（高风险 {worst['high']} 项，中风险 {worst['medium']} 项），建议优先整改。
    </div>
</div>

<!-- 详细对比矩阵 -->
<div class="card">
    <h2>检测项对比矩阵（共 {len(matrix)} 项）</h2>
    <div class="table-wrap">
    <table>
        <thead>
            <tr>
                <th style="min-width:60px;">编号</th>
                <th style="min-width:200px;">检测项</th>
                {''.join(f'<th>{name[:15]}</th>' for name in app_names)}
            </tr>
        </thead>
        <tbody>
            {''.join(self._render_matrix_row(row, app_names) for row in matrix)}
        </tbody>
    </table>
    </div>
</div>

<div class="footer">
    本报告由 App 隐私合规检测工具 v{self.VERSION} 自动生成 · 仅供参考
</div>

</div>
</body>
</html>"""
        return html

    def _render_matrix_row(self, row, app_names):
        """渲染对比矩阵的一行"""
        cells = []
        for name in app_names:
            data = row.get(name, {})
            if data.get("found"):
                risk = data.get("risk", "info")
                count = data.get("count", 0)
                cells.append(f'<td class="risk-{risk}"><span class="badge badge-{risk}">{count}</span></td>')
            else:
                cells.append('<td class="risk-none">—</td>')

        return f"""<tr>
            <td style="font-family:monospace;font-size:11px;color:#999;">{row['rule_id']}</td>
            <td>{row['rule_name']}</td>
            {''.join(cells)}
        </tr>"""
