"""
数据仪表盘生成器
基于历史扫描数据生成可视化仪表盘 HTML
"""
import os
from datetime import datetime, timedelta
from collections import Counter
from scanner.version import __version__


class DashboardGenerator:
    """数据仪表盘生成器"""

    VERSION = __version__

    def generate(self, history_manager, output_path, app_filter=None):
        """
        生成仪表盘 HTML
        history_manager: HistoryManager 实例
        app_filter: 可选，指定包名过滤
        """
        # 获取数据
        if app_filter:
            records = history_manager.get_app_history(app_filter, limit=100)
        else:
            records = history_manager.get_all_records(limit=500)

        stats = history_manager.get_statistics()

        # 数据处理
        total_scans = len(records)
        total_high = sum(r.get("high_count", 0) for r in records)
        total_medium = sum(r.get("medium_count", 0) for r in records)
        total_low = sum(r.get("low_count", 0) for r in records)

        # 唯一应用
        unique_apps = set(r.get("package_name", "") for r in records if r.get("package_name"))

        # 平均风险
        avg_high = round(total_high / total_scans, 1) if total_scans > 0 else 0
        avg_medium = round(total_medium / total_scans, 1) if total_scans > 0 else 0

        # 风险指数（内部加权口径，百分制，越高越好；不是合规评级）
        if total_scans > 0:
            avg_total = (total_high + total_medium + total_low) / total_scans
            compliance_score = max(0, min(100, round(100 - avg_total * 2 - total_high / total_scans * 5)))
        else:
            compliance_score = 0

        # 趋势数据（最近10次扫描）
        trend = records[:10][::-1] if records else []
        trend_labels = [r.get("scan_time", "")[5:16] for r in trend]
        trend_high = [r.get("high_count", 0) for r in trend]
        trend_medium = [r.get("medium_count", 0) for r in trend]
        trend_low = [r.get("low_count", 0) for r in trend]

        # 高风险应用排行
        app_risk = {}
        for r in records:
            pkg = r.get("package_name", "未知")
            if pkg not in app_risk:
                app_risk[pkg] = {"name": r.get("app_name", pkg), "high": 0, "medium": 0, "scans": 0}
            app_risk[pkg]["high"] += r.get("high_count", 0)
            app_risk[pkg]["medium"] += r.get("medium_count", 0)
            app_risk[pkg]["scans"] += 1

        top_risky = sorted(app_risk.items(), key=lambda x: x[1]["high"] * 10 + x[1]["medium"], reverse=True)[:10]

        # 生成 HTML
        html = self._build_html(
            total_scans=total_scans,
            unique_apps=len(unique_apps),
            total_high=total_high,
            total_medium=total_medium,
            total_low=total_low,
            avg_high=avg_high,
            avg_medium=avg_medium,
            compliance_score=compliance_score,
            trend_labels=trend_labels,
            trend_high=trend_high,
            trend_medium=trend_medium,
            trend_low=trend_low,
            top_risky=top_risky,
            app_filter=app_filter,
        )

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        return output_path

    def _build_html(self, **kwargs):
        """构建仪表盘 HTML"""
        # 计算图表最大值
        all_values = kwargs["trend_high"] + kwargs["trend_medium"] + kwargs["trend_low"]
        max_val = max(all_values) if all_values else 1
        if max_val == 0:
            max_val = 1

        # 趋势图柱状图
        chart_bars = ""
        for i, label in enumerate(kwargs["trend_labels"]):
            h_pct = kwargs["trend_high"][i] / max_val * 100 if i < len(kwargs["trend_high"]) else 0
            m_pct = kwargs["trend_medium"][i] / max_val * 100 if i < len(kwargs["trend_medium"]) else 0
            l_pct = kwargs["trend_low"][i] / max_val * 100 if i < len(kwargs["trend_low"]) else 0
            chart_bars += f"""
            <div class="chart-column">
                <div class="bar-stack">
                    <div class="bar bar-low" style="height:{l_pct}%"></div>
                    <div class="bar bar-medium" style="height:{m_pct}%"></div>
                    <div class="bar bar-high" style="height:{h_pct}%"></div>
                </div>
                <div class="chart-label">{label}</div>
            </div>"""

        # 高风险应用排行
        risky_rows = ""
        for i, (pkg, data) in enumerate(kwargs["top_risky"], 1):
            risky_rows += f"""
            <tr>
                <td>{i}</td>
                <td>{data['name'][:30]}</td>
                <td style="color:#f5576c;font-weight:bold;">{data['high']}</td>
                <td style="color:#fa709a;">{data['medium']}</td>
                <td>{data['scans']}</td>
            </tr>"""

        score = kwargs["compliance_score"]
        score_color = "#27AE60" if score >= 80 else ("#F39C12" if score >= 60 else "#E74C3C")
        score_grade = "A" if score >= 90 else ("B" if score >= 80 else ("C" if score >= 70 else ("D" if score >= 60 else "F")))

        return f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>隐私合规数据仪表盘</title>
<style>
* {{ margin:0; padding:0; box-sizing:border-box; }}
body {{ font-family:-apple-system,"Microsoft YaHei",sans-serif; background:#0f1923; color:#e0e6ed; padding:20px; }}
.container {{ max-width:1400px; margin:0 auto; }}
.header {{ text-align:center; padding:30px 0; }}
.header h1 {{ font-size:28px; background:linear-gradient(135deg,#667eea,#764ba2); -webkit-background-clip:text; -webkit-text-fill-color:transparent; }}
.header .sub {{ color:#8899aa; margin-top:8px; font-size:14px; }}
.stats-grid {{ display:grid; grid-template-columns:repeat(auto-fit,minmax(200px,1fr)); gap:16px; margin-bottom:24px; }}
.stat-card {{ background:linear-gradient(135deg,#1a2733,#1e3a4f); border-radius:12px; padding:24px; text-align:center; border:1px solid #2a3f50; }}
.stat-card .num {{ font-size:36px; font-weight:bold; }}
.stat-card .lbl {{ font-size:13px; color:#8899aa; margin-top:4px; }}
.score-card {{ background:linear-gradient(135deg,#1a2733,#2d1f3d); }}
.score-num {{ font-size:48px; font-weight:bold; color:{score_color}; }}
.score-grade {{ font-size:24px; color:{score_color}; margin-left:8px; }}
.panel {{ background:#1a2733; border-radius:12px; padding:24px; margin-bottom:24px; border:1px solid #2a3f50; }}
.panel h2 {{ font-size:18px; margin-bottom:16px; color:#a0b0c0; padding-bottom:10px; border-bottom:1px solid #2a3f50; }}
.chart-container {{ display:flex; align-items:flex-end; gap:8px; height:250px; padding:20px 0; overflow-x:auto; }}
.chart-column {{ flex:1; min-width:50px; display:flex; flex-direction:column; align-items:center; height:100%; }}
.bar-stack {{ flex:1; width:100%; display:flex; flex-direction:column-reverse; align-items:center; }}
.bar {{ width:70%; border-radius:4px 4px 0 0; transition:height 0.3s; }}
.bar-high {{ background:linear-gradient(180deg,#f5576c,#c0392b); }}
.bar-medium {{ background:linear-gradient(180deg,#fa709a,#e67e22); }}
.bar-low {{ background:linear-gradient(180deg,#4facfe,#2980b9); }}
.chart-label {{ font-size:10px; color:#667788; margin-top:8px; transform:rotate(-30deg); white-space:nowrap; }}
.legend {{ display:flex; gap:20px; justify-content:center; margin-top:16px; }}
.legend-item {{ display:flex; align-items:center; gap:6px; font-size:12px; color:#8899aa; }}
.legend-dot {{ width:12px; height:12px; border-radius:3px; }}
table {{ width:100%; border-collapse:collapse; }}
th,td {{ padding:10px 12px; text-align:center; border-bottom:1px solid #2a3f50; font-size:13px; }}
th {{ background:#1e3a4f; color:#a0b0c0; font-weight:600; }}
tr:hover {{ background:#1e3a4f; }}
.footer {{ text-align:center; padding:20px; color:#556677; font-size:12px; }}
</style>
</head>
<body>
<div class="container">
<div class="header">
    <h1>隐私合规数据仪表盘</h1>
    <div class="sub">生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')} · 数据来源：本地扫描历史</div>
</div>

<div class="stats-grid">
    <div class="stat-card score-card">
        <div><span class="score-num">{score}</span><span class="score-grade">{score_grade}</span></div>
        <div class="lbl">风险指数（内部）</div>
    </div>
    <div class="stat-card">
        <div class="num" style="color:#667eea;">{kwargs['total_scans']}</div>
        <div class="lbl">总扫描次数</div>
    </div>
    <div class="stat-card">
        <div class="num" style="color:#764ba2;">{kwargs['unique_apps']}</div>
        <div class="lbl">唯一应用数</div>
    </div>
    <div class="stat-card">
        <div class="num" style="color:#f5576c;">{kwargs['total_high']}</div>
        <div class="lbl">累计高风险</div>
    </div>
    <div class="stat-card">
        <div class="num" style="color:#fa709a;">{kwargs['total_medium']}</div>
        <div class="lbl">累计中风险</div>
    </div>
    <div class="stat-card">
        <div class="num" style="color:#4facfe;">{kwargs['avg_high']}</div>
        <div class="lbl">平均高风险/次</div>
    </div>
</div>

<div class="panel">
    <h2>风险趋势（最近 {len(kwargs['trend_labels'])} 次扫描）</h2>
    <div class="chart-container">{chart_bars}</div>
    <div class="legend">
        <div class="legend-item"><div class="legend-dot" style="background:#f5576c;"></div>高风险</div>
        <div class="legend-item"><div class="legend-dot" style="background:#fa709a;"></div>中风险</div>
        <div class="legend-item"><div class="legend-dot" style="background:#4facfe;"></div>低风险</div>
    </div>
</div>

<div class="panel">
    <h2>高风险应用排行 TOP 10</h2>
    <table>
        <thead><tr><th>排名</th><th>应用名称</th><th>高风险</th><th>中风险</th><th>扫描次数</th></tr></thead>
        <tbody>{risky_rows if risky_rows else '<tr><td colspan="5">暂无数据</td></tr>'}</tbody>
    </table>
</div>

<div class="footer">
    App 隐私合规检测工具 v{self.VERSION} · 数据仪表盘 · 所有数据均存储在本地
</div>
</div>
</body>
</html>"""
