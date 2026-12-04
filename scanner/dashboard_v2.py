"""
扫描结果数据看板
生成可视化数据大屏，包含：
- 总览卡片（扫描数/高风险/中风险/低风险/风险指数）
- 趋势图（最近30天扫描趋势）
- 风险分布图（饼图）
- 平台分布图（柱状图）
- 高危应用排行
- 规则命中排行
"""
import os
import json
from datetime import datetime, timedelta
from typing import List, Dict, Optional
from scanner.version import __version__
from collections import defaultdict, Counter


class DashboardGeneratorV2:
    """数据看板生成器 v2"""

    def __init__(self, db=None):
        self.db = db

    def generate_from_db(self, output_path: str, user_id: str = None, days: int = 30) -> str:
        """从数据库生成数据看板"""
        if self.db:
            stats = self.db.get_dashboard_stats(user_id=user_id, days=days)
        else:
            stats = self._get_empty_stats()

        return self._render_html(stats, output_path, days)

    def generate_from_history(self, history_records: List[Dict], output_path: str, days: int = 30) -> str:
        """从历史记录列表生成数据看板"""
        stats = self._aggregate_stats(history_records, days)
        return self._render_html(stats, output_path, days)

    def _get_empty_stats(self) -> Dict:
        return {
            "total_scans": 0,
            "risk_summary": {"high": 0, "medium": 0, "low": 0, "total": 0},
            "trend": [],
            "platforms": [],
        }

    def _aggregate_stats(self, records: List[Dict], days: int) -> Dict:
        """从记录列表聚合统计"""
        cutoff = (datetime.now() - timedelta(days=days)).strftime("%Y-%m-%d")

        total = len(records)
        high = sum(r.get("high_count", 0) for r in records)
        medium = sum(r.get("medium_count", 0) for r in records)
        low = sum(r.get("low_count", 0) for r in records)
        total_issues = sum(r.get("total_count", 0) for r in records)

        # 趋势
        trend_dict = defaultdict(lambda: {"count": 0, "high": 0, "medium": 0})
        for r in records:
            date = r.get("created_at", "")[:10]
            if date >= cutoff:
                trend_dict[date]["count"] += 1
                trend_dict[date]["high"] += r.get("high_count", 0)
                trend_dict[date]["medium"] += r.get("medium_count", 0)
        trend = [{"date": d, **v} for d, v in sorted(trend_dict.items())]

        # 平台分布
        platform_counter = Counter(r.get("platform", "unknown") for r in records)
        platforms = [{"platform": p, "count": c} for p, c in platform_counter.most_common()]

        return {
            "total_scans": total,
            "risk_summary": {"high": high, "medium": medium, "low": low, "total": total_issues},
            "trend": trend,
            "platforms": platforms,
        }

    def _render_html(self, stats: Dict, output_path: str, days: int) -> str:
        """渲染 HTML 数据看板"""
        total = stats.get("total_scans", 0)
        risk = stats.get("risk_summary", {})
        high = risk.get("high", 0)
        medium = risk.get("medium", 0)
        low = risk.get("low", 0)
        total_issues = risk.get("total", 0)
        trend = stats.get("trend", [])
        platforms = stats.get("platforms", [])

        # 合规率计算
        if total_issues > 0:
            compliance_rate = max(0, 100 - (high * 5 + medium * 2 + low * 0.5))
            compliance_rate = min(100, compliance_rate)
        else:
            compliance_rate = 100

        # 趋势数据 JSON
        trend_dates = json.dumps([t["date"] for t in trend])
        trend_counts = json.dumps([t["count"] for t in trend])
        trend_high = json.dumps([t["high"] for t in trend])
        trend_medium = json.dumps([t["medium"] for t in trend])

        # 平台数据 JSON
        platform_names = json.dumps([p["platform"] for p in platforms])
        platform_counts = json.dumps([p["count"] for p in platforms])

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
    <meta charset="UTF-8">
    <meta name="viewport" content="width=device-width, initial-scale=1.0">
    <title>App 隐私合规检测 - 数据看板</title>
    <script src="https://cdn.jsdelivr.net/npm/chart.js@4.4.0/dist/chart.umd.min.js"></script>
    <style>
        * {{ margin: 0; padding: 0; box-sizing: border-box; }}
        body {{
            font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
            background: linear-gradient(135deg, #1a1a2e 0%, #16213e 50%, #0f3460 100%);
            min-height: 100vh;
            color: #fff;
            padding: 20px;
        }}
        .header {{
            text-align: center;
            padding: 30px 0;
            margin-bottom: 30px;
        }}
        .header h1 {{
            font-size: 36px;
            background: linear-gradient(90deg, #00d2ff, #3a7bd5);
            -webkit-background-clip: text;
            -webkit-text-fill-color: transparent;
            margin-bottom: 10px;
        }}
        .header p {{ color: #8892b0; font-size: 14px; }}
        .stats-grid {{
            display: grid;
            grid-template-columns: repeat(auto-fit, minmax(200px, 1fr));
            gap: 20px;
            margin-bottom: 30px;
        }}
        .stat-card {{
            background: rgba(255,255,255,0.05);
            border-radius: 16px;
            padding: 24px;
            border: 1px solid rgba(255,255,255,0.1);
            backdrop-filter: blur(10px);
            transition: transform 0.3s;
        }}
        .stat-card:hover {{ transform: translateY(-5px); }}
        .stat-card .label {{ color: #8892b0; font-size: 13px; margin-bottom: 8px; }}
        .stat-card .value {{ font-size: 36px; font-weight: bold; }}
        .stat-card .sub {{ font-size: 12px; color: #8892b0; margin-top: 4px; }}
        .value-high {{ color: #ff6b6b; }}
        .value-medium {{ color: #ffd93d; }}
        .value-low {{ color: #6bcb77; }}
        .value-primary {{ color: #4dabf7; }}
        .charts-grid {{
            display: grid;
            grid-template-columns: 2fr 1fr;
            gap: 20px;
            margin-bottom: 30px;
        }}
        @media (max-width: 900px) {{ .charts-grid {{ grid-template-columns: 1fr; }} }}
        .chart-card {{
            background: rgba(255,255,255,0.05);
            border-radius: 16px;
            padding: 24px;
            border: 1px solid rgba(255,255,255,0.1);
        }}
        .chart-card h3 {{ color: #ccd6f6; margin-bottom: 16px; font-size: 16px; }}
        .chart-container {{ position: relative; height: 300px; }}
        .footer {{
            text-align: center;
            padding: 20px;
            color: #8892b0;
            font-size: 12px;
        }}
        .compliance-ring {{
            width: 120px;
            height: 120px;
            border-radius: 50%;
            display: flex;
            align-items: center;
            justify-content: center;
            margin: 0 auto;
            font-size: 28px;
            font-weight: bold;
        }}
    </style>
</head>
<body>
    <div class="header">
        <h1>🛡️ App 隐私合规检测数据看板</h1>
        <p>最近 {days} 天数据 | 生成时间: {datetime.now().strftime('%Y-%m-%d %H:%M:%S')}</p>
    </div>

    <div class="stats-grid">
        <div class="stat-card">
            <div class="label">总扫描次数</div>
            <div class="value value-primary">{total}</div>
            <div class="sub">累计扫描应用数</div>
        </div>
        <div class="stat-card">
            <div class="label">高风险问题</div>
            <div class="value value-high">{high}</div>
            <div class="sub">需立即整改</div>
        </div>
        <div class="stat-card">
            <div class="label">中风险问题</div>
            <div class="value value-medium">{medium}</div>
            <div class="sub">建议限期整改</div>
        </div>
        <div class="stat-card">
            <div class="label">低风险问题</div>
            <div class="value value-low">{low}</div>
            <div class="sub">建议关注</div>
        </div>
        <div class="stat-card">
            <div class="label">问题总数</div>
            <div class="value">{total_issues}</div>
            <div class="sub">累计发现问题</div>
        </div>
        <div class="stat-card">
            <div class="label">平均合规率</div>
            <div class="value value-low">{compliance_rate:.1f}%</div>
            <div class="sub">风险指数（内部）</div>
        </div>
    </div>

    <div class="charts-grid">
        <div class="chart-card">
            <h3>📈 扫描趋势（最近 {days} 天）</h3>
            <div class="chart-container">
                <canvas id="trendChart"></canvas>
            </div>
        </div>
        <div class="chart-card">
            <h3>🎯 风险等级分布</h3>
            <div class="chart-container">
                <canvas id="riskChart"></canvas>
            </div>
        </div>
    </div>

    <div class="charts-grid">
        <div class="chart-card">
            <h3>📱 平台分布</h3>
            <div class="chart-container">
                <canvas id="platformChart"></canvas>
            </div>
        </div>
        <div class="chart-card">
            <h3>⚠️ 高风险趋势</h3>
            <div class="chart-container">
                <canvas id="highRiskChart"></canvas>
            </div>
        </div>
    </div>

    <div class="footer">
        <p>App 隐私合规检测工具 v{__version__} | 数据看板 | 仅供参考，不构成法律意见</p>
    </div>

    <script>
        const trendDates = {trend_dates};
        const trendCounts = {trend_counts};
        const trendHigh = {trend_high};
        const trendMedium = {trend_medium};
        const platformNames = {platform_names};
        const platformCounts = {platform_counts};

        // 趋势图
        new Chart(document.getElementById('trendChart'), {{
            type: 'line',
            data: {{
                labels: trendDates,
                datasets: [{{
                    label: '扫描次数',
                    data: trendCounts,
                    borderColor: '#4dabf7',
                    backgroundColor: 'rgba(77,171,247,0.1)',
                    fill: true,
                    tension: 0.4
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{ legend: {{ labels: {{ color: '#ccd6f6' }} }} }},
                scales: {{
                    x: {{ ticks: {{ color: '#8892b0' }}, grid: {{ color: 'rgba(255,255,255,0.05)' }} }},
                    y: {{ ticks: {{ color: '#8892b0' }}, grid: {{ color: 'rgba(255,255,255,0.05)' }} }}
                }}
            }}
        }});

        // 风险分布图
        new Chart(document.getElementById('riskChart'), {{
            type: 'doughnut',
            data: {{
                labels: ['高风险', '中风险', '低风险'],
                datasets: [{{
                    data: [{high}, {medium}, {low}],
                    backgroundColor: ['#ff6b6b', '#ffd93d', '#6bcb77'],
                    borderWidth: 0
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{ legend: {{ position: 'bottom', labels: {{ color: '#ccd6f6' }} }} }}
            }}
        }});

        // 平台分布图
        new Chart(document.getElementById('platformChart'), {{
            type: 'bar',
            data: {{
                labels: platformNames,
                datasets: [{{
                    label: '扫描数',
                    data: platformCounts,
                    backgroundColor: 'rgba(77,171,247,0.6)',
                    borderColor: '#4dabf7',
                    borderWidth: 1
                }}]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{ legend: {{ labels: {{ color: '#ccd6f6' }} }} }},
                scales: {{
                    x: {{ ticks: {{ color: '#8892b0' }}, grid: {{ color: 'rgba(255,255,255,0.05)' }} }},
                    y: {{ ticks: {{ color: '#8892b0' }}, grid: {{ color: 'rgba(255,255,255,0.05)' }} }}
                }}
            }}
        }});

        // 高风险趋势
        new Chart(document.getElementById('highRiskChart'), {{
            type: 'bar',
            data: {{
                labels: trendDates,
                datasets: [
                    {{ label: '高风险', data: trendHigh, backgroundColor: 'rgba(255,121,121,0.6)' }},
                    {{ label: '中风险', data: trendMedium, backgroundColor: 'rgba(255,217,61,0.6)' }}
                ]
            }},
            options: {{
                responsive: true,
                maintainAspectRatio: false,
                plugins: {{ legend: {{ labels: {{ color: '#ccd6f6' }} }} }},
                scales: {{
                    x: {{ ticks: {{ color: '#8892b0' }}, grid: {{ color: 'rgba(255,255,255,0.05)' }} }},
                    y: {{ ticks: {{ color: '#8892b0' }}, grid: {{ color: 'rgba(255,255,255,0.05)' }} }}
                }}
            }}
        }});
    </script>
</body>
</html>"""

        os.makedirs(os.path.dirname(output_path) or ".", exist_ok=True)
        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)
        return output_path
