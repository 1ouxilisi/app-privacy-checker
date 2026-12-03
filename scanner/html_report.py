"""
HTML 交互式报告生成器
生成自包含的 HTML 报告，支持图表、筛选、搜索
"""
import os
import json
from datetime import datetime
from scanner.version import __version__


class HTMLReportGenerator:
    """HTML 交互式报告生成器"""

    VERSION = __version__

    def generate(self, scan_data, results, summary, output_path):
        """生成 HTML 报告"""
        basic = scan_data.get("basic_info", {})
        platform = scan_data.get("platform", "android")
        platform_label = "Android" if platform == "android" else "iOS"

        # 准备数据
        results_json = json.dumps(results, ensure_ascii=False)
        summary_json = json.dumps(summary, ensure_ascii=False)
        basic_json = json.dumps(basic, ensure_ascii=False)
        permissions = scan_data.get("permissions", [])
        permissions_json = json.dumps(permissions, ensure_ascii=False)

        # 风险等级统计
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)
        info = summary.get("info", 0)
        total = summary.get("total", 0)

        # 总体评价
        if high > 0:
            verdict = "存在较严重的隐私合规风险，建议立即整改"
            verdict_class = "verdict-high"
        elif medium > 0:
            verdict = "存在一定的隐私合规风险，建议限期整改"
            verdict_class = "verdict-medium"
        else:
            verdict = "未发现高风险和中风险问题，合规状况良好"
            verdict_class = "verdict-good"

        # 加固包：静态结论不完整时，先降级结论，再展示命中
        _pk = scan_data.get("packer") or {}
        _limited = _pk.get("static_complete") is False
        if _limited and high == 0 and medium == 0:
            verdict = "未发现高风险和中风险问题，但该包已加固，静态结论不完整，不能据此判定合规状况良好"
            verdict_class = "verdict-medium"
        packer_banner = ""
        if _limited:
            _ev = "；".join(str(x) for x in (_pk.get("evidence") or [])[:3])
            packer_banner = (
                '<div class="card" style="border-left:4px solid #d9731a;background:#fff8f2">'
                '<h2 style="border-bottom-color:#d9731a">结论受限：检测到加固</h2>'
                '<p style="color:#7a2e0e;font-size:14px;line-height:1.7">'
                '该安装包已加固（<b>%s</b>，置信度 %s）。业务代码可能在运行时才解密，'
                '本次静态扫描覆盖的是壳层与未被加密的部分，<b>不能依据“未命中”判断应用未收集某类信息</b>。'
                '需要完整结论请配合脱壳或运行时抓包。</p>'
                '%s</div>' % (
                    _pk.get("packer") or "未知壳/动态加载",
                    {"high": "高", "medium": "中", "low": "低"}.get(_pk.get("confidence"), "-"),
                    ('<p style="color:#8a6a55;font-size:13px;margin-top:8px">依据：%s</p>' % _ev) if _ev else "")
            )

        html = f"""<!DOCTYPE html>
<html lang="zh-CN">
<head>
<meta charset="UTF-8">
<meta name="viewport" content="width=device-width, initial-scale=1.0">
<title>App 隐私合规检测报告 - {basic.get('app_name', '未知')}</title>
<style>
* {{ margin: 0; padding: 0; box-sizing: border-box; }}
body {{
    font-family: -apple-system, BlinkMacSystemFont, "Segoe UI", "Microsoft YaHei", sans-serif;
    background: #f5f7fa;
    color: #333;
    line-height: 1.6;
}}
.container {{ max-width: 1200px; margin: 0 auto; padding: 20px; }}

/* 头部 */
.header {{
    background: linear-gradient(135deg, #667eea 0%, #764ba2 100%);
    color: white;
    padding: 40px;
    border-radius: 12px;
    margin-bottom: 24px;
}}
.header h1 {{ font-size: 28px; margin-bottom: 8px; }}
.header .subtitle {{ opacity: 0.9; font-size: 14px; }}
.header .meta {{ margin-top: 16px; display: flex; gap: 24px; flex-wrap: wrap; }}
.header .meta-item {{ font-size: 13px; opacity: 0.85; }}
.header .meta-item span {{ font-weight: bold; }}

/* 卡片 */
.card {{
    background: white;
    border-radius: 10px;
    padding: 24px;
    margin-bottom: 20px;
    box-shadow: 0 2px 8px rgba(0,0,0,0.06);
}}
.card h2 {{
    font-size: 18px;
    margin-bottom: 16px;
    padding-bottom: 10px;
    border-bottom: 2px solid #667eea;
    display: inline-block;
}}

/* 统计卡片 */
.stats-grid {{
    display: grid;
    grid-template-columns: repeat(auto-fit, minmax(140px, 1fr));
    gap: 16px;
    margin-bottom: 20px;
}}
.stat-card {{
    padding: 20px;
    border-radius: 10px;
    text-align: center;
    color: white;
}}
.stat-card .number {{ font-size: 36px; font-weight: bold; }}
.stat-card .label {{ font-size: 13px; margin-top: 4px; opacity: 0.9; }}
.stat-high {{ background: linear-gradient(135deg, #f093fb 0%, #f5576c 100%); }}
.stat-medium {{ background: linear-gradient(135deg, #fa709a 0%, #fee140 100%); }}
.stat-low {{ background: linear-gradient(135deg, #4facfe 0%, #00f2fe 100%); }}
.stat-info {{ background: linear-gradient(135deg, #43e97b 0%, #38f9d7 100%); }}
.stat-total {{ background: linear-gradient(135deg, #667eea 0%, #764ba2 100%); }}

/* 条形图 */
.bar-chart {{ margin-top: 16px; }}
.bar-row {{ display: flex; align-items: center; margin-bottom: 10px; }}
.bar-label {{ width: 80px; font-size: 13px; text-align: right; padding-right: 12px; }}
.bar-track {{ flex: 1; height: 24px; background: #eee; border-radius: 12px; overflow: hidden; }}
.bar-fill {{ height: 100%; border-radius: 12px; display: flex; align-items: center; justify-content: flex-end; padding-right: 8px; color: white; font-size: 12px; font-weight: bold; transition: width 0.5s; }}
.bar-high {{ background: #f5576c; }}
.bar-medium {{ background: #fa709a; }}
.bar-low {{ background: #4facfe; }}
.bar-info {{ background: #43e97b; }}

/* 评价 */
.verdict {{
    padding: 16px 20px;
    border-radius: 8px;
    font-size: 15px;
    font-weight: 500;
    margin-top: 16px;
}}
.verdict-high {{ background: #ffebee; color: #c62828; border-left: 4px solid #f5576c; }}
.verdict-medium {{ background: #fff3e0; color: #e65100; border-left: 4px solid #fa709a; }}
.verdict-good {{ background: #e8f5e9; color: #2e7d32; border-left: 4px solid #43e97b; }}

/* 筛选栏 */
.filter-bar {{
    display: flex;
    gap: 10px;
    margin-bottom: 16px;
    flex-wrap: wrap;
    align-items: center;
}}
.filter-btn {{
    padding: 6px 16px;
    border: 1px solid #ddd;
    background: white;
    border-radius: 20px;
    cursor: pointer;
    font-size: 13px;
    transition: all 0.2s;
}}
.filter-btn:hover {{ border-color: #667eea; }}
.filter-btn.active {{ background: #667eea; color: white; border-color: #667eea; }}
.search-box {{
    flex: 1;
    min-width: 200px;
    padding: 8px 14px;
    border: 1px solid #ddd;
    border-radius: 20px;
    font-size: 13px;
    outline: none;
}}
.search-box:focus {{ border-color: #667eea; }}

/* 问题列表 */
.issue-item {{
    border: 1px solid #eee;
    border-radius: 8px;
    margin-bottom: 10px;
    overflow: hidden;
    transition: box-shadow 0.2s;
}}
.issue-item:hover {{ box-shadow: 0 2px 12px rgba(0,0,0,0.08); }}
.issue-header {{
    padding: 14px 18px;
    cursor: pointer;
    display: flex;
    align-items: center;
    gap: 12px;
}}
.issue-badge {{
    padding: 3px 10px;
    border-radius: 12px;
    font-size: 11px;
    font-weight: bold;
    color: white;
    white-space: nowrap;
}}
.badge-high {{ background: #f5576c; }}
.badge-medium {{ background: #fa709a; }}
.badge-low {{ background: #4facfe; }}
.badge-info {{ background: #43e97b; }}
.issue-title {{ flex: 1; font-size: 14px; font-weight: 500; }}
.issue-id {{ font-size: 12px; color: #999; font-family: monospace; }}
.issue-toggle {{ font-size: 18px; color: #999; transition: transform 0.2s; }}
.issue-item.open .issue-toggle {{ transform: rotate(90deg); }}
.issue-body {{
    display: none;
    padding: 0 18px 16px;
    border-top: 1px solid #f0f0f0;
    background: #fafbfc;
}}
.issue-item.open .issue-body {{ display: block; }}
.issue-body p {{ margin: 8px 0; font-size: 13px; }}
.issue-body .label {{ font-weight: bold; color: #555; }}
.issue-body .legal {{ color: #667eea; }}
.issue-body .suggestion {{ color: #2e7d32; }}
.issue-body .evidence-note {{ color: #666; }}
.issue-body .evidence {{
    background: #f0f0f0;
    padding: 8px 12px;
    border-radius: 4px;
    font-family: monospace;
    font-size: 12px;
    margin: 6px 0;
    word-break: break-all;
}}

/* 信息表格 */
.info-table {{ width: 100%; border-collapse: collapse; }}
.info-table td {{ padding: 8px 12px; border-bottom: 1px solid #f0f0f0; font-size: 13px; }}
.info-table td:first-child {{ width: 140px; color: #666; font-weight: 500; }}

/* 权限标签 */
.perm-tags {{ display: flex; flex-wrap: wrap; gap: 8px; }}
.perm-tag {{
    padding: 4px 12px;
    background: #f0f2f5;
    border-radius: 4px;
    font-size: 12px;
    font-family: monospace;
}}

/* 页脚 */
.footer {{
    text-align: center;
    padding: 20px;
    color: #999;
    font-size: 12px;
}}

/* 响应式 */
@media (max-width: 600px) {{
    .container {{ padding: 10px; }}
    .header {{ padding: 24px; }}
    .header h1 {{ font-size: 22px; }}
    .stats-grid {{ grid-template-columns: repeat(2, 1fr); }}
}}
</style>
</head>
<body>
<div class="container">

<!-- 头部 -->
<div class="header">
    <h1>App 隐私合规检测报告</h1>
    <div class="subtitle">{platform_label} 应用 · 静态代码分析</div>
    <div class="meta">
        <div class="meta-item">应用：<span>{basic.get('app_name', '未知')}</span></div>
        <div class="meta-item">包名：<span>{basic.get('package_name', basic.get('bundle_id', '未知'))}</span></div>
        <div class="meta-item">版本：<span>{basic.get('version_name', basic.get('version', '未知'))}</span></div>
        <div class="meta-item">检测时间：<span>{datetime.now().strftime('%Y-%m-%d %H:%M')}</span></div>
    </div>
</div>

<!-- 加固提示 -->
{packer_banner}

<!-- 检测结果汇总 -->
<div class="card">
    <h2>检测结果汇总</h2>
    <div class="stats-grid">
        <div class="stat-card stat-high"><div class="number">{high}</div><div class="label">高风险</div></div>
        <div class="stat-card stat-medium"><div class="number">{medium}</div><div class="label">中风险</div></div>
        <div class="stat-card stat-low"><div class="number">{low}</div><div class="label">低风险</div></div>
        <div class="stat-card stat-info"><div class="number">{info}</div><div class="label">提示</div></div>
        <div class="stat-card stat-total"><div class="number">{total}</div><div class="label">合计</div></div>
    </div>
    <div class="bar-chart">
        <div class="bar-row"><div class="bar-label">高风险</div><div class="bar-track"><div class="bar-fill bar-high" style="width:{self._pct(high, total)}%">{high}</div></div></div>
        <div class="bar-row"><div class="bar-label">中风险</div><div class="bar-track"><div class="bar-fill bar-medium" style="width:{self._pct(medium, total)}%">{medium}</div></div></div>
        <div class="bar-row"><div class="bar-label">低风险</div><div class="bar-track"><div class="bar-fill bar-low" style="width:{self._pct(low, total)}%">{low}</div></div></div>
        <div class="bar-row"><div class="bar-label">提示</div><div class="bar-track"><div class="bar-fill bar-info" style="width:{self._pct(info, total)}%">{info}</div></div></div>
    </div>
    <div class="verdict {verdict_class}">总体评价：{verdict}</div>
</div>

<!-- 应用基本信息 -->
<div class="card">
    <h2>应用基本信息</h2>
    <table class="info-table">
        <tr><td>应用名称</td><td>{basic.get('app_name', '未知')}</td></tr>
        <tr><td>包名/Bundle ID</td><td>{basic.get('package_name', basic.get('bundle_id', '未知'))}</td></tr>
        <tr><td>版本</td><td>{basic.get('version_name', basic.get('version', '未知'))} ({basic.get('version_code', basic.get('build', '未知'))})</td></tr>
        <tr><td>最低系统版本</td><td>{basic.get('min_sdk', basic.get('min_ios', '未知'))}</td></tr>
        <tr><td>声明权限数</td><td>{len(permissions)}</td></tr>
    </table>
</div>

<!-- 详细检测结果 -->
<div class="card">
    <h2>详细检测结果</h2>
    <div class="filter-bar">
        <button class="filter-btn active" onclick="filterIssues('all')">全部 ({total})</button>
        <button class="filter-btn" onclick="filterIssues('high')">高风险 ({high})</button>
        <button class="filter-btn" onclick="filterIssues('medium')">中风险 ({medium})</button>
        <button class="filter-btn" onclick="filterIssues('low')">低风险 ({low})</button>
        <button class="filter-btn" onclick="filterIssues('info')">提示 ({info})</button>
        <input type="text" class="search-box" placeholder="搜索问题名称或编号..." oninput="searchIssues(this.value)">
    </div>
    <div id="issue-list"></div>
</div>

<!-- 声明权限清单 -->
<div class="card">
    <h2>声明权限清单 ({len(permissions)})</h2>
    <div class="perm-tags">
        {''.join(f'<span class="perm-tag">{p}</span>' for p in permissions)}
    </div>
</div>

<!-- 整改建议汇总 -->
<div class="card">
    <h2>整改建议汇总</h2>
    <div id="suggestion-list"></div>
</div>

<div class="footer">
    本报告由 App 隐私合规检测工具 v{self.VERSION} 自动生成 · 仅供参考 · 仅限检测自己拥有或已获授权的应用
</div>

</div>

<script>
const results = {results_json};
let currentFilter = 'all';
let currentSearch = '';

function renderIssues() {{
    const list = document.getElementById('issue-list');
    let filtered = results.filter(r => {{
        if (currentFilter !== 'all' && r.risk_level !== currentFilter) return false;
        if (currentSearch) {{
            const s = currentSearch.toLowerCase();
            return r.name.toLowerCase().includes(s) || r.id.toLowerCase().includes(s) || r.description.toLowerCase().includes(s);
        }}
        return true;
    }});

    if (filtered.length === 0) {{
        list.innerHTML = '<p style="text-align:center;color:#999;padding:20px;">没有匹配的问题</p>';
        return;
    }}

    const order = {{high:0, medium:1, low:2, info:3}};
    filtered.sort((a,b) => (order[a.risk_level]||9) - (order[b.risk_level]||9));

    list.innerHTML = filtered.map((r, i) => `
        <div class="issue-item" data-risk="${{r.risk_level}}">
            <div class="issue-header" onclick="this.parentElement.classList.toggle('open')">
                <span class="issue-badge badge-${{r.risk_level}}">${{r.risk_level_cn}}</span>
                <span class="issue-title">${{r.name}}</span>
                <span class="issue-id">${{r.id}}</span>
                <span class="issue-toggle">▶</span>
            </div>
            <div class="issue-body">
                <p><span class="label">问题描述：</span>${{r.description}}</p>
                ${{r.legal_basis ? `<p class="legal"><span class="label">法规依据：</span>${{r.legal_basis}}</p>` : ''}}
                ${{r.matched_items && r.matched_items.length ? `<p><span class="label">检测证据：</span></p>${{r.matched_items.slice(0,8).map(e => `<div class="evidence">${{e}}</div>`).join('')}}` : ''}}
                ${{r.evidence_note ? `<p class="evidence-note"><span class="label">证据说明：</span>${{r.evidence_note}}</p>` : ''}}
                ${{r.suggestion ? `<p class="suggestion"><span class="label">整改建议：</span>${{r.suggestion}}</p>` : ''}}
            </div>
        </div>
    `).join('');
}}

function renderSuggestions() {{
    const list = document.getElementById('suggestion-list');
    const withSuggestion = results.filter(r => r.suggestion);
    const order = {{high:0, medium:1, low:2, info:3}};
    withSuggestion.sort((a,b) => (order[a.risk_level]||9) - (order[b.risk_level]||9));
    list.innerHTML = withSuggestion.map((r, i) => `
        <p style="margin:8px 0;font-size:13px;">
            <span class="issue-badge badge-${{r.risk_level}}" style="margin-right:8px;">${{r.risk_level_cn}}</span>
            <strong>${{r.name}}：</strong>${{r.suggestion}}
        </p>
    `).join('');
}}

function filterIssues(level) {{
    currentFilter = level;
    document.querySelectorAll('.filter-btn').forEach(b => b.classList.remove('active'));
    event.target.classList.add('active');
    renderIssues();
}}

function searchIssues(val) {{
    currentSearch = val;
    renderIssues();
}}

// 初始化
renderIssues();
renderSuggestions();
</script>
</body>
</html>"""

        with open(output_path, "w", encoding="utf-8") as f:
            f.write(html)

        print(f"[信息] HTML 报告已生成: {output_path}")
        return output_path

    def _pct(self, value, total):
        """计算百分比"""
        if total == 0:
            return 0
        return max(int(value / total * 100), 3 if value > 0 else 0)
