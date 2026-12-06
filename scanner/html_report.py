"""
HTML 交互式报告生成器
生成自包含的 HTML 报告，支持图表、筛选、搜索
"""
import os
import json
import html as html_lib
from datetime import datetime
from scanner.version import __version__
from scanner import permission_view, priority, report_sections


class HTMLReportGenerator:
    """HTML 交互式报告生成器"""

    VERSION = __version__

    def generate(self, scan_data, results, summary, output_path):
        """生成 HTML 报告"""
        basic = scan_data.get("basic_info", {})
        platform = scan_data.get("platform", "android")
        platform_label = "Android" if platform == "android" else "iOS"

        # 准备数据（results_json 在下面带上优先级后统一序列化）
        summary_json = json.dumps(summary, ensure_ascii=False)
        basic_json = json.dumps(basic, ensure_ascii=False)
        permissions = scan_data.get("permissions", [])
        artifact = scan_data.get("artifact") or {}
        ruleset = scan_data.get("ruleset") or {}
        ruleset_scope_tag = report_sections.rule_scope_short(scan_data)
        if ruleset_scope_tag:
            ruleset_scope_tag = "；" + ruleset_scope_tag
        permissions_json = json.dumps(permissions, ensure_ascii=False)

        # 权限申请点：哪条权限、谁在申请、证据到哪一级（口径与 tools/permission_map.py 共用）
        pkg = str(basic.get("package_name") or scan_data.get("package_name") or "")
        perm_rows = permission_view.permission_rows(results or [], pkg)
        perm_section = self._permission_section(perm_rows)
        sec_section = self._security_section(scan_data.get("security") or {})
        privacy_section = self._privacy_section(scan_data)
        owasp_section = self._owasp_section(scan_data, results or [])
        disclaimer_html = html_lib.escape(
            report_sections.disclaimer_text("App 隐私合规检测工具", self.VERSION, scan_data))

        # 整改顺序：风险等级说"多严重"，客户问的是"先改哪"。判据统一在 report_sections
        prio_rows = report_sections.priority_rows(results or [], scan_data)
        prio_section = self._priority_section(prio_rows)
        prio_by_id = {row["id"]: row for row in prio_rows}
        results_view = [dict(r, priority=(prio_by_id.get(r.get("id")) or {}).get("priority"),
                             priority_reason=(prio_by_id.get(r.get("id")) or {}).get("reason"),
                             priority_action=(prio_by_id.get(r.get("id")) or {}).get("action"))
                        for r in (results or [])]
        results_json = json.dumps(results_view, ensure_ascii=False)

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

        # 规则适用性：iOS 只有字符串类规则有输入；加密包还要收回「照常匹配」这句
        _scope = report_sections.rule_scope(scan_data)
        scope_banner = ""
        if _scope.get("note"):
            _border = "#c0392b" if _scope.get("encrypted") else "#3b6ea5"
            scope_banner = (
                '<div class="card" style="border-left:4px solid %s;background:#f7fafd">'
                '<h2 style="border-bottom-color:%s">检测范围</h2>'
                '<p style="color:#36485e;font-size:14px;line-height:1.7">%s</p></div>'
                % (_border, _border, html_lib.escape(_scope["note"]))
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

/* 权限申请点对照表 */
.perm-table {{ width: 100%; border-collapse: collapse; }}
.perm-table th {{
    text-align: left;
    padding: 6px 10px;
    font-size: 12px;
    color: #666;
    font-weight: 500;
    border-bottom: 1px solid #e8e8e8;
}}
.perm-table td {{
    padding: 7px 10px;
    border-bottom: 1px solid #f4f4f4;
    font-size: 12.5px;
    vertical-align: top;
}}
.perm-table td.mono {{ font-family: monospace; color: #444; word-break: break-all; }}
.sec-note {{ font-size: 12.5px; color: #555; line-height: 1.7; margin: 6px 0; }}
.sec-note.mono {{ font-family: monospace; word-break: break-all; color: #444; }}
.perm-level {{
    display: inline-block;
    padding: 1px 8px;
    border-radius: 3px;
    font-size: 11.5px;
    background: #f0f2f5;
    color: #555;
    white-space: nowrap;
}}
.perm-level.lv1 {{ background: #e8f5e9; color: #1b5e20; }}
.perm-level.lv2 {{ background: #e3f2fd; color: #0d47a1; }}
.perm-level.lv3 {{ background: #fff3e0; color: #8a4b00; }}

/* 整改优先级徽标 */
.prio-badge {{
    display: inline-block;
    margin-right: 8px;
    padding: 1px 7px;
    border-radius: 3px;
    font-size: 11px;
    font-weight: 600;
    letter-spacing: 0.3px;
}}
.prio-P0 {{ background: #fdecea; color: #b3261e; }}
.prio-P1 {{ background: #fff4e5; color: #8a5300; }}
.prio-P2 {{ background: #f2f2f2; color: #777; }}

/* 页脚 */
.footer {{    text-align: center;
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
        <div class="meta-item">检测时间：<span>{report_sections.scan_time(scan_data, '%Y-%m-%d %H:%M')}</span></div>
    </div>
</div>

<!-- 加固提示 -->
{packer_banner}

<!-- 检测范围（iOS 平台口径 / 加密包降级） -->
{scope_banner}

<!-- 一、应用基本信息 -->
<div class="card">
    <h2>{report_sections.heading('app_info')}</h2>
    <table class="info-table">
        <tr><td>应用名称</td><td>{basic.get('app_name', '未知')}</td></tr>
        <tr><td>包名/Bundle ID</td><td>{basic.get('package_name', basic.get('bundle_id', '未知'))}</td></tr>
        <tr><td>版本</td><td>{basic.get('version_name', basic.get('version', '未知'))} ({basic.get('version_code', basic.get('build', '未知'))})</td></tr>
        <tr><td>最低系统版本</td><td>{basic.get('min_sdk', basic.get('min_ios', '未知'))}</td></tr>
        <tr><td>声明权限数</td><td>{len(permissions)}</td></tr>
        <tr><td>安装包指纹</td><td style="font-family:var(--mono,monospace);font-size:12px;word-break:break-all">{artifact.get('sha256', '') or '未计算'}</td></tr>
        <tr><td>文件大小</td><td>{'%.1f MB' % (artifact.get('size_bytes', 0) / 1048576.0) if artifact.get('size_bytes') else '未知'}</td></tr>
        <tr><td>规则集指纹</td><td style="font-family:var(--mono,monospace);font-size:12px;word-break:break-all" title="与 tools/rule_lock.py status 打印的 combined 同口径">{ruleset.get('sha256', '') or '未记录'}<span style="font-family:inherit;color:#7a7a7a;margin-left:6px">（{ruleset.get('rules', 0) or 0} 条规则 / {ruleset.get('rule_files', 0) or 0} 个规则文件{ruleset_scope_tag}）</span></td></tr>
    </table>
</div>

<!-- 二、检测结果汇总 -->
<div class="card">
    <h2>{report_sections.heading('summary')}</h2>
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

<!-- 三、详细检测结果 -->
<div class="card">
    <h2>{report_sections.heading('details')}</h2>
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

<!-- 四、声明权限清单 -->
<div class="card">
    <h2>{report_sections.heading('permissions')}（{len(permissions)}）</h2>
    <div class="perm-tags">
        {''.join(f'<span class="perm-tag">{p}</span>' for p in permissions)}
    </div>
</div>

{perm_section}

{privacy_section}

{prio_section}

<!-- 七、整改建议汇总 -->
<div class="card">
    <h2>{report_sections.heading('remediation')}</h2>
    <div id="suggestion-list"></div>
</div>

{sec_section}

{owasp_section}

<!-- 十、免责声明 -->
<div class="card">
    <h2>{report_sections.heading('disclaimer')}</h2>
    <p style="font-size:12px;color:#666;">{disclaimer_html}</p>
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
    const prank = {{P0:0, P1:1, P2:2}};
    filtered.sort((a,b) => ((prank[a.priority]||9) - (prank[b.priority]||9)) || ((order[a.risk_level]||9) - (order[b.risk_level]||9)));

    list.innerHTML = filtered.map((r, i) => `
        <div class="issue-item" data-risk="${{r.risk_level}}">
            <div class="issue-header" onclick="this.parentElement.classList.toggle('open')">
                <span class="issue-badge badge-${{r.risk_level}}">${{r.risk_level_cn}}</span>
                ${{r.priority ? `<span class="prio-badge prio-${{r.priority}}">${{r.priority}}</span>` : ''}}
                <span class="issue-title">${{r.name}}</span>
                <span class="issue-id">${{r.id}}</span>
                <span class="issue-toggle">▶</span>
            </div>
            <div class="issue-body">
                <p><span class="label">问题描述：</span>${{r.description}}</p>
                ${{r.priority_reason ? `<p><span class="label">整改顺序：</span>${{r.priority_reason}}${{r.priority_action ? '，' + r.priority_action : ''}}</p>` : ''}}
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

    def _priority_section(self, rows):
        """整改顺序：P0 逐条列出，P1/P2 只报数。

        客户拿到 353 项后第一个问题是「先改哪条」。风险等级答不了这个——
        这里只看两件已定事实：调用点是否在自有代码里、规则给的风险等级。
        """
        if not rows:
            return ""

        stat = priority.counts(rows)
        p0 = [r for r in rows if r["priority"] == "P0"]

        head = """<div class="card">
    <h2>整改顺序（P0 %d / P1 %d / P2 %d）</h2>
    <p style="font-size:13px;color:#666;margin:-4px 0 14px">
        风险等级说的是「有多严重」，这一节说的是「先动哪」。排序只用两件已经确定的事实：
        调用点是否落在应用自有代码里、规则本身给的风险等级——不新增任何判定。
        <b style="font-weight:500">P0</b> 是高风险且能指到具体调用，改掉就消除；
        <b style="font-weight:500">P1</b> 要么得先确认调用方是谁，要么是中风险但有明确落点；
        <b style="font-weight:500">P2</b> 归不到自有代码或本身是存在性判断，列入清单随版本清理。
    </p>""" % (stat.get("P0", 0), stat.get("P1", 0), stat.get("P2", 0))

        if p0:
            body = []
            for r in p0:
                where = r.get("where") or "—"
                action = str(r.get("action") or "")
                # 左列已经给了类名，动作不必再重复一遍全限定名
                if where != "—" and action.startswith("改 "):
                    action = "改这里的调用"
                body.append(
                    "<tr><td>%s</td><td>%s</td><td class='mono'>%s</td><td>%s</td></tr>" % (
                        html_lib.escape(str(r.get("id"))),
                        html_lib.escape(str(r.get("name"))),
                        html_lib.escape(where),
                        html_lib.escape(action),
                    ))
            table = """
    <table class="perm-table">
        <thead><tr><th>编号</th><th>问题</th><th>证据落点</th><th>动作</th></tr></thead>
        <tbody>
            %s
        </tbody>
    </table>
""" % "\n            ".join(body)
        else:
            table = """
    <p style="font-size:13px;color:#444">没有 P0：高风险项为 0，或高风险项的调用方还没落到自有代码。
    直接看下面的 P1 条目（共 %d 条），它们都能指到一个具体位置。</p>
""" % stat.get("P1", 0)

        note = """
    <p style="font-size:12.5px;color:#888;margin-top:10px">
        P1 / P2 的逐条归类标在下方每条命中的徽标上，可按「全部」筛选后对照。
        排序不改变任何风险等级，报告前几页的统计口径与这里一致。
    </p>
</div>
"""
        return head + table + note

    def _permission_section(self, rows):
        """权限申请点对照表：把「声明了」推进到「谁在申请、证据到哪一级」。

        报告里原来只有一个权限标签云，客户看完还是不知道哪条是自己代码要的。
        这里按证据级别排，第四档（归不到本包）再标一列归属，指向该去问谁。
        """
        if not rows:
            return ('<div class="card"><h2>%s（0）</h2>'
                    '<p class="sec-note">未在应用自有代码中检测到与声明权限对应的申请点；'
                    '这不等于应用不使用这些权限，可能通过第三方 SDK 或动态下发调用。</p></div>'
                    % report_sections.heading("perm_map"))

        stat = permission_view.level_counts(rows)
        brief = "、".join("%s %d" % (k, stat[k]) for k in permission_view.LEVEL_ORDER if k in stat)
        lv_class = {"方法级精确": "lv1", "类内引用": "lv2", "混淆或 SDK 申请点": "lv3"}

        body = []
        for row in rows:
            classes = row["classes"][:2]
            cls_html = "<br>".join(html_lib.escape(c) for c in classes) or "—"
            body.append(
                "<tr>"
                "<td class='mono'>%s</td>"
                "<td>%s</td>"
                "<td><span class='perm-level %s'>%s</span></td>"
                "<td class='mono'>%s</td>"
                "<td>%s</td>"
                "</tr>" % (
                    html_lib.escape(" / ".join(row["perms"])),
                    {"high": "高", "medium": "中", "low": "低"}.get(row["risk"], row["risk"] or "—"),
                    lv_class.get(row["level"], ""),
                    row["level"],
                    cls_html,
                    html_lib.escape("、".join(permission_view.displayed_origins(row)) or "—"),
                )
            )

        return """
<div class="card">
    <h2>%s（%d）</h2>
    <p style="font-size:13px;color:#666;margin:-4px 0 14px">
        %s。「方法级精确」指同一个方法体里既调了 <code>requestPermissions</code>、又出现这条权限名；
        归不到本包代码的条目看「归属」列——混淆短名仍是自家代码，第三方 SDK 则要去问厂商。
        申请不等于采集：权限被授予后是否真的读了数据，本工具不做判断。
    </p>
    <table class="perm-table">
        <thead>
            <tr><th>权限</th><th>风险</th><th>证据级别</th><th>申请 / 引用的类</th><th>归属</th></tr>
        </thead>
        <tbody>
            %s
        </tbody>
    </table>
</div>
""" % (report_sections.heading("perm_map"), len(rows), brief, "\n            ".join(body))

    def _security_section(self, sec):
        """组件与硬编码密钥：与规则命中分开陈述，不进风险统计。"""
        if not sec:
            return ('<div class="card"><h2>%s</h2>'
                    '<p class="sec-note">本节未执行：本次扫描没有产出组件与密钥数据。</p></div>'
                    % report_sections.heading("components"))
        esc = html_lib.escape
        if sec.get("error"):
            return ('<div class="card"><h2>%s</h2>'
                    '<p class="sec-note">本节未执行：%s。规则检测结果不受影响。</p></div>'
                    % (report_sections.heading("components"), esc(str(sec["error"]))))
        db = sec.get("db") or {}
        comps = sec.get("components") or []
        vul = sec.get("vulnerabilities") or {}
        secs = sec.get("hardcoded_secrets") or {}
        parts = ['<div class="card"><h2>%s</h2>' % report_sections.heading("components")]
        parts.append(
            '<p class="sec-note">组件存在性依据 APK 类描述符里的包路径（边界匹配，非子串）。'
            '本地漏洞库快照：%s 个组件 / %s 条 CVE（%s）。'
            '<b>本节结论不并入高/中/低风险统计与 P0/P1/P2 排序</b>——'
            '组件在包内是事实；CVE 判定：%s（版本只认字符串里的自述格式，取不到就写未取到，不猜）。</p>'
            % (esc(str(db.get("components", 0))), esc(str(db.get("cves", 0))),
               esc(str(db.get("version", "-"))), esc(report_sections.cve_stat_text(vul))))
        if comps:
            rows = "".join(
                "<tr><td>%s</td><td><span class='mono'>%s</span></td><td>%s</td><td>%s</td>"
                "<td>%s</td></tr>"
                % (esc(str(c.get("name", ""))), esc(str(c.get("package_prefix", ""))),
                   c.get("class_hits", 0), c.get("cve_count", 0),
                   esc(report_sections.component_version_text(c))) for c in comps[:12])
            parts.append(
                "<table class='perm-table'><thead><tr><th>组件</th><th>包路径</th>"
                "<th>类命中</th><th>库内 CVE</th><th>版本（证据）</th></tr></thead><tbody>%s</tbody></table>" % rows)
            ev = "；".join("%s → %s" % (c.get("name", ""), (c.get("evidence") or ["-"])[0])
                          for c in comps[:3])
            parts.append('<p class="sec-note mono">逐条证据（前 3 个组件的类描述符样本）：%s</p>' % esc(ev))
        else:
            if sec.get("components_applicable") is False:
                parts.append('<p class="sec-note">%s</p>'
                             % esc(str(sec.get("components_note") or "本节对当前平台不适用。")))
            else:
                parts.append('<p class="sec-note">本包没有命中漏洞库覆盖的组件（%s 个组件的类路径均未出现）。'
                             '这不等于没有第三方组件，只说明这份库不认识它们。</p>'
                             % esc(str(db.get("components", 0) or 0)))
        sdk = sec.get("sdk_fingerprints") or {}
        if sdk.get("count"):
            labels = "、".join(str((i or {}).get("label") or "") for i in (sdk.get("items") or [])[:12])
            more = " 等" if sdk.get("count", 0) > 12 else ""
            parts.append(
                '<p class="sec-note">规则侧另识别到 <b>%d</b> 个 SDK 指纹：%s%s。'
                '这与上面的组件是两套口径——这些 SDK 不在本地漏洞库（%s 个组件）覆盖范围内，'
                '没有 CVE 关联，只证明包内有该 SDK 的类，不能据此断言调用了其敏感接口。</p>'
                % (sdk.get("count", 0), esc(labels), more, esc(str(db.get("components", 0) or 0))))
        elif not comps:
            parts.append("<p class='sec-note'>规则侧也没有识别到 SDK 指纹。</p>")
        if vul.get("count"):
            parts.append(
                "<p class='sec-note'>库内 <b>%d</b> 条 CVE 与上述组件相关，判定结果：<b>%s</b>。"
                "取到版本的按影响区间逐条比对；未取到版本的仍标「需版本确认」，不硬判。"
                "受影响项按修复版本升级后需重扫复核。</p>"
                % (vul.get("count", 0), esc(report_sections.cve_stat_text(vul))))
            vrows = "".join(
                "<tr><td class='mono'>%s</td><td>%s</td><td>%s</td><td class='mono'>%s</td>"
                "<td class='mono'>%s</td><td>%s</td></tr>"
                % (esc(str(f.get("cve_id", ""))), esc(str(f.get("component", ""))),
                   esc(str(f.get("severity", ""))), esc(str(f.get("affected_versions", ""))),
                   esc(str(f.get("fixed_version", ""))), esc(report_sections.cve_verdict_text(f)))
                for f in (vul.get("findings") or [])[:10])
            parts.append(
                "<table class='perm-table'><thead><tr><th>CVE</th><th>组件</th><th>严重度</th>"
                "<th>受影响版本</th><th>修复版本</th><th>判定</th></tr></thead><tbody>%s</tbody></table>" % vrows)
        else:
            parts.append("<p class='sec-note'>上述组件在本地库里没有对应 CVE 记录。</p>")
        parts.append(
            "<p class='sec-note'>硬编码密钥：扫描 %s 条 DEX 字符串，模式命中 <b>%s</b> 条。"
            "命中的值已打码，不展示原始字符串；是否为真实有效凭据需人工确认，因此不计入风险统计。</p>"
            % (esc(str(secs.get("scanned_strings", 0))), secs.get("count", 0)))
        parts.append("</div>")
        return "".join(parts)

    def _privacy_section(self, scan_data):
        """隐私政策文件检测：与 Word/PDF/Markdown 同一份数据、同一句边界说明。"""
        pp = report_sections.privacy_policy_view(scan_data)
        if pp["empty"]:
            body = '<p class="evidence-note">%s</p>' % html_lib.escape(pp["empty_note"])
        else:
            parts = []
            if pp["files"]:
                items = "".join('<div class="evidence">%s</div>' % html_lib.escape(f) for f in pp["files"])
                parts.append("<p>包内文件（%d 个）：</p>%s" % (len(pp["files"]), items))
            if pp["urls"]:
                items = "".join('<div class="evidence">%s</div>' % html_lib.escape(u) for u in pp["urls"][:5])
                parts.append("<p>字符串中的隐私政策 / 协议链接（%d 个）：</p>%s" % (len(pp["urls"]), items))
            if pp["mentions"]:
                items = "".join('<div class="evidence">%s</div>' % html_lib.escape(m) for m in pp["mentions"][:5])
                parts.append("<p>出现政策 / 协议措辞的文本（%d 条，已截断）：</p>%s" % (len(pp["mentions"]), items))
            parts.append('<p class="evidence-note">这三栏只证明包里有没有提过政策，不评价政策内容是否合规。</p>')
            body = "".join(parts)
        return '<div class="card"><h2>%s</h2>%s</div>' % (report_sections.heading("privacy_policy"), body)

    def _owasp_section(self, scan_data, results):
        """OWASP 映射：按规则 ID 显式映射算命中数，10 行全部带依据。"""
        rows = report_sections.owasp_rows(scan_data, results)
        tr = "".join(
            "<tr><td>%s</td><td>%s</td><td>%s</td><td>%s</td></tr>" % (
                html_lib.escape(r["code"]), html_lib.escape(r["name"]),
                html_lib.escape(r["status"]), html_lib.escape(r["detail"]))
            for r in rows)
        return ('<div class="card"><h2>%s</h2>'
                '<p class="evidence-note">%s</p>'
                '<table><thead><tr><th>编号</th><th>风险名称</th><th>状态</th><th>依据</th></tr></thead>'
                '<tbody>%s</tbody></table></div>'
                % (report_sections.heading("owasp"),
                   html_lib.escape(report_sections.OWASP_BASIS), tr))

    def _pct(self, value, total):
        """计算百分比"""
        if total == 0:
            return 0
        return max(int(value / total * 100), 3 if value > 0 else 0)
