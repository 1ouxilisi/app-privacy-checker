"""
Web系统深度集成模块 v19.25
功能：
- 安全API蓝图一键注册
- 全维度安全扫描页面路由
- 扫描结果展示页面
- 报告下载（JSON/Markdown/HTML/PDF）
- 扫描历史管理
- 与现有Web系统无缝集成
"""
import os
import sys
import json
import logging
from datetime import datetime
from typing import Dict, List, Optional
from scanner.version import __version__

try:
    from flask import Blueprint, request, jsonify, render_template, send_file, redirect, url_for, flash
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False
    class Blueprint:
        def __init__(self, *args, **kwargs): pass
        def route(self, *args, **kwargs):
            def decorator(f): return f
            return decorator
    def jsonify(data): return data
    def request(): pass
    def render_template(*args, **kwargs): pass
    def send_file(*args, **kwargs): pass
    def redirect(*args, **kwargs): pass
    def url_for(*args, **kwargs): pass
    def flash(*args, **kwargs): pass

logger = logging.getLogger(__name__)

# 创建安全扫描Web蓝图
security_web_bp = Blueprint('security_web', __name__,
                            template_folder=os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), 'templates'),
                            static_folder='static')

# 扫描历史存储（简化版，实际应使用数据库）
_scan_history = []


@security_web_bp.route('/security/scan', methods=['GET'])
def security_scan_page():
    """全维度安全扫描页面"""
    try:
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        dimensions = agg.get_dimension_config()
    except Exception as e:
        dimensions = {}
        logger.error(f"获取维度配置失败: {e}")

    return render_template('security_scan.html',
                           dimensions=dimensions,
                           version="v" + __version__,
                           history_count=len(_scan_history),
                           recent_scans=_scan_history[-10:])


@security_web_bp.route('/security/scan/start', methods=['POST'])
def start_security_scan():
    """启动全维度安全扫描"""
    try:
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()

        # 获取扫描参数
        scan_data = request.form.get('scan_data', '{}')
        if isinstance(scan_data, str):
            try:
                scan_data = json.loads(scan_data)
            except:
                scan_data = {}

        code = request.form.get('code', '')
        packages_str = request.form.get('packages', '')
        packages = [p.strip() for p in packages_str.split(',') if p.strip()] if packages_str else []

        # 处理文件上传
        if 'code_file' in request.files:
            file = request.files['code_file']
            if file.filename:
                code = file.read().decode('utf-8', errors='ignore')

        # 维度选择
        selected_dimensions = request.form.getlist('dimensions')
        if selected_dimensions:
            for dim in agg.dimensions:
                agg.dimensions[dim]['enabled'] = dim in selected_dimensions

        # 执行扫描
        progress_log = []
        def progress_callback(progress, text):
            progress_log.append(f"[{progress}%] {text}")

        result = agg.full_security_scan(
            scan_data=scan_data,
            code=code,
            packages=packages,
            api_endpoints=[],
            file_path=request.form.get('file_path', ''),
            progress_callback=progress_callback,
        )

        # 保存到历史
        scan_record = {
            'scan_id': f"SCAN-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'overall_score': result.get('overall_security_score', 0),
            'security_level': result.get('security_level', 'unknown'),
            'total_findings': result.get('total_findings', 0),
            'dimensions_scanned': result.get('dimensions_scanned', 0),
            'result': result,
        }
        _scan_history.append(scan_record)
        if len(_scan_history) > 100:
            _scan_history.pop(0)

        return render_template('security_result.html',
                               result=result,
                               scan_id=scan_record['scan_id'],
                               progress_log=progress_log)

    except Exception as e:
        logger.error(f"安全扫描失败: {e}")
        flash(f'扫描失败: {str(e)}', 'error')
        return redirect(url_for('security_web.security_scan_page'))


@security_web_bp.route('/security/scan/result/<scan_id>', methods=['GET'])
def scan_result(scan_id):
    """查看扫描结果"""
    record = next((s for s in _scan_history if s['scan_id'] == scan_id), None)
    if not record:
        flash('扫描记录不存在', 'error')
        return redirect(url_for('security_web.security_scan_page'))
    return render_template('security_result.html',
                           result=record['result'],
                           scan_id=scan_id,
                           progress_log=[])


@security_web_bp.route('/security/scan/history', methods=['GET'])
def scan_history():
    """扫描历史列表"""
    return render_template('security_history.html',
                           history=_scan_history[::-1],
                           total=len(_scan_history))


@security_web_bp.route('/security/scan/download/<scan_id>/<format>', methods=['GET'])
def download_report(scan_id, format):
    """下载扫描报告"""
    record = next((s for s in _scan_history if s['scan_id'] == scan_id), None)
    if not record:
        return jsonify({'error': '扫描记录不存在'}), 404

    result = record['result']
    import tempfile

    if format == 'json':
        content = json.dumps(result, ensure_ascii=False, indent=2)
        filename = f"{scan_id}_report.json"
        mimetype = 'application/json'
    elif format == 'markdown':
        content = _result_to_markdown(result)
        filename = f"{scan_id}_report.md"
        mimetype = 'text/markdown'
    elif format == 'html':
        content = _result_to_html(result)
        filename = f"{scan_id}_report.html"
        mimetype = 'text/html'
    else:
        return jsonify({'error': '不支持的格式'}), 400

    tmp_dir = tempfile.mkdtemp()
    file_path = os.path.join(tmp_dir, filename)
    with open(file_path, 'w', encoding='utf-8') as f:
        f.write(content)

    return send_file(file_path, as_attachment=True, download_name=filename, mimetype=mimetype)


@security_web_bp.route('/security/api/status', methods=['GET'])
def api_status():
    """安全模块状态API"""
    try:
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()
        dimensions = agg.get_dimension_config()
        return jsonify({
            'status': 'ok',
            'version': 'v' + __version__,
            'dimensions': dimensions,
            'history_count': len(_scan_history),
        })
    except Exception as e:
        return jsonify({'status': 'error', 'error': str(e)}), 500


@security_web_bp.route('/security/api/scan', methods=['POST'])
def api_scan():
    """安全扫描API（JSON接口）"""
    try:
        from scanner.security_aggregator import get_security_aggregator
        agg = get_security_aggregator()

        data = request.get_json() or {}
        result = agg.full_security_scan(
            scan_data=data.get('scan_data', {}),
            code=data.get('code', ''),
            packages=data.get('packages', []),
            api_endpoints=data.get('api_endpoints', []),
            file_path=data.get('file_path', ''),
        )

        # 保存到历史
        scan_record = {
            'scan_id': f"SCAN-{datetime.now().strftime('%Y%m%d%H%M%S')}",
            'timestamp': datetime.now().strftime('%Y-%m-%d %H:%M:%S'),
            'overall_score': result.get('overall_security_score', 0),
            'security_level': result.get('security_level', 'unknown'),
            'total_findings': result.get('total_findings', 0),
            'result': result,
        }
        _scan_history.append(scan_record)

        return jsonify({
            'success': True,
            'scan_id': scan_record['scan_id'],
            'result': result,
        })
    except Exception as e:
        logger.error(f"API扫描失败: {e}")
        return jsonify({'success': False, 'error': str(e)}), 500


def _result_to_markdown(result: Dict) -> str:
    """将扫描结果转换为Markdown"""
    lines = [
        f"# 全维度安全扫描报告",
        f"",
        f"**扫描时间**: {result.get('scanned_at', '')}",
        f"**工具版本**: {result.get('tool_version', '')}",
        f"**综合安全评分**: {result.get('overall_security_score', 0)}/100",
        f"**安全等级**: {result.get('security_level', '')}",
        f"**总发现数**: {result.get('total_findings', 0)}",
        f"",
    ]

    if 'dimension_scores' in result:
        lines.append("## 各维度评分")
        lines.append("")
        lines.append("| 维度 | 评分 | 权重 |")
        lines.append("|------|------|------|")
        for dim, info in result['dimension_scores'].items():
            lines.append(f"| {info['name']} | {info['score']} | {info['weight']} |")
        lines.append("")

    if 'findings_by_severity' in result:
        lines.append("## 发现分布")
        lines.append("")
        for sev, count in result['findings_by_severity'].items():
            lines.append(f"- **{sev}**: {count}")
        lines.append("")

    if 'recommendations' in result:
        lines.append("## 安全建议")
        lines.append("")
        for rec in result['recommendations']:
            lines.append(f"- {rec}")
        lines.append("")

    if 'improvement_plan' in result:
        lines.append("## 改进计划")
        lines.append("")
        for plan in result['improvement_plan']:
            lines.append(f"### {plan['priority']}. {plan['dimension_name']}")
            lines.append(f"- 当前评分: {plan['current_score']}")
            lines.append(f"- 目标评分: {plan['target_score']}")
            lines.append(f"- 预估工作量: {plan['estimated_effort']}")
            lines.append(f"- 行动: {plan['action']}")
            lines.append("")

    return "\n".join(lines)


def _result_to_html(result: Dict) -> str:
    """将扫描结果转换为HTML"""
    md = _result_to_markdown(result)
    # 简单的Markdown转HTML
    import re
    html = md
    html = re.sub(r'^### (.*)$', r'<h3>\1</h3>', html, flags=re.MULTILINE)
    html = re.sub(r'^## (.*)$', r'<h2>\1</h2>', html, flags=re.MULTILINE)
    html = re.sub(r'^# (.*)$', r'<h1>\1</h1>', html, flags=re.MULTILINE)
    html = re.sub(r'^- (.*)$', r'<li>\1</li>', html, flags=re.MULTILINE)
    html = re.sub(r'\*\*(.*?)\*\*', r'<strong>\1</strong>', html)

    return f"""<!DOCTYPE html>
<html>
<head>
    <meta charset="UTF-8">
    <title>安全扫描报告</title>
    <style>
        body {{ font-family: -apple-system, BlinkMacSystemFont, 'Segoe UI', Roboto, sans-serif; max-width: 900px; margin: 0 auto; padding: 20px; }}
        h1 {{ color: #333; border-bottom: 2px solid #6200ee; padding-bottom: 10px; }}
        h2 {{ color: #444; margin-top: 30px; }}
        h3 {{ color: #555; }}
        table {{ border-collapse: collapse; width: 100%; margin: 15px 0; }}
        th, td {{ border: 1px solid #ddd; padding: 8px 12px; text-align: left; }}
        th {{ background-color: #f5f5f5; }}
    </style>
</head>
<body>
{html}
</body>
</html>"""


def register_security_web(app):
    """
    注册安全Web蓝图到Flask应用
    用法: 在app_web.py中调用 register_security_web(app)
    同时会注册安全API蓝图
    """
    if not FLASK_AVAILABLE:
        logger.warning("Flask不可用，无法注册安全Web蓝图")
        return False

    # 注册安全Web蓝图
    app.register_blueprint(security_web_bp)
    logger.info("安全Web蓝图已注册")

    # 注册安全API蓝图
    try:
        from scanner.web_security_api import register_security_api
        register_security_api(app)
    except Exception as e:
        logger.error(f"注册安全API蓝图失败: {e}")

    return True


def get_scan_history() -> List[Dict]:
    """获取扫描历史"""
    return _scan_history.copy()
