"""
Web 版本增强模块
集成企业级功能到 Web 版本：
- 数据看板页面路由
- API 安全中间件（限流/认证/IP过滤）
- 数据库存储集成
- 扫描结果 API 端点
"""
import os
import json
import time
import hashlib
from datetime import datetime
from typing import Dict, Optional, Callable
from scanner.version import __version__
from functools import wraps

try:
    from flask import Flask, Blueprint, request, jsonify, render_template, make_response, current_app
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False

from scanner.database import Database
from scanner.dashboard_v2 import DashboardGeneratorV2
from scanner.api_security import APISecurityManager, get_security_manager
from scanner.sanitize import sanitize_string, sanitize_results


# 创建增强蓝图
enhanced_bp = Blueprint('enhanced', __name__)

# 全局实例
_db_instance = None
_security_instance = None


def get_db() -> Database:
    """获取数据库实例"""
    global _db_instance
    if _db_instance is None:
        _db_instance = Database()
    return _db_instance


def get_security() -> APISecurityManager:
    """获取安全管理器实例"""
    global _security_instance
    if _security_instance is None:
        _security_instance = get_security_manager(rate_limit=100)
    return _security_instance


def api_secure(f):
    """API 安全装饰器（限流 + 认证 + IP过滤 + 日志）"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not FLASK_AVAILABLE:
            return f(*args, **kwargs)

        ip = request.remote_addr or "unknown"
        api_key = request.headers.get("X-API-Key") or request.args.get("api_key")
        start_time = time.time()

        security = get_security()
        check = security.check_request(ip, api_key)

        if not check["allowed"]:
            response = make_response(jsonify({
                "error": check["reason"],
                "status_code": check["status_code"],
            }), check["status_code"])
            response.headers["X-RateLimit-Remaining"] = str(check["remaining"])
            security.request_logger.log(
                ip, request.method, request.path, check["status_code"],
                api_key, time.time() - start_time, str(request.user_agent)
            )
            return response

        result = f(*args, **kwargs)

        duration = time.time() - start_time
        status_code = 200
        if hasattr(result, 'status_code'):
            status_code = result.status_code

        security.request_logger.log(
            ip, request.method, request.path, status_code,
            api_key, duration, str(request.user_agent)
        )

        if hasattr(result, 'headers'):
            result.headers["X-RateLimit-Remaining"] = str(check["remaining"])

        return result
    return decorated_function


# ========== 数据看板路由 ==========

@enhanced_bp.route('/dashboard')
def dashboard():
    """数据看板页面"""
    if not FLASK_AVAILABLE:
        return "Flask not available", 500
    return render_template('dashboard.html')


@enhanced_bp.route('/api/dashboard/stats')
@api_secure
def api_dashboard_stats():
    """获取数据看板统计数据（API）"""
    db = get_db()
    user_id = None  # 可从 session 获取
    days = int(request.args.get('days', 30))
    stats = db.get_dashboard_stats(user_id=user_id, days=days)
    return jsonify(stats)


@enhanced_bp.route('/api/dashboard/generate', methods=['POST'])
@api_secure
def api_dashboard_generate():
    """生成独立的 HTML 数据看板文件"""
    db = get_db()
    days = int(request.json.get('days', 30) if request.is_json else 30)
    output_dir = request.json.get('output_dir', 'output') if request.is_json else 'output'

    history = db.list_scan_history(limit=1000)
    gen = DashboardGeneratorV2()
    output_path = os.path.join(output_dir, f"dashboard_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html")
    result = gen.generate_from_history(history, output_path, days)

    return jsonify({
        "success": os.path.exists(result),
        "output_path": result,
        "records_count": len(history),
    })


# ========== 扫描历史 API ==========

@enhanced_bp.route('/api/history')
@api_secure
def api_history():
    """获取扫描历史列表（API）"""
    db = get_db()
    limit = int(request.args.get('limit', 50))
    offset = int(request.args.get('offset', 0))
    user_id = request.args.get('user_id')

    records = db.list_scan_history(user_id=user_id, limit=limit, offset=offset)
    return jsonify({
        "total": len(records),
        "records": records,
    })


@enhanced_bp.route('/api/history/<scan_id>')
@api_secure
def api_history_detail(scan_id):
    """获取单条扫描历史详情"""
    db = get_db()
    history = db.get_scan_history(scan_id)
    if not history:
        return jsonify({"error": "记录不存在"}), 404

    results = db.get_scan_results(scan_id)
    return jsonify({
        "history": history,
        "results": results,
        "results_count": len(results),
    })


@enhanced_bp.route('/api/history/<scan_id>', methods=['DELETE'])
@api_secure
def api_history_delete(scan_id):
    """删除扫描历史"""
    db = get_db()
    db.delete_scan_history(scan_id)
    return jsonify({"success": True, "message": "已删除"})


# ========== API 安全管理路由 ==========

@enhanced_bp.route('/api/security/status')
@api_secure
def api_security_status():
    """获取 API 安全状态"""
    security = get_security()
    return jsonify(security.get_status())


@enhanced_bp.route('/api/security/keys', methods=['POST'])
@api_secure
def api_security_create_key():
    """创建 API Key"""
    security = get_security()
    data = request.json if request.is_json else {}
    import secrets
    key = "apc_" + secrets.token_hex(24)
    name = data.get("name", "API Key")
    rate_limit = data.get("rate_limit", 100)
    key_hash = security.add_api_key(key, name=name, rate_limit=rate_limit)
    return jsonify({
        "success": True,
        "api_key": key,
        "key_hash": key_hash,
        "name": name,
        "rate_limit": rate_limit,
        "message": "请妥善保存 API Key，仅显示一次",
    })


@enhanced_bp.route('/api/security/logs')
@api_secure
def api_security_logs():
    """获取请求日志"""
    security = get_security()
    limit = int(request.args.get('limit', 100))
    ip = request.args.get('ip')
    logs = security.request_logger.get_logs(limit=limit, ip=ip)
    return jsonify({
        "total": len(logs),
        "logs": logs,
        "stats": security.request_logger.get_stats(),
    })


# ========== 数据库统计路由 ==========

@enhanced_bp.route('/api/db/stats')
@api_secure
def api_db_stats():
    """获取数据库统计"""
    db = get_db()
    users = db.list_users(limit=10000)
    history = db.list_scan_history(limit=10000)
    return jsonify({
        "users_count": len(users),
        "history_count": len(history),
        "total_high": sum(h.get("high_count", 0) for h in history),
        "total_medium": sum(h.get("medium_count", 0) for h in history),
        "total_low": sum(h.get("low_count", 0) for h in history),
        "platforms": list(set(h.get("platform", "unknown") for h in history)),
    })


def init_enhanced(app: Flask):
    """
    初始化增强模块，注册蓝图和全局变量

    Args:
        app: Flask 应用实例
    """
    if not FLASK_AVAILABLE:
        return

    app.register_blueprint(enhanced_bp)

    # 初始化数据库
    get_db()

    # 初始化安全管理器
    get_security()

    print(f"[v{__version__}] Web 增强模块已加载")
    print("  - 数据看板: /dashboard")
    print("  - 历史API: /api/history")
    print("  - 安全管理: /api/security/*")
    print("  - 数据库统计: /api/db/stats")
