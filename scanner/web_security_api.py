"""
Web安全API蓝图 v19.15
功能：
- 为v15全部6大安全能力提供REST API
- 可作为Flask蓝图注册到app_web.py
- 统一的API响应格式
- 支持批量扫描和异步任务
"""
import os
import sys
import json
import logging
import tempfile
from datetime import datetime
from typing import Dict, List, Optional
from functools import wraps
from scanner.version import __version__

try:
    from flask import Blueprint, request, jsonify, send_file, Response
    FLASK_AVAILABLE = True
except ImportError:
    FLASK_AVAILABLE = False
    # 定义占位符，避免导入错误
    class Blueprint:
        def __init__(self, *args, **kwargs): pass
        def route(self, *args, **kwargs):
            def decorator(f): return f
            return decorator
    def jsonify(data): return data
    def request(): pass
    def send_file(*args, **kwargs): pass
    class Response: pass

logger = logging.getLogger(__name__)

# 创建蓝图
security_api_bp = Blueprint('security_api', __name__, url_prefix='/api/v1/security')


def api_response(success: bool, data=None, message: str = "", error: str = "", status_code: int = 200):
    """统一API响应格式"""
    response = {
        "success": success,
        "timestamp": datetime.now().isoformat(),
        "message": message,
    }
    if data is not None:
        response["data"] = data
    if error:
        response["error"] = error
    return jsonify(response), status_code


def require_json(f):
    """要求JSON请求体的装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if not request.is_json:
            return api_response(False, error="请求必须是JSON格式", status_code=400)
        return f(*args, **kwargs)
    return decorated_function


# ============================================================
# 1. 全维度安全扫描API
# ============================================================

@security_api_bp.route('/full-scan', methods=['POST'])
@require_json
def full_security_scan():
    """
    执行全维度安全扫描
    请求体:
    {
        "scan_data": {...},           // 静态扫描数据
        "code": "源代码字符串",         // 可选，用于代码审计和硬编码检测
        "packages": ["com.example", ...], // 可选，用于漏洞扫描
        "api_endpoints": [{"url": "...", "method": "GET"}], // 可选
        "file_path": "可选文件路径"
    }
    """
    try:
        body = request.get_json()
        scan_data = body.get('scan_data', {})
        code = body.get('code', '')
        packages = body.get('packages', [])
        api_endpoints = body.get('api_endpoints', [])
        file_path = body.get('file_path', '')

        from scanner.security_aggregator import get_security_aggregator
        aggregator = get_security_aggregator()

        result = aggregator.full_security_scan(
            scan_data=scan_data,
            code=code,
            packages=packages,
            api_endpoints=api_endpoints,
            file_path=file_path,
        )

        return api_response(True, data=result, message="全维度安全扫描完成")
    except Exception as e:
        logger.error(f"全维度安全扫描失败: {e}")
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/scan-status/<scan_id>', methods=['GET'])
def get_scan_status(scan_id):
    """获取扫描任务状态（异步扫描时使用）"""
    # 简化实现，实际应从任务队列获取状态
    return api_response(True, data={
        "scan_id": scan_id,
        "status": "completed",
        "progress": 100,
    })


# ============================================================
# 2. RASP运行时保护API
# ============================================================

@security_api_bp.route('/rasp/rules', methods=['GET'])
def get_rasp_rules():
    """获取RASP规则列表"""
    try:
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        rules = [
            {"id": r.rule_id, "name": r.name, "hook_point": r.hook_point,
             "action": r.action, "severity": r.severity, "description": r.description}
            for r in rasp.rules
        ]
        return api_response(True, data={"rules": rules, "count": len(rules)})
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/rasp/sdk/generate', methods=['POST'])
@require_json
def generate_rasp_sdk():
    """
    生成RASP SDK代码
    请求体: {"platform": "android"|"ios", "package_name": "com.example"}
    """
    try:
        body = request.get_json()
        platform = body.get('platform', 'android')
        package_name = body.get('package_name', 'com.example.rasp')

        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()

        if platform == 'android':
            code = rasp.generate_rasp_sdk_android(package_name)
            filename = 'RASPManager.java'
        else:
            code = rasp.generate_rasp_sdk_ios(package_name)
            filename = 'RASPManager.swift'

        # 保存到临时文件
        tmp_dir = tempfile.mkdtemp()
        file_path = os.path.join(tmp_dir, filename)
        with open(file_path, 'w', encoding='utf-8') as f:
            f.write(code)

        return send_file(file_path, as_attachment=True, download_name=filename)
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/rasp/stats', methods=['GET'])
def get_rasp_stats():
    """获取RASP引擎统计"""
    try:
        from scanner.runtime_protection import get_rasp_engine
        rasp = get_rasp_engine()
        return api_response(True, data=rasp.get_stats())
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


# ============================================================
# 3. 深度代码审计API
# ============================================================

@security_api_bp.route('/code-audit/scan', methods=['POST'])
@require_json
def code_audit_scan():
    """
    深度代码审计
    请求体: {"code": "源代码", "language": "java"|"kotlin"|"swift"|"javascript", "file_path": "可选"}
    """
    try:
        body = request.get_json()
        code = body.get('code', '')
        language = body.get('language', 'java')
        file_path = body.get('file_path', 'inline')

        if not code:
            return api_response(False, error="源代码不能为空", status_code=400)

        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()
        result = auditor.audit(code, language, file_path)

        return api_response(True, data=result, message="代码审计完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/code-audit/report', methods=['POST'])
@require_json
def code_audit_report():
    """
    生成代码审计报告（批量文件）
    请求体: {"files": [{"code": "...", "language": "java", "file_path": "..."}]}
    """
    try:
        body = request.get_json()
        files = body.get('files', [])

        from scanner.code_audit_deep import get_deep_code_auditor
        auditor = get_deep_code_auditor()

        audit_results = []
        for f in files:
            result = auditor.audit(f.get('code', ''), f.get('language', 'java'), f.get('file_path', ''))
            audit_results.append(result)

        report = auditor.generate_report(audit_results)
        return api_response(True, data=report, message="代码审计报告生成完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


# ============================================================
# 4. 漏洞扫描API
# ============================================================

@security_api_bp.route('/vulnerability/scan', methods=['POST'])
@require_json
def vulnerability_scan():
    """
    组件漏洞扫描
    请求体: {"packages": ["com.alibaba.fastjson", ...], "scan_data": {...}}
    """
    try:
        body = request.get_json()
        packages = body.get('packages', [])
        scan_data = body.get('scan_data', {})

        if not packages:
            return api_response(False, error="包名列表不能为空", status_code=400)

        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        result = scanner.scan(scan_data, packages)

        return api_response(True, data=result, message="漏洞扫描完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/vulnerability/sbom', methods=['POST'])
@require_json
def generate_sbom():
    """
    生成SBOM（软件物料清单）
    请求体: {"packages": [...], "format": "cyclonedx"|"spdx", "platform": "android"}
    """
    try:
        body = request.get_json()
        packages = body.get('packages', [])
        fmt = body.get('format', 'cyclonedx')
        platform = body.get('platform', 'android')

        from scanner.vulnerability_scanner import VulnerabilityScanner
        scanner = VulnerabilityScanner()
        sbom = scanner.sbom_generator.generate_from_packages(packages, platform)

        if fmt == 'spdx':
            tmp_dir = tempfile.mkdtemp()
            file_path = os.path.join(tmp_dir, 'sbom.spdx.json')
            scanner.sbom_generator.export_spdx(sbom, file_path)
            return send_file(file_path, as_attachment=True, download_name='sbom.spdx.json')
        else:
            return api_response(True, data=sbom, message="SBOM生成完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/vulnerability/cve/<cve_id>', methods=['GET'])
def get_cve_detail(cve_id):
    """获取CVE漏洞详情"""
    try:
        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        vuln = scanner.vuln_db.search_by_cve(cve_id)
        if vuln:
            return api_response(True, data=vuln)
        else:
            return api_response(False, error=f"未找到CVE {cve_id}", status_code=404)
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/vulnerability/db/stats', methods=['GET'])
def get_vuln_db_stats():
    """获取漏洞库统计"""
    try:
        from scanner.vulnerability_scanner import get_vulnerability_scanner
        scanner = get_vulnerability_scanner()
        return api_response(True, data=scanner.get_vuln_db_stats())
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


# ============================================================
# 5. API安全测试API
# ============================================================

@security_api_bp.route('/api-security/scan', methods=['POST'])
@require_json
def api_security_scan():
    """
    API安全测试
    请求体: {"endpoints": [{"url": "...", "method": "GET", "headers": {...}}]}
    """
    try:
        body = request.get_json()
        endpoints = body.get('endpoints', [])

        if not endpoints:
            return api_response(False, error="API端点列表不能为空", status_code=400)

        from scanner.api_security_tester import get_api_security_tester, APIEndpoint
        tester = get_api_security_tester()

        all_findings = []
        endpoint_results = []
        for ep_data in endpoints:
            endpoint = APIEndpoint(
                url=ep_data.get('url', ''),
                method=ep_data.get('method', 'GET'),
                headers=ep_data.get('headers', {}),
            )
            result = tester.scan_endpoint(endpoint)
            endpoint_results.append(result)
            all_findings.extend(result.get('findings', []))

        return api_response(True, data={
            "endpoints_tested": len(endpoints),
            "total_findings": len(all_findings),
            "endpoint_results": endpoint_results,
            "overall_score": tester._calculate_score(all_findings),
        }, message="API安全测试完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/api-security/scan-openapi', methods=['POST'])
@require_json
def scan_openapi():
    """
    从OpenAPI规范扫描API安全
    请求体: {"openapi_spec": {...}, "base_url": "可选"}
    """
    try:
        body = request.get_json()
        openapi_spec = body.get('openapi_spec', {})
        base_url = body.get('base_url', '')

        if not openapi_spec:
            return api_response(False, error="OpenAPI规范不能为空", status_code=400)

        from scanner.api_security_tester import get_api_security_tester
        tester = get_api_security_tester()
        result = tester.scan_from_openapi(openapi_spec, base_url)

        return api_response(True, data=result, message="OpenAPI安全扫描完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


# ============================================================
# 6. 硬编码敏感信息检测API
# ============================================================

@security_api_bp.route('/secrets/scan', methods=['POST'])
@require_json
def secrets_scan():
    """
    硬编码敏感信息检测
    请求体: {"code": "源代码", "file_path": "可选文件名"}
    """
    try:
        body = request.get_json()
        code = body.get('code', '')
        file_path = body.get('file_path', 'inline')

        if not code:
            return api_response(False, error="源代码不能为空", status_code=400)

        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        findings = detector.scan_code(code, file_path)

        return api_response(True, data={
            "findings": findings,
            "count": len(findings),
            "by_severity": detector._count_by_severity(findings) if hasattr(detector, '_count_by_severity') else {},
            "risk_score": detector._calculate_risk_score(),
        }, message="硬编码敏感信息检测完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/secrets/scan-directory', methods=['POST'])
@require_json
def secrets_scan_directory():
    """
    扫描目录中的硬编码敏感信息
    请求体: {"directory": "目录路径", "recursive": true}
    """
    try:
        body = request.get_json()
        directory = body.get('directory', '')
        recursive = body.get('recursive', True)

        if not directory or not os.path.isdir(directory):
            return api_response(False, error="有效的目录路径不能为空", status_code=400)

        from scanner.hardcoded_secrets import get_hardcoded_secret_detector
        detector = get_hardcoded_secret_detector()
        result = detector.scan_directory(directory, recursive)

        return api_response(True, data=result, message="目录扫描完成")
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


# ============================================================
# 7. （已移除）SOC/SIEM 集成 API
# ============================================================
# 原 /soc/* 九个路由依赖 scanner/soc_integration.py，该模块属于商业化外壳，
# 已于 2026-11-30 移入 _archive/removed-20261130/。此处不再提供对应接口。
# ============================================================
# 8. 统一配置和状态API
# ============================================================

@security_api_bp.route('/config/dimensions', methods=['GET'])
def get_dimension_config():
    """获取扫描维度配置"""
    try:
        from scanner.security_aggregator import get_security_aggregator
        aggregator = get_security_aggregator()
        return api_response(True, data=aggregator.get_dimension_config())
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/config/dimensions', methods=['POST'])
@require_json
def configure_dimensions():
    """
    配置扫描维度
    请求体: {"dim_key": "rasp", "enabled": true, "weight": 15}
    """
    try:
        body = request.get_json()
        from scanner.security_aggregator import get_security_aggregator
        aggregator = get_security_aggregator()
        aggregator.configure_dimension(
            dim_key=body.get('dim_key'),
            enabled=body.get('enabled'),
            weight=body.get('weight'),
        )
        return api_response(True, message="维度配置更新成功", data=aggregator.get_dimension_config())
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/trend', methods=['GET'])
def get_security_trend():
    """获取安全趋势分析"""
    try:
        from scanner.security_aggregator import get_security_aggregator
        aggregator = get_security_aggregator()
        return api_response(True, data=aggregator.get_trend_analysis())
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


@security_api_bp.route('/status', methods=['GET'])
def get_security_status():
    """获取安全模块整体状态"""
    try:
        modules_status = {}
        modules = [
            ('rasp', 'RASP运行时保护', 'scanner.runtime_protection'),
            ('code_audit', '深度代码审计', 'scanner.code_audit_deep'),
            ('vulnerability', '漏洞扫描引擎', 'scanner.vulnerability_scanner'),
            ('api_security', 'API安全测试', 'scanner.api_security_tester'),
            ('secrets', '硬编码敏感信息检测', 'scanner.hardcoded_secrets'),
            ('aggregator', '统一安全聚合器', 'scanner.security_aggregator'),
        ]
        for key, name, module_path in modules:
            try:
                __import__(module_path)
                modules_status[key] = {"name": name, "status": "available", "module": module_path}
            except Exception as e:
                modules_status[key] = {"name": name, "status": "unavailable", "error": str(e)}

        return api_response(True, data={
            "version": "v" + __version__,
            "modules": modules_status,
            "available_count": sum(1 for m in modules_status.values() if m['status'] == 'available'),
            "total_count": len(modules_status),
        })
    except Exception as e:
        return api_response(False, error=str(e), status_code=500)


def register_security_api(app):
    """
    注册安全API蓝图到Flask应用
    用法: 在app_web.py中调用 register_security_api(app)
    """
    if FLASK_AVAILABLE:
        app.register_blueprint(security_api_bp)
        logger.info("安全API蓝图已注册到 /api/v1/security")
        return True
    else:
        logger.warning("Flask不可用，无法注册安全API蓝图")
        return False
