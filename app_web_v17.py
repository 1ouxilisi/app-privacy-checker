"""
v19.32 Web集成启动器 - 产品化收敛版
自动注册所有安全蓝图，提供角色化首页和统一扫描入口
使用方式：python app_web_v17.py
"""
import os
import sys
import json
import logging
import secrets
from datetime import datetime

PROJECT_ROOT = os.path.dirname(os.path.abspath(__file__))
if PROJECT_ROOT not in sys.path:
    sys.path.insert(0, PROJECT_ROOT)

from flask import Flask, render_template, request, redirect, url_for, jsonify, send_file
from werkzeug.utils import secure_filename
from scanner.version import __version__

TOOL_VERSION = "v" + __version__


def _ensure_streams():
    """打包成无控制台程序后 sys.stdout/stderr 为 None：改写到 logs/app_web.log。

    只在冻结（PyInstaller windowed）时生效；命令行运行时两个流都正常，直接返回。
    """
    if sys.stdout is not None and sys.stderr is not None:
        return
    try:
        log_dir = os.path.join(PROJECT_ROOT, "logs")
        os.makedirs(log_dir, exist_ok=True)
        stream = open(os.path.join(log_dir, "app_web.log"), "a", encoding="utf-8", buffering=1)
    except Exception:
        stream = open(os.devnull, "w", encoding="utf-8")
    if sys.stdout is None:
        sys.stdout = stream
    if sys.stderr is None:
        sys.stderr = stream


_ensure_streams()

logging.basicConfig(level=logging.INFO, format='%(asctime)s - %(name)s - %(levelname)s - %(message)s')
# 抑制 androguard 内部 DEBUG/INFO 噪音
for _ag_logger in ("androguard", "androguard.core", "androguard.core.axml", "androguard.core.resources"):
    logging.getLogger(_ag_logger).setLevel(logging.WARNING)
try:
    from loguru import logger as _loguru_logger
    _loguru_logger.remove()
    _loguru_logger.add(sys.stderr, level="WARNING")
except Exception:
    pass
logger = logging.getLogger(__name__)

app = Flask(__name__, template_folder='templates', static_folder='static')
# SECRET_KEY优先从环境变量读取，未设置时生成随机密钥（生产环境务必设置环境变量）
_default_secret = os.environ.get('SECRET_KEY') or secrets.token_hex(32)
if not os.environ.get('SECRET_KEY'):
    logger.warning("未设置SECRET_KEY环境变量，已生成随机密钥。生产环境请设置固定SECRET_KEY。")
app.config['SECRET_KEY'] = _default_secret
# 上传上限按对外口径：200 MB 以内的包能在 4 分钟内出报告；超过就明确拒绝而不是拖死进程。
app.config['MAX_CONTENT_LENGTH'] = int(os.environ.get('MAX_UPLOAD_MB', '200')) * 1024 * 1024
app.config['UPLOAD_FOLDER'] = os.path.join(PROJECT_ROOT, 'uploads')
os.makedirs(app.config['UPLOAD_FOLDER'], exist_ok=True)
os.makedirs(os.path.join(PROJECT_ROOT, 'reports'), exist_ok=True)


@app.errorhandler(413)
def _upload_too_large(_err):
    limit_mb = app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)
    msg = f"文件超过 {limit_mb} MB 上传上限，未开始扫描。可设 MAX_UPLOAD_MB 环境变量放宽。"
    if request.method == 'POST' or request.path.startswith('/api/') or request.is_json:
        return jsonify({"success": False, "error": msg, "max_mb": limit_mb}), 413
    return msg, 413

blueprints_registered = []

# v19.25 真实扫描服务
try:
    from scanner.web_scan_service import get_web_scan_service
    scan_service = get_web_scan_service()
    SCAN_SERVICE_ENABLED = True
except Exception as e:
    logger.warning(f"扫描服务初始化失败: {e}")
    scan_service = None
    SCAN_SERVICE_ENABLED = False

try:
    from scanner.web_integration import register_security_web
    register_security_web(app)
    blueprints_registered.append('web_integration (v16, 含security_api)')
except Exception as e:
    logger.warning(f"注册 web_integration 失败: {e}")


_HOME_STATS = None


def _home_stats():
    """首页统计条：数字全部现算（numbers.json + 漏洞库），不手写。"""
    global _HOME_STATS
    if _HOME_STATS is not None:
        return _HOME_STATS
    nums = {}
    try:
        with open(os.path.join(PROJECT_ROOT, 'docs', 'numbers.json'), encoding='utf-8') as f:
            nums = json.load(f)
    except (OSError, ValueError):
        pass
    comps = entries = unique = 0
    try:
        with open(os.path.join(PROJECT_ROOT, 'data', 'vulnerability_database.json'), encoding='utf-8') as f:
            db = json.load(f)
        c = db.get('components', {})
        comps = len(c)
        items = [v for x in c.values() for v in x.get('vulnerabilities', [])]
        entries = len(items)
        unique = len({v.get('cve') for v in items if v.get('cve')})
    except (OSError, ValueError):
        pass
    _HOME_STATS = {
        'rules': nums.get('rules_total', 0),
        'sdk': nums.get('sdk_rules', 0),
        'modules': nums.get('scanner_modules', 0),
        'cve_unique': unique,
        'cve_entries': entries,
        'components': comps,
        'formats': nums.get('report_formats', 0),   # 口径唯一来源 docs/numbers.json，不要写死
    }
    return _HOME_STATS


@app.route('/')
def index():
    roles = [
        {'id': 'analyst', 'name': '安全分析师', 'icon': 'shield',
         'desc': '漏洞扫描、硬编码检测、组件 CVE、SDK 指纹',
         'features': ['漏洞扫描', '硬编码检测', '组件 CVE', 'SDK 指纹']},
        {'id': 'compliance', 'name': '合规专员', 'icon': 'check',
         'desc': '隐私合规检测、权限分析、命中结构、整改清单',
         'features': ['隐私合规检测', '权限分析', '命中结构', '整改清单']},
        {'id': 'developer', 'name': '开发者', 'icon': 'code',
         'desc': '快速扫描、修复建议、CI/CD 退出码、哈希缓存',
         'features': ['快速扫描', '修复建议', 'CI/CD 退出码', '哈希缓存']},
        {'id': 'manager', 'name': '管理者', 'icon': 'chart',
         'desc': '实测看板、风险汇总、三套交付报告、整改前后对比',
         'features': ['实测看板', '风险汇总', '三套报告', '差异对比']},
    ]
    return render_template('v17_dashboard.html', roles=roles, home=_home_stats(),
                           version=TOOL_VERSION, year=datetime.now().year)


# v19.25 角色能力三态：ready=界面上真有入口且报告里能看见；partial=有实现但覆盖有限；planned=只有设计，未接入
ROLE_FEATURES = {
    'analyst': {'name': '安全分析师', 'features': [
        {'name': '漏洞扫描', 'state': 'ready', 'href': '/scan',
         'note': '报告 security.vulnerabilities 给出库内 CVE；DEX 取不到 Maven 版本号时统一标"需版本确认"'},
        {'name': '硬编码检测', 'state': 'ready', 'href': '/scan',
         'note': '报告 security.hardcoded_secrets 逐条给文件与命中片段'},
        {'name': '深度代码审计', 'state': 'partial', 'href': '/scan',
         'note': '规则级静态分析（119 条规则），不含运行时行为追踪与人工审计'},
        {'name': 'API安全测试', 'state': 'partial', 'href': '',
         'note': 'scanner/api_security_tester.py 有实现，未接入本次扫描报告'},
        {'name': 'RASP运行时保护', 'state': 'planned', 'href': '',
         'note': 'runtime_protection.py 与规则库在仓库，未接入扫描流程，无界面入口'},
        {'name': 'SOC集成', 'state': 'planned', 'href': '',
         'note': '未实现，不承诺'},
    ]},
    'compliance': {'name': '合规专员', 'features': [
        {'name': '隐私合规检测', 'state': 'ready', 'href': '/scan',
         'note': '119 条规则，按《个人信息保护法》《App违法违规收集使用个人信息行为认定方法》对照'},
        {'name': '权限分析', 'state': 'ready', 'href': '/scan',
         'note': '权限申请点对照表：方法级/类内/未分级三级归位'},
        {'name': '命中结构分析', 'state': 'ready', 'href': '/scan',
         'note': '每条命中带 evidence/evidence_source/call_sites'},
        {'name': '整改清单', 'state': 'ready', 'href': '/scan',
         'note': 'P0/P1/P2 三级优先级，附 priority_action'},
        {'name': '客户交付报告', 'state': 'ready', 'href': '/scan',
         'note': '监管/开发/管理三套报告，七种格式'},
        {'name': '隐私政策分析', 'state': 'partial', 'href': '',
         'note': '能识别 App 内隐私政策文本与链接，不做逐条条款合规比对'},
    ]},
    'developer': {'name': '开发者', 'features': [
        {'name': '快速扫描', 'state': 'ready', 'href': '/scan',
         'note': '单 APK 常见 74~167 秒，结果落盘 1.4 MB/份'},
        {'name': '修复建议', 'state': 'ready', 'href': '/scan',
         'note': '每条命中带 suggestion 字段，开发版报告按文件/类归并'},
        {'name': 'CI/CD集成', 'state': 'ready', 'href': '',
         'note': 'CLI --format json 加 --fail-on-high/--fail-on-any 返回非零退出码'},
        {'name': '增量扫描', 'state': 'partial', 'href': '',
         'note': 'scan_cache 按文件哈希复用解析结果（--no-cache 可关），不是只扫变更代码段'},
        {'name': 'API文档', 'state': 'ready', 'href': '/api/v17/health',
         'note': 'docs/openapi.yaml 随包交付；此链接是健康检查接口，不是文档页'},
        {'name': 'IDE插件', 'state': 'planned', 'href': '',
         'note': '未实现，不承诺'},
    ]},
    'manager': {'name': '管理者', 'features': [
        {'name': '数据看板', 'state': 'ready', 'href': '/scan',
         'note': '本页四格数据取自 scan_results 目录与服务实时状态，非写死'},
        {'name': '风险汇总', 'state': 'ready', 'href': '/scan',
         'note': 'summary 给 total/high/medium/low 与 priority_counts'},
        {'name': '趋势分析', 'state': 'partial', 'href': '',
         'note': '可用 CLI 差异对比（整改前后两份 JSON）看单次变化，无时间序列图表'},
        {'name': '整改进度', 'state': 'planned', 'href': '',
         'note': '目前只有优先级排序，不跟踪工单状态'},
        {'name': '部门对比', 'state': 'planned', 'href': '',
         'note': '未实现，不承诺'},
        {'name': '审计日志', 'state': 'planned', 'href': '',
         'note': '未实现，不承诺'},
    ]},
}


def _dashboard_stats():
    """角色页四格数据：两份来自磁盘（持久），两份来自本进程任务表。"""
    stats = scan_service.get_stats()
    disk = today = 0
    try:
        names = os.listdir(scan_service.results_dir)
    except OSError:
        names = []
    prefix = datetime.now().strftime('%Y%m%d')
    for n in names:
        if n.endswith('.json'):
            disk += 1
            if n.startswith(prefix):
                today += 1
    return {
        'disk_results': disk,
        'today_results': today,
        'issues': stats.get('total_issues', 0),
        'high_issues': stats.get('high_issues', 0),
        'active': stats.get('running', 0) + stats.get('pending', 0) + stats.get('waiting', 0),
        'max_concurrency': stats.get('max_concurrency', 0),
    }


@app.route('/role/<role_name>')
def role_dashboard(role_name):
    if role_name not in ROLE_FEATURES:
        return redirect(url_for('index'))
    role_info = ROLE_FEATURES[role_name]
    return render_template(
        f'v17_role_{role_name}.html',
        role=role_name,
        role_name=role_info['name'],
        features=role_info['features'],
        dash=_dashboard_stats(),
        version=TOOL_VERSION,
    )


@app.route('/scan', methods=['GET', 'POST'])
def unified_scan():
    """v19.25 统一扫描入口 - 接入真实扫描引擎"""
    if request.method == 'POST':
        if 'file' not in request.files:
            return jsonify({"error": "未选择文件"}), 400
        file = request.files['file']
        if file.filename == '':
            return jsonify({"error": "文件名为空"}), 400
        if file:
            # 落盘名要安全（secure_filename 会把中文整段删掉），但报告抬头必须用客户原文件名：
            # 国内包名基本都带中文，v19.23 之前 display_name 用的是 secure 后的结果，
            # 报告里就只剩一个"apk"。
            safe_name = secure_filename(file.filename) or 'upload.bin'
            raw_name = os.path.basename(file.filename.replace('\\', '/')).replace('\n', ' ').strip()
            raw_name = raw_name[:120] or safe_name
            stored = f"{datetime.now().strftime('%H%M%S')}_{secrets.token_hex(3)}_{safe_name}"
            filepath = os.path.join(app.config['UPLOAD_FOLDER'], stored)
            file.save(filepath)
            scan_type = request.form.get('scan_type', 'full')
            depth = request.form.get('depth', 'normal')
            if SCAN_SERVICE_ENABLED and scan_service:
                task = scan_service.submit_scan(filepath, scan_type, depth, display_name=raw_name)
                return jsonify({"scan_id": task.scan_id, "filename": raw_name, "platform": task.platform, "status": task.status, "progress": task.progress, "message": task.message, "real_scan": True})
            else:
                scan_id = datetime.now().strftime('%Y%m%d_%H%M%S')
                return jsonify({"scan_id": scan_id, "filename": filename, "status": "queued", "message": "扫描服务未启用，使用模拟模式", "real_scan": False})
    return render_template('v17_unified_scan.html', version=TOOL_VERSION)


@app.route('/scan/<scan_id>')
def scan_result(scan_id):
    """扫描结果页面 - v19.25 接入真实数据"""
    task_status = None
    result_data = None
    if SCAN_SERVICE_ENABLED and scan_service:
        task_status = scan_service.get_task_status(scan_id)
        # 重启后任务不在内存里，但结果已经落盘；不从这里回读的话，
        # 历史结果页会变成一个空壳（客户拿到的链接隔天就"打不开内容"）。
        result_data = scan_service.get_task_result(scan_id)
        if result_data and not task_status:
            task_status = {"status": "completed", "progress": 100, "message": "扫描完成",
                           "filename": (result_data or {}).get("filename", "")}
    # 权限申请点对照表：命令行 PDF/Word 早就有，网页结果页一直没渲染，
    # 读者在网页上只能看到"申请了哪些权限"，看不到"谁在申请、证据到哪一级"。
    perm_rows, perm_brief = [], ""
    if result_data:
        try:
            from scanner import permission_view
            _pkg = ((result_data.get("app_info") or {}).get("package_name")
                    or ((result_data.get("scan_data") or {}).get("basic_info") or {}).get("package_name", ""))
            perm_rows = permission_view.permission_rows(result_data.get("results") or [], _pkg)
            _stat = permission_view.level_counts(perm_rows)
            perm_brief = "、".join("%s %d" % (k, _stat[k])
                                  for k in permission_view.LEVEL_ORDER if k in _stat)
        except Exception:
            perm_rows, perm_brief = [], ""
    _res = result_data or {}
    return render_template('v17_scan_result.html', scan_id=scan_id, version=TOOL_VERSION,
                           task_status=task_status, result_data=result_data,
                           scan_data=_res.get('scan_data') or {},
                           app_info=_res.get('app_info') or {},
                           perm_rows=perm_rows, perm_brief=perm_brief)


@app.route('/api/v17/scan/<scan_id>/status')
def api_scan_status(scan_id):
    """查询扫描状态 API"""
    if not SCAN_SERVICE_ENABLED or not scan_service:
        return jsonify({"error": "扫描服务未启用"}), 503
    status = scan_service.get_task_status(scan_id)
    if not status:
        return jsonify({"error": "扫描任务不存在"}), 404
    return jsonify(status)


@app.route('/api/v17/scan/<scan_id>/result')
def api_scan_result(scan_id):
    """获取扫描结果 API"""
    if not SCAN_SERVICE_ENABLED or not scan_service:
        return jsonify({"error": "扫描服务未启用"}), 503
    result = scan_service.get_task_result(scan_id)
    if not result:
        return jsonify({"error": "扫描结果不存在或未完成"}), 404
    return jsonify(result)


@app.route('/api/v17/scan/list')
def api_scan_list():
    """扫描任务列表 API"""
    if not SCAN_SERVICE_ENABLED or not scan_service:
        return jsonify({"error": "扫描服务未启用"}), 503
    limit = request.args.get('limit', 20, type=int)
    return jsonify({"tasks": scan_service.list_tasks(limit), "stats": scan_service.get_stats()})


def _scan_data_with_security(result):
    """把扫描结果顶层的 security 段并进 scan_data。

    v19.23 之前：Web 报告直接把 result["scan_data"] 交给 packager，而 security（组件 / CVE /
    硬编码）是并列在 result 顶层的另一块。结果就是三套交付报告里的"组件与硬编码密钥"一节
    一直是空的——开发版 sbom.json 的 components 与 known_cves 都是 []，尽管同一份结果里
    明明扫出了组件。命令行 `python main.py package` 在 main.py:148 自己塞过这一步，Web 漏了。
    """
    scan_data = dict(result.get("scan_data") or {})
    security = result.get("security")
    if security and not scan_data.get("security"):
        scan_data["security"] = security
    return scan_data


@app.route('/report/<scan_id>/<report_type>')
def download_report(scan_id, report_type):
    """下载场景化报告包（监管版/开发版/管理版），真的生成 zip 再发。

    v19.23 之前这里只返回 {"status": "generating"}，从来没有生成过任何文件——
    页面上三个按钮点了等于没点。现在按扫描任务里存的真实结果现生成三包，发对应那个 zip。
    """
    valid_types = {'regulatory': '监管版', 'developer': '开发版', 'manager': '管理版'}
    if report_type not in valid_types:
        return jsonify({"error": "无效的报告类型"}), 400
    if not SCAN_SERVICE_ENABLED or not scan_service:
        return jsonify({"error": "扫描服务未启用：场景化报告包需要 Web 扫描服务的结果"}), 503
    result = scan_service.get_task_result(scan_id)
    if not result or not result.get("scan_data"):
        # 内存里没有任务，且磁盘也没结果：才判"不存在"；有任务但没扫完则是 409
        if scan_service.get_task(scan_id) is None:
            return jsonify({"error": "扫描任务不存在：%s" % scan_id}), 404
        return jsonify({"error": "任务尚未完成，结果还不可用"}), 409

    from scanner.report_packager import get_report_packager
    packager = get_report_packager()
    scan_data = _scan_data_with_security(result)
    built = packager.build_all(scan_data, result.get("results") or [],
                               result.get("summary") or {}, base_name=str(scan_id))
    zip_path = built["zips"][report_type]
    return send_file(zip_path, as_attachment=True,
                     download_name="%s_%s.zip" % (scan_id, report_type))


def _analysis_status():
    """分析能力的真实状态。

    早先这里写死 `{"ai_enabled": True, "ai_features": [...5 项...]}`，等于对调用方声称
    "本服务有 AI 能力且全部开启"——实际只有配置了 LLM API Key 才谈得上大模型，
    默认跑的是本地规则推算。对外接口不能替运维表态，所以这里一律读配置。
    """
    try:
        from scanner.ai_config import get_ai_config
        cfg = get_ai_config()
        llm_on = cfg.is_llm_enabled()
        features = []
        if cfg.is_analysis_enabled():
            features = ["命中结构解读", "风险优先级排序", "整改计划", "高管摘要", "分类分析"]
        if cfg.is_fp_filter_enabled():
            features.append("误报过滤")
        if llm_on:
            features.append("大模型增强")
        return {
            "enabled": bool(cfg.is_ai_enabled()),
            "analysis_enabled": bool(cfg.is_analysis_enabled()),
            "fp_filter_enabled": bool(cfg.is_fp_filter_enabled()),
            "llm_enabled": llm_on,
            "engine": "rule-based + llm" if llm_on else "rule-based",
            "features": features,
            "note": "本地规则推算；未配置 LLM 时不做大模型分析" if not llm_on else "已配置大模型增强",
        }
    except Exception as e:
        return {"enabled": False, "engine": "unavailable", "features": [], "error": str(e)}


@app.route('/api/v17/health')
def api_health():
    return jsonify({"status": "healthy", "version": TOOL_VERSION, "timestamp": datetime.now().isoformat(), "blueprints_registered": blueprints_registered, "scan_service": {"enabled": SCAN_SERVICE_ENABLED, "status": "ready" if SCAN_SERVICE_ENABLED else "disabled"}, "ai": _analysis_status()})


@app.route('/api/v17/stats')
def api_stats():
    vuln_stats = {}
    perf_stats = {}
    try:
        from scanner.vulnerability_db_loader import get_vulnerability_db_loader
        loader = get_vulnerability_db_loader()
        vuln_stats = loader.get_stats()
    except Exception as e:
        vuln_stats = {"error": str(e)}
    try:
        from scanner.performance_optimizer import get_performance_optimizer
        opt = get_performance_optimizer()
        perf_stats = opt.get_performance_stats()
    except Exception as e:
        perf_stats = {"error": str(e)}
    status = _analysis_status()
    return jsonify({"version": TOOL_VERSION, "vulnerability_db": vuln_stats, "performance": perf_stats, "blueprints": blueprints_registered,
                    "ai_enabled": status.get("enabled", False),
                    "ai_features": status.get("features", []),
                    "ai": status})


# ==================== v18 AI配置API ====================

@app.route('/api/v18/ai/config', methods=['GET'])
def api_ai_config():
    """获取AI配置"""
    try:
        from scanner.ai_config import get_ai_config
        config = get_ai_config()
        return jsonify({"success": True, "config": config.get_all()})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/v18/ai/config', methods=['POST'])
def api_ai_config_update():
    """更新AI配置"""
    try:
        from scanner.ai_config import get_ai_config
        data = request.get_json() or {}
        config = get_ai_config()
        config.update(data)
        return jsonify({"success": True, "config": config.get_all(), "message": "AI配置已更新"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/v18/ai/test-llm', methods=['POST'])
def api_ai_test_llm():
    """测试大模型连接"""
    try:
        from scanner.ai_config import get_ai_config
        config = get_ai_config()
        result = config.test_llm_connection()
        return jsonify(result)
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/v18/ai/fp-stats', methods=['GET'])
def api_ai_fp_stats():
    """获取误报库统计"""
    try:
        from scanner.ai_filter import get_fp_filter
        fp_filter = get_fp_filter()
        stats = fp_filter.get_fp_stats()
        return jsonify({"success": True, "stats": stats})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


@app.route('/api/v18/ai/mark-fp', methods=['POST'])
def api_ai_mark_fp():
    """标记误报"""
    try:
        data = request.get_json() or {}
        rule_id = data.get('rule_id', '')
        issue_name = data.get('issue_name', '')
        reason = data.get('reason', '')
        if not rule_id:
            return jsonify({"success": False, "error": "rule_id不能为空"}), 400
        from scanner.ai_filter import get_fp_filter
        fp_filter = get_fp_filter()
        result = fp_filter.mark_false_positive(rule_id, issue_name, reason)
        return jsonify({"success": result, "message": "已标记误报" if result else "标记失败"})
    except Exception as e:
        return jsonify({"success": False, "error": str(e)}), 500


if __name__ == '__main__':
    port = int(os.environ.get('PORT', 5000))
    # 默认只听本机：这台机器上没有登录态和鉴权，绑 0.0.0.0 等于同网段任何人
    # 都能传包、看别人的报告。要演示给局域网/外网，显式设 HOST=0.0.0.0 并自己加反代与访问控制。
    host = os.environ.get('HOST', '127.0.0.1')
    debug_mode = os.environ.get('FLASK_DEBUG', 'false').lower() == 'true'
    logger.info("=" * 60)
    logger.info(f"App隐私合规检测工具 {TOOL_VERSION} AI智能分析版")
    logger.info(f"已注册蓝图: {', '.join(blueprints_registered)}")
    logger.info(f"AI功能: 智能分析 + 误报过滤 + 风险优先级 + 整改计划")
    logger.info(f"Debug模式: {'开启' if debug_mode else '关闭'}")
    if host in ('127.0.0.1', 'localhost'):
        logger.info(f"访问地址: http://127.0.0.1:{port}（仅本机可访问）")
    else:
        logger.warning(f"监听 {host}:{port} —— 同网段任何人都能上传包并看到报告，"
                       f"对外使用请放在反向代理后并加访问控制")
    logger.info(f"上传上限: {app.config['MAX_CONTENT_LENGTH'] // (1024 * 1024)} MB；"
                f"结果保留: {scan_service.KEEP_RESULTS if SCAN_SERVICE_ENABLED else '-'} 份")
    logger.info("=" * 60)
    app.run(host=host, port=port, debug=debug_mode)
