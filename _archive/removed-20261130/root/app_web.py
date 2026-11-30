"""
[已弃用 DEPRECATED] Web 版本 v8.0 - App 隐私合规检测工具
本文件为旧版 Web 入口，仅作历史留存，不再维护；当前主入口请使用 app_web_v17.py（v18.0）。
Flask 后端 + 响应式前端，支持在线上传 APK/IPA 扫描、查看报告、下载结果
运行: python app_web_v17.py
访问: http://127.0.0.1:5000
"""
import os
import sys
import json
import uuid
import threading
from datetime import datetime
from flask import Flask, render_template, request, jsonify, send_file, redirect, url_for, session, flash
from functools import wraps

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from scanner.auth import get_user_manager

from scanner.apk_scanner import APKScanner
from scanner.ipa_scanner import IPAScanner
from scanner.rule_engine import RuleEngine
from scanner.html_report import HTMLReportGenerator
from scanner.export_manager import ExportManager
from scanner.history_manager import HistoryManager
from scanner.network_analyzer import NetworkAnalyzer
from scanner.code_auditor import CodeSecurityAuditor
from scanner.owasp_scanner import OWASPMobileScanner
from scanner.compliance_scorer import ComplianceScorer

app = Flask(__name__)
app.config['MAX_CONTENT_LENGTH'] = 500 * 1024 * 1024  # 500MB
app.secret_key = os.environ.get('SECRET_KEY', 'app-privacy-checker-secret-key-v9')

# 认证开关（默认关闭，本地使用无需登录）
ENABLE_AUTH = os.environ.get('ENABLE_AUTH', 'false').lower() == 'true'
user_manager = get_user_manager()


def login_required(f):
    """登录保护装饰器"""
    @wraps(f)
    def decorated_function(*args, **kwargs):
        if ENABLE_AUTH and 'user_id' not in session:
            return redirect(url_for('login', next=request.path))
        return f(*args, **kwargs)
    return decorated_function


@app.context_processor
def inject_user():
    """注入当前用户到模板"""
    if ENABLE_AUTH and 'user_id' in session:
        user = user_manager.get_user(session['user_id'])
        return {'current_user': user, 'enable_auth': True}
    return {'current_user': None, 'enable_auth': ENABLE_AUTH}
app.config['SECRET_KEY'] = 'app-privacy-checker-v8'

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
UPLOAD_DIR = os.path.join(BASE_DIR, "web_uploads")
RESULT_DIR = os.path.join(BASE_DIR, "web_results")
RULES_DIR = os.path.join(BASE_DIR, "rules")

os.makedirs(UPLOAD_DIR, exist_ok=True)
os.makedirs(RESULT_DIR, exist_ok=True)

# 扫描任务存储
scan_tasks = {}
history = HistoryManager()


def get_scanner(file_path):
    """根据文件扩展名返回对应的扫描器"""
    ext = os.path.splitext(file_path)[1].lower()
    if ext == ".ipa":
        return IPAScanner(file_path)
    return APKScanner(file_path)


def run_scan(task_id, file_path, filename):
    """后台执行扫描任务"""
    task = scan_tasks[task_id]
    task["status"] = "scanning"
    task["progress"] = 10

    try:
        # 解析
        task["status"] = "parsing"
        scanner = get_scanner(file_path)
        scan_data = scanner.get_full_report_data()
        scan_data["file_path"] = file_path
        task["progress"] = 30

        # 规则检测
        task["status"] = "checking_rules"
        engine = RuleEngine(RULES_DIR)
        results = engine.run(scan_data)
        summary = engine.summarize(results)
        task["progress"] = 50

        # 网络分析
        task["status"] = "network_analysis"
        strings = scan_data.get("all_strings", [])
        classes = scan_data.get("all_classes", [])
        na = NetworkAnalyzer(strings, classes)
        network_summary = na.get_summary()
        network_risk = na.get_risk_assessment()
        task["progress"] = 65

        # 代码审计
        task["status"] = "code_audit"
        ca = CodeSecurityAuditor(strings, classes)
        code_audit_summary = ca.get_summary()
        code_audit_findings = ca.findings
        task["progress"] = 75

        # OWASP 检测
        task["status"] = "owasp"
        ow = OWASPMobileScanner()
        owasp_result = ow.analyze(results, scan_data, code_audit_findings, network_summary, {})
        task["progress"] = 85

        # 合规评分
        task["status"] = "scoring"
        cs = ComplianceScorer()
        cs.set_data(results, scan_data)
        score_report = cs.get_score_report()
        task["progress"] = 95

        # 保存结果
        result_data = {
            "task_id": task_id,
            "filename": filename,
            "scan_data": scan_data,
            "results": results,
            "summary": summary,
            "network_summary": network_summary,
            "network_risk": network_risk,
            "code_audit_summary": code_audit_summary,
            "code_audit_findings": code_audit_findings,
            "owasp_result": owasp_result,
            "score_report": score_report,
            "scan_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
        }

        result_path = os.path.join(RESULT_DIR, f"{task_id}.json")
        with open(result_path, "w", encoding="utf-8") as f:
            json.dump(result_data, f, ensure_ascii=False, indent=2, default=str)

        # 保存历史
        try:
            history.add_record(scan_data, results, summary)
        except Exception:
            pass

        task["status"] = "completed"
        task["progress"] = 100
        task["result_path"] = result_path
        task["summary"] = summary
        task["score"] = score_report

    except Exception as e:
        task["status"] = "failed"
        task["error"] = str(e)
        task["progress"] = 0


@app.route("/")
def index():
    """首页 - 上传页面"""
    return render_template("index.html")


@app.route("/upload", methods=["POST"])
def upload():
    """上传文件并启动扫描"""
    if "file" not in request.files:
        return jsonify({"error": "未选择文件"}), 400

    file = request.files["file"]
    if file.filename == "":
        return jsonify({"error": "文件名为空"}), 400

    ext = os.path.splitext(file.filename)[1].lower()
    if ext not in [".apk", ".ipa"]:
        return jsonify({"error": "仅支持 APK 和 IPA 文件"}), 400

    task_id = str(uuid.uuid4())[:8]
    saved_path = os.path.join(UPLOAD_DIR, f"{task_id}_{file.filename}")
    file.save(saved_path)

    scan_tasks[task_id] = {
        "id": task_id,
        "filename": file.filename,
        "file_path": saved_path,
        "status": "pending",
        "progress": 0,
        "created_at": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
    }

    # 后台线程执行扫描
    thread = threading.Thread(target=run_scan, args=(task_id, saved_path, file.filename))
    thread.daemon = True
    thread.start()

    return jsonify({"task_id": task_id, "filename": file.filename})


@app.route("/status/<task_id>")
def status(task_id):
    """查询扫描状态"""
    task = scan_tasks.get(task_id)
    if not task:
        return jsonify({"error": "任务不存在"}), 404
    return jsonify({
        "id": task["id"],
        "filename": task["filename"],
        "status": task["status"],
        "progress": task.get("progress", 0),
        "error": task.get("error", ""),
        "summary": task.get("summary", {}),
        "score": task.get("score", {}),
    })


@app.route("/result/<task_id>")
def result(task_id):
    """查看扫描结果"""
    task = scan_tasks.get(task_id)
    if not task:
        return "任务不存在", 404
    if task["status"] != "completed":
        return redirect(url_for("scan_page", task_id=task_id))

    result_path = os.path.join(RESULT_DIR, f"{task_id}.json")
    if not os.path.exists(result_path):
        return "结果文件不存在", 404

    with open(result_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    return render_template("result.html", data=data, task_id=task_id)


@app.route("/scan/<task_id>")
def scan_page(task_id):
    """扫描进度页面"""
    task = scan_tasks.get(task_id)
    if not task:
        return "任务不存在", 404
    return render_template("scan.html", task_id=task_id, filename=task["filename"])


@app.route("/download/<task_id>/<fmt>")
def download(task_id, fmt):
    """下载报告"""
    result_path = os.path.join(RESULT_DIR, f"{task_id}.json")
    if not os.path.exists(result_path):
        return "结果不存在", 404

    with open(result_path, "r", encoding="utf-8") as f:
        data = json.load(f)

    scan_data = data["scan_data"]
    results = data["results"]
    summary = data["summary"]
    base_name = os.path.splitext(data["filename"])[0]
    output_path = os.path.join(RESULT_DIR, f"{task_id}_{base_name}")

    try:
        if fmt == "html":
            op = output_path + ".html"
            HTMLReportGenerator().generate(scan_data, results, summary, op)
            return send_file(op, as_attachment=True)
        elif fmt == "json":
            op = output_path + ".json"
            ExportManager.to_json(scan_data, results, summary, op)
            return send_file(op, as_attachment=True)
        elif fmt == "csv":
            op = output_path + ".csv"
            ExportManager.to_csv(results, op)
            return send_file(op, as_attachment=True)
        elif fmt == "excel":
            op = output_path + ".xlsx"
            ExportManager.to_excel(scan_data, results, summary, op)
            return send_file(op, as_attachment=True)
        else:
            return "不支持的格式", 400
    except Exception as e:
        return f"导出失败: {str(e)}", 500


@app.route("/history")
def history_page():
    """历史记录页面"""
    records = history.get_all_records(100)
    return render_template("history.html", records=records)


@app.route("/api/history")
def api_history():
    """历史记录API"""
    records = history.get_all_records(100)
    return jsonify(records)


@app.route("/about")
def about():
    """关于页面"""
    return render_template("about.html")


if __name__ == "__main__":
    print("=" * 60)
    print("  App 隐私合规检测工具 v8.0 - Web 版本")
    print("=" * 60)
    print("  访问地址: http://127.0.0.1:5000")
    print("  上传目录:", UPLOAD_DIR)
    print("  结果目录:", RESULT_DIR)
    print("=" * 60)
    app.run(host="0.0.0.0", port=5000, debug=False)
