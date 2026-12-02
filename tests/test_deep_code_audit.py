# -*- coding: utf-8 -*-
"""
DeepCodeAuditor 深度代码审计：检测器 / 聚合 / 污点流 / 调用图 纯内存隔离单测。

全部输入为内存源代码字符串，不读文件、不联网、不访问数据库。
覆盖硬编码、弱加密、不安全随机、Android 组件/Intent/IPC、WebView、不安全存储
六类检测器，audit 与 generate_report 聚合，TaintAnalyzer 污点传播，
CallGraphAnalyzer 调用图，以及全局单例身份。
"""
from scanner.code_audit_deep import (
    DeepCodeAuditor, TaintAnalyzer, CallGraphAnalyzer, get_deep_code_auditor,
)


# ---------------------------------------------------------------------------
# 检测器直调
# ---------------------------------------------------------------------------

def test_hardcoded_secrets_classify_medium_and_high():
    auditor = DeepCodeAuditor()
    findings = auditor._detect_hardcoded_secrets(
        'password = "secret123"\napi_key = "abcdef1234567890"'
    )
    by_desc = {f["description"]: f["severity"] for f in findings}
    assert any("硬编码密码" in d and s == "medium" for d, s in by_desc.items())
    assert any(s == "high" for s in by_desc.values())
    assert all(f["type"] == "hardcoded_credentials" for f in findings)


def test_weak_crypto_detects_md5():
    auditor = DeepCodeAuditor()
    findings = auditor._detect_weak_crypto(
        'MessageDigest md = MessageDigest.getInstance("MD5");'
    )
    assert len(findings) == 1
    assert findings[0]["type"] == "weak_crypto"
    assert findings[0]["algorithm"] == "MD5"
    assert findings[0]["severity"] == "medium"


def test_insecure_random_detects_prng():
    auditor = DeepCodeAuditor()
    findings = auditor._detect_insecure_random(
        'int x = (int) (Math.random() * 100);'
    )
    assert findings
    assert findings[0]["type"] == "insecure_random"


def test_android_exported_component_exposure():
    auditor = DeepCodeAuditor()
    code = '<activity android:exported="true" android:name=".Main" />'
    findings = auditor._detect_android_vulnerabilities(code)
    assert any(f["type"] == "component_exposure" and f["severity"] == "high"
               for f in findings)


def test_android_implicit_intent_hijacking():
    auditor = DeepCodeAuditor()
    code = 'Intent i = new Intent(ACTION_VIEW);'
    findings = auditor._detect_android_vulnerabilities(code)
    assert any(f["type"] == "intent_hijacking" for f in findings)


def test_android_ipc_missing_permission():
    auditor = DeepCodeAuditor()
    code = 'startService(new Intent(ctx, Svc.class));'
    findings = auditor._detect_android_vulnerabilities(code)
    assert any(f["type"] == "insecure_ipc" for f in findings)


def test_webview_vulnerabilities_by_severity():
    auditor = DeepCodeAuditor()
    code = (
        "wv.setJavaScriptEnabled(true);\n"
        "wv.setAllowFileAccess(true);\n"
        "wv.addJavascriptInterface(obj, \"js\");\n"
    )
    findings = auditor._detect_webview_vulnerabilities(code)
    by_sev = {f["severity"] for f in findings}
    assert "medium" in by_sev   # JS 使能
    assert "high" in by_sev     # 文件访问
    assert "critical" in by_sev  # JS 接口
    assert all(f["type"] == "webview_vulnerability" for f in findings)


def test_insecure_storage_plain_prefs_and_external_dir():
    auditor = DeepCodeAuditor()
    code = (
        'SharedPreferences sp = getSharedPreferences("a", 0);\n'
        'sp.edit().putString("k", "v");\n'
        'File dir = Environment.getExternalStorageDirectory();\n'
    )
    findings = auditor._detect_insecure_storage(code)
    types = {f["type"] for f in findings}
    assert "insecure_storage" in types
    assert any(f["severity"] == "high" for f in findings)


# ---------------------------------------------------------------------------
# 审计聚合与报告生成
# ---------------------------------------------------------------------------

def test_audit_aggregates_taint_callsite_and_summary():
    auditor = DeepCodeAuditor()
    code = 'password = "secret123"\nMessageDigest md = MessageDigest.getInstance("MD5");'
    result = auditor.audit(code, language="java", file_path="Demo.java")

    assert result["file_path"] == "Demo.java"
    assert result["lines_of_code"] == 2
    assert "taint_flows_count" in result["taint_analysis"]
    assert "functions_count" in result["call_graph_analysis"]

    summary = result["summary"]
    assert summary["total_vulnerabilities"] == len(result["vulnerabilities"])
    assert "by_severity" in summary and "by_type" in summary
    assert summary["risk_score"] > 0
    assert len(auditor.findings) == summary["total_vulnerabilities"]


def test_generate_report_sorts_and_counts():
    auditor = DeepCodeAuditor()
    audit_results = [
        {"lines_of_code": 10, "vulnerabilities": [
            {"severity": "medium", "type": "weak_crypto"},
            {"severity": "critical", "type": "webview_vulnerability"},
        ]},
        {"lines_of_code": 5, "vulnerabilities": [
            {"severity": "high", "type": "hardcoded_credentials"},
        ]},
    ]
    report = auditor.generate_report(audit_results)
    assert report["report_type"] == "deep_code_audit"
    assert report["files_audited"] == 2
    assert report["total_lines_of_code"] == 15
    assert report["total_vulnerabilities"] == 3
    assert report["by_severity"]["critical"] == 1
    assert report["by_type"]["weak_crypto"] == 1
    # top 列表按严重级排序，critical 排最前
    assert report["top_vulnerabilities"][0]["severity"] == "critical"
    assert report["overall_risk_score"] > 0
    assert report["recommendations"]


# ---------------------------------------------------------------------------
# 污点分析 / 调用图分析
# ---------------------------------------------------------------------------

def test_taint_source_propagates_to_sink():
    analyzer = TaintAnalyzer()
    code = (
        "String url = getIntent().getData().toString();\n"
        "db.rawQuery(\"SELECT * WHERE a=\" + url, null);\n"
    )
    flows = analyzer.analyze_code(code, language="java")
    assert any(f["type"] == "source" for f in flows)
    assert any(f["type"] == "sink" for f in flows)
    assert len(analyzer.vulnerabilities) == 1
    vuln = analyzer.vulnerabilities[0]
    assert vuln["type"] == "sql_injection"
    assert vuln["severity"] == "high"
    assert vuln["exploit_path"]


def test_call_graph_counts_functions_and_entry_points():
    analyzer = CallGraphAnalyzer()
    code = "public void foo() { bar(); }\npublic void bar() { }"
    result = analyzer.analyze(code, language="java")
    assert result["functions_count"] == 2
    assert result["call_edges_count"] >= 1
    # 入口点 / 未使用函数均以列表形式返回
    assert isinstance(result["entry_points"], list)
    assert isinstance(result["unused_functions"], list)


def test_global_deep_auditor_is_singleton():
    a = get_deep_code_auditor()
    b = get_deep_code_auditor()
    assert a is b
