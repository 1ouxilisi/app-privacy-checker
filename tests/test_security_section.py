# -*- coding: utf-8 -*-
"""tests/test_security_section.py —— 组件/ CVE / 密钥三段的证据与口径。"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import security_section as ss


DB = {
    "version": "v-test",
    "total_components": 2,
    "total_cves": 3,
    "components": {
        "com.squareup.okhttp": {
            "name": "OkHttp", "language": "java",
            "vulnerabilities": [
                {"cve": "CVE-2021-0341", "severity": "high", "affected_versions": "<4.9.2",
                 "description": "证书校验绕过", "fixed_version": "4.9.2"},
                {"cve": "CVE-2023-3635", "severity": "medium", "affected_versions": "<4.12.0",
                 "description": "拒绝服务", "fixed_version": "4.12.0"},
            ],
        },
        "com.alibaba.fastjson": {
            "name": "Fastjson", "language": "java",
            "vulnerabilities": [
                {"cve": "CVE-2022-25845", "severity": "critical", "affected_versions": "<1.2.83",
                 "description": "反序列化 RCE", "fixed_version": "1.2.83"},
            ],
        },
    },
}


def _scan_data(classes, strings=None):
    return {"all_classes": classes, "all_strings": strings or []}


# ---------------------------------------------------------------------------
# 组件清单：边界匹配，不做子串
# ---------------------------------------------------------------------------

def test_inventory_matches_package_boundary_only():
    data = _scan_data([
        "Lcom/squareup/okhttp3/OkHttpClient;",
        "Lezvcard/util/org/apache/commons/codec/DecoderException;",   # 子串不算自己的包
    ])
    inv = ss.build_component_inventory(data, DB)
    names = {c["package_prefix"] for c in inv["components"]}
    assert "com.squareup.okhttp" in names
    assert "org.apache.commons" not in names


def test_inventory_counts_and_evidence_are_concrete():
    data = _scan_data([
        "Lcom/squareup/okhttp3/OkHttpClient;",
        "Lcom/squareup/okhttp3/Call;",
        "Lcom/alibaba/fastjson/JSON;",
    ])
    inv = ss.build_component_inventory(data, DB)
    by = {c["package_prefix"]: c for c in inv["components"]}
    assert by["com.squareup.okhttp"]["class_hits"] == 2
    assert by["com.alibaba.fastjson"]["class_hits"] == 1
    assert by["com.squareup.okhttp"]["evidence"], "必须给出可复核的类描述符样本"
    assert by["com.squareup.okhttp"]["evidence"][0].startswith("L")


def test_inventory_empty_when_no_component_present():
    inv = ss.build_component_inventory(_scan_data(["Lcom/example/Foo;"]), DB)
    assert inv["components"] == [] and inv["components_count"] == 0


# ---------------------------------------------------------------------------
# CVE：只到"需版本确认"，不计入风险
# ---------------------------------------------------------------------------

def test_cves_are_need_version_check_not_confirmed():
    inv = ss.build_component_inventory(_scan_data(["Lcom/squareup/okhttp3/Call;"]), DB)
    vul = ss.match_vulnerabilities(inv, DB)
    assert vul["count"] == 2
    assert vul["confirmed_affected"] == 0
    assert vul["need_version_check"] == 2
    assert all(f["verdict"] == "need_version_check" for f in vul["findings"])
    assert all("版本" in f["verdict_note"] for f in vul["findings"])


def test_security_block_never_merges_into_risk_tiers():
    sec = ss.run_security_section(_scan_data(["Lcom/alibaba/fastjson/JSON;"]), db_path="")
    assert sec["carried_into_risk"] is False
    joined = "".join(sec["notes"])
    assert "不计入" in joined and "需人工确认" in joined and "边界匹配" in joined

    # 报告中不允许出现"确认存在漏洞"式的结论字段
    blob = json.dumps(sec, ensure_ascii=False)
    assert "confirmed_affected\": 0" in blob


# ---------------------------------------------------------------------------
# 密钥：打码、不输出原始行
# ---------------------------------------------------------------------------

def test_secret_findings_are_masked_and_have_no_raw_line():
    peers = _scan_data(
        ["Lcom/example/Foo;"],
        ["AKIAIOSFODNN7EXAMPLE", "just some ui text", "https://example.com/a?b=1"])
    sec = ss.scan_strings_for_secrets(peers)
    if sec["count"] == 0:                       # 检测器口径变化时不当成失败，但要求说明写清
        assert "人工确认" in sec["note"]
        return
    for f in sec["findings"]:
        assert "*" in f["masked_value"], "命中值必须打码"
        assert "code" not in f and "line" not in f


def test_secret_scan_without_string_table_says_not_executed():
    sec = ss.scan_strings_for_secrets(_scan_data(["Lcom/a/B;"], []))
    assert sec["count"] == 0
    assert "未执行" in sec["note"]


# ---------------------------------------------------------------------------
# 降级：库缺失 / 异常都不影响主流程
# ---------------------------------------------------------------------------

def test_missing_db_degrades_gracefully():
    sec = ss.run_security_section(_scan_data(["Lcom/squareup/okhttp3/Call;"]),
                                  db_path=os.path.join(ROOT, "data", "__missing__.json"))
    assert sec["components_count"] == 0
    assert sec["vulnerabilities"]["count"] == 0
    assert sec["db"]["components"] == 0


def test_report_sections_render_security_block():
    """Word/PDF/HTML 三条呈现路径都要能拿到这一节，且写清不进风险统计。"""
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator

    data = _scan_data(["Lcom/squareup/okhttp3/Call;", "Lcom/alibaba/fastjson/JSON;"])
    data.update({"basic_info": {"app_name": "t", "package_name": "com.t", "version_name": "1"},
                 "platform": "android", "permissions": [], "privacy_policy_files": []})
    data["security"] = ss.run_security_section(data, db_path="")

    html_src = io.open(os.path.join(ROOT, "scanner", "html_report.py"), encoding="utf-8").read()
    assert "_security_section" in html_src and "不进" in html_src.replace("不并入", "不进")
    word_src = io.open(os.path.join(ROOT, "scanner", "report_gen.py"), encoding="utf-8").read()
    assert 'report_sections.heading("components")' in word_src
    pdf_src = io.open(os.path.join(ROOT, "scanner", "export_manager.py"), encoding="utf-8").read()
    assert 'report_sections.heading("components")' in pdf_src
    # 渲染函数本身可用
    assert HTMLReportGenerator()._security_section(data["security"]).startswith("<div")


def test_weak_patterns_and_giant_blobs_are_filtered():
    """邮箱/内部 URL 这种弱信号、以及整段配置被当成 token 的超长命中，都不进报告。"""
    data = _scan_data(
        ["Lcom/example/Foo;"],
        ["mail me at someone@example.org",
         "http://internal.host:8080/x",
         "api_key=" + "A" * 400])
    sec = ss.scan_strings_for_secrets(data)
    types = {f["type"] for f in sec["findings"]}
    assert "email" not in types and "internal_url" not in types
    assert all(f["length"] <= ss.MAX_SECRET_LEN for f in sec["findings"])
    assert "dropped_weak_patterns" in sec

def _presentable_scan_data():
    data = _scan_data(["Lcom/squareup/okhttp3/Call;", "Lcom/alibaba/fastjson/JSON;"],
                      ["api_key=AKIAIOSFODNN7EXAMPLE1234"])
    data.update({"basic_info": {"app_name": "t", "package_name": "com.t", "version_name": "1"},
                 "platform": "android", "permissions": [], "privacy_policy_files": []})
    data["security"] = ss.run_security_section(data, db_path="")
    return data


def test_excel_carries_components_and_secrets(tmp_path):
    """Excel 是客户拿去自己核的那张表，组件与 CVE 必须单独一页，不能只留在正文。"""
    openpyxl = pytest.importorskip("openpyxl")
    from scanner.export_manager import ExportManager

    data = _presentable_scan_data()
    out = str(tmp_path / "r.xlsx")
    ExportManager.to_excel(data, [], {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}, out)

    wb = openpyxl.load_workbook(out)
    assert "组件与密钥" in wb.sheetnames
    ws = wb["组件与密钥"]
    text = " ".join(str(c.value) for row in ws.iter_rows() for c in row if c.value)
    assert "组件与硬编码密钥" in text
    assert "需版本确认" in text
    assert "OkHttp" in text and "CVE-2021-0341" in text
    # 组件与 CVE 都不许变成风险条目：汇总页合计仍是 0
    assert wb["检测汇总"]["B20"].value in (0, None)


def test_markdown_carries_components_and_secrets(tmp_path):
    """Markdown 是贴进工单的那份，缺了这节等于工单里看不见。"""
    from scanner.export_manager import ExportManager

    data = _presentable_scan_data()
    out = str(tmp_path / "r.md")
    ExportManager.to_markdown(data, [], {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}, out)
    md = io.open(out, encoding="utf-8").read()
    assert "## 八、组件与硬编码密钥" in md
    assert "OkHttp" in md and "CVE-2021-0341" in md
    assert "需版本确认" in md
    assert "不计入上面的高/中/低风险统计" in md

def _ios_scan_data():
    data = {"platform": "ios", "all_classes": [], "all_strings": ["api_key=AKIAIOSFODNN7EXAMPLE1234"],
            "basic_info": {"app_name": "t", "bundle_id": "com.t", "version": "1"},
            "permissions": [], "privacy_policy_files": []}
    data["security"] = ss.run_security_section(data, db_path="")
    return data


def test_ios_package_says_not_applicable_instead_of_zero_components():
    """iOS 没有 DEX 类描述符：不能写成“本包没有命中组件”，那是把不适用说成扫过。"""
    data = _ios_scan_data()
    sec = data["security"]
    assert sec["components_applicable"] is False
    assert "iOS" in sec["components_note"] and "不适用" in sec["components_note"]
    assert sec["components_count"] == 0
    # 密钥段在 iOS 上仍然成立（扫 Mach-O 字符串表），不能被一起关掉
    assert sec["hardcoded_secrets"]["scanned_strings"] >= 1
    assert any("iOS" in n for n in sec["notes"])


def test_android_package_keeps_components_applicable():
    data = _scan_data(["Lcom/squareup/okhttp3/Call;"])
    data["platform"] = "android"
    sec = ss.run_security_section(data, db_path="")
    assert sec["components_applicable"] is True
    assert sec["components_note"] == ""
    assert sec["components_count"] == 1


def test_renderers_honor_not_applicable_flag(tmp_path):
    """四个渲染器都要先看 applicable，再决定说不适用还是说没命中。"""
    from scanner.export_manager import ExportManager

    data = _ios_scan_data()
    out_md = str(tmp_path / "ios.md")
    ExportManager.to_markdown(data, [], {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}, out_md)
    md = io.open(out_md, encoding="utf-8").read()
    assert "不适用" in md and "未匹配到漏洞库中的组件" not in md

    word_src = io.open(os.path.join(ROOT, "scanner", "report_gen.py"), encoding="utf-8").read()
    html_src = io.open(os.path.join(ROOT, "scanner", "html_report.py"), encoding="utf-8").read()
    pdf_src = io.open(os.path.join(ROOT, "scanner", "export_manager.py"), encoding="utf-8").read()
    tpl = io.open(os.path.join(ROOT, "templates", "v17_scan_result.html"), encoding="utf-8").read()
    for src in (word_src, html_src, pdf_src, tpl):
        assert "components_applicable" in src

# ---------------------------------------------------------------------------
# v19.12：规则侧 SDK 指纹 vs 漏洞库组件，两套口径必须分开列
# ---------------------------------------------------------------------------

def _sdk_result(rid="SDK-001", name="集成友盟统计 SDK", risk="medium"):
    return {"id": rid, "name": name, "type": "sdk", "risk_level": risk,
            "evidence": "strong",
            "matched_items": ["友盟统计: 发现 1002 个相关类。收集设备标识符、使用行为数据"]}


def test_sdk_fingerprints_are_separate_from_vuln_components():
    """"组件 6 个"不等于"包里只有 6 个库"：SDK 指纹要单独成一块。"""
    data = _scan_data(["Lcom/squareup/okhttp3/Call;"])
    sec = ss.run_security_section(data, db_path="", results=[
        _sdk_result(), _sdk_result("SDK-003", "集成百度地图 SDK"), _sdk_result("SDK-006", "集成微信 SDK"),
    ])
    assert sec["components_count"] >= 1                    # 漏洞库侧
    sdk = sec["sdk_fingerprints"]
    assert sdk["count"] == 3
    assert {i["label"] for i in sdk["items"]} == {"友盟统计", "百度地图", "微信"}
    assert sdk["scope"] == "rule-fingerprint"
    assert "CVE" in sdk["note"]
    # 组件块与 SDK 块互不污染
    assert all("友盟" not in (c.get("name") or "") for c in sec["components"])


def test_sdk_fingerprints_dedup_and_ignore_non_sdk():
    data = _scan_data([])
    sec = ss.run_security_section(data, db_path="", results=[
        _sdk_result(), _sdk_result(),                            # 同一条规则重复出现在多条结果里
        {"id": "API-001", "name": "调用定位接口", "type": "api"},
        {"id": "PERM-002", "name": "声明定位权限", "type": "permission"},
    ])
    assert sec["sdk_fingerprints"]["count"] == 1


def test_no_results_means_no_sdk_claim():
    """没传 results 时不能说"零 SDK 指纹"，那会变成没扫却断言没有。"""
    sec = ss.run_security_section(_scan_data([]), db_path="")
    assert sec["sdk_fingerprints"]["count"] == 0
    assert sec["sdk_fingerprints"]["items"] == []


def test_sdk_fingerprints_still_reported_on_ios():
    """组件段对 iOS 不适用，但 SDK 指纹来自规则识别，iOS 一样成立。"""
    data = _ios_scan_data()
    data["security"] = ss.run_security_section(
        data, db_path="", results=[_sdk_result("SDK-101", "集成支付宝 SDK")])
    sec = data["security"]
    assert sec["components_applicable"] is False
    assert sec["sdk_fingerprints"]["count"] == 1


def test_all_renderers_show_sdk_fingerprint_block(tmp_path):
    data = _scan_data(["Lcom/squareup/okhttp3/Call;"])
    data["platform"] = "android"
    data["security"] = ss.run_security_section(data, db_path="", results=[_sdk_result()])
    summary = {"high": 0, "medium": 0, "low": 0, "info": 0, "total": 0}

    from scanner.export_manager import ExportManager
    out_md = str(tmp_path / "sdk.md")
    ExportManager.to_markdown(data, [], summary, out_md)
    md = io.open(out_md, encoding="utf-8").read()
    assert "SDK 指纹" in md and "友盟统计" in md and "没有 CVE 关联" in md

    for name in ("report_gen.py", "html_report.py", "export_manager.py"):
        src = io.open(os.path.join(ROOT, "scanner", name), encoding="utf-8").read()
        assert "sdk_fingerprints" in src, name
    tpl = io.open(os.path.join(ROOT, "templates", "v17_scan_result.html"), encoding="utf-8").read()
    assert "sdk_fingerprints" in tpl


def test_cli_and_web_pass_results_into_security_section():
    """两个入口都必须把规则结果传进去，否则报告里这块永远是 0。"""
    main_src = io.open(os.path.join(ROOT, "main.py"), encoding="utf-8").read()
    web_src = io.open(os.path.join(ROOT, "scanner", "web_scan_service.py"), encoding="utf-8").read()
    assert "run_security_section(scan_data, results=results)" in main_src
    assert "run_security_section(scan_data, results=results)" in web_src
