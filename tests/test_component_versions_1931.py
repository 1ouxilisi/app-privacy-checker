# -*- coding: utf-8 -*-
"""v19.31 组件版本证据 + CVE 三态判定。

一份报告说「取到版本按影响区间判定」，就必须真做到：版本来自字符串里的自述、
判定可复核、取不到就写取不到、跨版本线不硬判。这里把三件事钉住：

1. 版本提取只认四种自述格式，不从任意数字猜（RxJava 的 2.0 误报是实测出来的）。
2. 区间判定覆盖库里的三种写法：`<X`、`2.0-beta9-2.15.0`、多区间逗号分隔。
3. 同一组件下 CVE 跨多个大版本线时（Commons Text 1.x 与 Compress 3.x），
   即使取到版本也只标「需版本确认」，不产出会被客户当场推翻的结论。
"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import component_versions as cv  # noqa: E402
from scanner import report_sections as rs  # noqa: E402
from scanner import security_section as ss  # noqa: E402
from scanner.export_manager import ExportManager  # noqa: E402

DB = {
    "version": "v-test",
    "total_components": 2,
    "total_cves": 6,
    "components": {
        "org.bouncycastle": {
            "name": "Bouncy Castle", "language": "java",
            "vulnerabilities": [
                {"cve": "CVE-2024-29857", "severity": "high", "affected_versions": "<1.78",
                 "description": "加密实现缺陷", "fixed_version": "1.78"},
                {"cve": "CVE-2023-33201", "severity": "medium", "affected_versions": "<1.74",
                 "description": "证书校验缺陷", "fixed_version": "1.74"},
                {"cve": "CVE-2020-28052", "severity": "high", "affected_versions": "<1.67",
                 "description": "密码校验绕过", "fixed_version": "1.67"},
                {"cve": "CVE-2018-1000180", "severity": "high", "affected_versions": "<1.60",
                 "description": "签名验证缺陷", "fixed_version": "1.60"},
            ],
        },
        "org.apache.commons": {
            "name": "Apache Commons", "language": "java",
            "vulnerabilities": [
                {"cve": "CVE-2022-42889", "severity": "critical", "affected_versions": "1.5-1.9",
                 "description": "Commons Text 远程代码执行", "fixed_version": "1.10.0"},
                {"cve": "CVE-2024-26308", "severity": "medium", "affected_versions": "<3.14.0",
                 "description": "Commons Compress 拒绝服务", "fixed_version": "3.14.0"},
            ],
        },
    },
}

BC_CLASS = "Lorg/bouncycastle/jce/provider/BouncyCastleProvider;"
BC_STRING = "BouncyCastle Post-Quantum Security Provider v1.71"

RESULTS = [
    {"id": "PERM-001", "name": "申请定位权限", "type": "permission", "risk_level": "medium",
     "risk_level_cn": "中风险", "match_count": 1, "description": "声明了定位权限",
     "legal_basis": "《个人信息保护法》第十三条", "suggestion": "确认定位为必要功能并说明用途"},
]
SUMMARY = {"total": 1, "high": 0, "medium": 1, "low": 0, "info": 0,
           "by_type": {"permission": 1}}


def _comps(prefixes):
    return [{"package_prefix": p, "name": DB["components"][p]["name"]} for p in prefixes]


# ---------------------------------------------------------------------------
# 一、版本提取：只认自述格式
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_extract_artifact_slash_version():
    got = cv.extract_versions(
        {"all_strings": ["okhttp/4.10.0"]},
        [{"package_prefix": "com.squareup.okhttp", "name": "OkHttp"}],
        {"components": {"com.squareup.okhttp": {"name": "OkHttp"}}})
    assert got["com.squareup.okhttp"]["version"] == "4.10.0"
    assert got["com.squareup.okhttp"]["source"] == "okhttp/4.10.0"


@pytest.mark.unit
def test_extract_name_and_v_prefix():
    got = cv.extract_versions({"all_strings": [BC_STRING]}, _comps(["org.bouncycastle"]), DB)
    assert got["org.bouncycastle"]["version"] == "1.71"
    assert got["org.bouncycastle"]["source"] == BC_STRING


@pytest.mark.unit
def test_extract_jar_name_and_tight_writing():
    jar = cv.extract_versions({"all_strings": ["bouncycastle-1.70.jar"]},
                              _comps(["org.bouncycastle"]), DB)
    assert jar["org.bouncycastle"]["version"] == "1.70"
    tight = cv.extract_versions({"all_strings": ["RxJava 2.2.21"]},
                                [{"package_prefix": "io.reactivex.rxjava2", "name": "RxJava"}],
                                {"components": {"io.reactivex.rxjava2": {"name": "RxJava"}}})
    assert tight["io.reactivex.rxjava2"]["version"] == "2.2.21"


@pytest.mark.unit
def test_extract_refuses_version_inside_prose():
    """实测踩过的误报：英文异常文案里的 2.0 曾被读成 RxJava 版本。"""
    strings = ["RxJava expected 2.0 but got 1.9 in the consumer chain"]
    got = cv.extract_versions({"all_strings": strings},
                              [{"package_prefix": "io.reactivex.rxjava2", "name": "RxJava"}],
                              {"components": {"io.reactivex.rxjava2": {"name": "RxJava"}}})
    assert got == {}


@pytest.mark.unit
def test_extract_picks_most_frequent_version():
    strings = ["okhttp/4.9.0", "okhttp/4.9.0", "okhttp/4.10.0"]
    got = cv.extract_versions({"all_strings": strings},
                              [{"package_prefix": "com.squareup.okhttp", "name": "OkHttp"}],
                              {"components": {"com.squareup.okhttp": {"name": "OkHttp"}}})
    assert got["com.squareup.okhttp"]["version"] == "4.9.0"
    assert got["com.squareup.okhttp"]["candidates"] == 2


# ---------------------------------------------------------------------------
# 二、区间解析：库里的三种写法都要认
# ---------------------------------------------------------------------------

@pytest.mark.unit
@pytest.mark.parametrize("expr,version,expect", [
    ("<1.78", "1.71", True),
    ("<1.60", "1.71", False),
    ("<1.60", "1.59", True),
    ("2.0-beta9-2.15.0", "2.0-beta9", True),
    ("2.0-beta9-2.15.0", "2.16.0", False),
    ("5.3.0-5.3.17,5.2.0-5.2.20", "5.3.5", True),
    ("5.3.0-5.3.17,5.2.0-5.2.20", "5.4.0", False),
    ("5.3.0-5.3.17,5.2.0-5.2.20", "5.2.10", True),
])
def test_affected_ranges(expr, version, expect):
    assert cv.is_affected(version, expr) is expect


@pytest.mark.unit
def test_unparsable_input_never_guesses():
    assert cv.is_affected("", "<1.78") is None
    assert cv.is_affected("1.71", "") is None
    assert cv.verdict_for("1.71", "not-a-range", "1.78")[0] == "need_version_check"


# ---------------------------------------------------------------------------
# 三、跨大版本线：族级组件不硬判
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_major_lines_detects_mixed_families():
    assert cv.major_lines(["1.5-1.9", "<3.14.0"]) == {1, 3}
    assert cv.major_lines(["<4.9.2", "<3.12.0"]) == {3, 4}
    assert cv.major_lines(["<1.78"]) == {1}


@pytest.mark.unit
def test_mixed_family_never_yields_affected_or_safe():
    for version in ("1.20", "3.5", "1.9"):
        verdict, note = cv.verdict_for(version, "<1.21", "1.21", {1, 3})
        assert verdict == "need_version_check"
        assert "大版本线" in note


@pytest.mark.unit
def test_version_outside_cve_line_is_not_judged():
    verdict, note = cv.verdict_for("3.11", "<4.12.0", "4.12.0", {4})
    assert verdict == "need_version_check"
    assert "跨线" in note


# ---------------------------------------------------------------------------
# 四、接入安全段：三态统计与字段
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_security_section_fills_version_and_three_states():
    data = {"all_classes": [BC_CLASS], "all_strings": [BC_STRING]}
    inv = ss.build_component_inventory(data, DB)
    vul = ss.match_vulnerabilities(inv, DB)
    assert inv["components"][0]["version"] == "1.71"
    assert inv["components"][0]["version_source"] == BC_STRING
    assert vul["confirmed_affected"] == 2          # <1.78 / <1.74
    assert vul["confirmed_not_affected"] == 2      # <1.67 / <1.60
    assert vul["need_version_check"] == 0
    assert {f["verdict"] for f in vul["findings"]} == {"affected", "not_affected"}
    assert all(f["version"] == "1.71" for f in vul["findings"])


@pytest.mark.unit
def test_security_notes_say_three_states_and_limits_say_cross_line():
    data = {"all_classes": [BC_CLASS], "all_strings": [BC_STRING]}
    sec = ss.run_security_section(data, db_path="")
    notes = "".join(sec["notes"])
    assert "受影响" in notes and "不受影响" in notes and "需人工确认" in notes
    assert "多个大版本线" in "".join(sec["limits"])


@pytest.mark.unit
def test_family_component_with_version_stays_need():
    data = {"all_classes": ["Lorg/apache/commons/text/StringSubstitutor;"],
            "all_strings": ["commons 1.20"]}
    inv = ss.build_component_inventory(data, DB)
    inv["components"][0]["version"] = "1.20"       # 模拟取到版本
    vul = ss.match_vulnerabilities(inv, DB)
    assert vul["confirmed_affected"] == 0
    assert vul["need_version_check"] == 2
    assert any("大版本线" in f["verdict_note"] for f in vul["findings"])


# ---------------------------------------------------------------------------
# 五、四格式渲染：表头与判定文本同源
# ---------------------------------------------------------------------------

def _scan_data():
    data = {"platform": "android", "scan_mode": "standard",
            "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                           "version_name": "1.0.0"},
            "all_classes": [BC_CLASS], "all_strings": [BC_STRING]}
    sec = ss.run_security_section(data, db_path="")
    data["security"] = sec
    return data


def test_markdown_has_version_column_and_verdict(tmp_path):
    data = _scan_data()
    p = str(tmp_path / "v31_render.md")
    ExportManager.to_markdown(data, RESULTS, SUMMARY, p)
    text = io.open(p, encoding="utf-8").read()
    assert "版本（证据）" in text
    assert "| 判定 |" in text
    assert "1.71（证据：BouncyCastle Post-Quantum Security Provider v1.71）" in text
    assert "受影响（版本 1.71）" in text and "不受影响（版本 1.71）" in text


def test_html_has_version_column_and_verdict(tmp_path):
    from scanner.html_report import HTMLReportGenerator
    data = _scan_data()
    p = str(tmp_path / "v31_render.html")
    HTMLReportGenerator().generate(data, RESULTS, SUMMARY, p)
    html = io.open(p, encoding="utf-8").read()
    assert "版本（证据）" in html
    assert "判定</th>" in html
    assert "受影响（版本 1.71）" in html


def test_excel_has_version_column_and_verdict(tmp_path):
    openpyxl = pytest.importorskip("openpyxl")
    data = _scan_data()
    p = str(tmp_path / "v31_render.xlsx")
    ExportManager.to_excel(data, RESULTS, SUMMARY, p)
    ws = openpyxl.load_workbook(p)["组件与密钥"]
    rows = [[c.value for c in r] for r in ws.iter_rows()]
    flat = " ".join(str(x) for r in rows for x in r if x is not None)
    assert "版本（证据）" in flat
    assert "受影响（版本 1.71）" in flat


def test_docx_has_version_column_and_verdict(tmp_path):
    pytest.importorskip("docx")
    from scanner.report_gen import ReportGenerator
    data = _scan_data()
    p = str(tmp_path / "v31_render.docx")
    ReportGenerator().generate(data, RESULTS, SUMMARY, p)
    from docx import Document
    doc = Document(p)
    flat = []
    for t in doc.tables:
        for r in t.rows:
            flat.extend(c.text.strip() for c in r.cells)
    joined = " | ".join(flat)
    assert "版本（证据）" in joined
    assert "1.71（证据" in joined


def test_pdf_has_version_column_and_verdict(tmp_path):
    pytest.importorskip("pymupdf")
    import pymupdf
    data = _scan_data()
    p = str(tmp_path / "v31_render.pdf")
    ExportManager.to_pdf(data, RESULTS, SUMMARY, p)
    text = "".join(pg.get_text() for pg in pymupdf.open(p))
    assert "版本（证据）" in text or "版本" in text
    assert "受影响" in text


# ---------------------------------------------------------------------------
# 六、共用函数：四种格式不能各写一套文案
# ---------------------------------------------------------------------------

@pytest.mark.unit
def test_shared_text_helpers():
    assert rs.component_version_text({"version": "1.71", "version_source": "x"}) == "1.71（证据：x）"
    assert rs.component_version_text({}) == "未取到版本"
    assert rs.cve_verdict_text({"verdict": "affected", "version": "1.71"}) == "受影响（版本 1.71）"
    assert rs.cve_verdict_text({"verdict": "not_affected", "version": "1.71"}) == "不受影响（版本 1.71）"
    assert rs.cve_verdict_text({"verdict": "need_version_check"}) == "需版本确认"
    assert rs.cve_stat_text({"confirmed_affected": 2, "confirmed_not_affected": 2,
                             "need_version_check": 9}) == "受影响 2 条 / 不受影响 2 条 / 需版本确认 9 条"
