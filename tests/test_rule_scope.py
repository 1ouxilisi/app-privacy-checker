# -*- coding: utf-8 -*-
"""iOS 报告里的「规则 119 条」必须说清哪几条真跑得到。

v19.28 的事实：rules/ 的 119 条按类型是 api 26 / string 24 / component 4 /
permission 15 / sdk 50；iOS 引擎能提供的输入只有 Mach-O 字符串（外加
Info.plist 权限、SDK 指纹、ATS，但这几项不走 rules/）。也就是说 24 条字符串
规则真参与匹配，其余 95 条读 DEX 方法/调用点、AndroidManifest、android.permission.*，
在 iOS 包上恒不命中。改动前 iOS 报告只印「规则条数 119」，四格式与打包 README
都是 Android 口径，免责声明还写「仅限 Android 应用」。

这里钉住：
  1. 类型分布的合计必须等于规则总数（分布与指纹同源，别各算一套）；
  2. Android 输出一个字不变（不能因为修 iOS 把 Android 报告污染）；
  3. iOS 的 md/docx/html/pdf/json/README 六处都带同一句平台提示；
  4. 免责声明的授权范围跟着平台走。
"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import report_packager, report_sections, ruleset  # noqa: E402
from scanner.export_manager import ExportManager  # noqa: E402

RESULTS = [
    {"id": "NET-001", "name": "明文 HTTP 传输", "type": "string", "risk_level": "medium",
     "description": "包内出现 http:// 地址", "suggestion": "改用 HTTPS",
     "evidence": "full", "evidence_note": "字符串命中", "match_count": 1},
]
SUMMARY = {"total": 1, "high": 0, "medium": 1, "low": 0, "info": 0}


def _data(platform):
    ios = platform == "ios"
    basic = {"app_name": "示例App", "version_name": "1.0.0"}
    if ios:
        basic["bundle_id"] = "com.example.demo"
    else:
        basic["package_name"] = "com.example.demo"
    return {
        "platform": platform,
        "basic_info": basic,
        "artifact": {"sha256": "b" * 64, "size_bytes": 2048,
                     "file_name": "demo.ipa" if ios else "demo.apk"},
        "scanned_at": "2026-12-06 10:00:00",
        "permissions": [],
        "packer": {"static_complete": True, "detected": False},
        "ruleset": ruleset.ruleset_info(),
    }


@pytest.mark.unit
def test_ruleset_type_counts_add_up():
    """分布是报告说「几条能用」的分子，必须和总数同源。"""
    info = ruleset.ruleset_info()
    types = info.get("types") or {}
    assert info["rules"] == 119
    assert sum(types.values()) == info["rules"]
    assert types.get("string") == 24
    assert types.get("api") == 26 and types.get("sdk") == 50


@pytest.mark.unit
def test_android_scope_is_unchanged():
    """修 iOS 不能给 Android 报告加任何前缀——Android 上 119 条就是 119 条。"""
    data = _data("android")
    assert report_sections.rule_scope(data)["applicable"] == 119
    assert report_sections.rule_count_text(data) == "119"
    assert report_sections.rule_scope_short(data) == ""
    assert "Android 应用" in report_sections.disclaimer_text("工具", "19.28", data)
    assert "iOS" not in report_sections.disclaimer_text("工具", "19.28", data)


@pytest.mark.unit
def test_ios_scope_counts_only_string_rules():
    data = _data("ios")
    sc = report_sections.rule_scope(data)
    assert sc["platform"] == "ios"
    assert sc["total"] == 119 and sc["applicable"] == 24
    assert "24 条字符串规则" in sc["note"] and "其余 95 条" in sc["note"]
    assert report_sections.rule_count_text(data).startswith("119（iOS 仅 24 条字符串规则可用")
    assert "iOS 应用" in report_sections.disclaimer_text("工具", "19.28", data)
    assert "Android 应用" not in report_sections.disclaimer_text("工具", "19.28", data)


@pytest.mark.unit
def test_ios_all_outputs_carry_the_same_scope(tmp_path):
    from docx import Document
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator

    data = _data("ios")
    md = os.path.join(str(tmp_path), "r.md")
    ExportManager.to_markdown(data, RESULTS, SUMMARY, md)
    md_text = io.open(md, encoding="utf-8").read()
    assert "| 规则条数 | 119（iOS 仅 24 条字符串规则可用） |" in md_text
    assert "> 规则适用性：" in md_text

    js = os.path.join(str(tmp_path), "r.json")
    ExportManager.to_json(data, RESULTS, SUMMARY, js)
    scope = json.load(io.open(js, encoding="utf-8"))["rule_scope"]
    assert scope["platform"] == "ios" and scope["applicable"] == 24

    html_path = os.path.join(str(tmp_path), "r.html")
    HTMLReportGenerator().generate(data, RESULTS, SUMMARY, html_path)
    assert "仅字符串类规则可用" in io.open(html_path, encoding="utf-8").read()

    docx_path = os.path.join(str(tmp_path), "r.docx")
    ReportGenerator().generate(data, RESULTS, SUMMARY, docx_path)
    cells = []
    for t in Document(docx_path).tables:
        for row in t.rows:
            cells.extend(c.text for c in row.cells)
    assert any("仅字符串类规则可用" in c for c in cells), "Word 规则集指纹行没有平台提示"

    pdf_path = os.path.join(str(tmp_path), "r.pdf")
    ExportManager.to_pdf(data, RESULTS, SUMMARY, pdf_path)
    try:
        import pymupdf
        pdf_text = "".join(pg.get_text() for pg in pymupdf.open(pdf_path))
        assert "iOS 仅 24 条字符串规则可用" in pdf_text
        assert "规则适用性" in pdf_text or "其余 95 条" in pdf_text
    except ImportError:
        pass

    lines = report_packager._fingerprint_lines(data)
    assert any("仅字符串类规则可用" in l for l in lines), "打包 README 没有平台提示"


@pytest.mark.unit
def test_android_outputs_stay_clean(tmp_path):
    """Android 的 md/README 不许出现 iOS 提示，否则就是新的一处口径污染。"""
    data = _data("android")
    md = os.path.join(str(tmp_path), "a.md")
    ExportManager.to_markdown(data, RESULTS, SUMMARY, md)
    md_text = io.open(md, encoding="utf-8").read()
    assert "仅字符串类规则可用" not in md_text
    assert "iOS" not in md_text
    assert not any("仅字符串类规则可用" in l for l in report_packager._fingerprint_lines(data))
