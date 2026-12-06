# -*- coding: utf-8 -*-
"""报告里的「检测时间」必须指向扫描本身，不是导出那一刻。

客户 11:30 扫完、14:00 导出，报告写 14:00，与日志、样本时间戳对不上，
整份报告就失去可复核性。四格式统一取 scan_data["scanned_at"]；
规则条数同理，取本次规则集，而不是全库 manifest。
"""
import io
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import report_sections  # noqa: E402
from scanner.export_manager import ExportManager  # noqa: E402

SCAN_TIME = "2026-12-06 09:30:00"

SCAN_DATA = {
    "platform": "android",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                   "version_name": "1.0.0"},
    "artifact": {"sha256": "a" * 64, "size_bytes": 1024, "file_name": "demo.apk"},
    "ruleset": {"rules": 42, "rule_files": 3, "files": 4, "sha256": "f" * 64,
                "short": "f" * 12, "source": "my_rules/", "locked": False},
    "scanned_at": SCAN_TIME,
    "permissions": [],
    "packer": {"static_complete": True},
}
RESULTS = []
SUMMARY = {"total": 0, "high": 0, "medium": 0, "low": 0, "info": 0}


@pytest.mark.unit
def test_scan_time_normalizes_iso_and_formats():
    assert report_sections.scan_time({"scanned_at": "2026-12-06T09:30:00.123456"}) == SCAN_TIME
    assert report_sections.scan_time({"scanned_at": SCAN_TIME}, "%Y年%m月%d日 %H:%M") \
        == "2026年12月06日 09:30"
    # 没有记录时不抛，回退当前时刻（长度与格式仍合法）
    assert len(report_sections.scan_time({})) == len(SCAN_TIME)


@pytest.mark.unit
def test_markdown_uses_scan_time_and_scan_ruleset(tmp_path):
    out = tmp_path / "r.md"
    ExportManager.to_markdown(SCAN_DATA, RESULTS, SUMMARY, str(out))
    text = io.open(str(out), encoding="utf-8").read()
    assert "| 检测时间 | %s |" % SCAN_TIME in text
    assert "| 规则条数 | 42 |" in text


@pytest.mark.unit
def test_json_carries_scanned_at_separately_from_export_time(tmp_path):
    out = tmp_path / "r.json"
    ExportManager.to_json(SCAN_DATA, RESULTS, SUMMARY, str(out))
    data = json.load(io.open(str(out), encoding="utf-8"))
    assert data["scanned_at"] == SCAN_TIME
    assert data["rule_count"] == 42
    assert data["export_time"] != data["scanned_at"]


@pytest.mark.unit
def test_word_html_pdf_use_scan_time(tmp_path):
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator

    docx = tmp_path / "r.docx"
    ReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, str(docx))
    import docx as _docx
    words = "\n".join(p.text for p in _docx.Document(str(docx)).paragraphs)
    assert "2026年12月06日 09:30" in words

    html = tmp_path / "r.html"
    HTMLReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, str(html))
    assert SCAN_TIME[:16] in io.open(str(html), encoding="utf-8").read()

    pdf = tmp_path / "r.pdf"
    ExportManager.to_pdf(SCAN_DATA, RESULTS, SUMMARY, str(pdf))
    try:
        import pymupdf
    except ImportError:
        pytest.skip("pymupdf 不可用")
    doc = pymupdf.open(str(pdf))
    text = "\n".join(page.get_text() for page in doc)
    assert SCAN_TIME in text
