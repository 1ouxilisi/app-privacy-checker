# -*- coding: utf-8 -*-
"""检测对象指纹（scanner.apk_scanner.file_artifact）与报告里的呈现。

「可复核」要能回答一句：你扫的确实是这个文件吗。报告里给 sha256 + 字节数，
第三方拿同一个包算一遍就对得上；对不上说明不是同一个包，后面的结论不适用。
"""
import hashlib
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.apk_scanner import file_artifact  # noqa: E402


@pytest.mark.unit
def test_file_artifact_matches_hashlib(tmp_path):
    p = os.path.join(str(tmp_path), "demo.apk")
    payload = b"PK\x03\x04" + b"x" * 5000
    open(p, "wb").write(payload)

    art = file_artifact(p)
    assert art["sha256"] == hashlib.sha256(payload).hexdigest()
    assert art["size_bytes"] == len(payload)
    assert art["file_name"] == "demo.apk"


@pytest.mark.unit
def test_file_artifact_missing_file_is_empty_not_crash(tmp_path):
    """读不了不能炸：老缓存、路径被删的包都不该让报告生不出来。"""
    art = file_artifact(os.path.join(str(tmp_path), "nope.apk"))
    assert art["sha256"] == ""
    assert art["size_bytes"] == 0


@pytest.mark.unit
def test_reports_show_artifact_fingerprint(tmp_path):
    """HTML / Word / JSON 都要带上指纹；只写「检测范围」不写是哪个包等于没证据。"""
    from scanner import html_report
    from scanner.report_gen import ReportGenerator

    sha = hashlib.sha256(b"demo").hexdigest()
    scan_data = {
        "platform": "android",
        "basic_info": {"app_name": "示例App", "package_name": "com.example.demo", "version_name": "1.0.0"},
        "artifact": {"sha256": sha, "size_bytes": 6791323, "file_name": "demo.apk"},
        "permissions": [],
        "packer": {"static_complete": True},
    }
    results = []
    summary = {"total": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    hp = os.path.join(str(tmp_path), "r.html")
    html_report.HTMLReportGenerator().generate(scan_data, results, summary, hp)
    assert sha in open(hp, encoding="utf-8").read()

    wp = os.path.join(str(tmp_path), "r.docx")
    ReportGenerator().generate(scan_data, results, summary, wp)
    from docx import Document
    cells = [c.text for t in Document(wp).tables for r in t.rows for c in r.cells]
    assert any(sha in c for c in cells)
