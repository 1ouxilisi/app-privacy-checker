# -*- coding: utf-8 -*-
"""P0/P1/P2 必须在七种输出里是同一套数。

v19.26 的事实：Word/HTML/PDF/JSON/Excel 都有优先级，Markdown 没有；CSV 那条
路径没接 scan_data，加固包（static_complete=False）在 JSON 里 P0 已降 P1、
在 CSV 里还是 P0。客户并排看两份，会以为改过一次。
这里钉住两件事：
  1. 判据只在 report_sections.priority_rows 一处，七种格式都取它；
  2. 同一份 scan_data（含加固包）下，各格式印出的 P0/P1/P2 计数相同。
"""
import csv
import io
import json
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import report_sections  # noqa: E402
from scanner.export_manager import ExportManager  # noqa: E402

RESULTS = [
    {"id": "API-001", "name": "读取联系人", "type": "api", "risk_level": "high",
     "description": "调用了联系人接口", "suggestion": "改为运行时申请并按需读取",
     "evidence": "full", "evidence_note": "自有代码调用",
     "call_sites": ["Lcom/demo/MainActivity;->onClick"], "match_count": 1},
    {"id": "SDK-002", "name": "某 SDK 集成", "type": "sdk", "risk_level": "high",
     "description": "包内存在该 SDK", "suggestion": "按披露要求处理",
     "evidence": "sdk", "evidence_note": "SDK 指纹", "call_sites": [], "match_count": 1},
    {"id": "CFG-003", "name": "导出组件", "type": "config", "risk_level": "medium",
     "description": "组件可导出", "suggestion": "确认是否需要导出",
     "evidence": "manifest", "evidence_note": "仅 AndroidManifest 声明",
     "call_sites": [], "match_count": 1},
]
SUMMARY = {"total": 3, "high": 2, "medium": 1, "low": 0, "info": 0}


def _data(packer_limited):
    return {
        "platform": "android",
        "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                       "version_name": "1.0.0"},
        "artifact": {"sha256": "a" * 64, "size_bytes": 1024, "file_name": "demo.apk"},
        "scanned_at": "2026-12-06 10:00:00",
        "permissions": [],
        "packer": {"static_complete": not packer_limited, "detected": packer_limited},
        "ruleset": {"rules": 119, "rule_files": 7, "files": 9, "sha256": "f" * 64,
                    "short": "f" * 12, "source": "rules/", "locked": True},
    }


@pytest.mark.unit
def test_priority_entry_is_single_source():
    """五个渲染器都走 report_sections.priority_rows；除它以外没人自己传 packer_limited。"""
    for rel in ("scanner/export_manager.py", "scanner/report_gen.py",
                "scanner/html_report.py", "scanner/pdf_report.py",
                "scanner/report_packager.py"):
        src = io.open(os.path.join(ROOT, rel), encoding="utf-8").read()
        assert "priority.assign(" not in src, rel
    core = io.open(os.path.join(ROOT, "scanner", "report_sections.py"), encoding="utf-8").read()
    assert "priority.assign(results or [], packer_limited=packer_limited(scan_data))" in core


@pytest.mark.unit
@pytest.mark.parametrize("limited", [False, True])
def test_all_formats_agree_on_priority_counts(tmp_path, limited):
    from docx import Document
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator

    data = _data(limited)
    stat = report_sections.priority_stat(RESULTS, data)
    p0, p1, p2 = stat.get("P0", 0), stat.get("P1", 0), stat.get("P2", 0)
    if limited:
        assert p0 == 0, "加固包里 P0 必须降为 P1"
    else:
        assert p0 == 1

    md = os.path.join(str(tmp_path), "p.md")
    ExportManager.to_markdown(data, RESULTS, SUMMARY, md)
    md_text = io.open(md, encoding="utf-8").read()
    assert "### 整改顺序（P0 %d / P1 %d / P2 %d）" % (p0, p1, p2) in md_text
    # 第七章条目带 P 级徽标，且 P0 排在最前
    assert re.search(r"1\. \[P[012]\]", md_text), "整改条目没有优先级徽标"

    docx_path = os.path.join(str(tmp_path), "p.docx")
    ReportGenerator().generate(data, RESULTS, SUMMARY, docx_path)
    words = "\n".join(p.text for p in Document(docx_path).paragraphs)
    assert ("整改顺序（P0 %d" % p0) in words

    html_path = os.path.join(str(tmp_path), "p.html")
    HTMLReportGenerator().generate(data, RESULTS, SUMMARY, html_path)
    assert ("整改顺序（P0 %d" % p0) in io.open(html_path, encoding="utf-8").read()

    pdf_path = os.path.join(str(tmp_path), "p.pdf")
    ExportManager.to_pdf(data, RESULTS, SUMMARY, pdf_path)
    try:
        import pymupdf
        pdf_text = "".join(pg.get_text() for pg in pymupdf.open(pdf_path))
        assert ("整改顺序：P0 %d 条" % p0) in pdf_text
    except ImportError:
        pass

    js = os.path.join(str(tmp_path), "p.json")
    ExportManager.to_json(data, RESULTS, SUMMARY, js)
    jd = json.load(io.open(js, encoding="utf-8"))
    assert jd["priority_counts"]["P0"] == p0
    assert jd["priority_counts"]["P1"] == p1

    cp = os.path.join(str(tmp_path), "p.csv")
    ExportManager.to_csv(RESULTS, cp, data)
    rows = list(csv.reader(io.open(cp, encoding="utf-8-sig")))
    idx = rows[0].index("整改优先级")
    assert sum(1 for r in rows[1:] if r[idx] == "P0") == p0


@pytest.mark.unit
def test_csv_without_scan_data_is_the_old_wrong_path(tmp_path):
    """加固包不传 scan_data 时 CSV 会报 P0——这正是 v19.26 修掉的口径差，
    留着这条断言，防止有人把 to_csv 的 scan_data 参数再删掉。"""
    data = _data(True)
    cp = os.path.join(str(tmp_path), "old.csv")
    ExportManager.to_csv(RESULTS, cp)
    rows = list(csv.reader(io.open(cp, encoding="utf-8-sig")))
    idx = rows[0].index("整改优先级")
    assert sum(1 for r in rows[1:] if r[idx] == "P0") == 1
    cp2 = os.path.join(str(tmp_path), "new.csv")
    ExportManager.to_csv(RESULTS, cp2, data)
    rows2 = list(csv.reader(io.open(cp2, encoding="utf-8-sig")))
    assert sum(1 for r in rows2[1:] if r[idx] == "P0") == 0
