# -*- coding: utf-8 -*-
"""规则集指纹（scanner.ruleset）与报告里的呈现。

包指纹回答"你扫的是哪个文件"，规则集指纹回答"你拿哪套规则判的"。
关键不是这个哈希好看，而是它能和 `python tools/rule_lock.py status`
打印的 combined 对上——对不上就说明报告不是这把锁着的规则跑出来的。
"""
import importlib.util
import json
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import ruleset  # noqa: E402


def _load_rule_lock():
    spec = importlib.util.spec_from_file_location(
        "rule_lock_under_test", os.path.join(ROOT, "tools", "rule_lock.py"))
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    return mod


@pytest.mark.unit
def test_fingerprint_matches_rule_lock_combined():
    """同一件事只能有一个算法：报告印的必须等于冻结锁算的。"""
    rl = _load_rule_lock()
    digests = {rl.rel(p): rl.sha256(p) for p in rl.targets()}
    assert ruleset.ruleset_info()["sha256"] == rl.combined(digests)


@pytest.mark.unit
def test_fingerprint_shape_and_count():
    info = ruleset.ruleset_info()
    assert len(info["sha256"]) == 64
    assert info["short"] == info["sha256"][:12]
    assert info["rule_files"] == 7
    with open(os.path.join(ROOT, "rules", "rules_manifest.json"), encoding="utf-8") as f:
        total = json.load(f)["_total"]["count"]
    assert info["rules"] == total
    assert info["rules"] > 0
    assert ("%d 条规则" % info["rules"]) in ruleset.describe(info)


@pytest.mark.unit
def test_reports_show_ruleset_fingerprint(tmp_path):
    """四种格式都要带上；只给风险等级不给规则集，等于结论无法复核。"""
    pymupdf = pytest.importorskip("pymupdf")
    from scanner import html_report
    from scanner.report_gen import ReportGenerator
    from scanner.export_manager import ExportManager

    info = ruleset.ruleset_info()
    scan_data = {
        "platform": "android",
        "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                       "version_name": "1.0.0"},
        "artifact": {"sha256": "a" * 64, "size_bytes": 1024, "file_name": "demo.apk"},
        "ruleset": info,
        "permissions": [],
        "packer": {"static_complete": True},
    }
    results = []
    summary = {"total": 0, "high": 0, "medium": 0, "low": 0, "info": 0}

    hp = os.path.join(str(tmp_path), "r.html")
    html_report.HTMLReportGenerator().generate(scan_data, results, summary, hp)
    html = open(hp, encoding="utf-8").read()
    assert info["sha256"] in html and "规则集指纹" in html
    assert "%d 条规则" % info["rules"] in html

    wp = os.path.join(str(tmp_path), "r.docx")
    ReportGenerator().generate(scan_data, results, summary, wp)
    from docx import Document
    cells = [c.text for t in Document(wp).tables for r in t.rows for c in r.cells]
    assert any(info["sha256"] in c for c in cells)

    pp = os.path.join(str(tmp_path), "r.pdf")
    ExportManager.to_pdf(scan_data, results, summary, pp)
    text = "".join(p.get_text() for p in pymupdf.open(pp))
    assert info["short"] in text or info["sha256"] in text

    jp = os.path.join(str(tmp_path), "r.json")
    ExportManager.to_json(scan_data, results, summary, jp)
    assert json.load(open(jp, encoding="utf-8"))["ruleset"]["sha256"] == info["sha256"]
