#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
报告生成器活链路回归。

根目录早期手工脚本 test_word.py / test_pdf.py 分别直接调用
`ReportGenerator`（Word，CLI 与 GUI 均在用）和 `PDFReportGenerator`
（GUI 在用），旧脚本依赖真实扫描产物、只人工打印文件大小。现有回归只覆盖
`ExportManager` 的 reportlab PDF 路径，这两条独立生成链路未被断言。这里用
最小结果集把两条链路各跑一遍，校验产物存在、非空、格式头正确，且结果里混入
非法字符时生成器内部清洗后不抛异常。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner.report_gen import ReportGenerator  # noqa: E402
from scanner.pdf_report import PDFReportGenerator  # noqa: E402

SCAN_DATA = {
    "platform": "android",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo", "version_name": "1.0.0"},
    "app_name": "示例App",
    "package_name": "com.example.demo",
    "version_name": "1.0.0",
}
RESULTS = [
    {"id": "PERM-001", "name": "申请定位权限", "type": "permission", "risk_level": "medium",
     "risk_level_cn": "中风险", "match_count": 1, "description": "声明了定位权限\x00",
     "legal_basis": "《个人信息保护法》第十三条", "suggestion": "确认定位为必要功能"},
    {"id": "NET-001", "name": "HTTP 明文 URL", "type": "string", "risk_level": "low",
     "risk_level_cn": "低风险", "match_count": 3, "description": "存在 HTTP 地址\x1f",
     "legal_basis": "《网络安全法》第二十一条", "suggestion": "升级为 HTTPS"},
]
SUMMARY = {"total": 2, "high": 0, "medium": 1, "low": 1, "info": 0,
           "by_type": {"permission": 1, "string": 1}}


@pytest.mark.unit
def test_word_docx_generated(tmp_path):
    out = os.path.join(str(tmp_path), "report.docx")
    result = ReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, out)
    assert result and os.path.exists(out)
    assert os.path.getsize(out) > 1000
    with open(out, "rb") as f:
        assert f.read(4) == b"PK\x03\x04"


@pytest.mark.unit
def test_word_docx_carries_permission_table(tmp_path):
    """Word 也要给「权限申请点对照表」：只有 HTML 有，监管版报告就少一块证据。"""
    from docx import Document

    out = os.path.join(str(tmp_path), "report_perm.docx")
    data = dict(SCAN_DATA, basic_info={"app_name": "示例App", "package_name": "com.example.demo",
                                       "version_name": "1.0.0"},
                permissions=["android.permission.ACCESS_FINE_LOCATION"])
    results = [{"id": "PERM-001", "name": "申请定位权限", "type": "permission",
                "risk_level": "medium", "risk_level_cn": "中风险", "match_count": 1,
                "description": "声明了定位权限", "suggestion": "确认必要性",
                "matched_items": ["android.permission.ACCESS_FINE_LOCATION"],
                "call_sites": ["Lcom/example/demo/LocationHelper;"]}]
    ReportGenerator().generate(data, results, {"total": 1, "high": 0, "medium": 1, "low": 0, "info": 0}, out)

    doc = Document(out)
    assert any("权限申请点对照表" in p.text for p in doc.paragraphs)
    table = [t for t in doc.tables if [c.text for c in t.rows[0].cells][:2] == ["权限", "风险"]]
    assert table, [[c.text for c in t.rows[0].cells] for t in doc.tables]
    first = [c.text for c in table[0].rows[1].cells]
    assert first[0] == "android.permission.ACCESS_FINE_LOCATION"
    assert first[3] == "com.example.demo.LocationHelper"
    assert first[4] == "本包命名空间"


@pytest.mark.unit
def test_pdf_carries_permission_table(tmp_path):
    """PDF 走的是 ExportManager.to_pdf，编号会从「三、权限申请点对照表」往后顺延。"""
    pymupdf = pytest.importorskip("pymupdf")
    from scanner.export_manager import ExportManager

    out = os.path.join(str(tmp_path), "report_perm.pdf")
    data = dict(SCAN_DATA, basic_info={"app_name": "示例App", "package_name": "com.example.demo",
                                       "version_name": "1.0.0"})
    results = [{"id": "PERM-001", "name": "申请定位权限", "type": "permission",
                "risk_level": "medium", "risk_level_cn": "中风险", "match_count": 1,
                "description": "声明了定位权限", "suggestion": "确认必要性",
                "matched_items": ["android.permission.ACCESS_FINE_LOCATION"],
                "call_sites": ["Lcom/example/demo/LocationHelper;"]}]
    ExportManager.to_pdf(data, results, {"total": 1, "high": 0, "medium": 1, "low": 0, "info": 0}, out)

    text = "".join(p.get_text() for p in pymupdf.open(out))
    assert "权限申请点对照表（1）" in text
    # v19.23：章节改为固定编号——五、组件 → 六、权限申请点 → 七、隐私政策 → 八、详细检测结果
    assert "五、组件与硬编码密钥" in text
    assert "六、权限申请点对照表" in text
    assert "八、详细检测结果" in text


@pytest.mark.unit
def test_word_docx_carries_priority_section(tmp_path):
    """Word 报告要能在正文里回答「先改哪条」：小节标题 + 逐条优先级。"""
    from docx import Document

    out = os.path.join(str(tmp_path), "report_prio.docx")
    data = dict(SCAN_DATA, packer={"static_complete": True})
    results = [dict(RESULTS[0], id="BEH-005", risk_level="high", risk_level_cn="高风险",
                    call_sites=["Lcom/example/demo/A;"])]
    summary = {"total": 1, "high": 1, "medium": 0, "low": 0, "info": 0}
    ReportGenerator().generate(data, results, summary, out)

    texts = [p.text for p in Document(out).paragraphs]
    assert any("整改顺序" in t for t in texts), texts[:20]
    assert any(t.startswith("整改优先级：P0") for t in texts)


@pytest.mark.unit
def test_pdf_report_generator_generated(tmp_path):
    out = os.path.join(str(tmp_path), "report.pdf")
    result = PDFReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, out)
    assert result and os.path.exists(out)
    assert os.path.getsize(out) > 1000
    with open(out, "rb") as f:
        assert f.read(4) == b"%PDF"
