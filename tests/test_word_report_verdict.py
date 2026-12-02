#!/usr/bin/env python3
# -*- coding: utf-8 -*-
"""
Word 报告生成器分级结论与内存拼装隔离单测。

既有 `test_report_generators.py` 只跑通一条 Word 成功链路（产物存在、格式头正确），
未断言三档总体结论与加固受限降级提示。这里用 tmp_path 落盘后重新读回 docx 段落/表格
文本校验文案，并直接在内存文档上覆盖标题/章节/段落/表格拼装方法。

口径贴合 `scanner/report_gen.py` 的结论分支：
- high>0：高风险，建议立即整改；
- elif medium>0：中风险，建议限期整改；
- elif 加固受限（packer.static_complete is False）：静态只覆盖壳层，需脱壳/抓包；
- else：隐私合规状况良好。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from docx import Document  # noqa: E402

from scanner.report_gen import ReportGenerator  # noqa: E402


def _read_docx_text(path):
    """读回 docx，拼接所有段落与表格单元格文本。"""
    doc = Document(path)
    chunks = [p.text for p in doc.paragraphs]
    for table in doc.tables:
        for row in table.rows:
            for cell in row.cells:
                chunks.append(cell.text)
    return "\n".join(chunks)


def _scan_data(packer=None):
    data = {
        "platform": "android",
        "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                       "version_name": "1.0.0", "version_code": "10"},
        "permissions": ["android.permission.INTERNET"],
        "activities": [],
        "services": [],
        "receivers": [],
        "providers": [],
    }
    if packer is not None:
        data["packer"] = packer
    return data


RESULTS = [
    {"id": "PERM-001", "name": "申请定位权限", "type": "permission", "risk_level": "high",
     "risk_level_cn": "高风险", "description": "声明了定位权限",
     "legal_basis": "《个人信息保护法》第十三条", "suggestion": "确认定位为必要功能"},
]


def _summary(high=0, medium=0, low=0, info=0):
    return {"total": high + medium + low + info, "high": high, "medium": medium,
            "low": low, "info": info, "by_type": {}}


@pytest.mark.unit
def test_verdict_high(tmp_path):
    out = os.path.join(str(tmp_path), "high.docx")
    ReportGenerator().generate(_scan_data(), RESULTS, _summary(high=1), out)
    text = _read_docx_text(out)
    assert "高风险问题" in text
    assert "立即整改" in text


@pytest.mark.unit
def test_verdict_medium(tmp_path):
    medium_results = [dict(RESULTS[0], risk_level="medium", risk_level_cn="中风险")]
    out = os.path.join(str(tmp_path), "medium.docx")
    ReportGenerator().generate(_scan_data(), medium_results, _summary(medium=1), out)
    text = _read_docx_text(out)
    assert "中风险问题" in text
    assert "限期整改" in text


@pytest.mark.unit
def test_verdict_clean(tmp_path):
    clean_results = [dict(RESULTS[0], risk_level="low", risk_level_cn="低风险")]
    out = os.path.join(str(tmp_path), "clean.docx")
    ReportGenerator().generate(_scan_data(), clean_results, _summary(low=1), out)
    text = _read_docx_text(out)
    assert "状况良好" in text


@pytest.mark.unit
def test_verdict_packer_limited(tmp_path):
    packer = {"static_complete": False, "packer": "示例加固壳",
              "evidence": ["classes.dex 入口被壳代码替换", "未发现原始应用类定义"]}
    clean_results = [dict(RESULTS[0], risk_level="info", risk_level_cn="提示")]
    out = os.path.join(str(tmp_path), "packer.docx")
    ReportGenerator().generate(_scan_data(packer=packer), clean_results,
                               _summary(info=1), out)
    text = _read_docx_text(out)
    assert "已加固" in text
    assert "壳层" in text
    assert "加固依据" in text
    assert "classes.dex 入口被壳代码替换" in text


@pytest.mark.unit
def test_in_memory_assembly():
    g = ReportGenerator()
    before_paras = len(g.doc.paragraphs)

    g.add_title("隐私合规报告标题")
    g.add_heading("一、章节标题", level=1)
    p = g.add_paragraph("段落正文", bold=True)
    assert p.text == "段落正文"

    table = g.add_table(["项目", "内容"], [["应用名称", "示例App"]])
    assert len(table.rows) == 2
    assert len(table.columns) == 2
    assert table.rows[0].cells[0].text == "项目"
    assert table.rows[1].cells[1].text == "示例App"

    all_text = "\n".join(para.text for para in g.doc.paragraphs)
    assert "隐私合规报告标题" in all_text
    assert "章节标题" in all_text
    assert len(g.doc.paragraphs) > before_paras
