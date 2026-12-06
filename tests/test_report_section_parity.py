# -*- coding: utf-8 -*-
"""章节一致性守卫：同一份扫描，word / pdf / html / markdown 拿到的章节必须一样。

背景（v19.23 之前）：四种文档格式各写各的章节——
- HTML 没有「隐私政策文件检测」，也没有免责声明；
- Markdown 只有「风险汇总 / 逐条结果 / 组件」三章；
- PDF（CLI 链路 ExportManager.to_pdf）没有权限清单、隐私政策、整改建议汇总；
- PDF（GUI 链路 PDFReportGenerator）的 OWASP 表 10 行全部写死「需人工确认」。

对外材料一直写「七种格式」，客户换一种格式交付就少几块内容。这里把章节清单
固化成契约：文档型格式覆盖全部 10 章，CSV/JSON 明确为数据载体并在手册写明。
"""
import os
import re
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import export_manager as em  # noqa: E402
from scanner import report_sections  # noqa: E402
from scanner.html_report import HTMLReportGenerator  # noqa: E402
from scanner.report_gen import ReportGenerator  # noqa: E402

SCAN_DATA = {
    "platform": "android",
    "app_name": "示例App",
    "package_name": "com.example.demo",
    "version_name": "1.0.0",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo", "version_name": "1.0.0"},
    "permissions": ["android.permission.CAMERA", "android.permission.INTERNET"],
    "privacy_policy_files": ["assets/privacy_policy.html"],
    "scan_mode": "standard",
    "security": {
        "classes_scanned": 18629,
        "db": {"components": 42, "cves": 79, "version": "v16.0"},
        "components": [{"name": "Bouncy Castle", "package_prefix": "org.bouncycastle",
                        "class_hits": 5031, "cve_count": 4,
                        "evidence": ["Lorg/bouncycastle/crypto/Digest;"]}],
        "vulnerabilities": {
            "count": 1, "confirmed_affected": 0,
            "findings": [{"cve_id": "CVE-2023-1234", "component": "Bouncy Castle",
                          "severity": "HIGH", "affected_versions": "<1.70", "fixed_version": "1.70"}],
        },
        "hardcoded_secrets": {"scanned_strings": 18000, "count": 1, "findings": []},
        "sdk_fingerprints": {"count": 2, "items": [{"label": "OkHttp"}, {"label": "Glide"}]},
    },
}

RESULTS = [
    {"id": "PERM-001", "name": "申请相机权限", "type": "permission", "risk_level": "medium",
     "risk_level_cn": "中风险", "match_count": 1, "description": "声明相机权限",
     "matched_items": ["android.permission.CAMERA"],
     "call_sites": ["Lcom/example/demo/CameraHelper;"],
     "legal_basis": "《个人信息保护法》第十三条", "suggestion": "确认相机为必要功能"},
    {"id": "NET-001", "name": "HTTP 明文 URL", "type": "string", "risk_level": "low",
     "risk_level_cn": "低风险", "match_count": 3, "description": "存在 HTTP 地址",
     "matched_items": ["http://example.com/api"],
     "legal_basis": "《网络安全法》第二十一条", "suggestion": "升级为 HTTPS"},
    {"id": "DATA-005", "name": "硬编码 API 密钥", "type": "string", "risk_level": "low",
     "risk_level_cn": "低风险", "match_count": 1, "description": "疑似写死密钥",
     "matched_items": ["AIza****"], "legal_basis": "《个人信息保护法》第五十一条",
     "suggestion": "改为服务端下发"},
    {"id": "DATA-001", "name": "SharedPreferences 明文存储", "type": "api", "risk_level": "medium",
     "risk_level_cn": "中风险", "match_count": 2, "description": "敏感数据明文存储",
     "matched_items": ["Landroid/content/Context;->getSharedPreferences"],
     "call_sites": ["Lcom/example/demo/Store;"], "legal_basis": "《个人信息保护法》第五十一条",
     "suggestion": "使用 EncryptedSharedPreferences"},
]

SUMMARY = {"total": 4, "high": 0, "medium": 2, "low": 2, "info": 0,
           "by_type": {"permission": 1, "string": 2, "api": 1},
           "by_risk": {"high": 0, "medium": 2, "low": 2, "info": 0}}


def _titles():
    return set(report_sections.SECTION_TITLES.values())


def _assert_all(path_text, fmt):
    missing = [t for t in _titles() if t not in path_text]
    assert not missing, "%s 缺章节：%s" % (fmt, missing)


def _assert_in_order(text, fmt):
    """章节不仅要都在，还要按契约顺序、带一~十编号出现。

    v19.24 的守卫只查「存在」，于是五处渲染器的章节顺序各写各的：Markdown 详细结果在
    第 3 章、CLI PDF 在第 8 章、Word 把权限对照表塞在权限清单里当子节、HTML 干脆没编号。
    客户并排看两份报告，第 5 章一处是权限对照、一处是组件，就会认为换了个产品。
    """
    want = [t for _, t in report_sections.numbered_sections()]
    found = [t for t in want if t in text]
    assert len(found) == len(want), "%s 缺章节：%s" % (fmt, [t for t in want if t not in text])
    seq = sorted(found, key=lambda h: text.find(h))
    assert seq == want, "%s 章节顺序不对：%s" % (fmt, seq)


@pytest.mark.unit
def test_heading_helper_is_single_source():
    """编号与顺序只在 report_sections 定义一次，五处渲染器都取这一份。"""
    pairs = report_sections.numbered_sections()
    assert [k for k, _ in pairs] == list(report_sections.SECTION_KEYS)
    assert [t.split("、")[0] for _, t in pairs] == ["一", "二", "三", "四", "五", "六", "七", "八", "九", "十"]
    for key, text in pairs:
        assert report_sections.heading(key) == text
        assert report_sections.strip_heading(text) == report_sections.SECTION_TITLES[key]


@pytest.mark.unit
def test_four_doc_formats_share_one_order(tmp_path):
    """Word / HTML / Markdown / CLI PDF 四份真实产物，章节顺序与编号必须完全一致。"""
    from docx import Document

    out_md = os.path.join(str(tmp_path), "o.md")
    em.ExportManager.to_markdown(SCAN_DATA, RESULTS, SUMMARY, out_md)
    with open(out_md, encoding="utf-8") as f:
        _assert_in_order(f.read(), "markdown")

    out_docx = os.path.join(str(tmp_path), "o.docx")
    ReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, out_docx)
    _assert_in_order("\n".join(p.text for p in Document(out_docx).paragraphs), "word")

    out_html = os.path.join(str(tmp_path), "o.html")
    HTMLReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, out_html)
    with open(out_html, encoding="utf-8") as f:
        _assert_in_order(re.sub(r"<[^>]+>", "\n", f.read()), "html")

    pymupdf = pytest.importorskip("pymupdf")
    out_pdf = os.path.join(str(tmp_path), "o.pdf")
    em.ExportManager.to_pdf(SCAN_DATA, RESULTS, SUMMARY, out_pdf)
    _assert_in_order("".join(p.get_text() for p in pymupdf.open(out_pdf)), "pdf(cli)")


@pytest.mark.unit
def test_sections_survive_missing_security_block(tmp_path):
    """scan_data 没有 security 块时，四格式也必须出齐 10 章。

    v19.24 只修了 HTML 的「空数据也出卡」；Markdown 的组件章仍是 `if sec:`，
    换成第三方直接调 to_markdown（没跑 main 的 security 段）就少一章。
    章节数随数据有无变化，等于把「契约」变成了「看情况」。
    """
    from docx import Document

    data = {k: v for k, v in SCAN_DATA.items() if k != "security"}
    out_md = os.path.join(str(tmp_path), "n.md")
    em.ExportManager.to_markdown(data, RESULTS, SUMMARY, out_md)
    with open(out_md, encoding="utf-8") as f:
        _assert_in_order(f.read(), "markdown(no-security)")

    out_docx = os.path.join(str(tmp_path), "n.docx")
    ReportGenerator().generate(data, RESULTS, SUMMARY, out_docx)
    _assert_in_order("\n".join(p.text for p in Document(out_docx).paragraphs),
                     "word(no-security)")

    out_html = os.path.join(str(tmp_path), "n.html")
    HTMLReportGenerator().generate(data, RESULTS, SUMMARY, out_html)
    with open(out_html, encoding="utf-8") as f:
        _assert_in_order(re.sub(r"<[^>]+>", "\n", f.read()), "html(no-security)")


@pytest.mark.unit
def test_section_contract_covers_every_scan_format(tmp_path):
    """SCAN_FORMATS 里每个格式要么在文档契约里，要么明确是数据载体。"""
    from main import SCAN_FORMATS

    assert tuple(SCAN_FORMATS) == report_sections.REPORT_FORMATS
    for fmt in SCAN_FORMATS:
        assert fmt in report_sections.FORMAT_SECTIONS or fmt in report_sections.DATA_FORMATS, fmt


@pytest.mark.unit
def test_word_has_all_sections(tmp_path):
    from docx import Document

    out = os.path.join(str(tmp_path), "r.docx")
    ReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, out)
    text = "\n".join(p.text for p in Document(out).paragraphs)
    _assert_all(text, "word")


@pytest.mark.unit
def test_html_has_all_sections(tmp_path):
    out = os.path.join(str(tmp_path), "r.html")
    HTMLReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, out)
    with open(out, encoding="utf-8") as f:
        text = f.read()
    _assert_all(re.sub(r"<[^>]+>", "", text), "html")


@pytest.mark.unit
def test_markdown_has_all_sections(tmp_path):
    out = os.path.join(str(tmp_path), "r.md")
    em.ExportManager.to_markdown(SCAN_DATA, RESULTS, SUMMARY, out)
    with open(out, encoding="utf-8") as f:
        text = f.read()
    _assert_all(text, "markdown")
    # 章节标题必须真的是二级标题，而不是正文里提了一嘴
    for t in _titles():
        assert re.search(r"^## [一二三四五六七八九十]+、%s" % re.escape(t), text, re.M), t


@pytest.mark.unit
def test_cli_pdf_has_all_sections(tmp_path):
    """CLI/交付样张走的 ExportManager.to_pdf：契约 10 章、固定编号（检测范围降为第一章子块）。"""
    pymupdf = pytest.importorskip("pymupdf")

    out = os.path.join(str(tmp_path), "r.pdf")
    em.ExportManager.to_pdf(SCAN_DATA, RESULTS, SUMMARY, out)
    text = "".join(p.get_text() for p in pymupdf.open(out))
    _assert_all(text, "pdf(export_manager)")
    _assert_in_order(text, "pdf(export_manager)")


@pytest.mark.unit
def test_gui_pdf_records_all_sections(tmp_path):
    """GUI 的 PDFReportGenerator：登记与实际产物必须一致。

    v19.23 之前这里只看 rendered_sections 登记——登记写全了、产物标题却是
    「一、检测概述 / 三、风险统计与分析 / 十、附录」另一套。现在有 pymupdf 就查真实文本。
    """
    pytest.importorskip("reportlab")
    from scanner.pdf_report import PDFReportGenerator

    out = os.path.join(str(tmp_path), "g.pdf")
    gen = PDFReportGenerator()
    gen.generate(SCAN_DATA, RESULTS, SUMMARY, out)
    missing = [k for k in report_sections.SECTION_KEYS if k not in gen.rendered_sections]
    assert not missing, missing

    pymupdf = pytest.importorskip("pymupdf")
    text = "".join(p.get_text() for p in pymupdf.open(out))
    _assert_all(text, "pdf(gui)")
    _assert_in_order(text, "pdf(gui)")


@pytest.mark.unit
def test_csv_and_json_are_data_only(tmp_path):
    """CSV/JSON 是数据载体：没有章节标题，但字段齐全、行数对得上。"""
    import csv
    import json

    p_csv = os.path.join(str(tmp_path), "r.csv")
    p_json = os.path.join(str(tmp_path), "r.json")
    em.ExportManager.to_csv(RESULTS, p_csv)
    em.ExportManager.to_json(SCAN_DATA, RESULTS, SUMMARY, p_json)

    with open(p_csv, encoding="utf-8-sig") as f:
        rows = list(csv.DictReader(f))
    assert len(rows) == len(RESULTS)
    assert "检测项" in rows[0]

    with open(p_json, encoding="utf-8") as f:
        data = json.load(f)
    assert data.get("results")

    for p in (p_csv, p_json):
        with open(p, encoding="utf-8-sig") as f:
            body = f.read()
        for t in _titles():
            assert t not in body, (p, t)


@pytest.mark.unit
def test_owasp_rows_are_evidence_based_not_all_manual():
    """OWASP 映射不能是 10 行「需人工确认」：有映射的类别必须给出命中数与规则 ID。"""
    rows = report_sections.owasp_rows(SCAN_DATA, RESULTS)
    assert len(rows) == 10
    by_code = {r["code"]: r for r in rows}
    assert by_code["M1"]["hits"] == 1 and "DATA-005" in by_code["M1"]["detail"]
    assert by_code["M3"]["hits"] == 1 and "PERM-001" in by_code["M3"]["detail"]
    assert by_code["M5"]["hits"] == 1 and "NET-001" in by_code["M5"]["detail"]
    assert by_code["M6"]["hits"] == 1 and "DATA-001" in by_code["M6"]["detail"]
    # 没有对应规则的类别如实写未覆盖，而不是统一「需人工确认」
    assert by_code["M4"]["covered"] is False
    assert all(r["status"] != "需人工确认" for r in rows)
    assert any(r["covered"] for r in rows)


@pytest.mark.unit
def test_owasp_rows_empty_scan_does_not_fake_hits():
    """没有结果时不能凭空出现命中。"""
    rows = report_sections.owasp_rows({"platform": "android"}, [])
    assert sum(r["hits"] for r in rows) == 0
    assert all(r["status"] in ("本次未命中", "本次未覆盖", "本次未采集") for r in rows)
