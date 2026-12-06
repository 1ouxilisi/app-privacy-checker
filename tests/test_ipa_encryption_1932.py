# -*- coding: utf-8 -*-
"""iOS 加密包：Mach-O 的 FairPlay 标记必须进报告，结论必须降级。

App Store 下发的 IPA 是可执行文件加密的（LC_ENCRYPTION_INFO，cryptid=1）：
`__TEXT` 段在磁盘上是密文，`_extract_strings` 抽出来的是随机字节。v19.31 之前
没有任何代码读过这个 load command，报告会照常写「字符串里没有政策链接 /
没有政策措辞」——把「读不到明文」写成「包里没有」，是 iOS 侧最危险的一类假阴性。

这组测试钉四件事：
  1. Mach-O 头解析：thin / fat / 非 Mach-O / 截断，都不许抛异常；
  2. IPA 端到端：加密夹具必须被识别成 encrypted，cryptid=1；
  3. 报告口径：规则适用性说明、规则集指纹格、隐私政策空结论都要写明加密；
  4. Android 报告不受影响（没有该字段时不许出现 FairPlay 字样）。
"""
import os
import struct
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import macho, report_sections  # noqa: E402
from scanner.ipa_scanner import IPAScanner  # noqa: E402
from tools.ipa_fixture import _macho, make_ipa  # noqa: E402


def _fat(slices):
    """把多个 thin Mach-O 拼成 fat 二进制（magic 0xCAFEBABE）。"""
    head = struct.pack(">II", 0xCAFEBABE, len(slices))
    entries = b""
    off = 4096
    placed = []
    for s in slices:
        entries += struct.pack(">IIIII", 0x0100000C, 0, off, len(s), 12)
        placed.append((off, s))
        off += 4096
    total = max(o + len(s) for o, s in placed)
    out = bytearray(total)
    out[0:8] = head
    out[8:8 + len(entries)] = entries
    for o, s in placed:
        out[o:o + len(s)] = s
    return bytes(out)


@pytest.mark.unit
def test_thin_encrypted_macho(tmp_path):
    p = str(tmp_path / "enc.bin")
    open(p, "wb").write(_macho(b"hello_privacy\x00", encrypted=True))
    info = macho.inspect_file(p)
    assert info["is_macho"] is True and info["bits"] == 64
    assert info["arch"] == "arm64"
    assert info["encrypted"] is True and info["cryptid"] == 1
    assert "FairPlay" in macho.describe(info)


@pytest.mark.unit
def test_thin_plain_macho(tmp_path):
    p = str(tmp_path / "plain.bin")
    open(p, "wb").write(_macho(b"hello_privacy\x00", encrypted=False))
    info = macho.inspect_file(p)
    assert info["is_macho"] is True
    assert info["encrypted"] is False and info["cryptid"] is None
    assert macho.describe(info) == ""


@pytest.mark.unit
def test_not_macho_and_truncated_do_not_raise(tmp_path):
    p1 = str(tmp_path / "text.bin")
    open(p1, "wb").write(b"just a plain text file, no header")
    assert macho.inspect_file(p1) is None

    p2 = str(tmp_path / "short.bin")
    open(p2, "wb").write(struct.pack("<I", 0xFEEDFACF))  # 只有 magic
    assert macho.inspect_file(p2) is None
    assert macho.is_encrypted(None) is False

    p3 = str(tmp_path / "badsize.bin")
    head = struct.pack("<IIIIIIII", 0xFEEDFACF, 0x0100000C, 0, 2, 99, 1 << 30, 0, 0)
    open(p3, "wb").write(head)
    info = macho.inspect_file(p3)
    assert info is not None and info["encrypted"] is False, "畸形 cmdsize 不许死循环或误判"


@pytest.mark.unit
def test_fat_binary_any_slice_encrypted(tmp_path):
    plain = _macho(b"plain\x00", encrypted=False)
    enc = _macho(b"cipher\x00", encrypted=True)
    p = str(tmp_path / "fat.bin")
    open(p, "wb").write(_fat([plain, enc]))
    info = macho.inspect_file(p)
    assert info["fat"] is True and len(info["slices"]) == 2
    assert info["encrypted"] is True
    assert info["cryptids"] == [None, 1]


@pytest.mark.unit
def test_ipa_end_to_end_reports_encryption(tmp_path):
    p = str(tmp_path / "Enc.ipa")
    make_ipa(p, encrypted=True)
    sc = IPAScanner(p)
    data = sc.get_full_report_data()
    assert data["binary_encryption"]["encrypted"] is True
    assert data["binary_encryption"]["cryptid"] == 1
    # 字符串仍会被抽到（夹具保留明文），但结论必须降级
    scope = report_sections.rule_scope(data)
    assert scope["encrypted"] is True
    assert "FairPlay" in scope["note"]
    assert "已解密" in scope["note"]
    assert "包体加密" in report_sections.rule_scope_short(data)
    assert "包体加密" in report_sections.ruleset_line(data)


@pytest.mark.unit
def test_encrypted_privacy_empty_note_says_cannot_conclude(tmp_path):
    p = str(tmp_path / "Enc2.ipa")
    make_ipa(p, encrypted=True, with_privacy=False,
             strings=["MobClick", "plain_comment"])
    data = IPAScanner(p).get_full_report_data()
    view = report_sections.privacy_policy_view(data)
    assert view["empty"] is True
    assert "加密" in view["empty_note"]
    assert "不能" in view["empty_note"]
    assert "App Store 隐私标签" in view["empty_note"]


@pytest.mark.unit
def test_unencrypted_ipa_keeps_original_wording(tmp_path):
    p = str(tmp_path / "Plain.ipa")
    make_ipa(p)
    data = IPAScanner(p).get_full_report_data()
    assert data["binary_encryption"]["encrypted"] is False
    assert "FairPlay" not in report_sections.rule_scope(data)["note"]
    assert "包体加密" not in report_sections.rule_scope_short(data)


@pytest.mark.unit
def test_android_report_never_mentions_fairplay():
    android = {"platform": "android", "ruleset": {"rules": 119}}
    assert report_sections.rule_scope(android)["note"] == ""
    assert report_sections.rule_scope_short(android) == ""
    assert "FairPlay" not in report_sections.privacy_policy_view(android)["empty_note"]


@pytest.mark.unit
def test_four_formats_disclose_encryption(tmp_path):
    from docx import Document
    from scanner.export_manager import ExportManager
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator
    from scanner.rule_engine import RuleEngine

    p = str(tmp_path / "Enc3.ipa")
    make_ipa(p, encrypted=True)
    data = IPAScanner(p).get_full_report_data()
    eng = RuleEngine(os.path.join(ROOT, "rules"))
    results = eng.run(data)
    summary = eng.summarize(results)

    md = str(tmp_path / "e.md")
    ExportManager.to_markdown(data, results, summary, md)
    assert "FairPlay" in open(md, encoding="utf-8").read()

    html_path = str(tmp_path / "e.html")
    HTMLReportGenerator().generate(data, results, summary, html_path)
    assert "FairPlay" in open(html_path, encoding="utf-8").read()

    docx_path = str(tmp_path / "e.docx")
    ReportGenerator().generate(data, results, summary, docx_path)
    words = "\n".join(par.text for par in Document(docx_path).paragraphs)
    assert "FairPlay" in words

    pdf_path = str(tmp_path / "e.pdf")
    ExportManager.to_pdf(data, results, summary, pdf_path)
    import pymupdf
    pdf_text = "".join(pg.get_text() for pg in pymupdf.open(pdf_path))
    assert "FairPlay" in pdf_text
