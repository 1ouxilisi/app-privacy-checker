# -*- coding: utf-8 -*-
"""iOS 端到端：造一个真 IPA，走完 IPAScanner 的 _parse → 报告七格式。

v19.28 之前 iOS 的测试全是 `object.__new__` 绕过构造函数的"内存单测"，
`_parse`（zip 解压、二进制 plist、Mach-O 字符串、Frameworks/PlugIns 枚举）
从未被覆盖；隐私政策那条链更严重：`check_privacy_policy` 提取的
`privacy_policy_urls` **没有任何渲染器读**，iOS 报告永远写「未检测到文件」。
这里用真 zip 钉住四件事：
  1. 入包解析：Info.plist(binary) / 可执行文件 / Frameworks / PlugIns；
  2. 隐私政策三路：包内文件、政策链接、文本提及（含中文，UTF-8 提取）；
  3. 误报：`/user/profile` 这类接口不再被当成政策链接；
  4. 七格式第七章同源，且空结果的边界说明随平台。
"""
import os
import sys

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import report_sections  # noqa: E402
from scanner.ipa_scanner import IPAScanner  # noqa: E402
from tools.ipa_fixture import STRINGS, make_ipa as _make_ipa  # noqa: E402


@pytest.fixture()
def ipa(tmp_path):
    p = str(tmp_path / "Demo.ipa")
    _make_ipa(p)
    return p


@pytest.mark.unit
def test_parse_real_ipa_package(ipa):
    sc = IPAScanner(ipa)
    assert os.path.basename(sc.app_dir) == "Demo.app"
    assert os.path.basename(sc.binary_path) == "Demo"
    assert sc.frameworks == ["Alamofire.framework"]
    assert sc.plugins == ["Share.appex"]

    data = sc.get_full_report_data()
    assert data["platform"] == "ios"
    basic = data["basic_info"]
    assert basic["bundle_id"] == "com.example.demoios"
    assert basic["version"] == "3.2.1" and basic["min_ios"] == "14.0"
    assert basic["frameworks_count"] == 1 and basic["plugins_count"] == 1
    assert data["url_schemes"] == ["demoios", "wx1234567890"]
    assert {s for s in ("微信SDK", "友盟统计", "极光推送")} <= set(data["detected_sdks"])
    assert data["ats_config"]["allows_arbitrary"] is True
    assert data["artifact"]["size_bytes"] > 0 and len(data["artifact"]["sha256"]) == 64
    assert data["ruleset"]["rules"] == 119


@pytest.mark.unit
def test_privacy_policy_three_channels(ipa):
    data = IPAScanner(ipa).get_full_report_data()
    assert data["privacy_policy_files"] == ["PrivacyInfo.xcprivacy"]
    assert data["privacy_policy_urls"] == ["https://example.com/privacy"], \
        "接口路径 /user/profile 不能被当成隐私政策链接"
    mentions = data["privacy_policy_mentions"]
    assert any("隐私政策" in m for m in mentions), "中文政策文案没被 UTF-8 那一路提取到"
    assert any("用户协议" in m for m in mentions)

    view = report_sections.privacy_policy_view(data)
    assert view["files"] and view["urls"] and view["mentions"]
    assert view["empty"] is False


@pytest.mark.unit
def test_ascii_strings_unchanged(tmp_path):
    """UTF-8 那一路只做加法：纯 ASCII 二进制的片段与旧逻辑一致。"""
    p = str(tmp_path / "plain.bin")
    with open(p, "wb") as f:
        f.write(b"\x00demo\x00MobClick\x00\xff\xfe\x00plain_string\x00")
    sc = object.__new__(IPAScanner)
    sc.all_strings = []
    sc._extract_strings(p)
    assert "demo" in sc.all_strings
    assert "MobClick" in sc.all_strings
    assert "plain_string" in sc.all_strings
    assert all(ord(c) < 128 for s in sc.all_strings for c in s)


@pytest.mark.unit
def test_privacy_view_empty_note_follows_platform():
    android = {"platform": "android", "privacy_policy_files": []}
    ios = {"platform": "ios"}
    a = report_sections.privacy_policy_view(android)
    i = report_sections.privacy_policy_view(ios)
    assert a["empty"] is True and "DEX 字符串" in a["empty_note"]
    assert i["empty"] is True and "App Store 隐私标签" in i["empty_note"]
    assert a["empty_note"] != i["empty_note"]


@pytest.mark.unit
def test_seven_formats_render_privacy_three_channels(ipa, tmp_path):
    from docx import Document
    from scanner.export_manager import ExportManager
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator

    sc = IPAScanner(ipa)
    data = sc.get_full_report_data()
    from scanner.rule_engine import RuleEngine
    eng = RuleEngine(os.path.join(ROOT, "rules"))
    results = eng.run(data)
    summary = eng.summarize(results)

    md = str(tmp_path / "p.md")
    ExportManager.to_markdown(data, results, summary, md)
    text = open(md, encoding="utf-8").read()
    assert "包内文件（1 个）" in text and "PrivacyInfo.xcprivacy" in text
    assert "字符串中的隐私政策 / 协议链接（1 个）" in text
    assert "出现政策 / 协议措辞的文本" in text

    html_path = str(tmp_path / "p.html")
    HTMLReportGenerator().generate(data, results, summary, html_path)
    h = open(html_path, encoding="utf-8").read()
    assert "PrivacyInfo.xcprivacy" in h and "字符串中的隐私政策 / 协议链接" in h

    docx_path = str(tmp_path / "p.docx")
    ReportGenerator().generate(data, results, summary, docx_path)
    words = "\n".join(p.text for p in Document(docx_path).paragraphs)
    assert "PrivacyInfo.xcprivacy" in words and "出现政策 / 协议措辞的文本" in words

    pdf_path = str(tmp_path / "p.pdf")
    ExportManager.to_pdf(data, results, summary, pdf_path)
    try:
        import pymupdf
        pdf_text = "".join(pg.get_text() for pg in pymupdf.open(pdf_path))
        assert "PrivacyInfo.xcprivacy" in pdf_text
    except ImportError:
        pass


@pytest.mark.unit
def test_empty_ios_package_says_so(tmp_path):
    p = str(tmp_path / "Empty.ipa")
    _make_ipa(p, with_privacy=False, strings=["MobClick", "plain_comment"])
    data = IPAScanner(p).get_full_report_data()
    assert data["privacy_policy_files"] == []
    assert data["privacy_policy_urls"] == []
    assert data["privacy_policy_mentions"] == []
    view = report_sections.privacy_policy_view(data)
    assert view["empty"] is True
    assert "App Store 隐私标签" in view["empty_note"]
