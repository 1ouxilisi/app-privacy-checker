# -*- coding: utf-8 -*-
"""v19.30：PDF 只留一套实现 + Android 隐私政策三路与 iOS 同源。

这一轮解决的是"同一个问题、两套写法"：

1. `ExportManager.to_pdf` 曾是 519 行的独立 reportlab 实现，与
   `pdf_report.PDFReportGenerator` 各写一遍十章。合并时立刻暴露了 pdf_report
   里两个从没被走到的 bug（局部变量 `tbl` 覆盖了同名函数、权限表标题少了计数），
   说明两套实现的真正代价是"其中一套没人测"。
2. Android 的隐私政策检测只翻 zip 文件名，iOS 却查"文件 / 链接 / 措辞"三路，
   同一个包在两个平台上会得到不同结论。现在判据收在 `scanner/privacy_channels.py`。
"""
import os
import sys
import zipfile

import pytest

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from scanner import privacy_channels, report_sections  # noqa: E402
from scanner.apk_scanner import APKScanner  # noqa: E402
from scanner.export_manager import ExportManager  # noqa: E402
from scanner.pdf_report import PDFReportGenerator  # noqa: E402
from tools.ipa_fixture import make_ipa  # noqa: E402


SCAN_DATA = {
    "platform": "android",
    "basic_info": {"app_name": "示例App", "package_name": "com.example.demo",
                   "version_name": "1.0.0", "version_code": "1"},
    "artifact": {"sha256": "0" * 64, "size_bytes": 2048, "file_name": "demo.apk"},
    "ruleset": {"rules": 119, "files": 7, "combined": "0" * 64,
                "types": {"api": 26, "string": 24, "component": 4,
                          "permission": 15, "sdk": 50}},
    "permissions": {"declared": ["android.permission.CAMERA"],
                    "dangerous": ["android.permission.CAMERA"]},
    "privacy_policy_files": ["res/raw/privacy_policy.html"],
    "privacy_policy_urls": ["https://example.com/privacy"],
    "privacy_policy_mentions": ["请阅读并同意《隐私政策》"],
}

RESULTS = [
    {"id": "PERM-001", "name": "相机权限未说明用途", "risk": "high",
     "category": "权限合规", "evidence": "android.permission.CAMERA",
     "where": "com.example.demo.MainActivity#onCreate", "description": "x"},
]
SUMMARY = {"high": 1, "medium": 0, "low": 0, "info": 0, "total": 1}


@pytest.mark.unit
def test_to_pdf_delegates_to_single_renderer():
    """CLI 的 to_pdf 不再自带一份十章渲染，只委托 PDFReportGenerator。"""
    import inspect
    src = inspect.getsource(ExportManager.to_pdf)
    assert "PDFReportGenerator" in src
    for banned in ("SimpleDocTemplate", "UnicodeCIDFont", "TableStyle"):
        assert banned not in src, "to_pdf 里还留着独立渲染：%s" % banned


@pytest.mark.unit
def test_pdf_with_p0_does_not_crash(tmp_path):
    """有 P0 的包也要能出 PDF。

    合并前 pdf_report 在 P0 分支里写了 `tbl = Table(...)`，把同名函数遮蔽掉，
    随后 OWASP 章节调用 `tbl(...)` 直接 TypeError——GUI 那条路有 P0 就崩，
    因为从来没有测试走过它。
    """
    import pymupdf
    out = str(tmp_path / "p0.pdf")
    ExportManager.to_pdf(SCAN_DATA, RESULTS, SUMMARY, out)
    text = "".join(pg.get_text() for pg in pymupdf.open(out))
    assert "整改顺序" in text
    assert "OWASP" in text.upper() or "移动应用十大风险" in text


@pytest.mark.unit
def test_both_entry_points_same_section_order(tmp_path):
    """CLI 与 GUI 两个入口产出的章节顺序一致（同一套渲染）。"""
    from scanner import report_sections as rs

    cli = str(tmp_path / "cli.pdf")
    gui = str(tmp_path / "gui.pdf")
    ExportManager.to_pdf(SCAN_DATA, RESULTS, SUMMARY, cli)
    PDFReportGenerator().generate(SCAN_DATA, RESULTS, SUMMARY, gui)

    import pymupdf

    def order(path):
        text = "".join(pg.get_text() for pg in pymupdf.open(path))
        seen = []
        for key in rs.SECTION_ORDER:
            title = rs.SECTION_TITLES[key]
            pos = text.find(title)
            if pos >= 0:
                seen.append((pos, key))
        return [k for _p, k in sorted(seen)]

    a, b = order(cli), order(gui)
    assert a == b and len(a) == len(rs.SECTION_ORDER), (a, b)


@pytest.mark.unit
def test_android_privacy_three_channels_wired(tmp_path):
    """Android 的 zip 文件名与 DEX 字符串都能进三路（不再只看文件名）。"""
    apk = str(tmp_path / "demo.apk")
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("res/raw/privacy_policy.html", b"<html/>")
        z.writestr("assets/user_agreement.txt", b"terms")
        z.writestr("classes.dex", b"dex\n035\x00")

    sc = object.__new__(APKScanner)
    sc.apk_path = apk
    sc.all_strings = [
        "https://example.com/privacy",
        "http://api.demo.com/user/profile",
        "请阅读并同意《隐私政策》后继续",
        "已阅读用户协议",
    ]

    files = sc.check_privacy_policy()
    assert "res/raw/privacy_policy.html" in files
    assert "assets/user_agreement.txt" in files
    assert sc.check_privacy_urls() == ["https://example.com/privacy"]
    assert any("隐私政策" in m for m in sc.check_privacy_mentions())

    data = dict(SCAN_DATA, privacy_policy_files=files,
                privacy_policy_urls=sc.check_privacy_urls(),
                privacy_policy_mentions=sc.check_privacy_mentions())
    view = report_sections.privacy_policy_view(data)
    assert view["files"] and view["urls"] and view["mentions"]
    assert view["empty"] is False
    assert "DEX 字符串" in view["empty_note"], "Android 的空结果文案不能被 iOS 覆盖"


@pytest.mark.unit
def test_excel_survives_control_characters(tmp_path):
    """DEX 证据里带控制字符时，xlsx 仍要能导出。

    实测 jellyfin 包：证据里一条 `Set-Cookie-Multivalue；JSON.parse(...)` 夹着
    \\x00，openpyxl 抛 IllegalCharacterError，七种格式里 xlsx 整份缺失，
    另外六种正常——交付少一件，且只在特定包上复现。
    """
    from openpyxl import load_workbook

    data = dict(SCAN_DATA, basic_info=dict(SCAN_DATA["basic_info"], app_name="示例\x00App"))
    results = [dict(RESULTS[0],
                    matched_items=["Set-Cookie-Multivalue；JSON.parse(\x00x)"],
                    description="含\x07控制字符的证据")]
    out = str(tmp_path / "x.xlsx")
    ExportManager.to_excel(data, results, SUMMARY, out)

    wb = load_workbook(out)
    text = "".join(str(c.value) for ws in wb for row in ws.iter_rows()
                   for c in row if c.value is not None)
    assert "\x00" not in text and "\x07" not in text
    assert "Set-Cookie-Multivalue" in text, "净化不能把证据整条丢掉"


@pytest.mark.unit
def test_android_and_ios_share_file_hints(tmp_path):
    """同一组文件名，两端给出同一份结论（判据只有一份）。"""
    names = ["Payload/Demo.app/PrivacyInfo.xcprivacy",
             "res/raw/privacy_policy.html",
             "assets/user_agreement.txt",
             "assets/terms_of_service.txt",
             "res/raw/隐私政策.html",
             "classes.dex"]
    expect = ["Payload/Demo.app/PrivacyInfo.xcprivacy",
              "assets/terms_of_service.txt",
              "assets/user_agreement.txt",
              "res/raw/privacy_policy.html",
              "res/raw/隐私政策.html"]
    assert privacy_channels.files_from_names(names) == expect

    ipa = str(tmp_path / "Demo.ipa")
    make_ipa(ipa)
    from scanner.ipa_scanner import IPAScanner
    ios = IPAScanner(ipa).get_full_report_data()
    assert ios["privacy_policy_files"] == ["PrivacyInfo.xcprivacy"]
