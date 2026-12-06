#!/usr/bin/env python
# -*- coding: utf-8 -*-
"""交付包自检：拿到 zip 解包后跑这一条命令，确认这包能交付、能复核。

为什么需要它：卖出去的是源码包，客户（或半年后的自己）拿到包，第一件事应该是
"这包是不是它声称的那一版、数字对不对、规则锁在不在、报告还能不能生成"，
而不是翻 README 猜。这里把这几件事做成可执行的检查，任何一项不对就退非零。

检查项：
  1. 版本一致：scanner.version 与 CHANGELOG 顶部标题、可选 --expect-version 对齐
  2. 口径一致：tools/check_numbers.py 退 0（对外材料里的数字与 docs/numbers.json 一致）
  3. 规则锁：规则已冻结，且 scanner.ruleset 算出的指纹与冻结锁 combined 逐位相同
  4. 报告栈冒烟：用合成数据跑七种格式 + 三套场景化包，断言文件真的生成、大小正常
  5. 章节顺序：Word/HTML/Markdown/PDF 四份真实产物按同一契约出章（标题都在且按序）
  6. 整改优先级：七格式印出的 P0/P1/P2 计数是同一套数（含加固包降级口径）
  7. 管理版一页纸：检测时间取扫描时刻、P0 条数与同包 README / findings.json 一致
  8. 组件版本判定闭环：版本证据真取到、三态判定成立、族级组件不硬判、四格式都接了
  9. 可选 --with-tests：跑一次全量 pytest（几分钟）

用法：
    python tools/verify_package.py
    python tools/verify_package.py --expect-version 19.3
    python tools/verify_package.py --with-tests
"""
import argparse
import csv
import io
import json
import os
import subprocess
import sys
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

PASS, FAIL = "[✓]", "[✗]"
results = []


def _record(name, ok, detail=""):
    results.append((name, bool(ok), detail))
    print("%s %s%s" % (PASS if ok else FAIL, name, ("  —  " + detail) if detail else ""))
    return ok


def _read(path, encoding="utf-8"):
    with io.open(os.path.join(ROOT, path), encoding=encoding) as f:
        return f.read()


def _run(cmd):
    p = subprocess.run(cmd, cwd=ROOT, capture_output=True, text=True)
    return p.returncode, (p.stdout or "") + (p.stderr or "")


# --------------------------------------------------------------------- 1 版本
def check_version(expect=None):
    from scanner.version import __version__
    changelog = _read("docs/CHANGELOG.md")
    head = ""
    for line in changelog.splitlines():
        if line.startswith("## v"):
            head = line[len("## v"):].split(" ")[0].strip()
            break
    ok = True
    ok &= _record("版本单一来源 scanner/version.py = %s" % __version__, bool(__version__))
    ok &= _record("CHANGELOG 顶部版本 = %s" % head, head == __version__,
                  "" if head == __version__ else "顶部写的是 %s" % head)
    if expect:
        ok &= _record("与期望版本 %s 一致" % expect, str(expect) == str(__version__))
    return ok


# --------------------------------------------------------------------- 2 口径
def check_numbers():
    code, out = _run([sys.executable, os.path.join("tools", "check_numbers.py")])
    tail = [l for l in out.strip().splitlines() if l.strip()][-1:] or [""]
    return _record("对外材料数字与 docs/numbers.json 一致", code == 0, tail[0][:120])


# --------------------------------------------------------------------- 3 规则锁
def check_rule_lock():
    lock_p = os.path.join(ROOT, "rules", ".rule_lock.json")
    if not os.path.exists(lock_p):
        return _record("规则已冻结（rules/.rule_lock.json 存在）", False, "没有冻结记录")
    frozen = str(json.load(io.open(lock_p, encoding="utf-8")).get("combined") or "")
    if not _record("规则已冻结", bool(frozen), "combined=%s…" % frozen[:16]):
        return False
    from scanner.ruleset import ruleset_info
    mine = ruleset_info()["sha256"]
    ok = _record("报告里的规则集指纹 = 冻结锁 combined", mine == frozen,
                 "" if mine == frozen else "报告 %s… / 锁 %s…" % (mine[:16], frozen[:16]))
    return ok


# --------------------------------------------------------------------- 4 报告栈
def _extract_text(path):
    """从产物里抽可比较的纯文本（docx/pdf/其他按文本读）。"""
    low = path.lower()
    if low.endswith(".docx"):
        import docx
        return "\n".join(p.text for p in docx.Document(path).paragraphs)
    if low.endswith(".pdf"):
        import pymupdf
        doc = pymupdf.open(path)
        return "\n".join(page.get_text() for page in doc)
    with io.open(path, encoding="utf-8") as f:
        return f.read()


SCAN_DATA = {
    "platform": "android",
    "basic_info": {"app_name": "自检示例", "package_name": "com.selfcheck.demo",
                   "version_name": "1.0.0"},
    "artifact": {"sha256": "0" * 64, "size_bytes": 1024, "file_name": "selfcheck.apk"},
    "permissions": ["android.permission.READ_CONTACTS"],
    "packer": {"static_complete": True, "detected": False},
}
RESULTS = [{
    "id": "PERM-001", "name": "申请读取联系人", "type": "permission", "risk_level": "high",
    "description": "申请了读取联系人权限", "suggestion": "如非核心功能需要应移除",
    "evidence": "full", "evidence_note": "自有代码调用",
    "call_sites": ["Lcom/selfcheck/Demo;->onCreate"], "match_count": 1,
}]
SUMMARY = {"total": 1, "high": 1, "medium": 0, "low": 0, "info": 0}


def check_reports(tmp_dir):
    from scanner import ruleset
    data = dict(SCAN_DATA, ruleset=ruleset.ruleset_info())
    ok = True

    from scanner.report_gen import ReportGenerator
    from scanner.html_report import HTMLReportGenerator
    from scanner.export_manager import ExportManager
    fmts = {
        "docx": (ReportGenerator().generate, "r.docx", 3000),
        "html": (HTMLReportGenerator().generate, "r.html", 1000),
        "pdf": (ExportManager.to_pdf, "r.pdf", 2000),
        "json": (ExportManager.to_json, "r.json", 300),
        "csv": (ExportManager.to_csv, "r.csv", 20),
        "xlsx": (ExportManager.to_excel, "r.xlsx", 3000),
        "md": (ExportManager.to_markdown, "r.md", 100),
    }
    for name, (fn, fname, floor) in fmts.items():
        path = os.path.join(tmp_dir, fname)
        try:
            if name == "csv":
                fn(RESULTS, path, data)
            else:
                fn(data, RESULTS, SUMMARY, path)
            size = os.path.getsize(path)
            ok &= _record("生成 %s 报告（%d 字节）" % (name, size), size > floor)
        except Exception as e:
            ok &= _record("生成 %s 报告" % name, False, "%s: %s" % (type(e).__name__, e))

    # 场景化三包
    try:
        from scanner.report_packager import ReportPackager
        built = ReportPackager(tmp_dir).build_all(data, RESULTS, SUMMARY, base_name="selfcheck")
        total = 0
        for key, d in built["dirs"].items():
            total += len([n for n in os.listdir(d) if os.path.isfile(os.path.join(d, n))])
        zips_ok = all(os.path.getsize(p) > 500 for p in built["zips"].values())
        ok &= _record("场景化三包（%d 个文件 + 3 个 zip）" % total, total >= 12 and zips_ok)
        findings = json.load(io.open(os.path.join(built["dirs"]["developer"], "findings.json"),
                                     encoding="utf-8"))
        ok &= _record("开发版 findings 带优先级", findings["findings"][0]["priority"] == "P0")
    except Exception as e:
        ok &= _record("场景化三包", False, "%s: %s" % (type(e).__name__, e))
    return ok


def check_section_order(tmp_dir):
    """四格式真实产物必须按同一份章节契约出章、且顺序一致。

    只查"文件生成了、大小够"是不够的：标题都在但顺序各不相同，客户对比两份
    报告仍会对不上。这里按 report_sections 的契约标题逐个 find，位置必须严格
    递增——客户拿到包跑同一条命令，就能自己核实"四种格式是同一份报告"。
    PDF 抽文本依赖 pymupdf，缺失时该格式跳过并在结果里注明，不冒充通过。
    """
    from scanner import report_sections
    from scanner.export_manager import ExportManager
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator
    from scanner.ruleset import ruleset_info

    data = dict(SCAN_DATA, ruleset=ruleset_info())
    titles = [t for _, t in report_sections.numbered_sections()]
    jobs = [
        ("Word", "r.docx", lambda p: ReportGenerator().generate(data, RESULTS, SUMMARY, p)),
        ("HTML", "r.html", lambda p: HTMLReportGenerator().generate(data, RESULTS, SUMMARY, p)),
        ("Markdown", "r.md", lambda p: ExportManager.to_markdown(data, RESULTS, SUMMARY, p)),
        ("PDF", "r.pdf", lambda p: ExportManager.to_pdf(data, RESULTS, SUMMARY, p)),
    ]
    fails, skipped = [], []
    for name, fname, fn in jobs:
        path = os.path.join(tmp_dir, fname)
        try:
            fn(path)
            if fname.endswith(".pdf"):
                try:
                    import pymupdf  # noqa: F401
                except ImportError:
                    skipped.append(name)
                    continue
            text = _extract_text(path)
            pos = [text.find(t) for t in titles]
            missing = [t for t, p in zip(titles, pos) if p < 0]
            if missing:
                fails.append("%s 缺「%s」" % (name, "、".join(missing)))
                continue
            if pos != sorted(pos):
                bad = [t for i, t in enumerate(titles) if i and pos[i] < pos[i - 1]]
                fails.append("%s 顺序错（%s 落在前一章之前）" % (name, "、".join(bad)))
        except Exception as e:
            fails.append("%s %s: %s" % (name, type(e).__name__, e))
    if fails:
        return _record("章节顺序（四格式同契约）", False, "；".join(fails))
    detail = ("跳过 %s（无 pymupdf）" % "、".join(skipped)) if skipped else ""
    return _record("章节顺序（四格式同契约）", True, detail)


# --------------------------------------------------- 6 优先级七格式一致
def check_priority_parity(tmp_dir):
    """七种输出印出的 P0/P1/P2 必须是同一套数。

    v19.26 之前有两处口径差：Markdown 根本没有「整改顺序」块；CSV 那条路径
    没接 scan_data，加固包（static_complete=False）里 JSON 说 P0 已降 P1、
    CSV 还写 P0。这里把七份产物并排抽数字，任何一个对不上就退非零——
    客户拿到包跑同一条命令，也能自己看到七份是同一套结论。
    """
    import re
    from docx import Document
    from openpyxl import load_workbook
    from scanner import report_sections
    from scanner.export_manager import ExportManager
    from scanner.html_report import HTMLReportGenerator
    from scanner.report_gen import ReportGenerator
    from scanner.ruleset import ruleset_info

    data = dict(SCAN_DATA, ruleset=ruleset_info())
    stat = report_sections.priority_stat(RESULTS, data)
    want = (stat.get("P0", 0), stat.get("P1", 0), stat.get("P2", 0))

    docx_p = os.path.join(tmp_dir, "prio.docx")
    ReportGenerator().generate(data, RESULTS, SUMMARY, docx_p)
    html_p = os.path.join(tmp_dir, "prio.html")
    HTMLReportGenerator().generate(data, RESULTS, SUMMARY, html_p)
    md_p = os.path.join(tmp_dir, "prio.md")
    ExportManager.to_markdown(data, RESULTS, SUMMARY, md_p)
    pdf_p = os.path.join(tmp_dir, "prio.pdf")
    ExportManager.to_pdf(data, RESULTS, SUMMARY, pdf_p)
    json_p = os.path.join(tmp_dir, "prio.json")
    ExportManager.to_json(data, RESULTS, SUMMARY, json_p)
    csv_p = os.path.join(tmp_dir, "prio.csv")
    ExportManager.to_csv(RESULTS, csv_p, data)
    xlsx_p = os.path.join(tmp_dir, "prio.xlsx")
    ExportManager.to_excel(data, RESULTS, SUMMARY, xlsx_p)

    rx_doc = re.compile(r"整改顺序（P0 (\d+) / P1 (\d+) / P2 (\d+)）")
    rx_pdf = re.compile(r"整改顺序：P0\s*(\d+)\s*条[\s\S]{0,40}?P1\s*(\d+)\s*条"
                        r"[\s\S]{0,40}?P2\s*(\d+)\s*条")
    got = {}

    def _trip(m):
        return tuple(int(x) for x in m.groups()) if m else None

    got["Word"] = _trip(rx_doc.search("\n".join(p.text for p in Document(docx_p).paragraphs)))
    got["HTML"] = _trip(rx_doc.search(io.open(html_p, encoding="utf-8").read()))
    got["Markdown"] = _trip(rx_doc.search(io.open(md_p, encoding="utf-8").read()))

    pdf_note = ""
    try:
        import pymupdf
        pdf_text = "".join(pg.get_text() for pg in pymupdf.open(pdf_p))
        got["PDF"] = _trip(rx_pdf.search(pdf_text))
    except ImportError:
        pdf_note = "（PDF 跳过：无 pymupdf）"

    jd = json.load(io.open(json_p, encoding="utf-8"))
    pc = jd.get("priority_counts") or {}
    got["JSON"] = (pc.get("P0", 0), pc.get("P1", 0), pc.get("P2", 0))

    with io.open(csv_p, encoding="utf-8-sig") as f:
        rows = list(csv.reader(f))
    ci = rows[0].index("整改优先级")
    got["CSV"] = (
        sum(1 for r in rows[1:] if r[ci] == "P0"),
        sum(1 for r in rows[1:] if r[ci] == "P1"),
        sum(1 for r in rows[1:] if r[ci] == "P2"),
    )

    wb = load_workbook(xlsx_p)
    ws = wb["整改清单"]
    col_b = [c.value for c in ws["B"][1:]]
    got["Excel"] = (col_b.count("P0"), col_b.count("P1"), col_b.count("P2"))

    bad = []
    for name, val in got.items():
        if val is None:
            bad.append("%s 抽不到整改顺序" % name)
        elif val != want:
            bad.append("%s 是 %s、应为 %s" % (name, val, want))
    if bad:
        return _record("整改优先级（七格式同一套数）", False, "；".join(bad))
    detail = "P0 %d / P1 %d / P2 %d%s" % (want[0], want[1], want[2], pdf_note)
    return _record("整改优先级（七格式同一套数）", True, detail)


# ------------------------------------------------------- 7 管理版一页纸
def check_manager_onepager(tmp_dir):
    """管理版「一页纸」不能和同包别的文件说两套话。

    一页纸最容易漂：它自带一份时间戳与 P0 清单，若时间取自导出时刻、P0 取自
    另一套判据，客户把 zip 里的 README.txt、findings.json、一页纸.pdf 并排看
    就会看到三个结论。这里用固定的历史时间戳判定，代码回退到 now() 立刻失败。
    """
    from scanner import report_sections
    from scanner.report_packager import ReportPackager
    from scanner.ruleset import ruleset_info

    stamp = "2020-01-02 03:04:05"
    data = dict(SCAN_DATA, ruleset=ruleset_info(), scanned_at=stamp)
    built = ReportPackager(tmp_dir).build_all(data, RESULTS, SUMMARY, base_name="pkgtime")
    mgr = built["dirs"]["manager"]
    pdf = os.path.join(mgr, "一页纸.pdf")
    try:
        import pymupdf  # noqa: F401
    except ImportError:
        return _record("管理版一页纸（时间与 P 数）", True, "跳过（无 pymupdf）")

    stat = report_sections.priority_stat(RESULTS, data)
    text = _extract_text(pdf)
    bad = []
    if ("检测时间 %s" % stamp[:16]) not in text:
        bad.append("检测时间不是 scanned_at")
    if ("P0（改掉这一处就消除，共 %d 条）" % stat.get("P0", 0)) not in text:
        bad.append("P0 条数与 priority_stat 不一致")
    readme = io.open(os.path.join(mgr, "README.txt"), encoding="utf-8").read()
    if ("P0 %d 条 / P1 %d 条 / P2 %d 条" % (
            stat.get("P0", 0), stat.get("P1", 0), stat.get("P2", 0))) not in readme:
        bad.append("README 的 P 数与 priority_stat 不一致")
    findings = json.load(io.open(os.path.join(built["dirs"]["developer"], "findings.json"),
                                 encoding="utf-8"))
    if findings["priority_counts"].get("P0") != stat.get("P0", 0):
        bad.append("findings.json 的 P0 与 priority_stat 不一致")
    if bad:
        return _record("管理版一页纸（时间与 P 数）", False, "；".join(bad))
    return _record("管理版一页纸（时间与 P 数）", True,
                   "检测时间=%s，P0 %d / P1 %d / P2 %d" % (
                       stamp[:16], stat.get("P0", 0), stat.get("P1", 0), stat.get("P2", 0)))


# ------------------------------------------------- 9 规则适用性（iOS 不全量）
def check_rule_scope(tmp_dir):
    """iOS 报告不能只印「规则 119 条」——那里只有字符串类规则真跑得到。

    rules/ 按类型 api 26 / string 24 / component 4 / permission 15 / sdk 50。
    iOS 包没有 DEX 方法与调用点、没有 AndroidManifest、没有 android.permission.*，
    只有 Mach-O 字符串是 string 类规则的输入；其余 95 条恒不命中。这一项核对
    类型分布与总数同源，且 md / JSON / 打包 README 三处说同一句话。
    """
    from scanner import report_packager
    from scanner.export_manager import ExportManager
    from scanner.ruleset import ruleset_info

    info = ruleset_info()
    types = info.get("types") or {}
    total = int(info.get("rules") or 0)
    if sum(types.values()) != total or not types.get("string"):
        return _record("规则适用性（iOS 仅字符串规则）", False,
                       "ruleset.types 与规则总数不同源：%s / 共 %d" % (types, total))
    live = int(types["string"])
    dead = total - live

    ios = dict(SCAN_DATA, platform="ios",
               basic_info={"app_name": "自检iOS", "bundle_id": "com.selfcheck.ios",
                           "version_name": "1.0.0"},
               artifact={"sha256": "0" * 64, "size_bytes": 1024,
                         "file_name": "selfcheck.ipa"},
               ruleset=info)
    bad = []
    md = os.path.join(tmp_dir, "scope_ios.md")
    ExportManager.to_markdown(ios, RESULTS, SUMMARY, md)
    text = io.open(md, encoding="utf-8").read()
    if ("| 规则条数 | %d（iOS 仅 %d 条字符串规则可用） |" % (total, live)) not in text:
        bad.append("md 的规则条数没带 iOS 前提")
    if "> 规则适用性：" not in text or ("其余 %d 条" % dead) not in text:
        bad.append("md 缺规则适用性说明或「其余 %d 条」不符" % dead)

    js = os.path.join(tmp_dir, "scope_ios.json")
    ExportManager.to_json(ios, RESULTS, SUMMARY, js)
    scope = (json.load(io.open(js, encoding="utf-8")).get("rule_scope") or {})
    if scope.get("applicable") != live or scope.get("total") != total:
        bad.append("JSON rule_scope 与类型分布不一致：%s" % scope)
    if not any("仅字符串类规则可用" in l for l in report_packager._fingerprint_lines(ios)):
        bad.append("打包 README 没有平台提示")

    and_md = os.path.join(tmp_dir, "scope_android.md")
    ExportManager.to_markdown(SCAN_DATA, RESULTS, SUMMARY, and_md)
    if "仅字符串类规则可用" in io.open(and_md, encoding="utf-8").read():
        bad.append("Android 报告被加了 iOS 提示")

    if bad:
        return _record("规则适用性（iOS 仅字符串规则）", False, "；".join(bad))
    return _record("规则适用性（iOS 仅字符串规则）", True,
                   "%d 条中 %d 条字符串规则可用 / 其余 %d 条无输入" % (total, live, dead))


# ------------------------------------------------- 10 iOS 隐私政策三路
def check_ios_privacy_three_ways(tmp_dir):
    """iOS 报告不能只写「未检测到隐私政策文件」——包里三路都要看得见。

    v19.29 之前 `privacy_policy_urls` 只产不消（七种格式没有一个渲染器读它），
    `_extract_strings` 只取 ASCII（中文「请阅读并同意《隐私政策》」整句丢失）。
    这一项用程序化 IPA 核对：包内文件 / 政策链接 / 文本措辞三路都非空、
    接口路径 `/user/profile` 不误报、渲染里真出现这三栏。
    """
    import importlib.util

    spec = importlib.util.spec_from_file_location(
        "_ipa_fixture", os.path.join(ROOT, "tools", "ipa_fixture.py"))
    fx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fx)

    from scanner import report_sections
    from scanner.export_manager import ExportManager
    from scanner.html_report import HTMLReportGenerator
    from scanner.ipa_scanner import IPAScanner
    from scanner.report_gen import ReportGenerator
    from scanner.rule_engine import RuleEngine

    ipa = os.path.join(tmp_dir, "selfcheck.ipa")
    fx.make_ipa(ipa)
    data = IPAScanner(ipa).get_full_report_data()
    bad = []
    if data.get("privacy_policy_files") != ["PrivacyInfo.xcprivacy"]:
        bad.append("包内政策文件没扫到：%s" % data.get("privacy_policy_files"))
    if data.get("privacy_policy_urls") != ["https://example.com/privacy"]:
        bad.append("政策链接不对（/user/profile 是否误报）：%s" % data.get("privacy_policy_urls"))
    if not any("隐私政策" in m for m in (data.get("privacy_policy_mentions") or [])):
        bad.append("中文政策措辞没提取到：%s" % data.get("privacy_policy_mentions"))
    view = report_sections.privacy_policy_view(data)
    if not (view["files"] and view["urls"] and view["mentions"]) or view["empty"]:
        bad.append("privacy_policy_view 三路不齐：files=%s urls=%s mentions=%s empty=%s"
                   % (view["files"], view["urls"], view["mentions"], view["empty"]))
    if "App Store 隐私标签" not in view["empty_note"]:
        bad.append("iOS 空结果说明没有平台口径")

    eng = RuleEngine(os.path.join(ROOT, "rules"))
    results = eng.run(data)
    summary = eng.summarize(results)

    md = os.path.join(tmp_dir, "ios_priv.md")
    ExportManager.to_markdown(data, results, summary, md)
    text = io.open(md, encoding="utf-8").read()
    for need in ("PrivacyInfo.xcprivacy", "字符串中的隐私政策 / 协议链接",
                 "出现政策 / 协议措辞的文本"):
        if need not in text:
            bad.append("md 第七章缺「%s」" % need)
            break

    html_path = os.path.join(tmp_dir, "ios_priv.html")
    HTMLReportGenerator().generate(data, results, summary, html_path)
    if "字符串中的隐私政策 / 协议链接" not in io.open(html_path, encoding="utf-8").read():
        bad.append("HTML 第七章没有政策链接一栏")

    docx_path = os.path.join(tmp_dir, "ios_priv.docx")
    ReportGenerator().generate(data, results, summary, docx_path)
    from docx import Document
    words = "\n".join(p.text for p in Document(docx_path).paragraphs)
    if "PrivacyInfo.xcprivacy" not in words:
        bad.append("Word 第七章没有包内政策文件")

    pdf_path = os.path.join(tmp_dir, "ios_priv.pdf")
    ExportManager.to_pdf(data, results, summary, pdf_path)
    try:
        import pymupdf
        pdf_text = "".join(pg.get_text() for pg in pymupdf.open(pdf_path))
        if "PrivacyInfo.xcprivacy" not in pdf_text:
            bad.append("PDF 第七章没有包内政策文件")
    except ImportError:
        pass

    if bad:
        return _record("iOS 隐私政策三路", False, "；".join(bad))
    return _record("iOS 隐私政策三路", True,
                   "文件 %d / 链接 %d / 措辞 %d，/user/profile 未误报"
                   % (len(view["files"]), len(view["urls"]), len(view["mentions"])))


# ------------------------------------- 11 单一实现与交付完整性
def check_single_impl(tmp_dir):
    """同一件事只准一套实现，且七种格式不能有一样悄悄缺席。

    这一项钉住 v19.30 合并出来的四件事：

    - CLI 的 to_pdf 必须委托 PDFReportGenerator（源码里不再自带十章渲染，
      否则一次口径修订又要改两处）；
    - 有 P0 的包也要能出 PDF（pdf_report 里 `tbl = Table(...)` 遮蔽过同名函数，
      有 P0 就 TypeError，因为没人走过那条路）；
    - Excel 遇到 DEX 里的控制字符不能整份失败（jellyfin 实测丢过 xlsx）；
    - Android 的隐私政策要和 iOS 一样有文件 / 链接 / 措辞三路。
    """
    import inspect
    import zipfile

    from scanner import privacy_channels, report_sections
    from scanner.apk_scanner import APKScanner
    from scanner.export_manager import ExportManager

    bad = []
    src = inspect.getsource(ExportManager.to_pdf)
    if "PDFReportGenerator" not in src:
        bad.append("to_pdf 没有委托 PDFReportGenerator")
    for banned in ("SimpleDocTemplate", "UnicodeCIDFont", "TableStyle"):
        if banned in src:
            bad.append("to_pdf 里还留着独立渲染：%s" % banned)

    data = dict(SCAN_DATA)
    results = [dict(RESULTS[0])]

    pdf = os.path.join(tmp_dir, "single.pdf")
    try:
        ExportManager.to_pdf(data, results, SUMMARY, pdf)
        if os.path.getsize(pdf) < 5000:
            bad.append("PDF 过小（%d 字节），可能没渲染出内容" % os.path.getsize(pdf))
    except Exception as e:
        bad.append("有 P0 的包出 PDF 失败：%s" % e)

    # Excel：证据里带控制字符也不能整份失败
    dirty = [dict(results[0], matched_items=["Set-Cookie-Multivalue；JSON.parse(\x00x)"])]
    xls = os.path.join(tmp_dir, "single.xlsx")
    try:
        ExportManager.to_excel(data, dirty, SUMMARY, xls)
        if not os.path.exists(xls):
            bad.append("Excel 没有产出")
    except Exception as e:
        bad.append("Excel 遇控制字符失败：%s" % e)

    # Android 隐私政策三路（与 iOS 共用 privacy_channels）
    apk = os.path.join(tmp_dir, "privacy_selfcheck.apk")
    with zipfile.ZipFile(apk, "w") as z:
        z.writestr("res/raw/privacy_policy.html", b"<html/>")
        z.writestr("classes.dex", b"dex\n035\x00")
    sc = object.__new__(APKScanner)
    sc.apk_path = apk
    sc.all_strings = ["https://example.com/privacy",
                      "http://api.demo.com/user/profile",
                      "请阅读并同意《隐私政策》后继续"]
    files = sc.check_privacy_policy()
    urls = sc.check_privacy_urls()
    mentions = sc.check_privacy_mentions()
    if files != ["res/raw/privacy_policy.html"]:
        bad.append("Android 包内政策文件不对：%s" % files)
    if urls != ["https://example.com/privacy"]:
        bad.append("Android 政策链接不对（/user/profile 是否误报）：%s" % urls)
    if not any("隐私政策" in m for m in mentions):
        bad.append("Android 中文政策措辞没命中：%s" % mentions)
    if privacy_channels.files_from_names(["a/privacy.html", "b/x.dex"]) != ["a/privacy.html"]:
        bad.append("privacy_channels 文件名判据被改坏")
    view = report_sections.privacy_policy_view(
        dict(data, privacy_policy_files=files, privacy_policy_urls=urls,
             privacy_policy_mentions=mentions))
    if view["empty"] or not (view["files"] and view["urls"] and view["mentions"]):
        bad.append("三路合并后视图仍为空：%s" % view)

    if bad:
        return _record("单一实现与交付完整性", False, "；".join(bad))
    return _record("单一实现与交付完整性", True,
                   "PDF 单实现 / P0 可出 PDF / Excel 抗控制字符 / Android 三路已接")


# ------------------------------------- 12 组件版本判定闭环
def check_component_version_verdict(tmp_dir):
    """v19.32：报告写「取到版本按影响区间判定」，就得真取到、真判、四种格式都看得见。

    钉四件事：
    - 版本只从字符串自述取（BouncyCastle ... v1.71），取到后 CVE 不再是清一色「需确认」；
    - 同组件 CVE 跨版本线（Commons 1.x/3.x、OkHttp 3.x/4.x）时不硬判；
    - 无版本的组件不许出现「受影响」结论；
    - Word/HTML/PDF/Markdown 四个渲染层都接同一套文案函数（漏一个就漂移）。
    """
    import inspect

    from scanner import component_versions, report_sections
    from scanner import security_section as ss
    from scanner.export_manager import ExportManager

    bad = []
    sig = inspect.signature(component_versions.verdict_for)
    if "major_set" not in sig.parameters:
        bad.append("verdict_for 没有 major_set 参数（族级组件会硬判）")

    data = dict(SCAN_DATA,
                all_classes=["Lorg/bouncycastle/jce/provider/BouncyCastleProvider;"],
                all_strings=["BouncyCastle Post-Quantum Security Provider v1.71"])
    inv = ss.build_component_inventory(data)
    bc = [c for c in inv["components"] if c.get("package_prefix") == "org.bouncycastle"]
    if not bc:
        bad.append("真实漏洞库下 Bouncy Castle 没被识别成组件")
    elif bc[0].get("version") != "1.71":
        bad.append("版本没取到：%r（证据 %r）" % (bc[0].get("version"), bc[0].get("version_source")))
    vul = ss.match_vulnerabilities(inv)
    if vul["confirmed_affected"] < 1:
        bad.append("1.71 应至少命中一条受影响 CVE，实际 %d" % vul["confirmed_affected"])
    if vul["confirmed_not_affected"] < 1:
        bad.append("1.71 应至少一条不受影响 CVE，实际 %d" % vul["confirmed_not_affected"])
    if {f["verdict"] for f in vul["findings"]} - {"affected", "not_affected", "need_version_check"}:
        bad.append("出现三态以外的判定")

    # 族级组件：同组件 CVE 跨大版本线，取到版本也不许判受影响/安全
    fam = ss.match_vulnerabilities(
        {"components": [{"package_prefix": "org.apache.commons", "name": "Apache Commons",
                         "version": "1.20", "version_source": "测试注入"}]})
    if fam["confirmed_affected"] or fam["confirmed_not_affected"]:
        bad.append("族级组件（Commons 1.x/3.x）被硬判了")

    for name in ("export_manager.py", "html_report.py", "pdf_report.py", "report_gen.py"):
        src = _read(os.path.join("scanner", name))
        for sym in ("component_version_text", "cve_verdict_text"):
            if sym not in src:
                bad.append("%s 没有接 %s" % (name, sym))

    data["security"] = ss.run_security_section(data)
    md = os.path.join(tmp_dir, "v31.md")
    ExportManager.to_markdown(data, [dict(RESULTS[0])], SUMMARY, md)
    text = io.open(md, encoding="utf-8").read()
    for needle in ("版本（证据）", "| 判定 |", "1.71（证据"):
        if needle not in text:
            bad.append("Markdown 缺少 %s" % needle)

    data2 = dict(SCAN_DATA, all_classes=["Lcom/alibaba/fastjson/JSON;"], all_strings=[])
    vul2 = ss.match_vulnerabilities(ss.build_component_inventory(data2))
    if vul2["confirmed_affected"]:
        bad.append("无版本组件出现「受影响」结论")
    if vul2["count"] and vul2["need_version_check"] != vul2["count"]:
        bad.append("无版本组件未全部标「需版本确认」")

    if bad:
        return _record("组件版本判定闭环", False, "；".join(bad))
    return _record("组件版本判定闭环", True,
                   "1.71 命中受影响 %d / 不受影响 %d；族级组件不硬判；四格式已接"
                   % (vul["confirmed_affected"], vul["confirmed_not_affected"]))


def check_ipa_encryption(tmp_dir):
    """v19.32：App Store 下发的 IPA 可执行文件是 FairPlay 加密的，字符串池不可信。

    钉五件事：
    - 解析 LC_ENCRYPTION_INFO(_64)：thin 认 cryptid=1，fat 任一片加密即加密；
    - 非 Mach-O / 截断头 / 畸形 cmdsize 不抛异常、不误判；
    - 加密包的「规则适用性」必须收回「字符串规则照常匹配」，指出去哪拿明文；
    - 加密且没扫到政策时，空结论必须写明「读不到明文 ≠ 没有政策」；
    - Word/HTML/PDF/Markdown 四层都出现 FairPlay，Android 报告一处都不许有。
    """
    import importlib.util
    import struct

    spec = importlib.util.spec_from_file_location(
        "_ipa_fixture_enc", os.path.join(ROOT, "tools", "ipa_fixture.py"))
    fx = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(fx)

    from scanner import macho, report_sections
    from scanner.export_manager import ExportManager
    from scanner.html_report import HTMLReportGenerator
    from scanner.ipa_scanner import IPAScanner
    from scanner.report_gen import ReportGenerator
    from scanner.rule_engine import RuleEngine

    bad = []

    # 1) 头解析：直连 Mach-O 与 fat
    enc_file = os.path.join(tmp_dir, "enc.macho")
    io.open(enc_file, "wb").write(fx._macho(b"x\x00", encrypted=True))
    info = macho.inspect_file(enc_file)
    if not info or not info.get("encrypted") or info.get("cryptid") != 1:
        bad.append("加密 Mach-O 未被识别：%r" % info)
    plain_file = os.path.join(tmp_dir, "plain.macho")
    io.open(plain_file, "wb").write(fx._macho(b"x\x00", encrypted=False))
    if macho.is_encrypted(macho.inspect_file(plain_file)):
        bad.append("未加密 Mach-O 被误判加密")
    junk = os.path.join(tmp_dir, "junk.bin")
    io.open(junk, "wb").write(b"not a macho at all")
    if macho.inspect_file(junk) is not None:
        bad.append("非 Mach-O 文件返回了结果")
    trunc = os.path.join(tmp_dir, "trunc.bin")
    io.open(trunc, "wb").write(struct.pack("<I", 0xFEEDFACF))
    if macho.inspect_file(trunc) is not None:
        bad.append("截断的 Mach-O 头没有安全返回 None")

    fat_file = os.path.join(tmp_dir, "fat.macho")
    fat = (struct.pack(">II", 0xCAFEBABE, 2)
           + struct.pack(">IIIII", 0x0100000C, 0, 4096, 56, 12)
           + struct.pack(">IIIII", 0x0100000C, 0, 8192, 56, 12))
    buf = bytearray(8192 + 56)
    buf[0:len(fat)] = fat
    buf[4096:4096 + 56] = fx._macho(b"a\x00", encrypted=False)
    buf[8192:8192 + 56] = fx._macho(b"b\x00", encrypted=True)
    io.open(fat_file, "wb").write(bytes(buf))
    finfo = macho.inspect_file(fat_file)
    if not (finfo and finfo.get("fat") and finfo.get("encrypted")):
        bad.append("fat 中有一片加密却没判成加密：%r" % (finfo and finfo.get("cryptids")))

    # 2) IPA 端到端 + 报告口径
    ipa = os.path.join(tmp_dir, "enc.ipa")
    fx.make_ipa(ipa, encrypted=True, with_privacy=False,
                strings=["MobClick", "plain_comment"])
    data = IPAScanner(ipa).get_full_report_data()
    if not (data.get("binary_encryption") or {}).get("encrypted"):
        bad.append("IPA 数据里没有加密标记")
    scope = report_sections.rule_scope(data)
    if not scope.get("encrypted"):
        bad.append("rule_scope 没带加密标记")
    if "FairPlay" not in scope.get("note", "") or "已解密" not in scope.get("note", ""):
        bad.append("规则适用性说明没收回字符串结论")
    if "包体加密" not in report_sections.rule_scope_short(data):
        bad.append("规则集指纹格没提示包体加密")
    if "包体加密" not in report_sections.ruleset_line(data):
        bad.append("ruleset_line 没提示包体加密")
    view = report_sections.privacy_policy_view(data)
    if not view["empty"] or "加密" not in view["empty_note"] or "不能" not in view["empty_note"]:
        bad.append("加密包的空政策结论没写明「读不到明文 ≠ 没有」")

    eng = RuleEngine(os.path.join(ROOT, "rules"))
    results = eng.run(data)
    summary = eng.summarize(results)

    md = os.path.join(tmp_dir, "enc.md")
    ExportManager.to_markdown(data, results, summary, md)
    if "FairPlay" not in io.open(md, encoding="utf-8").read():
        bad.append("Markdown 没有 FairPlay 说明")

    html_path = os.path.join(tmp_dir, "enc.html")
    HTMLReportGenerator().generate(data, results, summary, html_path)
    if "FairPlay" not in io.open(html_path, encoding="utf-8").read():
        bad.append("HTML 没有 FairPlay 说明")

    docx_path = os.path.join(tmp_dir, "enc.docx")
    ReportGenerator().generate(data, results, summary, docx_path)
    from docx import Document
    if "FairPlay" not in "\n".join(p.text for p in Document(docx_path).paragraphs):
        bad.append("Word 没有 FairPlay 说明")

    pdf_path = os.path.join(tmp_dir, "enc.pdf")
    ExportManager.to_pdf(data, results, summary, pdf_path)
    try:
        import pymupdf
        if "FairPlay" not in "".join(pg.get_text() for pg in pymupdf.open(pdf_path)):
            bad.append("PDF 没有 FairPlay 说明")
    except ImportError:
        pass

    # 3) 不加密 / Android 不许沾上这句
    plain_ipa = os.path.join(tmp_dir, "plain.ipa")
    fx.make_ipa(plain_ipa)
    pdata = IPAScanner(plain_ipa).get_full_report_data()
    if "FairPlay" in report_sections.rule_scope(pdata).get("note", ""):
        bad.append("未加密 IPA 也被写了 FairPlay")
    if "FairPlay" in report_sections.privacy_policy_view(SCAN_DATA)["empty_note"]:
        bad.append("Android 报告出现 FairPlay 字样")
    if report_sections.rule_scope(SCAN_DATA)["note"]:
        bad.append("Android 的规则适用性说明不为空")

    if bad:
        return _record("iOS 加密包降级", False, "；".join(bad))
    return _record("iOS 加密包降级", True,
                   "thin/fat 识别 + 四格式 FairPlay 说明 + Android 不受影响")


# --------------------------------------------------------------------- 8 测试
def check_tests():
    code, out = _run([sys.executable, "-m", "pytest", "-q"])
    last = [l for l in out.strip().splitlines() if "passed" in l or "failed" in l][-1:]
    return _record("全量 pytest", code == 0, (last[0] if last else "")[:120])


def main():
    ap = argparse.ArgumentParser(description="交付包自检")
    ap.add_argument("--expect-version", help="期望版本号，例如 19.3")
    ap.add_argument("--with-tests", action="store_true", help="额外跑一次全量 pytest（几分钟）")
    args = ap.parse_args()

    print("=" * 60)
    print("  交付包自检  %s" % ROOT)
    print("=" * 60)

    check_version(args.expect_version)
    check_numbers()
    check_rule_lock()
    with tempfile.TemporaryDirectory() as td:
        check_reports(td)
        check_section_order(td)
        check_priority_parity(td)
        check_manager_onepager(td)
        check_rule_scope(td)
        check_ios_privacy_three_ways(td)
        check_single_impl(td)
        check_component_version_verdict(td)
        check_ipa_encryption(td)
    if args.with_tests:
        check_tests()

    failed = [r for r in results if not r[1]]
    print("-" * 60)
    if failed:
        print("%s %d/%d 项未通过：" % (FAIL, len(failed), len(results)))
        for name, _, detail in failed:
            print("    - %s %s" % (name, detail))
        return 1
    print("%s 全部 %d 项通过：这包能交付。" % (PASS, len(results)))
    return 0


if __name__ == "__main__":
    sys.exit(main())
