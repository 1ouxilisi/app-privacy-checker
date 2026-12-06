# -*- coding: utf-8 -*-
"""场景化报告包：把同一次扫描的结果按三种读者的需要重新切片。

为什么要重写：旧版这个模块只写一份 `package.json`，把 5 个 PDF 的名字列进去，
文件一个都不生成；内容还是自造的——「合规评分 = 100 - 10×高 - 5×中 - 2×低」、
「等保 8 个类目全部待整改」、「投入预算建议」——这些数字没有任何依据，客户的安全团队
一问权重怎么来的就答不上。这一版把编造的部分全部去掉，只做一件事：

    同一次扫描的真实命中，按监管 / 开发 / 管理三种读法重新排一遍。

三个包（都是目录 + 同名 zip）：

- 监管版 regulatory：检测报告 PDF（主报告，含两枚指纹、P0-P2、权限申请点对照表）
  + 原始数据 JSON + 逐条结果 CSV。监管要的是"报告 + 可独立核算的底稿"，不是五个拆开的 PDF。
- 开发版 developer：findings.json（每条命中的规则、证据、调用点、优先级）
  + fix_list.md（按 P0 → P2 的改法）+ sbom.json（SDK 命中清单）。
- 管理版 manager：dashboard.html（交互看板）+ 汇总.xlsx + 一页纸.pdf（数量级与 P0 清单）。

每个目录里都有一份 README.txt，写清这个包能证明什么、不能证明什么。
不放评分、不放等保结论、不放预算建议——那些要么需要人工审计，要么需要客户业务上下文。
"""
import json
import os
import zipfile
from datetime import datetime
from typing import Dict, List

from scanner.version import __version__
from scanner import priority
from scanner import report_sections

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))

COMMON_CAVEAT = (
    "本包由静态分析生成，只覆盖安装包内的字节证据（Manifest 声明、DEX 方法体、资源、SDK 特征）：\n"
    "  · 命中表示【存在调用点或声明】，不表示运行时一定发生；\n"
    "  · 未命中不表示【没有收集】：加固包、动态下发、H5 与后端行为都不在覆盖范围内；\n"
    "  · 风险等级由证据强度决定，同一条规则在自有代码与混淆类/SDK 里的结论不同，逐条已注明理由。\n"
)


def _write_text(path, text):
    with open(path, "w", encoding="utf-8", newline="\n") as f:
        f.write(text)


def _fingerprint_lines(scan_data):
    art = scan_data.get("artifact") or {}
    rs = scan_data.get("ruleset") or {}
    lines = ["检测对象：%s" % (art.get("file_name") or "-")]
    lines.append("安装包指纹：%s" % (("sha256 " + art["sha256"]) if art.get("sha256") else "未计算"))
    if art.get("size_bytes"):
        lines.append("文件大小：%.1f MB（%d 字节）" % (art["size_bytes"] / 1048576.0, art["size_bytes"]))
    lines.append("规则集指纹：%s" % (("sha256 " + rs["sha256"]) if rs.get("sha256") else "未记录"))
    if rs.get("rules"):
        _scope = "规则集：%d 条规则 / %d 个规则文件" % (rs["rules"], rs.get("rule_files") or 0)
        _short = report_sections.rule_scope_short(scan_data)
        if _short:
            _scope += "（%s）" % _short
        lines.append(_scope)
    lines.append("工具版本：v%s　生成时间：%s" % (
        __version__, datetime.now().strftime("%Y-%m-%d %H:%M:%S")))
    return lines


class ReportPackager:
    def __init__(self, output_dir: str = ""):
        self.output_dir = output_dir or os.path.join(ROOT, "reports")
        os.makedirs(self.output_dir, exist_ok=True)

    # ------------------------------------------------------------------ 总入口
    def build_all(self, scan_data: Dict, results: List, summary: Dict,
                  base_name: str = None) -> Dict:
        """生成三个包，返回 {'base':…, 'dirs': {...}, 'zips': {...}}。"""
        base = base_name or "%s_%s" % (
            (scan_data.get("basic_info") or {}).get("app_name") or "scan",
            datetime.now().strftime("%Y%m%d_%H%M%S"))
        base = "".join(c for c in str(base) if c not in '\\/:*?"<>|')
        root = os.path.join(self.output_dir, base)
        rows = report_sections.priority_rows(results or [], scan_data)

        dirs = {
            "regulatory": self.build_regulatory(scan_data, results, summary, rows,
                                                os.path.join(root, "监管版")),
            "developer": self.build_developer(scan_data, results, summary, rows,
                                              os.path.join(root, "开发版")),
            "manager": self.build_manager(scan_data, results, summary, rows,
                                          os.path.join(root, "管理版")),
        }
        zips = {k: self._zip_dir(v, v + ".zip") for k, v in dirs.items()}
        return {"base": base, "dirs": dirs, "zips": zips}

    # ------------------------------------------------------------------ 监管版
    def build_regulatory(self, scan_data, results, summary, rows, out_dir) -> str:
        os.makedirs(out_dir, exist_ok=True)
        from scanner.export_manager import ExportManager

        ExportManager.to_pdf(scan_data, results, summary, os.path.join(out_dir, "01_检测报告.pdf"))
        ExportManager.to_json(scan_data, results, summary, os.path.join(out_dir, "02_原始数据.json"))
        ExportManager.to_csv(results, os.path.join(out_dir, "03_逐条结果.csv"), scan_data)

        stat = priority.counts(rows)
        readme = ["监管版报告包 · v%s" % __version__, "=" * 46]
        readme.extend(_fingerprint_lines(scan_data))
        readme.append("")
        readme.append("本包内容：")
        readme.append("  01_检测报告.pdf   主报告：汇总、权限申请点对照表、逐条结果与整改顺序（P0/P1/P2）")
        readme.append("  02_原始数据.json  同一份数据，含每条命中的证据级别、调用点与 priority 字段")
        readme.append("  03_逐条结果.csv   逐条命中表，可直接进 Excel 核对")
        readme.append("")
        readme.append("风险分布：高 %d / 中 %d / 低 %d / 提示 %d，合计 %d 项" % (
            summary.get("high", 0), summary.get("medium", 0), summary.get("low", 0),
            summary.get("info", 0), summary.get("total", 0)))
        readme.append("整改顺序：P0 %d 条 / P1 %d 条 / P2 %d 条" % (stat["P0"], stat["P1"], stat["P2"]))
        readme.append("")
        readme.append("这个包能证明什么：")
        readme.append("  · 报告里的每一条都能在 02_原始数据.json 里找到对应条目与证据级别；")
        readme.append("  · 拿同一个安装包算一遍 sha256，能确认报告描述的就是这个包；")
        readme.append("  · 规则集指纹可与工具自带的冻结锁（tools/rule_lock.py status）逐位对齐。")
        readme.append("")
        readme.append("这个包不能证明什么：")
        readme.append(COMMON_CAVEAT)
        readme.append("  本包不含合规评分与等保符合性结论 —— 那需要结合业务场景的人工审计，工具不下这个判断。")
        _write_text(os.path.join(out_dir, "README.txt"), "\n".join(readme))
        return out_dir

    # ------------------------------------------------------------------ 开发版
    def build_developer(self, scan_data, results, summary, rows, out_dir) -> str:
        os.makedirs(out_dir, exist_ok=True)
        by_id = {str(r.get("id")): r for r in (results or [])}

        findings = []
        for row in rows:
            raw = by_id.get(str(row["id"])) or {}
            findings.append({
                "rule_id": row["id"],
                "name": row["name"],
                "risk": row["risk"],
                "priority": row["priority"],
                "priority_reason": row["reason"],
                "action": row["action"],
                "where": row["where"],
                "evidence": raw.get("evidence"),
                "evidence_note": raw.get("evidence_note"),
                "call_sites": [c for c in (raw.get("call_sites") or []) if c],
                "library_call_sites": [c for c in (raw.get("library_call_sites") or []) if c],
                "match_count": raw.get("match_count"),
                "description": raw.get("description"),
                "suggestion": raw.get("suggestion"),
                "legal_basis": raw.get("legal_basis"),
            })
        payload = {
            "tool_version": "v" + __version__,
            "generated_at": datetime.now().isoformat(timespec="seconds"),
            "artifact": scan_data.get("artifact") or {},
            "ruleset": scan_data.get("ruleset") or {},
            "summary": summary,
            "priority_counts": priority.counts(rows),
            "findings": findings,
        }
        _write_text(os.path.join(out_dir, "findings.json"),
                    json.dumps(payload, ensure_ascii=False, indent=2))

        md = ["# 整改清单（按优先级）", ""]
        md.extend("  " + line for line in _fingerprint_lines(scan_data))
        md.append("")
        stat = priority.counts(rows)
        md.append("合计 %d 条：P0 %d / P1 %d / P2 %d。" % (
            len(rows), stat["P0"], stat["P1"], stat["P2"]))
        md.append("")
        for level, title in (("P0", "P0 · 先改这些（改掉就消除）"),
                             ("P1", "P1 · 其次（要么先确认归属，要么有明确落点）"),
                             ("P2", "P2 · 清单项（不紧急，按披露/评估处理）")):
            group = [r for r in rows if r["priority"] == level]
            md.append("## %s（%d 条）" % (title, len(group)))
            md.append("")
            if not group:
                md.append("（无）")
                md.append("")
                continue
            for r in group:
                raw = by_id.get(str(r["id"])) or {}
                md.append("### %s %s（%s）" % (r["id"], r["name"], r["risk"]))
                md.append("- 位置：%s" % (r["where"] or "未落到具体类"))
                md.append("- 为什么是 %s：%s" % (level, r["reason"]))
                md.append("- 动作：%s" % r["action"])
                if raw.get("evidence_note"):
                    md.append("- 证据：%s" % raw["evidence_note"])
                if raw.get("call_sites"):
                    md.append("- 调用点：%s" % "；".join(str(c) for c in raw["call_sites"][:5]))
                if raw.get("suggestion"):
                    md.append("- 建议：%s" % raw["suggestion"])
                md.append("")
        _write_text(os.path.join(out_dir, "fix_list.md"), "\n".join(md))

        sdk_items = [r for r in (results or []) if str(r.get("type")) == "sdk"]
        basic = scan_data.get("basic_info") or {}
        _sec = scan_data.get("security") or {}
        _inv = [{ 
            "type": "library",
            "name": c.get("name") or c.get("package_prefix"),
            "version": c.get("version") or "unknown",
            "properties": [
                {"name": "package_prefix", "value": str(c.get("package_prefix"))},
                {"name": "class_hits", "value": str(c.get("class_hits", 0))},
                {"name": "evidence", "value": "；".join(c.get("evidence") or [])},
                {"name": "scope", "value": "class-descriptor"},
            ],
        } for c in (_sec.get("components") or [])]
        _cves = [{
            "cve": f.get("cve_id"),
            "component": f.get("component"),
            "severity": f.get("severity"),
            "affected_versions": f.get("affected_versions"),
            "fixed_version": f.get("fixed_version"),
            "verdict": f.get("verdict"),
        } for f in ((_sec.get("vulnerabilities") or {}).get("findings") or [])]
        sbom = {
            "bomFormat": "CycloneDX",
            "specVersion": "1.4",
            "version": 1,
            "metadata": {
                "timestamp": datetime.now().isoformat(timespec="seconds"),
                "tools": [{"name": "app-privacy-checker", "version": __version__}],
                "component": {
                    "type": "application",
                    "name": basic.get("package_name") or basic.get("bundle_id") or "unknown",
                },
            },
            "components": [{
                "type": "library",
                "name": r.get("name"),
                "properties": [
                    {"name": "rule_id", "value": str(r.get("id"))},
                    {"name": "evidence", "value": str(r.get("evidence"))},
                    {"name": "scope", "value": "fingerprint-only"},
                ],
            } for r in sdk_items] + _inv,
            "known_cves": _cves,
            "note": ("两类组件来源不同：scope=fingerprint-only 由规则指纹识别，"
                     "scope=class-descriptor 由类描述符包路径反推（边界匹配）。"
                     "两者都只证明安装包里存在该组件，不证明应用调用了它的敏感接口；"
                     "version=unknown 表示未取到版本号，known_cves 里的 CVE 需人工确认是否受影响。"
                     "未识别到的组件不会出现在这里。"),
        }
        _write_text(os.path.join(out_dir, "sbom.json"),
                    json.dumps(sbom, ensure_ascii=False, indent=2))

        readme = ["开发版报告包 · v%s" % __version__, "=" * 46]
        readme.extend(_fingerprint_lines(scan_data))
        readme.append("")
        readme.append("本包内容：")
        readme.append("  findings.json  每条命中的规则、证据级别、调用点、优先级与理由（机器可读）")
        readme.append("  fix_list.md    同一份清单的人读版，按 P0 → P1 → P2 分组，每条写了改法与位置")
        readme.append("  sbom.json      组件清单（CycloneDX 1.4 形状）：规则指纹识别的 SDK + 类描述符反推的库组件，"
                      "附 known_cves（未取到版本号，标 need_version_check）")
        readme.append("")
        readme.append("这个包能证明什么：")
        readme.append("  · findings.json 与报告逐条对应，priority 与 priority_reason 可直接进工单；")
        readme.append("  · 每条 P0 都有 call_sites（自有代码里的具体类/方法），改完可以复扫对比。")
        readme.append("")
        readme.append("这个包不能证明什么：")
        readme.append(COMMON_CAVEAT)
        _write_text(os.path.join(out_dir, "README.txt"), "\n".join(readme))
        return out_dir

    # ------------------------------------------------------------------ 管理版
    def build_manager(self, scan_data, results, summary, rows, out_dir) -> str:
        os.makedirs(out_dir, exist_ok=True)
        from scanner import html_report
        from scanner.export_manager import ExportManager

        html_report.HTMLReportGenerator().generate(
            scan_data, results, summary, os.path.join(out_dir, "dashboard.html"))
        ExportManager.to_excel(scan_data, results, summary,
                              os.path.join(out_dir, "risk_summary.xlsx"))
        self._one_pager(scan_data, results, summary, rows,
                        os.path.join(out_dir, "一页纸.pdf"))

        stat = priority.counts(rows)
        readme = ["管理版报告包 · v%s" % __version__, "=" * 46]
        readme.extend(_fingerprint_lines(scan_data))
        readme.append("")
        readme.append("本包内容：")
        readme.append("  dashboard.html     交互看板（可排序、可按优先级过滤）")
        readme.append("  risk_summary.xlsx  汇总 + 逐条结果两张表")
        readme.append("  一页纸.pdf         数量级与 P0 清单，适合向上汇报")
        readme.append("")
        readme.append("数字：高 %d / 中 %d / 低 %d，合计 %d 项；P0 %d 条 / P1 %d 条 / P2 %d 条。" % (
            summary.get("high", 0), summary.get("medium", 0), summary.get("low", 0),
            summary.get("total", 0), stat["P0"], stat["P1"], stat["P2"]))
        readme.append("")
        readme.append("这个包不能证明什么：")
        readme.append(COMMON_CAVEAT)
        readme.append("  P0 条数不等于【必须停机整改】的条数 —— 它只说明这些命中落在自有代码里、改得动。")
        _write_text(os.path.join(out_dir, "README.txt"), "\n".join(readme))
        return out_dir

    # ------------------------------------------------------------------ 一页纸
    @staticmethod
    def _one_pager(scan_data, results, summary, rows, output_path):
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import ParagraphStyle, getSampleStyleSheet
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.platypus import Paragraph, SimpleDocTemplate, Spacer, Table, TableStyle

        pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
        font = "STSong-Light"
        styles = getSampleStyleSheet()
        h1 = ParagraphStyle("h1", parent=styles["Title"], fontName=font, fontSize=17, leading=24)
        body = ParagraphStyle("body", parent=styles["BodyText"], fontName=font, fontSize=9,
                              leading=14, wordWrap="CJK")
        small = ParagraphStyle("small", parent=body, fontSize=8, leading=11, textColor=colors.grey)

        basic = scan_data.get("basic_info") or {}
        art = scan_data.get("artifact") or {}
        rs = scan_data.get("ruleset") or {}
        stat = priority.counts(rows)
        doc = SimpleDocTemplate(output_path, pagesize=A4,
                                leftMargin=18 * mm, rightMargin=18 * mm,
                                topMargin=18 * mm, bottomMargin=18 * mm,
                                title="App 隐私合规检测 · 一页纸")
        story = [Paragraph("App 隐私合规检测 · 一页纸", h1), Spacer(1, 6)]
        story.append(Paragraph("%s（%s）v%s" % (
            basic.get("app_name", "-"),
            basic.get("package_name", basic.get("bundle_id", "-")),
            basic.get("version_name", basic.get("version", "-"))), body))
        story.append(Paragraph("检测时间 %s　工具 v%s　规则 %s 条" % (
            report_sections.scan_time(scan_data, "%Y-%m-%d %H:%M"),
            __version__, rs.get("rules") or "-"), body))
        story.append(Spacer(1, 8))

        head = [["合计", "高风险", "中风险", "低风险", "P0", "P1", "P2"],
                [str(summary.get("total", 0)), str(summary.get("high", 0)),
                 str(summary.get("medium", 0)), str(summary.get("low", 0)),
                 str(stat["P0"]), str(stat["P1"]), str(stat["P2"])]]
        t = Table(head, colWidths=[26 * mm] * 7)
        t.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDEFEE")),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9CFCC")),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
        ]))
        story.append(t)
        story.append(Spacer(1, 10))

        p0 = [r for r in rows if r["priority"] == "P0"]
        story.append(Paragraph("P0（改掉这一处就消除，共 %d 条）" % len(p0), body))
        story.append(Spacer(1, 4))
        if p0:
            data = [["规则", "问题", "位置"]]
            for r in p0[:12]:
                data.append([str(r["id"]), str(r["name"])[:24], str(r["where"] or "-")[:28]])
            t2 = Table(data, colWidths=[24 * mm, 78 * mm, 70 * mm])
            t2.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), font),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#EDEFEE")),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#C9CFCC")),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ]))
            story.append(t2)
        else:
            story.append(Paragraph("（无）", small))
        story.append(Spacer(1, 10))
        story.append(Paragraph("报告自证：安装包 sha256 %s；规则集 sha256 %s" % (
            (art.get("sha256") or "未计算"), (rs.get("sha256") or "未记录")), small))
        story.append(Paragraph(
            "静态分析结果：命中表示代码里存在调用点或声明，不代表运行时一定发生；"
            "加固包与动态下发不在覆盖范围内。", small))
        doc.build(story)

    # ------------------------------------------------------------------ 打包
    @staticmethod
    def _zip_dir(dir_path, zip_path):
        with zipfile.ZipFile(zip_path, "w", zipfile.ZIP_DEFLATED) as zf:
            for name in sorted(os.listdir(dir_path)):
                p = os.path.join(dir_path, name)
                if os.path.isfile(p):
                    zf.write(p, arcname=os.path.join(os.path.basename(dir_path), name))
        return zip_path


def get_report_packager(output_dir: str = "") -> ReportPackager:
    return ReportPackager(output_dir)
