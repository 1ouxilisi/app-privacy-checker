"""
多格式导出模块
支持 JSON / CSV / Excel 格式导出检测结果
"""
import os
import json
import csv
from datetime import datetime

from scanner.version import __version__ as TOOL_VERSION
from scanner.packer_detector import report_rows as _packer_rows
from scanner import priority
from scanner import permission_view
from scanner import report_sections
from scanner import ruleset

_CONF_CN = {"high": "高", "medium": "中", "low": "低", "unknown": "未评估"}


def _packer(scan_data):
    """加固识别结果（老缓存里没有这个键时返回空 dict，报告按"未评估"处理）"""
    return (scan_data or {}).get("packer") or {}


def _packer_limited(scan_data):
    """静态结论是否受限：True / False / None（未评估）"""
    pk = _packer(scan_data)
    return pk.get("static_complete") if pk else None

_RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules")


def _rule_total(scan_data=None):
    """本次扫描实际用的规则条数。

    优先取 scan_data["ruleset"]["rules"]（CLI 已按 `--rules` 目录算好），
    缺失时才回退到 rules/rules_manifest.json 的全库数——否则用自定义规则集
    扫出来的报告会写成 119 条，与同一页印出的指纹自相矛盾。
    """
    try:
        n = int(((scan_data or {}).get("ruleset") or {}).get("rules") or 0)
        if n:
            return n
    except Exception:
        pass
    try:
        with open(os.path.join(_RULES_DIR, "rules_manifest.json"), "r", encoding="utf-8") as f:
            return int((json.load(f).get("_total") or {}).get("count") or 0)
    except Exception:
        return 0


def _scan_time(scan_data):
    """检测时刻（扫描完成时间）；没有记录时才用当前时刻，不冒充扫描时间。"""
    return report_sections.scan_time(scan_data)


class ExportManager:
    """多格式导出管理器"""

    @staticmethod
    def to_json(scan_data, results, summary, output_path):
        """导出为 JSON 格式"""
        basic = scan_data.get("basic_info", {})
        export_data = {
            "scanned_at": _scan_time(scan_data),
            "export_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + TOOL_VERSION,
            "rule_count": _rule_total(scan_data),
            "rule_scope": report_sections.rule_scope(scan_data),
            "app_info": {
                "app_name": basic.get("app_name", ""),
                "package_name": basic.get("package_name", basic.get("bundle_id", "")),
                "version": basic.get("version_name", basic.get("version", "")),
                "platform": scan_data.get("platform", "android"),
            },
            "artifact": scan_data.get("artifact") or {},
            "ruleset": scan_data.get("ruleset") or {},
            "summary": summary,
            "scan_mode": scan_data.get("scan_mode") or "standard",
            "fast_index": scan_data.get("fast_index"),
            "parse_diagnostics": scan_data.get("parse_diagnostics") or {},
            "packer": {
                "detected": bool(_packer(scan_data).get("detected")),
                "name": _packer(scan_data).get("packer", ""),
                "vendor": _packer(scan_data).get("vendor", ""),
                "confidence": _packer(scan_data).get("confidence", ""),
                "score": _packer(scan_data).get("score", 0),
                "evidence": _packer(scan_data).get("evidence", []),
                "static_complete": _packer_limited(scan_data),
                "note": _packer(scan_data).get("note", ""),
                "metrics": _packer(scan_data).get("metrics", {}),
            },
            "results": [],
        }
        # 组件与硬编码密钥：独立块，不进 summary 的风险统计
        _sec_json = scan_data.get("security")
        if _sec_json:
            export_data["security"] = _sec_json
        prio_by_id = {p["id"]: p for p in
                      report_sections.priority_rows(results, scan_data)
                      if p.get("id")}
        export_data["priority_counts"] = priority.counts(list(prio_by_id.values()))
        for r in results:
            _p = prio_by_id.get(r.get("id")) or {}
            export_data["results"].append({
                "id": r.get("id", ""),
                "name": r.get("name", ""),
                "type": r.get("type", ""),
                "risk_level": r.get("risk_level", ""),
                "risk_level_cn": r.get("risk_level_cn", ""),
                "priority": _p.get("priority", ""),
                "priority_reason": _p.get("reason", ""),
                "priority_action": _p.get("action", ""),
                "description": r.get("description", ""),
                "legal_basis": r.get("legal_basis", ""),
                "suggestion": r.get("suggestion", ""),
                "match_count": r.get("match_count", 0),
                "matched_items": r.get("matched_items", []),
                "evidence": r.get("evidence"),
                "evidence_note": r.get("evidence_note", ""),
                "evidence_source": r.get("evidence_source"),
                "call_sites": r.get("call_sites") or [],
                "library_call_sites": r.get("library_call_sites") or [],
            })
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(export_data, f, ensure_ascii=False, indent=2)
        return output_path

    @staticmethod
    def to_csv(results, output_path, scan_data=None):
        """导出为 CSV 格式。

        scan_data 用来判断加固包：加固包里 P0 一律降 P1（静态结论不完整），
        不传就是按未加固算——同一份结果在 JSON 与 CSV 里优先级会不一样。
        """
        with open(output_path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["编号", "检测项", "类型", "风险等级", "整改优先级", "匹配数", "问题描述", "法规依据", "整改建议"])
            prio_by_id = {p["id"]: p["priority"]
                          for p in report_sections.priority_rows(results, scan_data) if p.get("id")}
            prio_rank = {"P0": 0, "P1": 1, "P2": 2}
            for r in sorted(results, key=lambda x: prio_rank.get(prio_by_id.get(x.get("id")), 9)):
                writer.writerow([
                    r.get("id", ""),
                    r.get("name", ""),
                    r.get("type", ""),
                    r.get("risk_level_cn", ""),
                    prio_by_id.get(r.get("id"), ""),
                    r.get("match_count", 0),
                    r.get("description", ""),
                    r.get("legal_basis", ""),
                    r.get("suggestion", ""),
                ])
        return output_path

    @staticmethod
    def to_excel(scan_data, results, summary, output_path):
        """导出为 Excel 格式（使用 openpyxl）"""
        try:
            from openpyxl import Workbook
            from openpyxl.styles import Font, PatternFill, Alignment, Border, Side
        except ImportError:
            raise ImportError("需要安装 openpyxl: pip install openpyxl")

        basic = scan_data.get("basic_info", {})
        wb = Workbook()

        # 样式定义
        header_font = Font(bold=True, color="FFFFFF", size=11)
        header_fill = PatternFill(start_color="4472C4", end_color="4472C4", fill_type="solid")
        high_fill = PatternFill(start_color="FFC7CE", end_color="FFC7CE", fill_type="solid")
        medium_fill = PatternFill(start_color="FFEB9C", end_color="FFEB9C", fill_type="solid")
        low_fill = PatternFill(start_color="C6EFCE", end_color="C6EFCE", fill_type="solid")
        thin_border = Border(
            left=Side(style="thin"), right=Side(style="thin"),
            top=Side(style="thin"), bottom=Side(style="thin")
        )
        wrap_align = Alignment(wrap_text=True, vertical="top")

        # Sheet1: 汇总
        ws1 = wb.active
        ws1.title = "检测汇总"
        ws1["A1"] = "App 隐私合规检测报告"
        ws1["A1"].font = Font(bold=True, size=16)
        ws1.merge_cells("A1:D1")
        info_rows = [
            ["应用名称", basic.get("app_name", "")],
            ["包名/Bundle ID", basic.get("package_name", basic.get("bundle_id", ""))],
            ["版本", basic.get("version_name", basic.get("version", ""))],
            ["检测时间", _scan_time(scan_data)],
        ]
        # 加固识别：静态结论是否完整，必须在汇总页第一屏就能看到
        info_rows.extend([list(r) for r in _packer_rows(_packer(scan_data))])
        _art = scan_data.get("artifact") or {}
        if _art.get("sha256"):
            info_rows.append(["安装包指纹", "sha256 " + _art["sha256"]])
        if _art.get("size_bytes"):
            info_rows.append(["文件大小", "%.1f MB" % (_art["size_bytes"] / 1048576.0)])
        _rs = scan_data.get("ruleset") or {}
        info_rows.append(["规则集指纹",
                          report_sections.ruleset_line(scan_data)])
        if _packer(scan_data).get("detected"):
            info_rows.append(["加固特征", "；".join(_packer(scan_data).get("evidence", [])[:3])])
        info_rows.extend([
            ["", ""],
            ["风险等级", "数量"],
            ["高风险", summary.get("high", 0)],
            ["中风险", summary.get("medium", 0)],
            ["低风险", summary.get("low", 0)],
            ["提示", summary.get("info", 0)],
            ["合计", summary.get("total", 0)],
        ])
        for i, row in enumerate(info_rows, start=3):
            ws1.cell(row=i, column=1, value=row[0])
            ws1.cell(row=i, column=2, value=row[1])
        ws1.column_dimensions["A"].width = 20
        ws1.column_dimensions["B"].width = 40

        # Sheet2: 详细结果
        ws2 = wb.create_sheet("详细结果")
        headers = ["编号", "检测项", "类型", "风险等级", "整改优先级", "匹配数", "证据（前 3 条）",
                   "问题描述", "法规依据", "整改建议"]
        for col, h in enumerate(headers, start=1):
            cell = ws2.cell(row=1, column=col, value=h)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = thin_border

        prio_rows = report_sections.priority_rows(results, scan_data)
        prio_by_id = {p["id"]: p for p in prio_rows if p.get("id")}
        # 整改清单与详细结果都按优先级优先排：客户打开第一页就看到先动哪条
        prio_rank = {"P0": 0, "P1": 1, "P2": 2}
        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sorted_results = sorted(
            results, key=lambda x: (prio_rank.get((prio_by_id.get(x.get("id")) or {}).get("priority"), 9),
                                    risk_order.get(x.get("risk_level", "info"), 99)))

        for row_idx, r in enumerate(sorted_results, start=2):
            values = [
                r.get("id", ""), r.get("name", ""), r.get("type", ""),
                r.get("risk_level_cn", ""),
                (prio_by_id.get(r.get("id")) or {}).get("priority", ""),
                r.get("match_count", 0),
                "；".join(str(x) for x in (r.get("matched_items") or [])[:3]),
                r.get("description", ""), r.get("legal_basis", ""), r.get("suggestion", ""),
            ]
            fill = None
            risk = r.get("risk_level", "")
            if risk == "high":
                fill = high_fill
            elif risk == "medium":
                fill = medium_fill
            elif risk == "low":
                fill = low_fill

            for col, val in enumerate(values, start=1):
                cell = ws2.cell(row=row_idx, column=col, value=val)
                cell.border = thin_border
                cell.alignment = wrap_align
                if fill and col == 4:
                    cell.fill = fill

        col_widths = [12, 25, 12, 10, 10, 8, 45, 40, 30, 40]
        for i, w in enumerate(col_widths, start=1):
            ws2.column_dimensions[chr(64 + i)].width = w

        # Sheet3: 整改清单
        ws3 = wb.create_sheet("整改清单")
        ws3.cell(row=1, column=1, value="序号").font = header_font
        ws3.cell(row=1, column=2, value="整改优先级").font = header_font
        ws3.cell(row=1, column=3, value="风险等级").font = header_font
        ws3.cell(row=1, column=4, value="问题").font = header_font
        ws3.cell(row=1, column=5, value="整改建议").font = header_font
        ws3.cell(row=1, column=6, value="整改状态").font = header_font
        for col in range(1, 7):
            ws3.cell(row=1, column=col).fill = header_fill
            ws3.cell(row=1, column=col).border = thin_border

        idx = 1
        for r in sorted_results:
            if r.get("suggestion"):
                prio = (prio_by_id.get(r.get("id")) or {})
                ws3.cell(row=idx + 1, column=1, value=idx).border = thin_border
                ws3.cell(row=idx + 1, column=2, value=prio.get("priority", "")).border = thin_border
                ws3.cell(row=idx + 1, column=3, value=r.get("risk_level_cn", "")).border = thin_border
                ws3.cell(row=idx + 1, column=4, value=r.get("name", "")).border = thin_border
                ws3.cell(row=idx + 1, column=5, value=r.get("suggestion", "")).border = thin_border
                ws3.cell(row=idx + 1, column=6, value="待整改").border = thin_border
                idx += 1

        ws3.column_dimensions["A"].width = 8
        ws3.column_dimensions["B"].width = 12
        ws3.column_dimensions["C"].width = 10
        ws3.column_dimensions["D"].width = 25
        ws3.column_dimensions["E"].width = 50
        ws3.column_dimensions["F"].width = 12

        # Sheet4: 组件与密钥 —— 口径、证据、待确认结论都放在同一页，
        # 因为这张表是唯一能让客户自己拿类名去 APK 里复核的地方。
        sec = scan_data.get("security") or {}
        if sec:
            ws4 = wb.create_sheet("组件与密钥")
            ws4["A1"] = "组件与硬编码密钥（可复核 · 不并入高/中/低风险统计）"
            ws4["A1"].font = Font(bold=True, size=14)
            ws4.merge_cells("A1:E1")
            _db = sec.get("db") or {}
            _vu = sec.get("vulnerabilities") or {}
            _hs = sec.get("hardcoded_secrets") or {}
            ws4["A2"] = ("组件按类描述符包路径边界匹配；库内 CVE 全部需版本确认，"
                         "confirmed_affected=%s；密钥只报模式命中并打码。"
                         "本地库 %s：%d 组件 / %d 条 CVE；本次扫过 %d 个类描述符。"
                         % (_vu.get("confirmed_affected", 0), _db.get("version", ""),
                            _db.get("components", 0), _db.get("cves", 0),
                            sec.get("classes_scanned", 0)))
            ws4["A2"].alignment = Alignment(wrap_text=True, vertical="top")
            ws4.merge_cells("A2:E2")
            ws4.row_dimensions[2].height = 46

            def _block(start_row, title, headers, rows, widths):
                ws4.cell(row=start_row, column=1, value=title).font = Font(bold=True, size=11)
                hr = start_row + 1
                for col, h in enumerate(headers, start=1):
                    cell = ws4.cell(row=hr, column=col, value=h)
                    cell.font = header_font
                    cell.fill = header_fill
                    cell.alignment = Alignment(horizontal="center", vertical="center")
                    cell.border = thin_border
                for i, row in enumerate(rows, start=hr + 1):
                    for col, val in enumerate(row, start=1):
                        cell = ws4.cell(row=i, column=col, value=val)
                        cell.border = thin_border
                        cell.alignment = wrap_align
                for col, w in enumerate(widths, start=1):
                    ws4.column_dimensions[chr(64 + col)].width = w
                return hr + len(rows) + 2

            comps = sec.get("components") or []
            r = _block(
                4, "一、组件清单（类描述符命中）",
                ["组件", "包前缀", "语言", "命中类数", "库内 CVE"],
                [[c.get("name", ""), c.get("package_prefix", ""), c.get("language", ""),
                  c.get("class_hits", 0), c.get("cve_count", 0)] for c in comps]
                or [[(sec.get("components_note") if sec.get("components_applicable") is False
                      else "未匹配到漏洞库中的组件"), "", "", 0, 0]],
                [26, 34, 10, 12, 10],
            )
            _sdk = sec.get("sdk_fingerprints") or {}
            r = _block(
                r, "二、规则侧 SDK 指纹（只证明包内有该类，无 CVE 关联，不在本地漏洞库覆盖范围）",
                ["SDK", "规则编号", "风险等级", "证据级别", "命中说明"],
                [[(i or {}).get("label", ""), (i or {}).get("rule_id", ""),
                  (i or {}).get("risk", ""), (i or {}).get("evidence", ""),
                  (i or {}).get("evidence_note", "")]
                 for i in (_sdk.get("items") or [])]
                or [["未识别到 SDK 指纹", "", "", "", ""]],
                [26, 14, 12, 12, 56],
            )
            cve_rows = [
                [f.get("cve_id", ""), f.get("component", ""), f.get("severity", ""),
                 f.get("affected_versions", ""), f.get("fixed_version", ""),
                 "需版本确认（不计入风险统计）"]
                for f in (_vu.get("findings") or [])
            ]
            r = _block(
                r, "三、库内 CVE（组件在包内已确认；未取到版本号，不能断言受其影响）",
                ["CVE", "组件", "严重度", "影响版本", "修复版本", "判定"],
                cve_rows or [["无（未匹配到组件，或组件在库内无 CVE）", "", "", "", "", ""]],
                [18, 26, 10, 22, 14, 28],
            )
            _block(
                r, "四、硬编码密钥模式（值已打码，是否有效需人工确认）",
                ["类型", "名称", "严重度", "打码值", "长度"],
                [[f.get("type", ""), f.get("name", ""), f.get("severity", ""),
                  f.get("masked_value", ""), f.get("length", 0)]
                 for f in (_hs.get("findings") or [])]
                or [["未命中凭据类模式", "", "", "", 0]],
                [18, 26, 10, 32, 8],
            )

        wb.save(output_path)
        return output_path

    @staticmethod
    def to_markdown(scan_data, results, summary, output_path):
        """导出为 Markdown 格式（便于贴进工单/文档系统）"""
        basic = scan_data.get("basic_info", {})
        lines = []

        def mdc(v):
            return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")

        lines.append("# App 隐私合规检测报告")
        lines.append("")
        lines.append("## " + report_sections.heading("app_info"))
        lines.append("")
        lines.append("| 项 | 值 |")
        lines.append("|---|---|")
        lines.append("| 应用名称 | %s |" % basic.get("app_name", ""))
        lines.append("| 包名 / Bundle ID | %s |" % basic.get("package_name", basic.get("bundle_id", "")))
        lines.append("| 版本 | %s |" % basic.get("version_name", basic.get("version", "")))
        lines.append("| 检测时间 | %s |" % _scan_time(scan_data))
        lines.append("| 工具版本 | v%s |" % TOOL_VERSION)
        lines.append("| 规则条数 | %s |" % report_sections.rule_count_text(scan_data))
        lines.append("| 扫描模式 | %s |" % (scan_data.get("scan_mode") or "standard"))
        for k, v in _packer_rows(_packer(scan_data)):
            lines.append("| %s | %s |" % (k, v))
        lines.append("")
        _scope_note = report_sections.rule_scope_note(scan_data)
        if _scope_note:
            lines.append("> 规则适用性：%s" % _scope_note)
            lines.append("")
        if _packer_limited(scan_data) is False:
            lines.append("> **结论受限**：%s" % (_packer(scan_data).get("note") or ""))
            for e in _packer(scan_data).get("evidence", [])[:4]:
                lines.append(">")
                lines.append("> - %s" % e)
            lines.append("")
        elif _packer(scan_data).get("coverage_gaps"):
            lines.append("> 未纳入扫描的代码容器：%s" % "；".join(
                str(x) for x in _packer(scan_data)["coverage_gaps"][:3]))
            lines.append("")
        lines.append("## " + report_sections.heading("summary"))
        lines.append("")
        lines.append("| 高风险 | 中风险 | 低风险 | 提示 | 合计 |")
        lines.append("|---|---|---|---|---|")
        lines.append("| %s | %s | %s | %s | %s |" % (
            summary.get("high", 0), summary.get("medium", 0), summary.get("low", 0),
            summary.get("info", 0), summary.get("total", 0)))
        lines.append("")
        lines.append("## " + report_sections.heading("details"))
        lines.append("")
        lines.append("| 编号 | 检测项 | 类型 | 风险 | 匹配数 | 证据（前 3 条） | 调用点（应用自有代码） | 法规依据 | 整改建议 |")
        lines.append("|---|---|---|---|---|---|---|---|---|")
        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        for r in sorted(results, key=lambda x: risk_order.get(x.get("risk_level", "info"), 99)):
            def cell(v):
                return str(v or "").replace("|", "\\|").replace("\n", " ")
            ev = "；".join(str(x).replace("`", "") for x in (r.get("matched_items") or [])[:3])
            # 调用点：给出"应用自有代码里的调用方类"，这是复核结论的唯一抓手；
            # 只有依赖库调用时如实写"仅依赖库"，不冒充应用行为。
            sites = [str(c).strip("L;").replace("/", ".") for c in (r.get("call_sites") or [])[:2]]
            if not sites and r.get("library_call_sites"):
                sites = ["仅依赖库：" + str(r["library_call_sites"][0]).strip("L;").replace("/", ".")]
            note = str(r.get("evidence_note") or "")
            if note and not sites:
                # 没有自有调用点时，把"为什么这么定级"直接写进这一格，避免客户只看到结论
                sites = [note]
            elif note and r.get("evidence") == "identified":
                sites = sites + [note]
            lines.append("| %s | %s | %s | %s | %s | %s | %s | %s | %s |" % (
                cell(r.get("id")), cell(r.get("name")), cell(r.get("type")),
                cell(r.get("risk_level_cn")), r.get("match_count", 0), cell(ev),
                cell("；".join(sites)), cell(r.get("legal_basis")), cell(r.get("suggestion"))))
        lines.append("")

        # 三、组件与硬编码密钥：报告里的"有没有这个库/有没有写死的凭据"必须能自己核对，
        # 所以组件带上库名前缀（客户可拿类名去 APK 里验），CVE 全部标明"需版本确认"。
        # 四、声明权限清单：Manifest 事实，与「谁在申请」分两节
        _perms = report_sections.declared_permissions(scan_data)
        lines.append("## %s（%d）" % (report_sections.heading("permissions"), len(_perms)))
        lines.append("")
        if _perms:
            for _p in _perms:
                lines.append("- %s" % mdc(_p))
        else:
            lines.append("未检测到声明权限。")
        lines.append("")

        # 五、权限申请点对照表
        _pmap = report_sections.permission_map_rows(scan_data, results)
        lines.append("## %s（%d）" % (report_sections.heading("perm_map"), len(_pmap)))
        lines.append("")
        if _pmap:
            lines.append("| 权限 | 风险 | 证据级别 | 申请 / 引用的类（前 2 个） | 归属 |")
            lines.append("|---|---|---|---|---|")
            for _row in _pmap:
                lines.append("| %s | %s | %s | %s | %s |" % (
                    mdc(" / ".join(_row.get("perms") or [])),
                    mdc({"high": "高", "medium": "中", "low": "低"}.get(
                        _row.get("risk"), _row.get("risk") or "—")),
                    mdc(_row.get("level")),
                    mdc("；".join((_row.get("classes") or [])[:2]) or "—"),
                    mdc("、".join(report_sections._displayed_origins(_row)) or "—")))
        else:
            lines.append("结果里没有权限类条目。")
        lines.append("")

        # 六、隐私政策文件检测（文件 / 链接 / 文本提及三栏，同一视图）
        _pp = report_sections.privacy_policy_view(scan_data)
        lines.append("## " + report_sections.heading("privacy_policy"))
        lines.append("")
        if _pp["empty"]:
            lines.append(_pp["empty_note"])
            lines.append("")
        else:
            if _pp["files"]:
                lines.append("包内文件（%d 个）：" % len(_pp["files"]))
                lines.append("")
                for _f in _pp["files"]:
                    lines.append("- %s" % mdc(_f))
                lines.append("")
            if _pp["urls"]:
                lines.append("字符串中的隐私政策 / 协议链接（%d 个）：" % len(_pp["urls"]))
                lines.append("")
                for _u in _pp["urls"][:5]:
                    lines.append("- %s" % mdc(_u))
                lines.append("")
            if _pp["mentions"]:
                lines.append("出现政策 / 协议措辞的文本（%d 条，已截断）：" % len(_pp["mentions"]))
                lines.append("")
                for _m in _pp["mentions"][:5]:
                    lines.append("- %s" % mdc(_m))
                lines.append("")
            lines.append("> 这三栏只证明包里有没有提过政策，不评价政策内容是否合规。")
            lines.append("")

        # 七、整改建议汇总（前面先给整改顺序：Word/HTML/PDF 都有这一块，Markdown 不能缺）
        _prio_rows = report_sections.priority_rows(results, scan_data)
        _prio_stat = report_sections.priority_stat(results, scan_data)
        _rem = report_sections.remediation_rows(results, scan_data)
        lines.append("### 整改顺序（P0 %d / P1 %d / P2 %d）" % (
            _prio_stat.get("P0", 0), _prio_stat.get("P1", 0), _prio_stat.get("P2", 0)))
        lines.append("")
        lines.append("> 风险等级说有多严重，这一节说先动哪。排序只用两件已确定的事实："
                     "调用点是否落在应用自有代码里、规则本身给的风险等级，不新增任何判定。"
                     "P0 = 高风险且能指到具体调用，改掉那一处就消除；"
                     "P1 = 需先确认调用方，或中风险但有明确落点；"
                     "P2 = 归不到自有代码，或属组件/权限存在性判断。")
        lines.append("")
        _p0_rows = [r for r in _prio_rows if r.get("priority") == "P0"]
        if _p0_rows:
            lines.append("| 编号 | 检测项 | 证据落点 |")
            lines.append("|---|---|---|")
            for _r in _p0_rows[:8]:
                lines.append("| %s | %s | %s |" % (
                    mdc(_r.get("id")), mdc(_r.get("name")), mdc(_r.get("where") or "-")))
        else:
            lines.append("本包没有 P0：高风险项为 0，或高风险项的调用方还没落到自有代码，"
                         "先看 P1 条目（共 %d 条）。" % _prio_stat.get("P1", 0))
        lines.append("")
        lines.append("## %s（%d）" % (report_sections.heading("remediation"), len(_rem)))
        lines.append("")
        if _rem:
            for _i, _r in enumerate(_rem, 1):
                _badge = "[%s] " % _r["priority"] if _r.get("priority") else ""
                lines.append("%d. %s[%s] %s：%s" % (
                    _i, _badge, mdc(_r["risk"]), mdc(_r["name"]), mdc(_r["suggestion"])))
        else:
            lines.append("暂无整改建议。")
        lines.append("")

        # 八、组件与硬编码密钥：没有 security 块也要出章——四格式章节数必须一样
        sec = scan_data.get("security") or {}
        lines.append("## " + report_sections.heading("components"))
        lines.append("")
        if not sec:
            lines.append("本次扫描未提供组件数据（security 块缺失）：组件与硬编码密钥"
                         "维度没有结果，不代表包内没有第三方组件。")
            lines.append("")
        else:
                _db = sec.get("db") or {}
                _vu = sec.get("vulnerabilities") or {}
                _hs = sec.get("hardcoded_secrets") or {}

                def mcell(v):
                    return str(v if v is not None else "").replace("|", "\\|").replace("\n", " ")

                lines.append("> 组件按类描述符包路径边界匹配（非子串）；库内 CVE 全部列为**需版本确认**，"
                             "`confirmed_affected=%s`，不计入上面的高/中/低风险统计；"
                             "密钥只报模式命中并打码。本地漏洞库 %s：%d 组件 / %d 条 CVE；"
                             "本次扫过 %d 个类描述符。"
                             % (_vu.get("confirmed_affected", 0), _db.get("version", ""),
                                _db.get("components", 0), _db.get("cves", 0),
                                sec.get("classes_scanned", 0)))
                lines.append("")
                comps = sec.get("components") or []
                if comps:
                    lines.append("| 组件 | 包前缀 | 语言 | 命中类数 | 库内 CVE |")
                    lines.append("|---|---|---|---|---|")
                    for c in comps:
                        lines.append("| %s | %s | %s | %s | %s |" % (
                            mcell(c.get("name")), mcell(c.get("package_prefix")),
                            mcell(c.get("language")), c.get("class_hits", 0), c.get("cve_count", 0)))
                else:
                    if sec.get("components_applicable") is False:
                        lines.append(sec.get("components_note") or "本节对当前平台不适用。")
                    else:
                        lines.append("未匹配到漏洞库中的组件（不等于包内没有第三方库，"
                                     "只说明没有库内这批包前缀）。")
                lines.append("")
                _sdk = sec.get("sdk_fingerprints") or {}
                if _sdk.get("count"):
                    _sdk_labels = "、".join(str((i or {}).get("label") or "")
                                           for i in (_sdk.get("items") or [])[:12])
                    if _sdk.get("count", 0) > 12:
                        _sdk_labels += " 等 %d 个" % _sdk.get("count", 0)
                    lines.append("**规则侧 SDK 指纹 %d 个**：%s。这类指纹只证明包内有该 SDK 的类，"
                                 "不在本地漏洞库（%d 组件）覆盖范围内，没有 CVE 关联，"
                                 "也不能据此断言调用了其敏感接口。"
                                 % (_sdk.get("count", 0), _sdk_labels,
                                    _db.get("components", 0) or 0))
                    lines.append("")
                cves = _vu.get("findings") or []
                if cves:
                    lines.append("**库内 CVE（组件在包内已确认；未取到版本号，不能断言受其影响）**")
                    lines.append("")
                    lines.append("| CVE | 组件 | 严重度 | 影响版本 | 修复版本 |")
                    lines.append("|---|---|---|---|---|")
                    for f in cves:
                        lines.append("| %s | %s | %s | %s | %s |" % (
                            mcell(f.get("cve_id")), mcell(f.get("component")), mcell(f.get("severity")),
                            mcell(f.get("affected_versions")), mcell(f.get("fixed_version"))))
                    if _vu.get("truncated"):
                        lines.append("")
                        lines.append("> 另有 %d 条未列出（单节上限 %d 条）。" % (
                            _vu.get("truncated"), len(cves)))
                    lines.append("")
                secrets = _hs.get("findings") or []
                if secrets:
                    lines.append("**硬编码密钥模式（值已打码，是否有效需人工确认）**")
                    lines.append("")
                    lines.append("| 类型 | 名称 | 严重度 | 打码值 | 长度 |")
                    lines.append("|---|---|---|---|---|")
                    for f in secrets:
                        lines.append("| %s | %s | %s | %s | %s |" % (
                            mcell(f.get("type")), mcell(f.get("name")), mcell(f.get("severity")),
                            mcell(f.get("masked_value")), f.get("length", 0)))
                else:
                    lines.append("硬编码密钥：未命中凭据类模式（弱信号如邮箱、内部 URL 已过滤，"
                                 "丢弃 %s 条）。" % _hs.get("dropped_weak_patterns", 0))
                lines.append("")

        # 九、OWASP Mobile Top 10 映射：逐类给命中与依据，不是整表「需人工确认」
        lines.append("## " + report_sections.heading("owasp"))
        lines.append("")
        lines.append("> " + report_sections.OWASP_BASIS)
        lines.append("")
        lines.append("| 编号 | 风险名称 | 状态 | 依据 |")
        lines.append("|---|---|---|---|")
        for _o in report_sections.owasp_rows(scan_data, results):
            lines.append("| %s | %s | %s | %s |" % (
                mdc(_o["code"]), mdc(_o["name"]), mdc(_o["status"]), mdc(_o["detail"])))
        lines.append("")

        # 十、免责声明
        lines.append("## " + report_sections.heading("disclaimer"))
        lines.append("")
        lines.append(report_sections.disclaimer_text("App 隐私合规检测工具", TOOL_VERSION, scan_data))
        lines.append("")

        lines.append("> 本报告为静态代码扫描结论：命中表示代码中存在调用点或声明，不代表运行时实际发生。")
        with open(output_path, "w", encoding="utf-8") as f:
            f.write("\n".join(lines))
        return output_path

    @staticmethod
    def to_pdf(scan_data, results, summary, output_path):
        """导出为 PDF 格式（reportlab + STSong-Light 中文字体，无需外部字体文件）"""
        from reportlab.lib import colors
        from reportlab.lib.pagesizes import A4
        from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
        from reportlab.lib.units import mm
        from reportlab.pdfbase import pdfmetrics
        from reportlab.pdfbase.cidfonts import UnicodeCIDFont
        from reportlab.platypus import (SimpleDocTemplate, Paragraph, Spacer, Table,
                                        TableStyle, PageBreak)

        pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
        font = "STSong-Light"

        basic = scan_data.get("basic_info", {})
        styles = getSampleStyleSheet()
        h1 = ParagraphStyle("h1", parent=styles["Title"], fontName=font, fontSize=20, leading=28)
        h2 = ParagraphStyle("h2", parent=styles["Heading2"], fontName=font, fontSize=13, leading=20,
                            spaceBefore=10, spaceAfter=6)
        body = ParagraphStyle("body", parent=styles["BodyText"], fontName=font, fontSize=9,
                             leading=14, wordWrap="CJK")
        small = ParagraphStyle("small", parent=body, fontSize=8, leading=11, textColor=colors.grey)

        doc = SimpleDocTemplate(output_path, pagesize=A4,
                                leftMargin=18 * mm, rightMargin=18 * mm,
                                topMargin=18 * mm, bottomMargin=18 * mm,
                                title="App 隐私合规检测报告")

        def _footer(canv, doc_):
            canv.saveState()
            canv.setFont(font, 8)
            canv.setFillColor(colors.grey)
            canv.drawString(18 * mm, 11 * mm, "App 隐私合规检测报告 · v%s · 静态分析结果，不含运行时证据" % TOOL_VERSION)
            canv.drawRightString(A4[0] - 18 * mm, 11 * mm, "第 %d 页" % canv.getPageNumber())
            canv.restoreState()

        story = []
        story.append(Paragraph("App 隐私合规检测报告", h1))
        story.append(Spacer(1, 6))
        story.append(Paragraph(report_sections.heading("app_info"), h2))
        story.append(Paragraph("应用：%s　包名：%s　版本：%s" % (
            basic.get("app_name", "-"),
            basic.get("package_name", basic.get("bundle_id", "-")),
            basic.get("version_name", basic.get("version", "-"))), body))
        story.append(Paragraph("检测时间：%s　工具版本：v%s　规则条数：%s　扫描模式：%s" % (
            _scan_time(scan_data), TOOL_VERSION,
            report_sections.rule_count_text(scan_data),
            scan_data.get("scan_mode") or "standard"), body))
        story.append(Spacer(1, 10))

        # 加固包：结论必须先降级，再谈命中。放在第一屏，不与汇总数字并列。
        if _packer_limited(scan_data) is False:
            pk = _packer(scan_data)
            warn_style = ParagraphStyle("warn", parent=body, fontSize=8.6, leading=13.5,
                                        textColor=colors.HexColor("#7A2E0E"))
            head = ("<b>结论受限：该安装包已加固（%s，置信度 %s）</b>"
                    "——业务代码可能在运行时才解密，本次静态扫描覆盖的是壳层与未被加密的部分。"
                    % (pk.get("packer") or "未知壳/动态加载",
                       _CONF_CN.get(pk.get("confidence"), "-")))
            ev = "；".join([str(x) for x in (pk.get("evidence") or [])[:3]])
            body_txt = head + ("<br/>依据：%s" % ev if ev else "")
            body_txt += ("<br/>含义：不能依据本报告的“未命中”判断该应用未收集某类信息；"
                         "需要完整结论请配合脱壳或运行时抓包。")
            box = Table([[Paragraph(body_txt, warn_style)]], colWidths=[174 * mm])
            box.setStyle(TableStyle([
                ("BACKGROUND", (0, 0), (-1, -1), colors.HexColor("#FFF3E9")),
                ("BOX", (0, 0), (-1, -1), 0.8, colors.HexColor("#D9731A")),
                ("LEFTPADDING", (0, 0), (-1, -1), 8),
                ("RIGHTPADDING", (0, 0), (-1, -1), 8),
                ("TOPPADDING", (0, 0), (-1, -1), 7),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 7),
            ]))
            story.append(box)
            story.append(Spacer(1, 10))

        diag = scan_data.get("parse_diagnostics") or {}
        fx = (scan_data.get("fast_index") or {}).get("stats") or scan_data.get("fast_index") or {}
        is_fast = scan_data.get("scan_mode") == "fast-large"
        scope = [
            ["解析模式", "fast-large（快速索引，不解析字节码）" if is_fast
             else "standard（androguard 全量解析）"],
            ["规则条数", report_sections.rule_count_text(scan_data)],
        ]
        _art = scan_data.get("artifact") or {}
        if _art.get("sha256"):
            scope.append(["安装包指纹", "sha256 %s" % _art["sha256"]])
        if _art.get("size_bytes"):
            scope.append(["文件大小", "%.1f MB（%d 字节）" % (
                _art["size_bytes"] / 1048576.0, _art["size_bytes"])])
        _rs = scan_data.get("ruleset") or {}
        scope.append(["规则集指纹",
                      report_sections.ruleset_line(scan_data)])
        scope.extend([[k, v] for k, v in _packer_rows(_packer(scan_data))])
        scope.extend([
            ["DEX 文件数", str(diag.get("dex_files", fx.get("dex_files", "-")))],
            ["解析类数", str(diag.get("classes", fx.get("classes", "-")))],
        ])
        if is_fast and fx.get("method_table"):
            scope.append(["方法表总条数（method_ids）", str(fx.get("method_table"))])
            scope.append(["参与匹配的方法数（规则预筛后）", str(fx.get("methods_kept", "-"))])
        else:
            scope.append(["参与匹配的方法数", str(diag.get("methods", fx.get("methods_kept", "-")))])
        if is_fast and fx.get("string_table"):
            scope.append(["字符串表总条数（string_ids）", str(fx.get("string_table"))])
            scope.append(["参与匹配的字符串数（规则预筛后）", str(fx.get("strings_kept", "-"))])
        else:
            scope.append(["参与匹配的字符串数", str(diag.get("strings", fx.get("strings_kept", "-")))])
        scope.append(["解析异常条数", str(diag.get("parse_errors", 0))])
        story.append(Paragraph("<b>扫描范围与规则集（可复核）</b>", body))
        st = Table([[Paragraph("<b>%s</b>" % k, body), Paragraph(v, body)] for k, v in scope],
                   colWidths=[46 * mm, 128 * mm])
        st.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
            ("BACKGROUND", (0, 0), (0, -1), colors.HexColor("#F2F5FA")),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(st)
        _scope_note = report_sections.rule_scope_note(scan_data)
        if _scope_note:
            story.append(Spacer(1, 4))
            story.append(Paragraph(_scope_note, small))
        story.append(Spacer(1, 6))
        _gaps = _packer(scan_data).get("coverage_gaps") or []
        if _gaps:
            story.append(Paragraph(
                "未纳入扫描的代码容器：%s。这些容器由应用在运行时自行加载，"
                "DEX 静态扫描覆盖不到；如需结论完整，可单独提交该容器或做运行时采集。"
                % "；".join(str(x) for x in _gaps[:3]).replace("&", "&amp;").replace("<", "&lt;"),
                small))
            story.append(Spacer(1, 4))
        if is_fast:
            story.append(Paragraph(
                "方法为何远少于方法表：fast-large 不解析字节码，先用全部 api / code 规则（含"
                "“调用但未声明权限”的 api 模式）与全部 string 规则的字面量合成两个并集正则，"
                "对 method_ids / string_ids 各筛一遍，命中的才进入规则匹配。“参与匹配”就是这个"
                "预筛后的集合，因此天然小于方法表总数。<b>预筛是按规则全集生成的，不是抽样</b>："
                "任何能被规则命中的条目都必然通过预筛，不存在“筛掉就漏报”。", small))
            story.append(Spacer(1, 4))
        story.append(Paragraph(
            "复核方法：同一条命中的规则 ID 在 JSON 报告的 results[].rule_id 里逐条可查；"
            "parse_errors 为 0 表示解析过程没有静默丢类。", small))
        story.append(PageBreak())

        # 声明权限清单：Manifest 事实，与「谁在申请」分成两节，避免把声明当采集
        _declared = [p.get("name") if isinstance(p, dict) else p
                     for p in (scan_data.get("permissions") or [])]
        _declared = [str(p) for p in _declared if p]
        story.append(PageBreak())

        story.append(Paragraph("二、检测结果汇总", h2))
        sum_rows = [["高风险", "中风险", "低风险", "提示", "合计"],
                    [str(summary.get("high", 0)), str(summary.get("medium", 0)),
                     str(summary.get("low", 0)), str(summary.get("info", 0)),
                     str(summary.get("total", 0))]]
        t = Table(sum_rows, colWidths=[32 * mm] * 5)
        t.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.5, colors.HexColor("#BFBFBF")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(t)
        story.append(Paragraph("说明：命中表示静态代码中存在调用点或声明，不代表运行时实际发生。", small))
        story.append(Spacer(1, 8))

        # 整改顺序：风险等级说“多严重”，这一节说“先动哪一条”
        prio_rows = report_sections.priority_rows(results, scan_data)
        prio_stat = priority.counts(prio_rows)
        story.append(Paragraph(
            "整改顺序：P0 <b>%d</b> 条 / P1 <b>%d</b> 条 / P2 <b>%d</b> 条"
            % (prio_stat.get("P0", 0), prio_stat.get("P1", 0), prio_stat.get("P2", 0)), body))
        story.append(Paragraph(
            "排序只用两件已确定的事实：调用点是否落在应用自有代码里、规则本身给的风险等级，不新增任何判定。"
            "P0 = 高风险且能指到具体调用，改掉那一处就消除；P1 = 需先确认调用方，或中风险但有明确落点；"
            "P2 = 归不到自有代码，或属组件/权限存在性判断，没有“改这个调用”的说法。", small))
        p0_rows = [r for r in prio_rows if r["priority"] == "P0"]
        prio_by_id = {r["id"]: r["priority"] for r in prio_rows if r.get("id")}
        if p0_rows:
            prows = [[Paragraph("<b>%s</b>" % h, body) for h in ("编号", "检测项", "证据落点")]]
            for r in p0_rows[:8]:
                prows.append([Paragraph(str(r.get("id") or ""), body),
                              Paragraph((r.get("name") or "").replace("&", "&amp;"), body),
                              Paragraph((str(r.get("where") or "-")).replace("&", "&amp;"), small)])
            pt = Table(prows, colWidths=[24 * mm, 60 * mm, 90 * mm], repeatRows=1)
            pt.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), font),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#B3261E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(pt)
        else:
            story.append(Paragraph(
                "本包没有 P0：高风险项为 0，或高风险项的调用方还没落到自有代码，先看 P1 条目（共 %d 条）。"
                % prio_stat.get("P1", 0), small))
        story.append(Spacer(1, 8))

        story.append(PageBreak())

        story.append(Paragraph(report_sections.heading("details"), h2))
        header = ["编号 / 命中", "检测项与证据", "风险", "法规依据 / 整改建议"]
        risk_color = {"high": colors.HexColor("#C00000"), "medium": colors.HexColor("#C55A11"),
                      "low": colors.HexColor("#7F7F7F"), "info": colors.HexColor("#7F7F7F")}
        rows = [[Paragraph("<b>%s</b>" % h, body) for h in header]]
        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        for r in sorted(results, key=lambda x: risk_order.get(x.get("risk_level", "info"), 99)):
            detail = "<b>%s</b><br/>%s" % (
                (r.get("legal_basis") or "-").replace("&", "&amp;").replace("<", "&lt;"),
                (r.get("suggestion") or "").replace("&", "&amp;").replace("<", "&lt;"))
            rl = r.get("risk_level", "info")
            risk_style = ParagraphStyle("risk_%s" % rl, parent=body,
                                        textColor=risk_color.get(rl, colors.grey))

            # 证据：附原始命中物（类描述符 -> 方法名 / 权限串 / SDK 特征前缀），最多 3 条
            ev_items = [str(x) for x in (r.get("matched_items") or [])][:3]
            ev_html = ""
            if ev_items:
                shown = []
                for x in ev_items:
                    x = x.replace("&", "&amp;").replace("<", "&lt;")
                    if len(x) > 58:
                        x = x[:56] + "…"
                    shown.append(x)
                more = r.get("match_count", 0) - len(ev_items)
                tail = "（另 %d 处）" % more if more and more > 0 else ""
                ev_html = "<br/><font size=6.8 color='#6B6B6B'>证据：%s%s</font>" % (
                    "；".join(shown), tail)

            rows.append([
                Paragraph("%s<br/><font size=7 color='#7F7F7F'>命中 %s 处%s</font>" % (
                    r.get("id", ""), r.get("match_count", 0),
                    ("　" + prio_by_id[r.get("id")]) if prio_by_id.get(r.get("id")) else ""), body),
                Paragraph((r.get("name") or "").replace("&", "&amp;").replace("<", "&lt;") + ev_html,
                          body),
                Paragraph("<b>%s</b>" % (r.get("risk_level_cn") or ""), risk_style),
                Paragraph(detail, body),
            ])
        t2 = Table(rows, colWidths=[24 * mm, 46 * mm, 15 * mm, 89 * mm], repeatRows=1)
        t2.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("FONTSIZE", (0, 0), (-1, -1), 8.5),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 4),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
        ]))
        story.append(t2)
        story.append(PageBreak())
        story.append(Paragraph("四、声明权限清单（%d）" % len(_declared), h2))
        if _declared:
            story.append(Paragraph(
                "以下为 AndroidManifest 中声明的权限，是清单事实。声明不等于申请、申请不等于采集："
                "哪条是应用自己代码在申请，见第六节对照表。", small))
            drows = [[Paragraph("<b>#</b>", body), Paragraph("<b>权限</b>", body)]]
            for i, p in enumerate(_declared, 1):
                drows.append([Paragraph(str(i), small),
                              Paragraph(p.replace("&", "&amp;").replace("<", "&lt;"), small)])
            dt = Table(drows, colWidths=[10 * mm, 168 * mm], repeatRows=1)
            dt.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), font),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(dt)
        else:
            story.append(Paragraph("未检测到声明权限。", small))
        story.append(PageBreak())

        # 权限申请点对照表：声明清单说「都声明了」，这张表说「哪条是自己代码在申请」
        _pkg = basic.get("package_name") or basic.get("bundle_id") or ""
        _perm_rows = permission_view.permission_rows(results, _pkg)
        story.append(Paragraph("%s（%d）" % (report_sections.heading("perm_map"), len(_perm_rows)), h2))
        if _perm_rows:
            _stat = permission_view.level_counts(_perm_rows)
            story.append(Paragraph(
                "%s。「方法级精确」指同一个方法体里既调了 requestPermissions、又出现这条权限名；"
                "归不到本包代码的条目看「归属」列——混淆短名仍是自家代码，第三方 SDK 则要去问厂商。"
                "申请不等于采集：权限被授予后是否真的读了数据，本工具不做判断。%s"
                % ("、".join("%s %d" % (k, _stat[k])
                             for k in permission_view.LEVEL_ORDER if k in _stat),
                   ""), small))
            prows = [[Paragraph("<b>%s</b>" % h, body) for h in
                      ("权限", "风险", "证据级别", "申请 / 引用的类", "归属")]]
            for row in _perm_rows:
                prows.append([
                    Paragraph(" / ".join(row["perms"]).replace("&", "&amp;"), small),
                    Paragraph({"high": "高", "medium": "中", "low": "低"}.get(
                        row["risk"], row["risk"] or "—"), small),
                    Paragraph(row["level"], small),
                    Paragraph("<br/>".join(c.replace("&", "&amp;") for c in row["classes"][:2]) or "—", small),
                    Paragraph("、".join(permission_view.displayed_origins(row)) or "—", small),
                ])
            pt = Table(prows, colWidths=[52 * mm, 12 * mm, 26 * mm, 52 * mm, 32 * mm], repeatRows=1)
            pt.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), font),
                ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]))
            story.append(pt)
        else:
            story.append(Paragraph("结果里没有权限类条目。", small))
        story.append(PageBreak())

        # 隐私政策文件检测：与 Word / HTML / Markdown 同一份数据、同一句边界说明
        _pp = report_sections.privacy_policy_view(scan_data)
        story.append(Paragraph(report_sections.heading("privacy_policy"), h2))
        if _pp["empty"]:
            story.append(Paragraph(_pp["empty_note"], small))
        else:
            if _pp["files"]:
                story.append(Paragraph("包内文件（%d 个）：" % len(_pp["files"]), small))
                for _f in _pp["files"]:
                    story.append(Paragraph("• " + str(_f).replace("&", "&amp;").replace("<", "&lt;"), small))
            if _pp["urls"]:
                story.append(Paragraph("字符串中的隐私政策 / 协议链接（%d 个）：" % len(_pp["urls"]), small))
                for _u in _pp["urls"][:5]:
                    story.append(Paragraph("• " + str(_u).replace("&", "&amp;").replace("<", "&lt;"), small))
            if _pp["mentions"]:
                story.append(Paragraph("出现政策 / 协议措辞的文本（%d 条，已截断）：" % len(_pp["mentions"]), small))
                for _m in _pp["mentions"][:5]:
                    story.append(Paragraph("• " + str(_m).replace("&", "&amp;").replace("<", "&lt;"), small))
            story.append(Paragraph("这三栏只证明包里有没有提过政策，不评价政策内容是否合规。", small))
        story.append(Spacer(1, 8))


        # 整改建议汇总：客户按这一节派工，不必在逐条结果里翻
        _rem = report_sections.remediation_rows(results, scan_data)
        story.append(Paragraph("%s（%d）" % (report_sections.heading("remediation"), len(_rem)), h2))
        if _rem:
            rrows = [[Paragraph("<b>%s</b>" % h, body) for h in ("#", "风险", "检测项", "整改建议")]]
            for i, r in enumerate(_rem, 1):
                rrows.append([
                    Paragraph(str(i), small),
                    Paragraph(str(r["risk"]), small),
                    Paragraph(str(r["name"]).replace("&", "&amp;").replace("<", "&lt;"), small),
                    Paragraph(str(r["suggestion"]).replace("&", "&amp;").replace("<", "&lt;"), small),
                ])
            rt = Table(rrows, colWidths=[10 * mm, 16 * mm, 44 * mm, 104 * mm], repeatRows=1)
            rt.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), font),
                ("FONTSIZE", (0, 0), (-1, -1), 8),
                ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
                ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 3),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
            ]))
            story.append(rt)
        else:
            story.append(Paragraph("暂无整改建议。", small))
        story.append(PageBreak())

        # 组件与硬编码密钥：证据来自类描述符与字符串表，与规则命中分开陈述
        _sec = scan_data.get("security") or {}
        _sec_comps = _sec.get("components") or []
        _sec_vul = _sec.get("vulnerabilities") or {}
        _sec_sec = _sec.get("hardcoded_secrets") or {}
        story.append(Paragraph("%s（可复核）" % report_sections.heading("components"), h2))
        if _sec.get("error"):
            story.append(Paragraph("本节未执行：%s。规则检测结果不受影响。"
                                   % str(_sec["error"]).replace("&", "&amp;").replace("<", "&lt;"), small))
        else:
            _db = _sec.get("db") or {}
            story.append(Paragraph(
                "组件存在性依据：APK 类描述符里出现该包路径（边界匹配，非子串）。本地漏洞库快照"
                "%s 组件 / %s 条 CVE（%s）。本节结论<b>不并入</b>高/中/低风险统计与 P0/P1/P2 排序——"
                "组件在包内是事实，“这个 CVE 是否影响本包”要版本号才能答，本工具不从字符串猜版本。"
                % (_db.get("components", 0), _db.get("cves", 0), _db.get("version", "-")), small))
            if _sec_comps:
                srows = [[Paragraph("<b>%s</b>" % h, body) for h in ("组件", "包路径", "类命中", "库内 CVE")]]
                for c in _sec_comps[:12]:
                    srows.append([
                        Paragraph(str(c.get("name", "")).replace("&", "&amp;"), small),
                        Paragraph(str(c.get("package_prefix", "")).replace("&", "&amp;"), small),
                        Paragraph(str(c.get("class_hits", 0)), small),
                        Paragraph(str(c.get("cve_count", 0)), small),
                    ])
                st2 = Table(srows, colWidths=[52 * mm, 78 * mm, 22 * mm, 22 * mm], repeatRows=1)
                st2.setStyle(TableStyle([
                    ("FONTNAME", (0, 0), (-1, -1), font),
                    ("FONTSIZE", (0, 0), (-1, -1), 8.5),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
                    ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                    ("TOPPADDING", (0, 0), (-1, -1), 4),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
                ]))
                story.append(st2)
                _ev_bits = []
                for c in _sec_comps[:3]:
                    _sample = (c.get("evidence") or ["-"])[0]
                    _ev_bits.append("%s → %s" % (c.get("name", ""), _sample))
                story.append(Paragraph(
                    "逐条证据（前 3 个组件的类描述符样本）：%s"
                    % "；".join(_ev_bits).replace("&", "&amp;").replace("<", "&lt;"), small))
            else:
                if _sec.get("components_applicable") is False:
                    story.append(Paragraph(
                        str(_sec.get("components_note") or "本节对当前平台不适用。")
                        .replace("&", "&amp;").replace("<", "&lt;"), small))
                else:
                    story.append(Paragraph(
                        "本包没有命中漏洞库覆盖的组件（%d 个组件的类路径均未出现），"
                        "不等于没有第三方组件——只是这份库不认识它们。" % (_db.get("components", 0) or 0), small))
            _sdk_pdf = _sec.get("sdk_fingerprints") or {}
            if _sdk_pdf.get("count"):
                _sdk_pdf_labels = "、".join(str((i or {}).get("label") or "")
                                           for i in (_sdk_pdf.get("items") or [])[:12])
                if _sdk_pdf.get("count", 0) > 12:
                    _sdk_pdf_labels += " 等 %d 个" % _sdk_pdf.get("count", 0)
                story.append(Paragraph(
                    "规则侧另识别到 %d 个 SDK 指纹：%s。这类指纹只证明包内有该 SDK 的类，"
                    "不在本地漏洞库（%d 组件）覆盖范围内，没有 CVE 关联，"
                    "也不能据此断言调用了其敏感接口。"
                    % (_sdk_pdf.get("count", 0),
                       _sdk_pdf_labels.replace("&", "&amp;").replace("<", "&lt;"),
                       _db.get("components", 0) or 0), small))
            if _sec_vul.get("count"):
                story.append(Paragraph(
                    "库内 %d 条 CVE 与上述组件相关（严重度分布：%s），全部标记为「需人工确认」："
                    "拿到组件版本号后才能判断是否受影响。确认受影响时，按库里的 fixed_version 升级。"
                    % (_sec_vul.get("count", 0),
                       "、".join("%s %d" % (k, v) for k, v in sorted(
                           (_sec_vul.get("by_severity") or {}).items()))), small))
                vrows = [[Paragraph("<b>%s</b>" % h, body) for h in ("CVE", "组件", "严重度", "受影响版本", "修复版本")]]
                for f in (_sec_vul.get("findings") or [])[:10]:
                    _title = str(f.get("title") or "")
                    if _title and _title != str(f.get("cve_id") or ""):
                        _cve_cell = "%s<br/><font size=7 color='#6B6B6B'>%s</font>" % (
                            f.get("cve_id", ""), _title[:40].replace("&", "&amp;"))
                    else:
                        _cve_cell = str(f.get("cve_id", ""))
                    vrows.append([
                        Paragraph(_cve_cell, small),
                        Paragraph(str(f.get("component", "")).replace("&", "&amp;"), small),
                        Paragraph(str(f.get("severity", "")), small),
                        Paragraph(str(f.get("affected_versions", "")).replace("<", "&lt;"), small),
                        Paragraph(str(f.get("fixed_version", "")).replace("<", "&lt;"), small),
                    ])
                vt = Table(vrows, colWidths=[46 * mm, 40 * mm, 18 * mm, 34 * mm, 36 * mm], repeatRows=1)
                vt.setStyle(TableStyle([
                    ("FONTNAME", (0, 0), (-1, -1), font),
                    ("FONTSIZE", (0, 0), (-1, -1), 8),
                    ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#7F7F7F")),
                    ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
                    ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
                    ("VALIGN", (0, 0), (-1, -1), "TOP"),
                    ("TOPPADDING", (0, 0), (-1, -1), 3),
                    ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
                ]))
                story.append(vt)
            else:
                story.append(Paragraph("上述组件在本地库里没有对应 CVE 记录。", small))
            story.append(Paragraph(
                "硬编码密钥：扫描 %d 条 DEX 字符串，模式命中 %d 条%s。命中的值已打码，"
                "不展示原始字符串；是否为真实有效凭据需人工确认，因此不计入风险统计。"
                % (_sec_sec.get("scanned_strings", 0), _sec_sec.get("count", 0),
                   ("（%s）" % "、".join(sorted({f.get("name") or f.get("type") or ""
                                                for f in (_sec_sec.get("findings") or [])}))[:60])
                   if _sec_sec.get("count") else ""), small))
        story.append(PageBreak())

        # OWASP 映射：逐类给命中与依据，不是整表「需人工确认」
        story.append(Paragraph(report_sections.heading("owasp"), h2))
        story.append(Paragraph(report_sections.OWASP_BASIS, small))
        orows = [[Paragraph("<b>%s</b>" % h, body) for h in ("编号", "风险名称", "状态", "依据")]]
        for row in report_sections.owasp_rows(scan_data, results):
            orows.append([
                Paragraph(row["code"], small),
                Paragraph(str(row["name"]).replace("&", "&amp;"), small),
                Paragraph(str(row["status"]).replace("&", "&amp;"), small),
                Paragraph(str(row["detail"]).replace("&", "&amp;").replace("<", "&lt;"), small),
            ])
        ot = Table(orows, colWidths=[14 * mm, 36 * mm, 30 * mm, 94 * mm], repeatRows=1)
        ot.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), font),
            ("FONTSIZE", (0, 0), (-1, -1), 8),
            ("BACKGROUND", (0, 0), (-1, 0), colors.HexColor("#4472C4")),
            ("TEXTCOLOR", (0, 0), (-1, 0), colors.white),
            ("GRID", (0, 0), (-1, -1), 0.4, colors.HexColor("#D9D9D9")),
            ("VALIGN", (0, 0), (-1, -1), "TOP"),
            ("TOPPADDING", (0, 0), (-1, -1), 3),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 3),
        ]))
        story.append(ot)
        story.append(Spacer(1, 10))

        story.append(Paragraph(report_sections.heading("disclaimer"), h2))
        story.append(Paragraph(
            report_sections.disclaimer_text("App 隐私合规检测工具", TOOL_VERSION, scan_data), small))

        doc.build(story, onFirstPage=_footer, onLaterPages=_footer)
        return output_path

    @classmethod
    def auto_export(cls, scan_data, results, summary, output_dir, base_name):
        """自动导出所有格式"""
        timestamp = datetime.now().strftime("%Y%m%d_%H%M%S")
        outputs = {}
        os.makedirs(output_dir, exist_ok=True)

        # JSON
        json_path = os.path.join(output_dir, f"{base_name}_{timestamp}.json")
        cls.to_json(scan_data, results, summary, json_path)
        outputs["json"] = json_path

        # CSV
        csv_path = os.path.join(output_dir, f"{base_name}_{timestamp}.csv")
        cls.to_csv(results, csv_path, scan_data)
        outputs["csv"] = csv_path

        # Excel (如果安装了openpyxl)
        try:
            xlsx_path = os.path.join(output_dir, f"{base_name}_{timestamp}.xlsx")
            cls.to_excel(scan_data, results, summary, xlsx_path)
            outputs["excel"] = xlsx_path
        except ImportError:
            pass

        return outputs
