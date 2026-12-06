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


# openpyxl 只接受可打印文本：DEX 字符串里常带 \x00-\x08 这类控制字符，
# 一进单元格就抛 IllegalCharacterError，整份 Excel 直接导不出来。实测
# jellyfin 包就因此丢掉 xlsx（其余六种格式正常），客户拿到的交付少一件。
_ILLEGAL_XLS = None


def _xls_clean(value, _skip=("all_strings", "all_classes", "all_methods", "call_sites",
                            "ref_sites", "perm_requests", "perm_class_requests",
                            "class_supers", "empty_trust_managers", "call_site_stats")):
    """递归去掉 Excel 不接受的控制字符；大字段（字符串表 / 调用点索引）不动，免得白遍历。"""
    global _ILLEGAL_XLS
    if isinstance(value, str):
        if _ILLEGAL_XLS is None:
            try:
                from openpyxl.cell.cell import ILLEGAL_CHARACTERS_RE as _re
                _ILLEGAL_XLS = _re
            except Exception:
                import re as _pyre
                _ILLEGAL_XLS = _pyre.compile(r"[\x00-\x08\x0b\x0c\x0e-\x1f]")
        return _ILLEGAL_XLS.sub("", value)
    if isinstance(value, dict):
        return {k: (v if k in _skip else _xls_clean(v, _skip)) for k, v in value.items()}
    if isinstance(value, (list, tuple)):
        return [_xls_clean(x, _skip) for x in value]
    return value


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

        # 控制字符先净化：openpyxl 遇到 \x00 这类字符会抛 IllegalCharacterError，
        # 整份 xlsx 直接失败（其余六种格式照常，交付里就少一件）。
        results = _xls_clean(results)
        scan_data = _xls_clean(scan_data)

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
            ws4["A2"] = ("组件按类描述符包路径边界匹配；CVE 判定：%s；密钥只报模式命中并打码。"
                         "本地库 %s：%d 组件 / %d 条 CVE；本次扫过 %d 个类描述符。"
                         % (report_sections.cve_stat_text(_vu), _db.get("version", ""),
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
                ["组件", "包前缀", "语言", "命中类数", "库内 CVE", "版本（证据）"],
                [[c.get("name", ""), c.get("package_prefix", ""), c.get("language", ""),
                  c.get("class_hits", 0), c.get("cve_count", 0),
                  report_sections.component_version_text(c)] for c in comps]
                or [[(sec.get("components_note") if sec.get("components_applicable") is False
                      else "未匹配到漏洞库中的组件"), "", "", 0, 0, ""]],
                [26, 34, 10, 12, 10, 46],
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
                 report_sections.cve_verdict_text(f)]
                for f in (_vu.get("findings") or [])
            ]
            r = _block(
                r, "三、库内 CVE（组件在包内已确认；取到版本按影响区间判定，取不到标「需版本确认」）",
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

                lines.append("> 组件按类描述符包路径边界匹配（非子串）；CVE 判定：%s，"
                             "三种结论都不计入上面的高/中/低风险统计；"
                             "密钥只报模式命中并打码。本地漏洞库 %s：%d 组件 / %d 条 CVE；"
                             "本次扫过 %d 个类描述符。"
                             % (report_sections.cve_stat_text(_vu), _db.get("version", ""),
                                _db.get("components", 0), _db.get("cves", 0),
                                sec.get("classes_scanned", 0)))
                lines.append("")
                comps = sec.get("components") or []
                if comps:
                    lines.append("| 组件 | 包前缀 | 语言 | 命中类数 | 库内 CVE | 版本（证据） |")
                    lines.append("|---|---|---|---|---|---|")
                    for c in comps:
                        lines.append("| %s | %s | %s | %s | %s | %s |" % (
                            mcell(c.get("name")), mcell(c.get("package_prefix")),
                            mcell(c.get("language")), c.get("class_hits", 0), c.get("cve_count", 0),
                            mcell(report_sections.component_version_text(c))))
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
                    lines.append("**库内 CVE（组件在包内已确认；取到版本按影响区间判定，取不到标「需版本确认」）**")
                    lines.append("")
                    lines.append("| CVE | 组件 | 严重度 | 影响版本 | 修复版本 | 判定 |")
                    lines.append("|---|---|---|---|---|---|")
                    for f in cves:
                        lines.append("| %s | %s | %s | %s | %s | %s |" % (
                            mcell(f.get("cve_id")), mcell(f.get("component")), mcell(f.get("severity")),
                            mcell(f.get("affected_versions")), mcell(f.get("fixed_version")),
                            mcell(report_sections.cve_verdict_text(f))))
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
    @staticmethod
    def to_pdf(scan_data, results, summary, output_path):
        """导出为 PDF（统一走 PDFReportGenerator，与 GUI 同一套渲染）。

        v19.30 之前这里是一份 500 多行的独立 reportlab 实现，和 pdf_report.py
        各写一遍十章：同一次口径修订得改两处，漏一处就是两种报告。现在只保留
        PDFReportGenerator 一个实现，本方法只是 CLI 的入口。
        """
        from scanner.pdf_report import PDFReportGenerator
        return PDFReportGenerator().generate(scan_data, results, summary, output_path)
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
