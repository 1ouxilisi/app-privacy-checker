"""
多格式导出模块
支持 JSON / CSV / Excel 格式导出检测结果
"""
import os
import json
import csv
from datetime import datetime

from scanner.version import __version__ as TOOL_VERSION

_RULES_DIR = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules")


def _rule_total():
    """当前规则库条数（读 rules_manifest.json，报告里随结果一起给出，保证数字可追溯）"""
    try:
        with open(os.path.join(_RULES_DIR, "rules_manifest.json"), "r", encoding="utf-8") as f:
            return int((json.load(f).get("_total") or {}).get("count") or 0)
    except Exception:
        return 0


class ExportManager:
    """多格式导出管理器"""

    @staticmethod
    def to_json(scan_data, results, summary, output_path):
        """导出为 JSON 格式"""
        basic = scan_data.get("basic_info", {})
        export_data = {
            "export_time": datetime.now().strftime("%Y-%m-%d %H:%M:%S"),
            "tool_version": "v" + TOOL_VERSION,
            "rule_count": _rule_total(),
            "app_info": {
                "app_name": basic.get("app_name", ""),
                "package_name": basic.get("package_name", basic.get("bundle_id", "")),
                "version": basic.get("version_name", basic.get("version", "")),
                "platform": scan_data.get("platform", "android"),
            },
            "summary": summary,
            "scan_mode": scan_data.get("scan_mode") or "standard",
            "fast_index": scan_data.get("fast_index"),
            "parse_diagnostics": scan_data.get("parse_diagnostics") or {},
            "results": [],
        }
        for r in results:
            export_data["results"].append({
                "id": r.get("id", ""),
                "name": r.get("name", ""),
                "type": r.get("type", ""),
                "risk_level": r.get("risk_level", ""),
                "risk_level_cn": r.get("risk_level_cn", ""),
                "description": r.get("description", ""),
                "legal_basis": r.get("legal_basis", ""),
                "suggestion": r.get("suggestion", ""),
                "match_count": r.get("match_count", 0),
                "matched_items": r.get("matched_items", []),
            })
        with open(output_path, "w", encoding="utf-8") as f:
            json.dump(export_data, f, ensure_ascii=False, indent=2)
        return output_path

    @staticmethod
    def to_csv(results, output_path):
        """导出为 CSV 格式"""
        with open(output_path, "w", encoding="utf-8-sig", newline="") as f:
            writer = csv.writer(f)
            writer.writerow(["编号", "检测项", "类型", "风险等级", "匹配数", "问题描述", "法规依据", "整改建议"])
            for r in results:
                writer.writerow([
                    r.get("id", ""),
                    r.get("name", ""),
                    r.get("type", ""),
                    r.get("risk_level_cn", ""),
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
            ["检测时间", datetime.now().strftime("%Y-%m-%d %H:%M:%S")],
            ["", ""],
            ["风险等级", "数量"],
            ["高风险", summary.get("high", 0)],
            ["中风险", summary.get("medium", 0)],
            ["低风险", summary.get("low", 0)],
            ["提示", summary.get("info", 0)],
            ["合计", summary.get("total", 0)],
        ]
        for i, row in enumerate(info_rows, start=3):
            ws1.cell(row=i, column=1, value=row[0])
            ws1.cell(row=i, column=2, value=row[1])
        ws1.column_dimensions["A"].width = 20
        ws1.column_dimensions["B"].width = 40

        # Sheet2: 详细结果
        ws2 = wb.create_sheet("详细结果")
        headers = ["编号", "检测项", "类型", "风险等级", "匹配数", "问题描述", "法规依据", "整改建议"]
        for col, h in enumerate(headers, start=1):
            cell = ws2.cell(row=1, column=col, value=h)
            cell.font = header_font
            cell.fill = header_fill
            cell.alignment = Alignment(horizontal="center", vertical="center")
            cell.border = thin_border

        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sorted_results = sorted(results, key=lambda x: risk_order.get(x.get("risk_level", "info"), 99))

        for row_idx, r in enumerate(sorted_results, start=2):
            values = [
                r.get("id", ""), r.get("name", ""), r.get("type", ""),
                r.get("risk_level_cn", ""), r.get("match_count", 0),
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

        col_widths = [12, 25, 12, 10, 8, 40, 30, 40]
        for i, w in enumerate(col_widths, start=1):
            ws2.column_dimensions[chr(64 + i)].width = w

        # Sheet3: 整改清单
        ws3 = wb.create_sheet("整改清单")
        ws3.cell(row=1, column=1, value="序号").font = header_font
        ws3.cell(row=1, column=2, value="风险等级").font = header_font
        ws3.cell(row=1, column=3, value="问题").font = header_font
        ws3.cell(row=1, column=4, value="整改建议").font = header_font
        ws3.cell(row=1, column=5, value="整改状态").font = header_font
        for col in range(1, 6):
            ws3.cell(row=1, column=col).fill = header_fill
            ws3.cell(row=1, column=col).border = thin_border

        idx = 1
        for r in sorted_results:
            if r.get("suggestion"):
                ws3.cell(row=idx + 1, column=1, value=idx).border = thin_border
                ws3.cell(row=idx + 1, column=2, value=r.get("risk_level_cn", "")).border = thin_border
                ws3.cell(row=idx + 1, column=3, value=r.get("name", "")).border = thin_border
                ws3.cell(row=idx + 1, column=4, value=r.get("suggestion", "")).border = thin_border
                ws3.cell(row=idx + 1, column=5, value="待整改").border = thin_border
                idx += 1

        ws3.column_dimensions["A"].width = 8
        ws3.column_dimensions["B"].width = 10
        ws3.column_dimensions["C"].width = 25
        ws3.column_dimensions["D"].width = 50
        ws3.column_dimensions["E"].width = 12

        wb.save(output_path)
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
        cls.to_csv(results, csv_path)
        outputs["csv"] = csv_path

        # Excel (如果安装了openpyxl)
        try:
            xlsx_path = os.path.join(output_dir, f"{base_name}_{timestamp}.xlsx")
            cls.to_excel(scan_data, results, summary, xlsx_path)
            outputs["excel"] = xlsx_path
        except ImportError:
            pass

        return outputs
