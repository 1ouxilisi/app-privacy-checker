"""
PDF 报告生成器
生成专业的 PDF 格式合规检测报告，支持：
- 封面页（应用信息、检测时间、风险概览）
- 目录
- 检测结果详情
- 风险统计图表
- 整改建议
- OWASP Mobile Top 10 映射
- 企业Logo/公司名称/报告编号定制
"""
import os
import sys
from datetime import datetime
from typing import List, Dict, Optional
from scanner.version import __version__
from scanner import priority

try:
    from reportlab.lib.pagesizes import A4
    from reportlab.lib.units import cm, mm
    from reportlab.lib.colors import HexColor, black, white, grey
    from reportlab.lib.styles import getSampleStyleSheet, ParagraphStyle
    from reportlab.lib.enums import TA_CENTER, TA_LEFT, TA_JUSTIFY
    from reportlab.platypus import (
        SimpleDocTemplate, Paragraph, Spacer, Table, TableStyle,
        PageBreak, Image, KeepTogether
    )
    from reportlab.pdfbase import pdfmetrics
    from reportlab.pdfbase.ttfonts import TTFont
    REPORTLAB_AVAILABLE = True

    RISK_COLORS = {
        "high": HexColor("#C0392B"),
        "medium": HexColor("#E67E22"),
        "low": HexColor("#F1C40F"),
        "info": HexColor("#2980B9"),
    }
except ImportError:
    REPORTLAB_AVAILABLE = False
    RISK_COLORS = {}

RISK_LABELS = {"high": "高风险", "medium": "中风险", "low": "低风险", "info": "提示"}


class PDFReportGenerator:
    """PDF 报告生成器"""

    def __init__(self, company_name: str = "", report_number: str = "", logo_path: str = ""):
        self.company_name = company_name or "App 隐私合规检测工具"
        self.report_number = report_number or f"PRC-{datetime.now().strftime('%Y%m%d%H%M%S')}"
        self.logo_path = logo_path
        self._chinese_font_registered = False
        self._font_name = "Helvetica"

    def _register_chinese_font(self):
        """注册中文字体"""
        if self._chinese_font_registered:
            return

        # Windows 常见中文字体路径
        font_paths = [
            r"C:\Windows\Fonts\msyh.ttc",      # 微软雅黑
            r"C:\Windows\Fonts\msyhbd.ttc",    # 微软雅黑粗体
            r"C:\Windows\Fonts\simsun.ttc",    # 宋体
            r"C:\Windows\Fonts\simhei.ttf",    # 黑体
            r"C:\Windows\Fonts\simkai.ttf",    # 楷体
            "/System/Library/Fonts/PingFang.ttc",  # macOS 苹方
            "/System/Library/Fonts/STHeiti Light.ttc",  # macOS 黑体
            "/usr/share/fonts/truetype/wqy/wqy-zenhei.ttc",  # Linux 文泉驿
            "/usr/share/fonts/opentype/noto/NotoSansCJK-Regular.ttc",  # Linux Noto
        ]

        for font_path in font_paths:
            if os.path.exists(font_path):
                try:
                    pdfmetrics.registerFont(TTFont("ChineseFont", font_path))
                    self._font_name = "ChineseFont"
                    self._chinese_font_registered = True
                    return
                except Exception:
                    continue

        # 如果找不到中文字体，使用默认字体
        self._font_name = "Helvetica"
        self._chinese_font_registered = True

    def _get_styles(self):
        """获取样式"""
        styles = getSampleStyleSheet()

        title_style = ParagraphStyle(
            "CustomTitle",
            parent=styles["Title"],
            fontName=self._font_name,
            fontSize=24,
            leading=30,
            alignment=TA_CENTER,
            spaceAfter=20,
            textColor=HexColor("#2C3E50"),
        )

        heading1_style = ParagraphStyle(
            "CustomHeading1",
            parent=styles["Heading1"],
            fontName=self._font_name,
            fontSize=16,
            leading=20,
            spaceBefore=15,
            spaceAfter=10,
            textColor=HexColor("#2C3E50"),
            borderPadding=(5, 0, 5, 0),
        )

        heading2_style = ParagraphStyle(
            "CustomHeading2",
            parent=styles["Heading2"],
            fontName=self._font_name,
            fontSize=13,
            leading=16,
            spaceBefore=10,
            spaceAfter=6,
            textColor=HexColor("#34495E"),
        )

        body_style = ParagraphStyle(
            "CustomBody",
            parent=styles["BodyText"],
            fontName=self._font_name,
            fontSize=10,
            leading=14,
            alignment=TA_JUSTIFY,
            spaceAfter=6,
        )

        center_style = ParagraphStyle(
            "CustomCenter",
            parent=body_style,
            alignment=TA_CENTER,
        )

        small_style = ParagraphStyle(
            "CustomSmall",
            parent=body_style,
            fontSize=8,
            leading=10,
            textColor=grey,
        )

        return {
            "title": title_style,
            "heading1": heading1_style,
            "heading2": heading2_style,
            "body": body_style,
            "center": center_style,
            "small": small_style,
        }

    def generate(self, scan_data: Dict, results: List[Dict], summary: Dict,
                 output_path: str, extra_info: Dict = None) -> str:
        """
        生成 PDF 报告
        """
        if not REPORTLAB_AVAILABLE:
            raise ImportError(
                "reportlab 未安装，请运行: pip install reportlab\n"
                "或使用 HTML 报告格式，可通过浏览器打印为 PDF"
            )

        self._register_chinese_font()
        styles = self._get_styles()
        extra_info = extra_info or {}

        doc = SimpleDocTemplate(
            output_path,
            pagesize=A4,
            rightMargin=2 * cm,
            leftMargin=2 * cm,
            topMargin=2 * cm,
            bottomMargin=2 * cm,
            title=f"{self.company_name} - 隐私合规检测报告",
            author=self.company_name,
        )

        story = []

        # ========== 封面页 ==========
        story.append(Spacer(1, 3 * cm))

        # Logo
        if self.logo_path and os.path.exists(self.logo_path):
            try:
                img = Image(self.logo_path, width=4 * cm, height=4 * cm)
                story.append(img)
                story.append(Spacer(1, 1 * cm))
            except Exception:
                pass

        story.append(Paragraph("App 隐私合规检测报告", styles["title"]))
        story.append(Spacer(1, 0.5 * cm))
        story.append(Paragraph(f"报告编号: {self.report_number}", styles["center"]))
        story.append(Spacer(1, 2 * cm))

        # 应用信息表
        app_name = scan_data.get("app_name", scan_data.get("package_name", "未知"))
        package_name = scan_data.get("package_name", "未知")
        version = scan_data.get("version_name", scan_data.get("version", "未知"))
        platform = "Android" if scan_data.get("platform", "android") == "android" else "iOS"
        scan_time = datetime.now().strftime("%Y-%m-%d %H:%M:%S")

        info_data = [
            ["应用名称", app_name],
            ["包名", package_name],
            ["版本", version],
            ["平台", platform],
            ["检测时间", scan_time],
            ["检测机构", self.company_name],
        ]
        info_table = Table(info_data, colWidths=[4 * cm, 11 * cm])
        info_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), self._font_name),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("BACKGROUND", (0, 0), (0, -1), HexColor("#ECF0F1")),
            ("TEXTCOLOR", (0, 0), (0, -1), HexColor("#2C3E50")),
            ("ALIGN", (0, 0), (0, -1), "RIGHT"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
            ("LEFTPADDING", (0, 0), (-1, -1), 10),
            ("RIGHTPADDING", (0, 0), (-1, -1), 10),
        ]))
        story.append(info_table)

        story.append(Spacer(1, 2 * cm))

        # 风险概览
        high = summary.get("high", 0)
        medium = summary.get("medium", 0)
        low = summary.get("low", 0)
        total = summary.get("total", 0)

        risk_data = [
            ["风险等级", "数量", "占比"],
            ["高风险", str(high), f"{high/total*100:.1f}%" if total > 0 else "0%"],
            ["中风险", str(medium), f"{medium/total*100:.1f}%" if total > 0 else "0%"],
            ["低风险", str(low), f"{low/total*100:.1f}%" if total > 0 else "0%"],
            ["合计", str(total), "100%"],
        ]
        risk_table = Table(risk_data, colWidths=[5 * cm, 4 * cm, 4 * cm])
        risk_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), self._font_name),
            ("FONTSIZE", (0, 0), (-1, -1), 10),
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#2C3E50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
            ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
            ("BACKGROUND", (0, 1), (-1, 1), HexColor("#FADBD8")),
            ("BACKGROUND", (0, 2), (-1, 2), HexColor("#FAE5D3")),
            ("BACKGROUND", (0, 3), (-1, 3), HexColor("#FEF9E7")),
            ("BACKGROUND", (0, 4), (-1, 4), HexColor("#ECF0F1")),
            ("TOPPADDING", (0, 0), (-1, -1), 8),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 8),
        ]))
        story.append(risk_table)

        story.append(PageBreak())

        # ========== 目录 ==========
        story.append(Paragraph("目录", styles["heading1"]))
        story.append(Spacer(1, 0.5 * cm))
        toc_items = [
            "一、检测概述",
            "二、检测结果详情",
            "三、风险统计与分析",
            "四、整改建议",
            "五、OWASP Mobile Top 10 映射",
            "六、附录",
        ]
        for item in toc_items:
            story.append(Paragraph(item, styles["body"]))
        story.append(PageBreak())

        # ========== 一、检测概述 ==========
        story.append(Paragraph("一、检测概述", styles["heading1"]))
        story.append(Paragraph(
            f"本报告由 {self.company_name} 生成，对应用 <b>{app_name}</b> "
            f"（包名: {package_name}，版本: {version}，平台: {platform}）"
            f"进行了隐私合规静态检测。检测时间为 {scan_time}。",
            styles["body"]
        ))
        story.append(Paragraph(
            f"本次检测共发现 <b>{total}</b> 项问题，其中高风险 <b>{high}</b> 项，"
            f"中风险 <b>{medium}</b> 项，低风险 <b>{low}</b> 项。",
            styles["body"]
        ))
        story.append(Paragraph(
            "检测依据：《中华人民共和国个人信息保护法》《中华人民共和国网络安全法》"
            "《App违法违规收集使用个人信息行为认定方法》《信息安全技术 个人信息安全规范》（GB/T 35273）。",
            styles["body"]
        ))
        story.append(Spacer(1, 0.5 * cm))

        # 整改顺序：风险等级说"多严重"，这一节说"先动哪"
        _pk = scan_data.get("packer") or {}
        prio_rows = priority.assign(results, packer_limited=_pk.get("static_complete") is False)
        prio_stat = priority.counts(prio_rows)
        story.append(Paragraph(
            "整改顺序：P0 <b>%d</b> 条 / P1 <b>%d</b> 条 / P2 <b>%d</b> 条"
            % (prio_stat.get("P0", 0), prio_stat.get("P1", 0), prio_stat.get("P2", 0)),
            styles["body"]))
        story.append(Paragraph(
            "排序只用两件已确定的事实：调用点是否落在应用自有代码里、规则本身给的风险等级，"
            "不新增任何判定。P0 = 高风险且能指到具体调用；P1 = 需先确认调用方，或中风险但有明确落点；"
            "P2 = 归不到自有代码或属存在性判断。",
            styles["body"]))
        p0_rows = [r for r in prio_rows if r["priority"] == "P0"]
        if p0_rows:
            data = [["编号", "问题", "证据落点"]]
            for r in p0_rows[:8]:
                data.append([str(r.get("id")), str(r.get("name")), str(r.get("where") or "-")])
            tbl = Table(data, colWidths=[2.6 * cm, 6 * cm, 8 * cm])
            tbl.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), self._font_name),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BACKGROUND", (0, 0), (-1, 0), HexColor("#B3261E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), white),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(tbl)
        else:
            story.append(Paragraph(
                "本包没有 P0：高风险项为 0，或高风险项的调用方还没落到自有代码，"
                "先看 P1 条目（共 %d 条）。" % prio_stat.get("P1", 0), styles["body"]))
        story.append(Spacer(1, 0.3 * cm))

        # ========== 二、检测结果详情 ==========
        story.append(Paragraph("二、检测结果详情", styles["heading1"]))

        # 按风险等级排序
        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sorted_results = sorted(results, key=lambda x: risk_order.get(x.get("risk_level", "info"), 99))

        for i, r in enumerate(sorted_results, 1):
            risk = r.get("risk_level", "info")
            risk_color = RISK_COLORS.get(risk, grey)
            risk_label = RISK_LABELS.get(risk, risk)

            item_story = []
            item_story.append(Paragraph(
                f"{i}. [{risk_label}] {r.get('name', '未知')}",
                styles["heading2"]
            ))
            item_story.append(Paragraph(f"<b>规则ID：</b>{r.get('id', '')}", styles["body"]))
            item_story.append(Paragraph(f"<b>问题描述：</b>{r.get('description', '')}", styles["body"]))
            if r.get("legal_basis"):
                item_story.append(Paragraph(f"<b>法规依据：</b>{r['legal_basis']}", styles["body"]))
            if r.get("matched_items"):
                item_story.append(Paragraph("<b>检测证据：</b>", styles["body"]))
                for m in r["matched_items"][:5]:
                    item_story.append(Paragraph(f"&nbsp;&nbsp;&nbsp;&nbsp;• {m}", styles["small"]))
            if r.get("suggestion"):
                item_story.append(Paragraph(
                    f"<b>整改建议：</b><font color='#27AE60'>{r['suggestion']}</font>",
                    styles["body"]
                ))
            item_story.append(Spacer(1, 0.3 * cm))

            story.append(KeepTogether(item_story))

        story.append(PageBreak())

        # ========== 三、风险统计与分析 ==========
        story.append(Paragraph("三、风险统计与分析", styles["heading1"]))

        # 按类别统计
        category_stats = defaultdict(int)
        for r in results:
            rid = r.get("id", "")
            if rid.startswith("PERM"):
                category_stats["权限合规"] += 1
            elif rid.startswith("SDK"):
                category_stats["SDK合规"] += 1
            elif rid.startswith("BEH"):
                category_stats["敏感行为"] += 1
            elif rid.startswith("COMP"):
                category_stats["组件安全"] += 1
            elif rid.startswith("NET"):
                category_stats["网络安全"] += 1
            elif rid.startswith("PRIV"):
                category_stats["隐私合规"] += 1
            else:
                category_stats["其他"] += 1

        if category_stats:
            cat_data = [["类别", "问题数量", "占比"]]
            for cat, count in sorted(category_stats.items(), key=lambda x: x[1], reverse=True):
                cat_data.append([cat, str(count), f"{count/total*100:.1f}%" if total > 0 else "0%"])
            cat_table = Table(cat_data, colWidths=[5 * cm, 4 * cm, 4 * cm])
            cat_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), self._font_name),
                ("FONTSIZE", (0, 0), (-1, -1), 10),
                ("BACKGROUND", (0, 0), (-1, 0), HexColor("#2C3E50")),
                ("TEXTCOLOR", (0, 0), (-1, 0), white),
                ("ALIGN", (0, 0), (-1, -1), "CENTER"),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(cat_table)
            story.append(Spacer(1, 0.5 * cm))

        # ========== 四、整改建议 ==========
        story.append(Paragraph("四、整改建议", styles["heading1"]))
        story.append(Paragraph(
            "根据检测结果，建议按以下优先级进行整改：",
            styles["body"]
        ))

        # 高风险整改建议
        high_results = [r for r in sorted_results if r.get("risk_level") == "high"]
        if high_results:
            story.append(Paragraph("【高优先级 - 高风险问题】", styles["heading2"]))
            story.append(Paragraph(
                "高风险问题可能导致严重的合规风险，应立即整改：",
                styles["body"]
            ))
            for r in high_results[:10]:
                story.append(Paragraph(
                    f"• <b>{r.get('name', '')}</b>：{r.get('suggestion', '')[:80]}",
                    styles["body"]
                ))

        # 中风险整改建议
        medium_results = [r for r in sorted_results if r.get("risk_level") == "medium"]
        if medium_results:
            story.append(Paragraph("【中优先级 - 中风险问题】", styles["heading2"]))
            story.append(Paragraph(
                "中风险问题应在合理期限内整改：",
                styles["body"]
            ))
            for r in medium_results[:10]:
                story.append(Paragraph(
                    f"• <b>{r.get('name', '')}</b>：{r.get('suggestion', '')[:80]}",
                    styles["body"]
                ))

        story.append(PageBreak())

        # ========== 五、OWASP Mobile Top 10 映射 ==========
        story.append(Paragraph("五、OWASP Mobile Top 10 映射", styles["heading1"]))
        story.append(Paragraph(
            "将本次检测结果映射到 OWASP Mobile Top 10 (2024) 安全风险框架：",
            styles["body"]
        ))

        owasp_data = [
            ["编号", "风险名称", "状态"],
            ["M1", "不当凭证使用", "需人工确认"],
            ["M2", "供应链安全不足", "需人工确认"],
            ["M3", "不安全认证/授权", "需人工确认"],
            ["M4", "输入/输出验证不足", "需人工确认"],
            ["M5", "不安全通信", "需人工确认"],
            ["M6", "不安全数据存储", "需人工确认"],
            ["M7", "隐私控制不足", "需人工确认"],
            ["M8", "安全配置错误", "需人工确认"],
            ["M9", "不安全加密", "需人工确认"],
            ["M10", "二进制保护不足", "需人工确认"],
        ]
        owasp_table = Table(owasp_data, colWidths=[2 * cm, 6 * cm, 5 * cm])
        owasp_table.setStyle(TableStyle([
            ("FONTNAME", (0, 0), (-1, -1), self._font_name),
            ("FONTSIZE", (0, 0), (-1, -1), 9),
            ("BACKGROUND", (0, 0), (-1, 0), HexColor("#2C3E50")),
            ("TEXTCOLOR", (0, 0), (-1, 0), white),
            ("ALIGN", (0, 0), (-1, -1), "CENTER"),
            ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
            ("TOPPADDING", (0, 0), (-1, -1), 5),
            ("BOTTOMPADDING", (0, 0), (-1, -1), 5),
        ]))
        story.append(owasp_table)
        story.append(Spacer(1, 0.5 * cm))
        story.append(Paragraph(
            "注：OWASP 映射需结合动态分析和人工审计确认，本报告仅提供静态检测结果的参考映射。",
            styles["small"]
        ))

        # ========== 六、附录 ==========
        story.append(Paragraph("六、附录", styles["heading1"]))
        story.append(Paragraph(
            f"报告生成工具：{self.company_name} v{__version__}",
            styles["body"]
        ))
        story.append(Paragraph(
            f"报告生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["body"]
        ))
        story.append(Paragraph(
            "免责声明：本报告基于静态分析技术生成，检测结果仅供参考，不构成法律意见。"
            "实际合规情况需结合动态分析、人工审计和业务场景综合判断。",
            styles["small"]
        ))

        # 生成 PDF
        doc.build(story)
        return output_path


# 避免在模块级导入失败
from collections import defaultdict
