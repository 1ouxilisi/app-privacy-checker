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
from scanner import priority, report_sections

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
        # 生成时显式登记渲染过的章节 key，供章节一致性测试核对（环境无 PDF 解析依赖）
        self.rendered_sections = []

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

        # 系统里没有可用 TTF 时，退回 reportlab 自带的 CID 字体：
        # STSong-Light 随 reportlab 分发，不依赖操作系统字体文件，中文照样出字。
        # 早先这里退回 Helvetica——非拉丁字符会被吞掉，PDF 一打开就是空白报告。
        try:
            from reportlab.pdfbase.cidfonts import UnicodeCIDFont
            pdfmetrics.registerFont(UnicodeCIDFont("STSong-Light"))
            self._font_name = "STSong-Light"
            self._chinese_font_registered = True
            return
        except Exception:
            pass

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
        self.rendered_sections = []

        def esc(s):
            return str(s if s is not None else "").replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;")

        def h1(text, *keys):
            story.append(Paragraph(text, styles["heading1"]))
            self.rendered_sections.extend(keys)

        def h2(text):
            story.append(Paragraph(text, styles["heading2"]))

        def tbl(data, widths, fs=8.5, header=True):
            cells = []
            for ri, row in enumerate(data):
                line = []
                for c in row:
                    txt = esc(c)
                    if ri == 0 and header:
                        txt = '<font color="#FFFFFF">%s</font>' % txt
                    line.append(Paragraph(txt, styles["small"]))
                cells.append(line)
            t = Table(cells, colWidths=widths)
            st = [
                ("FONTNAME", (0, 0), (-1, -1), self._font_name),
                ("FONTSIZE", (0, 0), (-1, -1), fs),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
                ("VALIGN", (0, 0), (-1, -1), "TOP"),
                ("TOPPADDING", (0, 0), (-1, -1), 4),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 4),
            ]
            if header:
                st.append(("BACKGROUND", (0, 0), (-1, 0), HexColor("#2C3E50")))
            t.setStyle(TableStyle(st))
            return t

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
        # 两种结构都接：扫描内部是 basic_info，导出 JSON 是 app_info。
        # v19.30 合并 PDF 前这里只认扁平的 app_name，CLI 走 basic_info 时
        # 首页三行全是「未知」——报告第一屏就不可信。
        basic = scan_data.get("basic_info") or scan_data.get("app_info") or {}
        app_name = basic.get("app_name") or scan_data.get("app_name") or "未知"
        package_name = (basic.get("package_name") or basic.get("bundle_id")
                        or scan_data.get("package_name") or "未知")
        version = (basic.get("version_name") or basic.get("version")
                   or scan_data.get("version_name") or "未知")
        platform = "Android" if str(scan_data.get("platform", "android")).lower() == "android" else "iOS"
        scan_time = report_sections.scan_time(scan_data)

        info_data = [
            ["应用名称", app_name],
            ["包名", package_name],
            ["版本", version],
            ["平台", platform],
            ["检测时间", scan_time],
            ["检测机构", self.company_name],
            # 规则条数带上平台前提（iOS 只有字符串类规则有输入），
            # 规则集指纹回答「拿哪套规则判的」——两行都是四格式同源。
            ["规则条数", report_sections.rule_count_text(scan_data)],
            ["规则集指纹", report_sections.ruleset_line(scan_data)],
            ["扫描模式", str(scan_data.get("scan_mode") or "standard")],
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

        # 检测范围（可复核）：解析了多少、有多少没解析成功，客户拿它判断
        # 「这份结论覆盖到什么程度」。0 解析异常是自证，不是形容词。
        pd = scan_data.get("parse_diagnostics") or {}
        if pd:
            story.append(Spacer(1, 0.8 * cm))
            story.append(Paragraph("检测范围（可复核）", styles["heading2"]))
            scope_data = [["项目", "数量"],
                          ["DEX 文件", str(pd.get("dex_files", "—"))],
                          ["解析类数", str(pd.get("classes", "—"))],
                          ["方法表条数", str(pd.get("methods", "—"))],
                          ["字符串表条数", str(pd.get("strings", "—"))],
                          ["解析异常", str(pd.get("parse_errors", "—"))]]
            story.append(tbl(scope_data, [6 * cm, 5 * cm], fs=9))
            story.append(Paragraph(
                "解析异常指单条 DEX / 资源解析失败的条数；为 0 表示没有静默丢弃，"
                "表内条数就是这次参与匹配的全部输入。", styles["small"]))

        # iOS：规则库 119 条里只有字符串类对 Mach-O 有输入，必须写在第一屏
        note = report_sections.rule_scope_note(scan_data)
        if note:
            story.append(Spacer(1, 0.4 * cm))
            story.append(Paragraph("规则适用性：" + note, styles["small"]))

        story.append(PageBreak())

        # ========== 目录 ==========
        story.append(Paragraph("目录", styles["heading1"]))
        story.append(Spacer(1, 0.5 * cm))
        toc_items = [text for _, text in report_sections.numbered_sections()]
        for item in toc_items:
            story.append(Paragraph(item, styles["body"]))
        story.append(PageBreak())

        # ========== 一、应用基本信息 ==========
        # ========== 一、检测概述 ==========
        h1(report_sections.heading("app_info"), "app_info")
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

        story.append(PageBreak())

        h1(report_sections.heading("summary"), "summary")
        # 整改顺序：风险等级说"多严重"，这一节说"先动哪"
        _pk = scan_data.get("packer") or {}
        prio_rows = report_sections.priority_rows(results, scan_data)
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
            p0_table = Table(data, colWidths=[2.6 * cm, 6 * cm, 8 * cm])
            p0_table.setStyle(TableStyle([
                ("FONTNAME", (0, 0), (-1, -1), self._font_name),
                ("FONTSIZE", (0, 0), (-1, -1), 9),
                ("BACKGROUND", (0, 0), (-1, 0), HexColor("#B3261E")),
                ("TEXTCOLOR", (0, 0), (-1, 0), white),
                ("VALIGN", (0, 0), (-1, -1), "MIDDLE"),
                ("GRID", (0, 0), (-1, -1), 0.5, HexColor("#BDC3C7")),
                ("TOPPADDING", (0, 0), (-1, -1), 6),
                ("BOTTOMPADDING", (0, 0), (-1, -1), 6),
            ]))
            story.append(p0_table)
        else:
            story.append(Paragraph(
                "本包没有 P0：高风险项为 0，或高风险项的调用方还没落到自有代码，"
                "先看 P1 条目（共 %d 条）。" % prio_stat.get("P1", 0), styles["body"]))
        story.append(Spacer(1, 0.3 * cm))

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

        story.append(PageBreak())
        # ========== 二、检测结果详情 ==========
        h1(report_sections.heading("details"), "details")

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
        # ========== 四、声明权限清单 ==========
        h1(report_sections.heading("permissions"), "permissions")
        perms = report_sections.declared_permissions(scan_data)
        if perms:
            story.append(Paragraph("Manifest 中声明了 %d 条权限：" % len(perms), styles["body"]))
            story.append(Spacer(1, 0.2 * cm))
            data = [["#", "权限"]] + [[str(i), p] for i, p in enumerate(perms, 1)]
            story.append(tbl(data, [1.2 * cm, 15.8 * cm]))
        else:
            story.append(Paragraph("未检测到声明权限。", styles["body"]))
        story.append(Spacer(1, 0.4 * cm))
        # ========== 五、权限申请点对照表 ==========
        perm_rows = report_sections.permission_map_rows(scan_data, results)
        h1(report_sections.heading("perm_map") + "（%d）" % len(perm_rows), "perm_map")
        story.append(Paragraph(
            "这张表回答的是「声明的权限里，哪条是应用自己代码在申请、证据到哪一级」，"
            "不改变第四节的事实。共 %d 条。" % len(perm_rows),
            styles["body"]))
        story.append(Spacer(1, 0.2 * cm))
        if perm_rows:
            data = [["权限", "风险", "证据级别", "申请 / 引用的类（前 2 个）", "归属"]]
            for row in perm_rows:
                data.append([
                    " / ".join(row.get("perms") or []),
                    RISK_LABELS.get(row.get("risk"), row.get("risk") or "—"),
                    row.get("level") or "—",
                    "；".join((row.get("classes") or [])[:2]) or "—",
                    "、".join(report_sections._displayed_origins(row)) or "—",
                ])
            story.append(tbl(data, [3.4 * cm, 1.5 * cm, 3.2 * cm, 6.4 * cm, 2.5 * cm], fs=8))
        else:
            story.append(Paragraph("结果里没有权限类条目。", styles["body"]))
        story.append(Spacer(1, 0.4 * cm))
        # ========== 六、隐私政策文件检测 ==========
        h1(report_sections.heading("privacy_policy"), "privacy_policy")
        pp = report_sections.privacy_policy_view(scan_data)
        if pp["empty"]:
            story.append(Paragraph(pp["empty_note"], styles["body"]))
        else:
            if pp["files"]:
                story.append(Paragraph("包内文件（%d 个）：" % len(pp["files"]), styles["body"]))
                for f in pp["files"]:
                    story.append(Paragraph("&nbsp;&nbsp;• %s" % esc(f), styles["small"]))
            if pp["urls"]:
                story.append(Paragraph("字符串中的隐私政策 / 协议链接（%d 个）：" % len(pp["urls"]),
                                       styles["body"]))
                for u in pp["urls"][:5]:
                    story.append(Paragraph("&nbsp;&nbsp;• %s" % esc(u), styles["small"]))
            if pp["mentions"]:
                story.append(Paragraph("出现政策 / 协议措辞的文本（%d 条，已截断）：" % len(pp["mentions"]),
                                       styles["body"]))
                for m in pp["mentions"][:5]:
                    story.append(Paragraph("&nbsp;&nbsp;• %s" % esc(m), styles["small"]))
            story.append(Paragraph("这三栏只证明包里有没有提过政策，不评价政策内容是否合规。",
                                   styles["small"]))
        story.append(Spacer(1, 0.4 * cm))
        h1(report_sections.heading("remediation"), "remediation")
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

        # ========== 七、组件与硬编码密钥 ==========
        h1(report_sections.heading("components"), "components")
        sec = report_sections.security_view(scan_data)
        if not sec:
            story.append(Paragraph("本节未执行：本次扫描结果里没有组件数据。", styles["body"]))
        elif sec.get("error"):
            story.append(Paragraph("本节未执行：%s。规则检测结果不受影响。" % esc(sec["error"]),
                                   styles["body"]))
        else:
            story.append(Paragraph(
                "组件存在性依据 APK 类描述符里的包路径（边界匹配，非子串）。本地漏洞库快照："
                "%s 个组件 / %s 条 CVE（%s）。本节结论不并入上面的高/中/低风险统计——"
                "组件在包内是事实；CVE 判定：%s（版本只认字符串自述格式，取不到写未取到，不猜）。"
                % (sec["db_components"], sec["db_cves"], sec["db_version"],
                   esc(report_sections.cve_stat_text(sec))), styles["body"]))
            story.append(Spacer(1, 0.2 * cm))
            comps = sec["components"]
            if comps:
                data = [["组件", "包前缀", "命中类数", "库内 CVE", "版本（证据）"]]
                for c in comps[:12]:
                    data.append([c.get("name", ""), c.get("package_prefix", ""),
                                 str(c.get("class_hits", 0)), str(c.get("cve_count", 0)),
                                 report_sections.component_version_text(c)])
                story.append(tbl(data, [3.6 * cm, 4.2 * cm, 2.0 * cm, 1.9 * cm, 5.2 * cm], fs=8))
            else:
                story.append(Paragraph(esc(report_sections.components_empty_note(sec)), styles["body"]))
            if sec["sdk_count"]:
                labels = "、".join(sec["sdk_labels"][:12])
                if sec["sdk_count"] > 12:
                    labels += " 等 %d 个" % sec["sdk_count"]
                story.append(Paragraph(
                    "规则侧另识别到 %d 个 SDK 指纹：%s。这类指纹只证明包内有该 SDK 的类，"
                    "不在本地漏洞库（%s 组件）覆盖范围内，没有 CVE 关联。"
                    % (sec["sdk_count"], esc(labels), sec["db_components"]), styles["small"]))
            if sec["vul_count"]:
                story.append(Paragraph(
                    "库内 %d 条 CVE 与上述组件相关，判定结果：%s。取到版本的按影响区间逐条比对，"
                    "未取到版本的仍标「需版本确认」，不硬判。"
                    % (sec["vul_count"], esc(report_sections.cve_stat_text(sec))), styles["body"]))
                data = [["CVE", "组件", "严重度", "受影响版本", "修复版本", "判定"]]
                for f in (sec["vul_findings"] or [])[:10]:
                    data.append([f.get("cve_id", ""), f.get("component", ""), f.get("severity", ""),
                                 f.get("affected_versions", ""), f.get("fixed_version", ""),
                                 report_sections.cve_verdict_text(f)])
                story.append(tbl(data, [2.9 * cm, 3.4 * cm, 1.5 * cm, 3.3 * cm, 2.9 * cm, 3.0 * cm], fs=8))
            else:
                story.append(Paragraph("上述组件在本地库里没有对应 CVE 记录。", styles["body"]))
            story.append(Paragraph(
                "硬编码密钥：扫描 %s 条 DEX 字符串，模式命中 %s 条。值已打码；"
                "是否为真实有效凭据需人工确认，不计入风险统计。"
                % (sec["secrets_scanned"], sec["secrets_count"]), styles["small"]))
        story.append(PageBreak())

        # ========== 八、整改建议 ==========
        # ========== 九、OWASP Mobile Top 10 映射 ==========
        h1(report_sections.heading("owasp"), "owasp")
        story.append(Paragraph(
            "逐类给出本次静态检测的命中情况（不是整表「需人工确认」）：", styles["body"]))
        story.append(Spacer(1, 0.2 * cm))
        owasp_data = [["编号", "风险名称", "状态", "依据"]]
        for row in report_sections.owasp_rows(scan_data, results):
            owasp_data.append([row["code"], row["name"], row["status"], row["detail"]])
        story.append(tbl(owasp_data, [1.5 * cm, 4.2 * cm, 3.6 * cm, 7.7 * cm], fs=8))
        story.append(Spacer(1, 0.3 * cm))
        story.append(Paragraph(report_sections.OWASP_BASIS, styles["small"]))
        # ========== 十、附录 ==========
        h1(report_sections.heading("disclaimer"), "disclaimer")
        story.append(Paragraph(
            f"报告生成工具：{self.company_name} v{__version__}",
            styles["body"]
        ))
        story.append(Paragraph(
            f"报告生成时间：{datetime.now().strftime('%Y-%m-%d %H:%M:%S')}",
            styles["body"]
        ))
        story.append(Paragraph(
            report_sections.disclaimer_text(self.company_name, __version__, scan_data),
            styles["small"]
        ))

        # 生成 PDF
        doc.build(story)
        return output_path


# 避免在模块级导入失败
from collections import defaultdict
