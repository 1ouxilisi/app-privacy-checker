"""
报告生成器
将检测结果输出为 Word 文档
"""
import os
from datetime import datetime
from scanner.version import __version__
from scanner import priority
from scanner import permission_view
from scanner import report_sections
from scanner import ruleset
from scanner.sanitize import sanitize_results, sanitize_string, sanitize_dict
from docx import Document
from docx.shared import Inches, Pt, RGBColor
from docx.enum.text import WD_ALIGN_PARAGRAPH
from docx.enum.table import WD_TABLE_ALIGNMENT
from docx.oxml.ns import qn
from docx.enum.text import WD_BREAK


class ReportGenerator:
    """Word 报告生成器"""

    VERSION = __version__
    TOOL_NAME = "App 隐私合规检测工具"

    RISK_COLORS = {
        "high": RGBColor(0xC0, 0x00, 0x00),    # 红色
        "medium": RGBColor(0xE6, 0x7E, 0x22),   # 橙色
        "low": RGBColor(0xF1, 0xC4, 0x0F),      # 黄色
        "info": RGBColor(0x29, 0x80, 0xB9),     # 蓝色
    }

    def __init__(self):
        self.doc = Document()
        self._setup_styles()

    def _setup_styles(self):
        """设置文档默认样式"""
        style = self.doc.styles["Normal"]
        style.font.name = "微软雅黑"
        style.font.size = Pt(10.5)
        style._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

    def add_title(self, text):
        """添加标题"""
        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(text)
        run.font.size = Pt(22)
        run.font.bold = True
        run.font.name = "微软雅黑"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")
        self.doc.add_paragraph()

    def add_heading(self, text, level=1):
        """添加章节标题"""
        h = self.doc.add_heading(text, level=level)
        for run in h.runs:
            run.font.name = "微软雅黑"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

    def add_paragraph(self, text, bold=False, color=None):
        """添加段落"""
        p = self.doc.add_paragraph()
        run = p.add_run(text)
        run.font.bold = bold
        if color:
            run.font.color.rgb = color
        run.font.name = "微软雅黑"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")
        return p

    def add_table(self, headers, rows):
        """添加表格"""
        table = self.doc.add_table(rows=1 + len(rows), cols=len(headers))
        table.style = "Light Grid Accent 1"
        table.alignment = WD_TABLE_ALIGNMENT.CENTER

        # 表头
        hdr_cells = table.rows[0].cells
        for i, h in enumerate(headers):
            hdr_cells[i].text = h
            for p in hdr_cells[i].paragraphs:
                for run in p.runs:
                    run.font.bold = True
                    run.font.name = "微软雅黑"
                    run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

        # 数据行
        for r_idx, row in enumerate(rows):
            cells = table.rows[r_idx + 1].cells
            for c_idx, val in enumerate(row):
                cells[c_idx].text = str(val)
                for p in cells[c_idx].paragraphs:
                    for run in p.runs:
                        run.font.name = "微软雅黑"
                        run.font.size = Pt(9)
                        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")
        return table

    def generate(self, scan_data, results, summary, output_path):
        # 清洗字符串，移除 NULL 字节和控制字符，确保 XML 兼容
        results = sanitize_results(results, max_length=2000)
        summary = sanitize_dict(summary)
        scan_data = sanitize_dict(scan_data) if isinstance(scan_data, dict) else scan_data
        """生成完整报告"""
        basic = scan_data.get("basic_info", {})
        report_time = report_sections.scan_time(scan_data, '%Y年%m月%d日 %H:%M')

        # ========== 封面页 ==========
        for _ in range(6):
            self.doc.add_paragraph()

        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run("App 隐私合规")
        run.font.size = Pt(36)
        run.font.bold = True
        run.font.name = "微软雅黑"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run("检测报告")
        run.font.size = Pt(36)
        run.font.bold = True
        run.font.color.rgb = RGBColor(0xC0, 0x39, 0x2B)
        run.font.name = "微软雅黑"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

        for _ in range(4):
            self.doc.add_paragraph()

        # 应用信息（iOS 的 basic_info 没有 package_name / version_name，回退到 bundle_id / version）
        info_lines = [
            f"应用名称：{basic.get('app_name', '未知')}",
            f"包　　名：{basic.get('package_name') or basic.get('bundle_id') or '未知'}",
            f"版　　本：{basic.get('version_name') or basic.get('version') or '未知'}"
            f"（{basic.get('version_code') or basic.get('build') or '未知'}）",
        ]
        for line in info_lines:
            p = self.doc.add_paragraph()
            p.alignment = WD_ALIGN_PARAGRAPH.CENTER
            run = p.add_run(line)
            run.font.size = Pt(14)
            run.font.name = "微软雅黑"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

        for _ in range(6):
            self.doc.add_paragraph()

        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"检测时间：{report_time}")
        run.font.size = Pt(12)
        run.font.name = "微软雅黑"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

        p = self.doc.add_paragraph()
        p.alignment = WD_ALIGN_PARAGRAPH.CENTER
        run = p.add_run(f"{self.TOOL_NAME} v{self.VERSION} 自动生成")
        run.font.size = Pt(10)
        run.font.color.rgb = RGBColor(0x80, 0x80, 0x80)
        run.font.name = "微软雅黑"
        run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")

        # 分页
        self.doc.add_page_break()

        # ========== 正文 ==========
        # 一、应用基本信息
        self.add_heading("一、应用基本信息", level=1)
        info_rows = [
            ["应用名称", basic.get("app_name", "未知")],
            ["包名", basic.get("package_name") or basic.get("bundle_id") or "未知"],
            ["版本名称", basic.get("version_name") or basic.get("version") or "未知"],
            ["版本号", basic.get("version_code") or basic.get("build") or "未知"],
            ["最低 SDK 版本", basic.get("min_sdk") or basic.get("min_ios") or "未知"],
            ["目标 SDK 版本", basic.get("target_sdk", "未知")],
            ["主 Activity", basic.get("main_activity") or "—"],
            ["声明权限数", str(len(scan_data.get("permissions", [])))],
            ["Activity 数", str(len(scan_data.get("activities", [])))],
            ["Service 数", str(len(scan_data.get("services", [])))],
            ["Receiver 数", str(len(scan_data.get("receivers", [])))],
            ["Provider 数", str(len(scan_data.get("providers", [])))],
        ]
        _art = scan_data.get("artifact") or {}
        if _art.get("sha256"):
            info_rows.append(["安装包指纹", "sha256 " + _art["sha256"]])
        if _art.get("size_bytes"):
            info_rows.append(["文件大小", "%.1f MB（%d 字节）" % (
                _art["size_bytes"] / 1048576.0, _art["size_bytes"])])
        _rs = scan_data.get("ruleset") or {}
        info_rows.append(["规则集指纹",
                          report_sections.ruleset_line(scan_data)])
        _pk = scan_data.get("packer") or {}
        if _pk:
            info_rows.append(["代码完整度",
                              "完整（未发现加固特征）" if _pk.get("static_complete")
                              else ("未评估" if _pk.get("static_complete") is None
                                    else "受限 —— 检测到%s" % (_pk.get("packer") or "未知壳/动态加载"))])
        self.add_table(["项目", "内容"], info_rows)
        # 检测范围：iOS 平台口径与加密包降级说明，与 PDF/Markdown/HTML 同源
        _scope_note = report_sections.rule_scope_note(scan_data)
        if _scope_note:
            p = self.doc.add_paragraph()
            run = p.add_run("检测范围：")
            run.font.bold = True
            run.font.size = Pt(9)
            run.font.name = "微软雅黑"
            run._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")
            run2 = p.add_run(_scope_note)
            run2.font.size = Pt(9)
            run2.font.name = "微软雅黑"
            run2._element.rPr.rFonts.set(qn("w:eastAsia"), "微软雅黑")
        self.doc.add_paragraph()

        # 二、检测结果汇总
        self.add_heading("二、检测结果汇总", level=1)
        summary_rows = [
            ["高风险", str(summary.get("high", 0)), "必须立即整改"],
            ["中风险", str(summary.get("medium", 0)), "建议限期整改"],
            ["低风险", str(summary.get("low", 0)), "建议关注"],
            ["提示", str(summary.get("info", 0)), "参考信息"],
            ["合计", str(summary.get("total", 0)), "-"],
        ]
        self.add_table(["风险等级", "数量", "处理建议"], summary_rows)
        self.doc.add_paragraph()

        # 总体评价
        _pk = scan_data.get("packer") or {}
        _limited = _pk.get("static_complete") is False
        high_count = summary.get("high", 0)
        medium_count = summary.get("medium", 0)
        if high_count > 0:
            verdict = "本次检测发现高风险问题，应用存在较严重的隐私合规风险，建议立即整改后重新检测。"
            verdict_color = self.RISK_COLORS["high"]
        elif medium_count > 0:
            verdict = "本次检测发现中风险问题，应用存在一定的隐私合规风险，建议限期整改。"
            verdict_color = self.RISK_COLORS["medium"]
        elif _limited:
            verdict = ("本次检测未发现高风险和中风险问题，但该包已加固，静态扫描只覆盖壳层，"
                       "不能据此判定合规状况良好。需要完整结论请配合脱壳或运行时抓包。")
            verdict_color = self.RISK_COLORS["medium"]
        else:
            verdict = "本次检测未发现高风险和中风险问题，应用隐私合规状况良好。"
            verdict_color = RGBColor(0x27, 0xAE, 0x60)
        self.add_paragraph(f"总体评价：{verdict}", bold=True, color=verdict_color)
        if _limited:
            self.add_paragraph(
                "加固依据：" + "；".join(str(x) for x in (_pk.get("evidence") or [])[:4]),
                color=RGBColor(0x7A, 0x2E, 0x0E))
        self.doc.add_paragraph()

        # 整改顺序：同级风险照样分先后，客户第一个问题永远是"先改哪条"
        prio_rows = report_sections.priority_rows(results, scan_data)
        prio_stat = priority.counts(prio_rows)
        prio_by_id = {row["id"]: row for row in prio_rows}
        self.add_heading("整改顺序（P0 %d / P1 %d / P2 %d）" % (
            prio_stat.get("P0", 0), prio_stat.get("P1", 0), prio_stat.get("P2", 0)), level=2)
        self.add_paragraph(
            "风险等级说的是有多严重，这一节说的是先动哪。排序只用两件已确定的事实："
            "调用点是否落在应用自有代码里、规则本身给的风险等级，不新增任何判定。"
            "P0 = 高风险且能指到具体调用；P1 = 需先确认调用方，或中风险但有明确落点；"
            "P2 = 归不到自有代码或属存在性判断，列入清单随版本清理。")
        p0_rows = [r for r in prio_rows if r["priority"] == "P0"]
        if p0_rows:
            rows = []
            for r in p0_rows:
                where = r.get("where") or "-"
                action = str(r.get("action") or "")
                if where != "-" and action.startswith("改 "):
                    action = "改这里的调用"
                rows.append([str(r.get("id")), str(r.get("name")), where, action])
            self.add_table(["编号", "问题", "证据落点", "动作"], rows)
        else:
            self.add_paragraph(
                "没有 P0：高风险项为 0，或高风险项的调用方还没落到自有代码。"
                "直接看 P1 条目（共 %d 条），它们都能指到一个具体位置。" % prio_stat.get("P1", 0))
        self.doc.add_paragraph()

        # 三、详细检测结果
        self.add_heading("三、详细检测结果", level=1)

        # 按风险等级排序
        risk_order = {"high": 0, "medium": 1, "low": 2, "info": 3}
        sorted_results = sorted(results, key=lambda x: risk_order.get(x.get("risk_level", "info"), 99))

        for idx, r in enumerate(sorted_results, 1):
            risk_level = r.get("risk_level", "info")
            risk_color = self.RISK_COLORS.get(risk_level, RGBColor(0, 0, 0))

            self.add_heading(f"{idx}. [{r.get('risk_level_cn','')}] {r.get('name','')}", level=2)

            self.add_paragraph(f"规则编号：{r.get('id','')}")
            _p = prio_by_id.get(r.get("id"))
            if _p:
                self.add_paragraph(
                    "整改优先级：%s —— %s，%s" % (_p["priority"], _p["reason"], _p["action"]))
            self.add_paragraph(f"风险等级：{r.get('risk_level_cn','')}", color=risk_color, bold=True)
            self.add_paragraph(f"问题描述：{r.get('description','')}")

            if r.get("legal_basis"):
                self.add_paragraph(f"法规依据：{r.get('legal_basis','')}")

            if r.get("matched_items"):
                self.add_paragraph("检测证据：", bold=True)
                for item in r.get("matched_items", [])[:10]:
                    self.add_paragraph(f"  - {item}")

            if r.get("call_sites"):
                self.add_paragraph("调用点（应用自有代码）：", bold=True)
                for item in r.get("call_sites", [])[:5]:
                    self.add_paragraph(f"  - {item.strip('L;')}")

            if r.get("library_call_sites"):
                self.add_paragraph(f"另有依赖库调用：{', '.join(c.strip('L;') for c in r.get('library_call_sites', [])[:3])}")

            if r.get("evidence_note"):
                # 定级依据必须随结论一起给客户，否则"为什么降级/为什么仍判高风险"无从复核
                self.add_paragraph(f"证据说明：{r.get('evidence_note')}")

            if r.get("suggestion"):
                self.add_paragraph(f"整改建议：{r.get('suggestion','')}", color=RGBColor(0x27, 0xAE, 0x60))

            self.doc.add_paragraph()

        # 四、声明权限清单
        self.add_heading(report_sections.heading("permissions"), level=1)
        permissions = scan_data.get("permissions", [])
        if permissions:
            perm_rows = [[i + 1, p] for i, p in enumerate(sorted(permissions))]
            self.add_table(["序号", "权限名称"], perm_rows)
        else:
            self.add_paragraph("未检测到声明权限。")
        self.doc.add_paragraph()

        # 五、权限申请点对照表：声明是「都声明了」，这张表回答「哪条是自己代码在申请」
        _pkg = (scan_data.get("basic_info") or {}).get("package_name") or \
               (scan_data.get("basic_info") or {}).get("bundle_id") or ""
        _perm_rows = permission_view.permission_rows(results, _pkg)
        self.add_heading("%s（%d）" % (report_sections.heading("perm_map"), len(_perm_rows)), level=1)
        if _perm_rows:
            _stat = permission_view.level_counts(_perm_rows)
            _brief = "、".join("%s %d" % (k, _stat[k])
                              for k in permission_view.LEVEL_ORDER if k in _stat)
            self.add_paragraph(
                "%s。「方法级精确」指同一个方法体里既调了 requestPermissions、又出现这条权限名；"
                "归不到本包代码的条目看「归属」列——混淆短名仍是自家代码，第三方 SDK 则要去问厂商。"
                "申请不等于采集：权限被授予后是否真的读了数据，本工具不做判断。" % _brief)
            _rows = []
            for _row in _perm_rows:
                _rows.append([
                    " / ".join(_row["perms"]),
                    {"high": "高", "medium": "中", "low": "低"}.get(_row["risk"], _row["risk"] or "—"),
                    _row["level"],
                    "\n".join(_row["classes"][:2]) or "—",
                    "、".join(permission_view.displayed_origins(_row)) or "—",
                ])
            self.add_table(["权限", "风险", "证据级别", "申请 / 引用的类", "归属"], _rows)
        else:
            self.add_paragraph("未在应用自有代码中检测到与声明权限对应的申请点；"
                               "这不等于应用不使用这些权限，可能通过第三方 SDK 或动态下发调用。")
        self.doc.add_paragraph()

        # 六、隐私政策文件检测
        self.add_heading(report_sections.heading("privacy_policy"), level=1)
        pp = report_sections.privacy_policy_view(scan_data)
        if pp["empty"]:
            self.add_paragraph(pp["empty_note"], color=self.RISK_COLORS["medium"])
        else:
            if pp["files"]:
                self.add_paragraph("包内文件（%d 个）：" % len(pp["files"]))
                for f in pp["files"]:
                    self.add_paragraph(f"  - {f}")
            if pp["urls"]:
                self.add_paragraph("字符串中的隐私政策 / 协议链接（%d 个）：" % len(pp["urls"]))
                for u in pp["urls"][:5]:
                    self.add_paragraph(f"  - {u}")
            if pp["mentions"]:
                self.add_paragraph("出现政策 / 协议措辞的文本（%d 条，已截断）：" % len(pp["mentions"]))
                for m in pp["mentions"][:5]:
                    self.add_paragraph(f"  - {m}")
            self.add_paragraph("这三栏只证明包里有没有提过政策，不评价政策内容是否合规。")
        self.doc.add_paragraph()

        # 七、整改建议汇总
        self.add_heading(report_sections.heading("remediation"), level=1)
        suggestions = [r for r in sorted_results if r.get("suggestion")]
        if suggestions:
            for idx, r in enumerate(suggestions, 1):
                self.add_paragraph(f"{idx}. [{r.get('risk_level_cn','')}] {r.get('name','')}：{r.get('suggestion','')}")
        else:
            self.add_paragraph("暂无整改建议。")
        self.doc.add_paragraph()

        # 八、组件与硬编码密钥（证据可复核，不进风险统计）
        self.add_heading(report_sections.heading("components"), level=1)
        _sec = scan_data.get("security") or {}
        if _sec.get("error"):
            self.add_paragraph("本节未执行：%s。规则检测结果不受影响。" % _sec["error"],
                               color=self.RISK_COLORS["medium"])
        else:
            _db = _sec.get("db") or {}
            _comps = _sec.get("components") or []
            _vul = _sec.get("vulnerabilities") or {}
            _secs = _sec.get("hardcoded_secrets") or {}
            self.add_paragraph(
                "组件存在性依据 APK 类描述符里的包路径（边界匹配，非子串）。本地漏洞库快照："
                "%s 个组件 / %s 条 CVE（%s）。本节结论不并入高/中/低风险统计与 P0/P1/P2 排序——"
                "组件在包内是事实；CVE 判定：%s（版本只认字符串自述格式，取不到写未取到，不猜）。"
                % (_db.get("components", 0), _db.get("cves", 0), _db.get("version", "-"),
                   report_sections.cve_stat_text(_vul)))
            if _comps:
                self.add_table(
                    ["组件", "包路径", "类命中", "库内 CVE", "版本（证据）"],
                    [[c.get("name", ""), c.get("package_prefix", ""),
                      str(c.get("class_hits", 0)), str(c.get("cve_count", 0)),
                      report_sections.component_version_text(c)]
                     for c in _comps[:12]])
                _ev = "；".join("%s → %s" % (c.get("name", ""), (c.get("evidence") or ["-"])[0])
                               for c in _comps[:3])
                self.add_paragraph("逐条证据（前 3 个组件的类描述符样本）：%s" % _ev)
            else:
                if _sec.get("components_applicable") is False:
                    self.add_paragraph(_sec.get("components_note") or "本节对当前平台不适用。")
                else:
                    self.add_paragraph(
                        "本包没有命中漏洞库覆盖的组件（%s 个组件的类路径均未出现）。"
                        "这不等于没有第三方组件，只说明这份库不认识它们。" % (_db.get("components", 0) or 0))
            _sdk = _sec.get("sdk_fingerprints") or {}
            if _sdk.get("count"):
                _sdk_labels = "、".join(str((i or {}).get("label") or "")
                                       for i in (_sdk.get("items") or [])[:12])
                if _sdk.get("count", 0) > 12:
                    _sdk_labels += " 等 %d 个" % _sdk.get("count", 0)
                self.add_paragraph(
                    "规则侧另识别到 %d 个 SDK 指纹：%s。这类指纹只证明包内有该 SDK 的类，"
                    "不在本地漏洞库（%d 组件）覆盖范围内，没有 CVE 关联，"
                    "也不能据此断言调用了其敏感接口。"
                    % (_sdk.get("count", 0), _sdk_labels, _db.get("components", 0) or 0))
            if _vul.get("count"):
                self.add_paragraph(
                    "库内 %d 条 CVE 与上述组件相关，判定结果：%s。取到版本的按影响区间逐条比对，"
                    "未取到版本的仍标「需版本确认」，不硬判。"
                    % (_vul.get("count", 0), report_sections.cve_stat_text(_vul)))
                self.add_table(
                    ["CVE", "组件", "严重度", "受影响版本", "修复版本", "判定"],
                    [[f.get("cve_id", ""), f.get("component", ""), f.get("severity", ""),
                      f.get("affected_versions", ""), f.get("fixed_version", ""),
                      report_sections.cve_verdict_text(f)]
                     for f in (_vul.get("findings") or [])[:10]])
            else:
                self.add_paragraph("上述组件在本地库里没有对应 CVE 记录。")
            self.add_paragraph(
                "硬编码密钥：扫描 %s 条 DEX 字符串，模式命中 %s 条。命中的值已打码，不展示原始字符串；"
                "是否为真实有效凭据需人工确认，因此不计入风险统计。"
                % (_secs.get("scanned_strings", 0), _secs.get("count", 0)))
        self.doc.add_paragraph()

        # 九、OWASP Mobile Top 10 映射（与 PDF/HTML/Markdown 同源，按规则 ID 显式映射）
        self.add_heading(report_sections.heading("owasp"), level=1)
        self.add_paragraph(report_sections.OWASP_BASIS)
        self.add_table(
            ["编号", "风险名称", "状态", "依据"],
            [[row["code"], row["name"], row["status"], row["detail"]]
             for row in report_sections.owasp_rows(scan_data, sorted_results)])
        self.doc.add_paragraph()

        # 十、免责声明
        self.add_heading(report_sections.heading("disclaimer"), level=1)
        disclaimer = report_sections.disclaimer_text(self.TOOL_NAME, self.VERSION, scan_data)
        self.add_paragraph(disclaimer)

        # 保存
        self.doc.save(output_path)
        print(f"[信息] 报告已生成: {output_path}")
        return output_path
