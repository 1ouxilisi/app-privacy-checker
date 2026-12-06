"""
主窗口 - App 隐私合规检测工具
支持 Android/iOS、HTML报告、批量对比、历史记录、签名加固、
隐私政策分析、重打包检测、多格式导出、规则编辑器、数据仪表盘、
iOS Mach-O深度分析、隐私政策-代码一致性检测、网络请求深度分析、风险指数体系
"""
import os
import sys
from datetime import datetime
from PySide6.QtWidgets import (
    QMainWindow, QWidget, QVBoxLayout, QHBoxLayout, QPushButton,
    QFileDialog, QListWidget, QListWidgetItem, QProgressBar, QLabel,
    QTabWidget, QTreeWidget, QTreeWidgetItem, QTextEdit,
    QMessageBox, QDialog, QCheckBox, QScrollArea,
    QGroupBox, QLineEdit, QStatusBar, QMenu,
    QHeaderView, QAbstractItemView, QTableWidget, QTableWidgetItem,
    QComboBox, QInputDialog
)
from PySide6.QtCore import Qt
from PySide6.QtGui import QColor, QAction

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.version import __version__
from gui.scan_worker import ScanWorker
from gui.rule_editor import RuleEditorDialog
from gui.batch_task_dialog import BatchTaskDialog
from scanner.rule_engine import RuleEngine
from scanner.html_report import HTMLReportGenerator
from scanner.compare_report import CompareReportGenerator
from scanner.history_manager import HistoryManager
from scanner.export_manager import ExportManager
from scanner.privacy_analyzer import PrivacyPolicyAnalyzer
from scanner.repack_detector import RepackDetector
from scanner.dashboard import DashboardGenerator
from scanner.network_analyzer import NetworkAnalyzer
from scanner.consistency_checker import ConsistencyChecker
from scanner.compliance_scorer import ComplianceScorer
from scanner.code_auditor import CodeSecurityAuditor
from scanner.owasp_scanner import OWASPMobileScanner
from scanner.pdf_report import PDFReportGenerator
from scanner.plugin_manager import PluginManager
from scanner.scan_cache import ScanCache

RISK_COLORS = {"high": "#C0392B", "medium": "#E67E22", "low": "#F1C40F", "info": "#2980B9"}
RISK_LABELS = {"high": "高风险", "medium": "中风险", "low": "低风险", "info": "提示"}


class MainWindow(QMainWindow):
    def __init__(self):
        super().__init__()
        self.setWindowTitle(f"App 隐私合规检测工具 v{__version__}")
        self.setMinimumSize(1100, 750)
        self.apk_files = []
        self.scan_results = {}
        self.worker = None
        self.rules_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "rules")
        self.output_dir = os.path.join(os.path.dirname(os.path.dirname(os.path.abspath(__file__))), "output")
        self.enabled_rules = None
        self.history = HistoryManager()
        self._init_ui()
        self._init_menu()
        self._load_rules_info()
        self._refresh_history()

    def _init_ui(self):
        central = QWidget()
        self.setCentralWidget(central)
        ml = QVBoxLayout(central)
        ml.setContentsMargins(10, 10, 10, 10)
        ml.setSpacing(8)
        top = QGroupBox("待检测文件（支持 APK / IPA）")
        tl = QVBoxLayout(top)
        bl = QHBoxLayout()
        self.btn_add = QPushButton("添加文件"); self.btn_add.clicked.connect(self._add_files)
        self.btn_remove = QPushButton("移除选中"); self.btn_remove.clicked.connect(self._remove_selected)
        self.btn_clear = QPushButton("清空列表"); self.btn_clear.clicked.connect(self._clear_files)
        bl.addWidget(self.btn_add); bl.addWidget(self.btn_remove); bl.addWidget(self.btn_clear); bl.addStretch()
        self.file_list = QListWidget()
        self.file_list.setSelectionMode(QAbstractItemView.ExtendedSelection)
        self.file_list.setMaximumHeight(80)
        tl.addLayout(bl); tl.addWidget(self.file_list)
        ml.addWidget(top)
        ctrl = QGroupBox("扫描控制")
        cl = QHBoxLayout(ctrl)
        self.btn_scan = QPushButton("开始扫描"); self.btn_scan.setMinimumHeight(32)
        self.btn_scan.setStyleSheet("background-color:#27AE60;color:white;font-weight:bold;")
        self.btn_scan.clicked.connect(self._start_scan)
        self.btn_stop = QPushButton("停止"); self.btn_stop.setMinimumHeight(32); self.btn_stop.setEnabled(False)
        self.btn_stop.clicked.connect(self._stop_scan)
        self.btn_rules = QPushButton("规则配置"); self.btn_rules.setMinimumHeight(32)
        self.btn_rules.clicked.connect(self._open_rule_config)
        self.btn_editor = QPushButton("规则编辑器"); self.btn_editor.setMinimumHeight(32)
        self.btn_editor.clicked.connect(self._open_rule_editor)
        self.btn_export_word = QPushButton("Word"); self.btn_export_word.setMinimumHeight(32); self.btn_export_word.setEnabled(False)
        self.btn_export_word.clicked.connect(lambda: self._export_report("word"))
        self.btn_export_html = QPushButton("HTML"); self.btn_export_html.setMinimumHeight(32); self.btn_export_html.setEnabled(False)
        self.btn_export_html.clicked.connect(lambda: self._export_report("html"))
        self.btn_export_data = QPushButton("数据导出"); self.btn_export_data.setMinimumHeight(32); self.btn_export_data.setEnabled(False)
        self.btn_export_data.clicked.connect(self._export_data_menu)
        self.btn_compare = QPushButton("批量对比"); self.btn_compare.setMinimumHeight(32); self.btn_compare.setEnabled(False)
        self.btn_compare.clicked.connect(self._export_compare)
        self.btn_dashboard = QPushButton("仪表盘"); self.btn_dashboard.setMinimumHeight(32)
        self.btn_dashboard.clicked.connect(self._generate_dashboard)
        self.btn_batch = QPushButton("批量任务"); self.btn_batch.setMinimumHeight(32)
        self.btn_batch.clicked.connect(self._open_batch_task)
        self.progress = QProgressBar(); self.progress.setRange(0, 100); self.progress.setValue(0)
        self.status_label = QLabel("就绪"); self.status_label.setMinimumWidth(120)
        for b in [self.btn_scan, self.btn_stop, self.btn_rules, self.btn_editor, self.btn_export_word,
                  self.btn_export_html, self.btn_export_data, self.btn_compare, self.btn_dashboard, self.btn_batch]:
            cl.addWidget(b)
        cl.addWidget(self.progress, 1); cl.addWidget(self.status_label)
        ml.addWidget(ctrl)
        self.tabs = QTabWidget()
        self.result_tree = QTreeWidget()
        self.result_tree.setHeaderLabels(["检测项", "风险等级", "匹配数"])
        self.result_tree.header().setSectionResizeMode(0, QHeaderView.Stretch)
        self.result_tree.itemClicked.connect(self._show_detail)
        self.tabs.addTab(self.result_tree, "检测结果")
        self.detail_text = QTextEdit(); self.detail_text.setReadOnly(True)
        self.tabs.addTab(self.detail_text, "问题详情")
        self.security_text = QTextEdit(); self.security_text.setReadOnly(True)
        self.tabs.addTab(self.security_text, "安全检测")
        self.network_text = QTextEdit(); self.network_text.setReadOnly(True)
        self.tabs.addTab(self.network_text, "网络分析")
        self.score_text = QTextEdit(); self.score_text.setReadOnly(True)
        self.tabs.addTab(self.score_text, "风险指数")
        self.code_audit_text = QTextEdit(); self.code_audit_text.setReadOnly(True)
        self.tabs.addTab(self.code_audit_text, "代码审计")
        self.owasp_text = QTextEdit(); self.owasp_text.setReadOnly(True)
        self.tabs.addTab(self.owasp_text, "OWASP Top10")
        self.history_table = QTableWidget()
        self.history_table.setColumnCount(7)
        self.history_table.setHorizontalHeaderLabels(["时间", "应用", "包名", "版本", "高", "中", "低"])
        self.history_table.horizontalHeader().setStretchLastSection(True)
        self.tabs.addTab(self.history_table, "历史记录")
        self.log_text = QTextEdit(); self.log_text.setReadOnly(True)
        self.log_text.setStyleSheet("background-color:#1E1E1E;color:#D4D4D4;font-family:Consolas;")
        self.tabs.addTab(self.log_text, "扫描日志")
        ml.addWidget(self.tabs, 1)
        self.statusBar = QStatusBar(); self.setStatusBar(self.statusBar)
        self.statusBar.showMessage("就绪 - 请添加 APK 或 IPA 文件")

    def _init_menu(self):
        mb = self.menuBar()
        fm = mb.addMenu("文件")
        a1 = QAction("添加文件", self); a1.triggered.connect(self._add_files); fm.addAction(a1)
        a2 = QAction("导出 Word", self); a2.triggered.connect(lambda: self._export_report("word")); fm.addAction(a2)
        a3 = QAction("导出 HTML", self); a3.triggered.connect(lambda: self._export_report("html")); fm.addAction(a3)
        fm.addSeparator()
        a4 = QAction("退出", self); a4.triggered.connect(self.close); fm.addAction(a4)
        tm = mb.addMenu("工具")
        t1 = QAction("规则配置", self); t1.triggered.connect(self._open_rule_config); tm.addAction(t1)
        t2 = QAction("规则编辑器", self); t2.triggered.connect(self._open_rule_editor); tm.addAction(t2)
        t3 = QAction("批量对比报告", self); t3.triggered.connect(self._export_compare); tm.addAction(t3)
        t4 = QAction("数据仪表盘", self); t4.triggered.connect(self._generate_dashboard); tm.addAction(t4)
        tm.addSeparator()
        t5 = QAction("导出 JSON", self); t5.triggered.connect(lambda: self._export_multi("json")); tm.addAction(t5)
        t6 = QAction("导出 CSV", self); t6.triggered.connect(lambda: self._export_multi("csv")); tm.addAction(t6)
        t7 = QAction("导出 Excel", self); t7.triggered.connect(lambda: self._export_multi("excel")); tm.addAction(t7)
        tm.addSeparator()
        t8 = QAction("刷新历史", self); t8.triggered.connect(self._refresh_history); tm.addAction(t8)
        t9 = QAction("清空历史", self); t9.triggered.connect(self._clear_history); tm.addAction(t9)
        hm = mb.addMenu("帮助")
        h1 = QAction("关于", self); h1.triggered.connect(self._show_about); hm.addAction(h1)

    def _load_rules_info(self):
        try:
            engine = RuleEngine(self.rules_dir)
            self.all_rules = engine.rules
            self.statusBar.showMessage(f"已加载 {len(self.all_rules)} 条检测规则")
        except Exception as e:
            self.all_rules = []
            self._log(f"规则加载失败: {e}")

    def _add_files(self):
        files, _ = QFileDialog.getOpenFileNames(self, "选择文件", "", "移动应用 (*.apk *.ipa);;APK (*.apk);;IPA (*.ipa);;所有文件 (*.*)")
        for f in files:
            if f not in self.apk_files:
                self.apk_files.append(f)
                self.file_list.addItem(QListWidgetItem(f))
        self._update_status()

    def _remove_selected(self):
        for item in self.file_list.selectedItems():
            p = item.text()
            if p in self.apk_files: self.apk_files.remove(p)
            self.file_list.takeItem(self.file_list.row(item))
        self._update_status()

    def _clear_files(self):
        self.apk_files.clear(); self.file_list.clear(); self._update_status()

    def _update_status(self):
        c = len(self.apk_files)
        self.statusBar.showMessage(f"已添加 {c} 个文件")
        self.btn_scan.setEnabled(c > 0)

    def _start_scan(self):
        if not self.apk_files:
            QMessageBox.warning(self, "提示", "请先添加文件"); return
        self.scan_results.clear(); self.result_tree.clear(); self.detail_text.clear(); self.security_text.clear()
        self.worker = ScanWorker(self.apk_files, self.rules_dir, self.output_dir, self.enabled_rules)
        self.worker.progress.connect(self._on_progress)
        self.worker.file_started.connect(lambda f: self._log(f"开始扫描: {f}"))
        self.worker.file_finished.connect(self._on_file_finished)
        self.worker.all_finished.connect(self._on_all_finished)
        self.worker.error.connect(lambda f, e: self._log(f"[错误] {f}: {e}"))
        self.worker.log.connect(self._log)
        for b in [self.btn_scan, self.btn_add, self.btn_export_word, self.btn_export_html, self.btn_export_data, self.btn_compare]:
            b.setEnabled(False)
        self.btn_stop.setEnabled(True); self.progress.setValue(0)
        self.worker.start()

    def _stop_scan(self):
        if self.worker: self.worker.stop(); self._log("正在停止...")

    def _on_progress(self, p, m):
        self.progress.setValue(p); self.status_label.setText(m)

    def _on_file_finished(self, filename, result_data):
        self.scan_results[filename] = result_data
        self._add_result_to_tree(filename, result_data)
        self._save_to_history(result_data)
        self._analyze_extra(filename, result_data)

    def _analyze_extra(self, filename, result_data):
        sd = result_data.get("scan_data", {})
        platform = sd.get("platform", "android")
        strings = sd.get("all_strings", [])
        classes = sd.get("all_classes", [])
        permissions = sd.get("permissions", [])
        fpath = sd.get("file_path", "")
        extra = {}
        try:
            pa = PrivacyPolicyAnalyzer()
            pr = pa.analyze(strings)
            extra["privacy"] = pr
            self._log(f"[{filename}] 隐私政策: {pr.get('url_count',0)}个URL, {'抓取成功' if pr.get('content_fetched') else '未抓取'}")
        except Exception as e:
            self._log(f"[{filename}] 隐私政策分析失败: {e}")
        if platform == "android" and fpath and os.path.exists(fpath):
            try:
                rd = RepackDetector(fpath, strings, classes)
                rr = rd.get_full_report()
                extra["repack"] = rr
                self._log(f"[{filename}] 重打包检测: {rr.get('verdict','未知')} (风险分:{rr.get('risk_score',0)})")
            except Exception as e:
                self._log(f"[{filename}] 重打包检测失败: {e}")
        # v6.0: 网络请求深度分析
        try:
            na = NetworkAnalyzer(strings, classes)
            ns = na.get_summary()
            nr = na.get_risk_assessment()
            extra["network"] = {"summary": ns, "risk": nr}
            self._log(f"[{filename}] 网络分析: {ns['urls_count']}URL/{ns['domains_count']}域名, 明文{ns['http_plain_count']}, 境外{ns['overseas_count']}, 风险{nr['risk_score']}")
        except Exception as e:
            self._log(f"[{filename}] 网络分析失败: {e}")
        # v6.0: 隐私政策-代码一致性检测
        try:
            cc = ConsistencyChecker()
            pr = extra.get("privacy", {})
            if pr.get("content_fetched"):
                cc.set_policy_text(pr.get("content", ""))
            cc.set_code_data(permissions=permissions, classes=classes, strings=strings)
            cr = cc.check_consistency()
            extra["consistency"] = cr
            self._log(f"[{filename}] 一致性: {cr['consistency_score']}/100, 未声明{len(cr['undeclared'])}, 过度声明{len(cr['over_declared'])}")
        except Exception as e:
            self._log(f"[{filename}] 一致性检测失败: {e}")
        # v6.0: 合规评分
        try:
            cs = ComplianceScorer()
            cs.set_data(result_data.get("results", []), sd)
            sr = cs.get_score_report()
            extra["score"] = sr
            self._log(f"[{filename}] 风险指数: {sr['total_score']}/100 ({sr['grade']}-{sr['grade_label']})")
        except Exception as e:
            self._log(f"[{filename}] 风险指数计算失败: {e}")
        # 代码安全审计
        try:
            ca = CodeSecurityAuditor(strings, classes)
            cas = ca.get_summary()
            extra["code_audit"] = {"summary": cas, "findings": ca.findings}
            self._log(f"[{filename}] 代码审计: {cas['total_findings']}项 (高{cas['high']}/中{cas['medium']}/低{cas['low']}), 风险{cas['risk_score']}")
        except Exception as e:
            self._log(f"[{filename}] 代码审计失败: {e}")
        # OWASP Mobile Top 10
        try:
            ow = OWASPMobileScanner()
            owr = ow.analyze(result_data.get("results", []), sd,
                              extra.get("code_audit", {}).get("findings", []),
                              extra.get("network", {}).get("summary", {}),
                              {})
            extra["owasp"] = owr
            self._log(f"[{filename}] OWASP: {owr['total_risks']}/10风险, 评分{owr['risk_score']}")
        except Exception as e:
            self._log(f"[{filename}] OWASP检测失败: {e}")
        result_data["extra_info"] = extra

    def _add_result_to_tree(self, filename, rd):
        s = rd["summary"]; results = rd["results"]
        platform = rd["scan_data"].get("platform", "android")
        fi = QTreeWidgetItem(self.result_tree)
        fi.setText(0, f"[{'Android' if platform=='android' else 'iOS'}] {filename}")
        fi.setText(1, f"高{s['high']} 中{s['medium']} 低{s['low']}")
        fi.setText(2, str(s["total"])); fi.setExpanded(True)
        ro = {"high":0,"medium":1,"low":2,"info":3}
        sr = sorted(results, key=lambda x: ro.get(x.get("risk_level","info"),99))
        for lv in ["high","medium","low","info"]:
            lr = [r for r in sr if r.get("risk_level")==lv]
            if not lr: continue
            li = QTreeWidgetItem(fi)
            li.setText(0, f"{RISK_LABELS[lv]} ({len(lr)})"); li.setText(1, RISK_LABELS[lv])
            li.setForeground(1, QColor(RISK_COLORS[lv])); li.setExpanded(False)
            for r in lr:
                it = QTreeWidgetItem(li)
                it.setText(0, f"[{r['id']}] {r['name']}"); it.setText(1, RISK_LABELS.get(r.get('risk_level','info'),''))
                it.setText(2, str(r.get('match_count',0)))
                it.setForeground(1, QColor(RISK_COLORS.get(r.get('risk_level','info'),'#000')))
                it.setData(0, Qt.UserRole, r)

    def _show_detail(self, item, col):
        data = item.data(0, Qt.UserRole)
        if not data: return
        html = f"<h3 style='color:{RISK_COLORS.get(data.get('risk_level','info'),'#000')}'>[{data.get('id','')}] {data.get('name','')}</h3>"
        html += f"<p><b>风险等级：</b>{data.get('risk_level_cn','')}</p>"
        html += f"<p><b>问题描述：</b>{data.get('description','')}</p>"
        if data.get("legal_basis"): html += f"<p><b>法规依据：</b>{data['legal_basis']}</p>"
        if data.get("matched_items"):
            html += "<p><b>检测证据：</b></p><ul>"
            for m in data["matched_items"][:10]: html += f"<li><code>{m}</code></li>"
            html += "</ul>"
        if data.get("suggestion"): html += f"<p><b>整改建议：</b><span style='color:#27AE60'>{data['suggestion']}</span></p>"
        self.detail_text.setHtml(html); self.tabs.setCurrentWidget(self.detail_text)

    def _on_all_finished(self, results):
        for b in [self.btn_scan, self.btn_add, self.btn_export_word, self.btn_export_html, self.btn_export_data]:
            b.setEnabled(True)
        self.btn_stop.setEnabled(False)
        self.btn_compare.setEnabled(len(results) >= 2)
        self.status_label.setText(f"扫描完成 - {len(results)} 个文件")
        self.statusBar.showMessage(f"扫描完成 - 成功 {len(results)}/{len(self.apk_files)}")
        if results:
            self.tabs.setCurrentWidget(self.result_tree)
            self._show_security_info()
            self._show_network_info()
            self._show_score_info()
            self._show_code_audit_info()
            self._show_owasp_info()
        self._refresh_history()

    def _show_security_info(self):
        html = "<h3>安全检测信息</h3>"
        for fn, rd in self.scan_results.items():
            sd = rd.get("scan_data", {}); platform = sd.get("platform", "android")
            html += f"<h4>{fn} ({platform})</h4>"
            extra = rd.get("extra_info", {})
            pr = extra.get("privacy")
            if pr:
                html += f"<p><b>隐私政策：</b>发现 {pr.get('url_count',0)} 个相关URL"
                if pr.get("content_fetched"):
                    a = pr.get("analysis", {})
                    html += f"，内容已抓取，合规评分 <b style='color:#27AE60'>{a.get('score',0)}/100 ({a.get('grade','F')})</b>"
                    if a.get("clauses_missing"):
                        html += f"<br>缺失条款：{', '.join(a['clauses_missing'])}"
                    if a.get("high_risk_phrases"):
                        html += f"<br><span style='color:#C0392B'>高风险表述：{', '.join(a['high_risk_phrases'])}</span>"
                else:
                    html += "，内容未抓取（可能需手动检查）"
                html += "</p>"
            rr = extra.get("repack")
            if rr:
                color = "#C0392B" if rr.get("risk_score",0) >= 60 else ("#E67E22" if rr.get("risk_score",0) >= 30 else "#27AE60")
                html += f"<p><b>重打包检测：</b><span style='color:{color}'>{rr.get('verdict','未知')}</span>（风险分：{rr.get('risk_score',0)}）"
                if rr.get("repack_tools"): html += f"<br>检测到工具残留：{', '.join(rr['repack_tools'])}"
                if rr.get("risk_factors"):
                    html += "<br>风险因素：<ul>"
                    for f in rr["risk_factors"][:5]: html += f"<li>{f}</li>"
                    html += "</ul>"
                html += "</p>"
            cr = extra.get("consistency")
            if cr:
                color = "#27AE60" if cr.get("consistency_score",0) >= 80 else ("#E67E22" if cr.get("consistency_score",0) >= 60 else "#C0392B")
                html += f"<p><b>隐私政策-代码一致性：</b><span style='color:{color}'>{cr.get('consistency_score',0)}/100</span>"
                html += f"<br>声明且使用: {len(cr.get('consistent',[]))} 项"
                if cr.get("undeclared"):
                    html += f"<br><span style='color:#C0392B'>未声明但使用(高风险): {', '.join([x['data_type'] for x in cr['undeclared']])}</span>"
                if cr.get("over_declared"):
                    html += f"<br><span style='color:#E67E22'>声明但未使用(中风险): {', '.join([x['data_type'] for x in cr['over_declared']])}</span>"
                html += "</p>"
            html += "<hr>"
        self.security_text.setHtml(html)

    def _show_network_info(self):
        """v6.0: 显示网络请求深度分析结果"""
        html = "<h3>网络请求深度分析</h3>"
        for fn, rd in self.scan_results.items():
            extra = rd.get("extra_info", {})
            ni = extra.get("network")
            if not ni:
                continue
            s = ni.get("summary", {})
            r = ni.get("risk", {})
            html += f"<h4>{fn}</h4>"
            html += f"<p><b>概览：</b>{s.get('urls_count',0)}个URL / {s.get('domains_count',0)}个域名 / {s.get('ips_count',0)}个IP"
            html += f"<br>HTTPS: {s.get('https_count',0)} / HTTP明文: <span style='color:#C0392B'>{s.get('http_plain_count',0)}</span>"
            html += f"<br>境外服务: <span style='color:#E67E22'>{s.get('overseas_count',0)}</span> / 可疑域名: {s.get('suspicious_count',0)} / WebSocket: {s.get('websocket_count',0)}</p>"
            risk_level = r.get("risk_level", "low")
            risk_color = {"high": "#C0392B", "medium": "#E67E22", "low": "#27AE60"}.get(risk_level, "#000")
            html += f"<p><b>网络风险评分：</b><span style='color:{risk_color}'>{r.get('risk_score',0)}/100 ({risk_level})</span></p>"
            if r.get("risks"):
                html += "<p><b>风险详情：</b></p><ul>"
                for risk in r["risks"]:
                    rl = {"high": "高风险", "medium": "中风险", "low": "低风险"}.get(risk["level"], risk["level"])
                    rc = {"high": "#C0392B", "medium": "#E67E22", "low": "#F1C40F"}.get(risk["level"], "#000")
                    html += f"<li><span style='color:{rc}'>[{rl}]</span> {risk['type']}: {risk['description']}"
                    if risk.get("evidence"):
                        html += f"<br><code>{', '.join(risk['evidence'][:3])}</code>"
                    html += f"<br><span style='color:#27AE60'>建议: {risk['suggestion'][:80]}</span></li>"
                html += "</ul>"
            if s.get("top_domains"):
                html += "<p><b>高频域名 TOP10：</b></p><ol>"
                for domain, count in s["top_domains"][:10]:
                    html += f"<li>{domain} ({count}次)</li>"
                html += "</ol>"
            html += "<hr>"
        self.network_text.setHtml(html)

    def _show_score_info(self):
        """v6.0: 显示风险指数结果（内部加权口径）"""
        html = "<h3>风险指数体系</h3>"
        for fn, rd in self.scan_results.items():
            extra = rd.get("extra_info", {})
            sr = extra.get("score")
            if not sr:
                continue
            html += f"<h4>{fn}</h4>"
            color = sr.get("grade_color", "#000")
            html += f"<p style='font-size:24px;'><b>风险指数：</b><span style='color:{color}'>{sr.get('total_score',0)}/100</span> "
            html += f"<span style='color:{color};font-size:18px;'>{sr.get('grade','')} - {sr.get('grade_label','')}</span></p>"
            ic = sr.get("issue_count", {})
            html += f"<p><b>问题统计：</b>高风险 <span style='color:#C0392B'>{ic.get('high',0)}</span> / "
            html += f"中风险 <span style='color:#E67E22'>{ic.get('medium',0)}</span> / "
            html += f"低风险 <span style='color:#F1C40F'>{ic.get('low',0)}</span> / "
            html += f"提示 {ic.get('info',0)} (共{ic.get('total',0)}项)</p>"
            html += "<p><b>各维度得分：</b></p>"
            html += "<table style='border-collapse:collapse;width:100%;'>"
            html += "<tr style='background:#f0f0f0;'><th style='border:1px solid #ccc;padding:6px;'>维度</th><th style='border:1px solid #ccc;padding:6px;'>得分</th><th style='border:1px solid #ccc;padding:6px;'>权重</th><th style='border:1px solid #ccc;padding:6px;'>说明</th></tr>"
            for dim, info in sr.get("dimension_scores", {}).items():
                score = info.get("score", 0)
                sc = "#27AE60" if score >= 80 else ("#E67E22" if score >= 60 else "#C0392B")
                html += f"<tr><td style='border:1px solid #ccc;padding:6px;'>{info.get('name','')}</td>"
                html += f"<td style='border:1px solid #ccc;padding:6px;color:{sc};'><b>{score}/100</b></td>"
                html += f"<td style='border:1px solid #ccc;padding:6px;'>{int(info.get('weight',0)*100)}%</td>"
                html += f"<td style='border:1px solid #ccc;padding:6px;'>{info.get('description','')}</td></tr>"
            html += "</table>"
            # 整改建议
            cs = ComplianceScorer()
            cs.set_data(rd.get("results", []), rd.get("scan_data", {}))
            advice = cs.get_grade_advice()
            html += f"<p style='margin-top:12px;'><b>整改建议：</b><span style='color:#27AE60;'>{advice}</span></p>"
            # 整改优先级 TOP5
            fixes = cs.get_prioritized_fixes()
            if fixes:
                html += "<p><b>整改优先级 TOP5：</b></p><ol>"
                for fix in fixes[:5]:
                    fc = "#C0392B" if fix["risk_level"]=="high" else ("#E67E22" if fix["risk_level"]=="medium" else "#F1C40F")
                    html += f"<li><span style='color:{fc}'>[{fix['risk_label']}]</span> {fix['name']} (优先级:{fix['priority_score']})"
                    html += f"<br><span style='color:#27AE60'>{fix['suggestion'][:60]}</span></li>"
                html += "</ol>"
            html += "<hr>"
        self.score_text.setHtml(html)

    def _show_code_audit_info(self):
        """显示代码安全审计结果"""
        html = "<h3>代码安全审计</h3>"
        for fn, rd in self.scan_results.items():
            extra = rd.get("extra_info", {})
            ca = extra.get("code_audit")
            if not ca:
                continue
            s = ca.get("summary", {})
            findings = ca.get("findings", [])
            html += f"<h4>{fn}</h4>"
            risk_color = "#C0392B" if s.get("risk_score",0) >= 60 else ("#E67E22" if s.get("risk_score",0) >= 30 else "#27AE60")
            html += f"<p><b>审计结果：</b>共发现 <b>{s.get('total_findings',0)}</b> 项问题 "
            html += f"(高风险 <span style='color:#C0392B'>{s.get('high',0)}</span> / "
            html += f"中风险 <span style='color:#E67E22'>{s.get('medium',0)}</span> / "
            html += f"低风险 <span style='color:#F1C40F'>{s.get('low',0)}</span>)"
            html += f"<br><b>代码风险评分：</b><span style='color:{risk_color}'>{s.get('risk_score',0)}/100</span></p>"
            if s.get("categories"):
                html += "<p><b>问题类别：</b>"
                for cat, count in s["categories"].items():
                    html += f"{cat}: {count}项, "
                html += "</p>"
            if findings:
                html += "<p><b>发现详情：</b></p>"
                sorted_f = sorted(findings, key=lambda x: {"high":0,"medium":1,"low":2}.get(x.get("risk",""),3))
                for f in sorted_f:
                    fc = "#C0392B" if f["risk"]=="high" else ("#E67E22" if f["risk"]=="medium" else "#F1C40F")
                    html += f"<p style='margin-left:10px;'><span style='color:{fc}'>[{f['risk_label']}]</span> <b>{f['name']}</b> (匹配{f['match_count']}次)"
                    html += f"<br>{f['description']}"
                    if f.get("evidence"):
                        html += f"<br><code>{', '.join(str(e)[:50] for e in f['evidence'][:3])}</code>"
                    html += f"<br><span style='color:#27AE60'>建议: {f['suggestion'][:80]}</span></p>"
            html += "<hr>"
        self.code_audit_text.setHtml(html)

    def _show_owasp_info(self):
        """显示 OWASP Mobile Top 10 检测结果"""
        html = "<h3>OWASP Mobile Top 10 安全风险</h3>"
        for fn, rd in self.scan_results.items():
            extra = rd.get("extra_info", {})
            ow = extra.get("owasp")
            if not ow:
                continue
            html += f"<h4>{fn}</h4>"
            risk_color = "#C0392B" if ow.get("risk_score",0) >= 60 else ("#E67E22" if ow.get("risk_score",0) >= 30 else "#27AE60")
            html += f"<p><b>风险概览：</b>检测到 <b>{ow.get('total_risks',0)}/10</b> 项风险 "
            html += f"(高风险 {ow.get('high',0)} / 中风险 {ow.get('medium',0)})"
            html += f"<br><b>OWASP 风险评分：</b><span style='color:{risk_color}'>{ow.get('risk_score',0)}/100 ({ow.get('risk_level','')})</span></p>"
            # 风险概览表
            html += "<table style='border-collapse:collapse;width:100%;margin:10px 0;'>"
            html += "<tr style='background:#2C3E50;color:white;'><th style='border:1px solid #ccc;padding:6px;'>编号</th><th style='border:1px solid #ccc;padding:6px;'>风险名称</th><th style='border:1px solid #ccc;padding:6px;'>状态</th></tr>"
            owasp_defs = OWASPMobileScanner.TOP10
            for owasp_id in sorted(owasp_defs.keys()):
                info = owasp_defs[owasp_id]
                detected = owasp_id in ow.get("detected", [])
                status = "<span style='color:#C0392B;'>✗ 检测到</span>" if detected else "<span style='color:#27AE60;'>✓ 未检测到</span>"
                bg = "#FADBD8" if detected else "#EAFAF1"
                html += f"<tr style='background:{bg};'><td style='border:1px solid #ccc;padding:6px;'>{owasp_id}</td><td style='border:1px solid #ccc;padding:6px;'>{info['name']}</td><td style='border:1px solid #ccc;padding:6px;'>{status}</td></tr>"
            html += "</table>"
            # 风险详情
            if ow.get("findings"):
                html += "<p><b>风险详情：</b></p>"
                for f in ow["findings"]:
                    fc = "#C0392B" if f["risk"]=="high" else "#E67E22"
                    html += f"<p style='margin-left:10px;'><span style='color:{fc}'>[{f['id']}]</span> <b>{f['name']}</b>"
                    html += f"<br>{f['description']}"
                    if f.get("evidence"):
                        html += f"<br>证据: {', '.join(str(e)[:60] for e in f['evidence'][:3])}"
                    html += f"<br><span style='color:#27AE60'>修复: {f['remediation'][:80]}</span></p>"
            html += "<hr>"
        self.owasp_text.setHtml(html)

    def _save_to_history(self, rd):
        try: self.history.add_record(rd["scan_data"], rd["results"], rd["summary"])
        except Exception as e: self._log(f"历史保存失败: {e}")

    def _refresh_history(self):
        try:
            records = self.history.get_all_records(200)
            self.history_table.setRowCount(len(records))
            for i, r in enumerate(records):
                self.history_table.setItem(i,0,QTableWidgetItem(r.get("scan_time","")))
                self.history_table.setItem(i,1,QTableWidgetItem(r.get("app_name","")))
                self.history_table.setItem(i,2,QTableWidgetItem(r.get("package_name","")))
                self.history_table.setItem(i,3,QTableWidgetItem(r.get("version","")))
                hi = QTableWidgetItem(str(r.get("high_count",0))); hi.setForeground(QColor("#C0392B"))
                self.history_table.setItem(i,4,hi)
                mi = QTableWidgetItem(str(r.get("medium_count",0))); mi.setForeground(QColor("#E67E22"))
                self.history_table.setItem(i,5,mi)
                self.history_table.setItem(i,6,QTableWidgetItem(str(r.get("low_count",0))))
        except Exception as e: self._log(f"历史刷新失败: {e}")

    def _clear_history(self):
        if QMessageBox.question(self,"确认","清空所有历史记录？",QMessageBox.Yes|QMessageBox.No)==QMessageBox.Yes:
            self.history.clear_all(); self._refresh_history(); self._log("历史已清空")

    def _export_report(self, fmt):
        if not self.scan_results: QMessageBox.warning(self,"提示","没有可导出的结果"); return
        od = QFileDialog.getExistingDirectory(self,"选择输出目录",self.output_dir)
        if not od: return
        c = 0
        for fn, rd in self.scan_results.items():
            bn = os.path.splitext(fn)[0]; ts = datetime.now().strftime("%Y%m%d_%H%M%S")
            try:
                if fmt=="word":
                    from scanner.report_gen import ReportGenerator
                    op = os.path.join(od,f"{bn}_报告_{ts}.docx")
                    ReportGenerator().generate(rd["scan_data"],rd["results"],rd["summary"],op)
                else:
                    op = os.path.join(od,f"{bn}_报告_{ts}.html")
                    HTMLReportGenerator().generate(rd["scan_data"],rd["results"],rd["summary"],op)
                c += 1; self._log(f"{fmt.upper()}报告: {op}")
            except Exception as e: self._log(f"导出失败 {fn}: {e}")
        QMessageBox.information(self,"完成",f"成功导出 {c} 份{fmt.upper()}报告")

    def _export_data_menu(self):
        if not self.scan_results: QMessageBox.warning(self,"提示","没有可导出的结果"); return
        items = ["JSON","CSV","Excel"]
        fmt, ok = QInputDialog.getItem(self,"选择格式","导出格式：",items,0,False)
        if ok: self._export_multi(fmt.lower())

    def _export_multi(self, fmt):
        if not self.scan_results: QMessageBox.warning(self,"提示","没有可导出的结果"); return
        od = QFileDialog.getExistingDirectory(self,"选择输出目录",self.output_dir)
        if not od: return
        c = 0
        for fn, rd in self.scan_results.items():
            bn = os.path.splitext(fn)[0]
            try:
                if fmt=="json":
                    p=os.path.join(od,f"{bn}.json"); ExportManager.to_json(rd["scan_data"],rd["results"],rd["summary"],p)
                elif fmt=="csv":
                    p=os.path.join(od,f"{bn}.csv"); ExportManager.to_csv(rd["results"],p,rd.get("scan_data"))
                elif fmt=="excel":
                    p=os.path.join(od,f"{bn}.xlsx"); ExportManager.to_excel(rd["scan_data"],rd["results"],rd["summary"],p)
                c += 1; self._log(f"{fmt.upper()}导出: {p}")
            except Exception as e: self._log(f"{fmt.upper()}导出失败 {fn}: {e}")
        QMessageBox.information(self,"完成",f"成功导出 {c} 份{fmt.upper()}文件")

    def _export_compare(self):
        if len(self.scan_results)<2: QMessageBox.warning(self,"提示","至少需要2个结果"); return
        op,_ = QFileDialog.getSaveFileName(self,"保存对比报告",os.path.join(self.output_dir,"批量对比报告.html"),"HTML (*.html)")
        if not op: return
        try:
            rl=[{"apk_name":n,"scan_data":d["scan_data"],"results":d["results"],"summary":d["summary"]} for n,d in self.scan_results.items()]
            CompareReportGenerator().generate(rl,op)
            self._log(f"对比报告: {op}"); QMessageBox.information(self,"完成",f"对比报告已生成:\n{op}")
        except Exception as e: QMessageBox.critical(self,"错误",f"生成失败: {e}")

    def _generate_dashboard(self):
        try:
            op,_ = QFileDialog.getSaveFileName(self,"保存仪表盘",os.path.join(self.output_dir,"合规仪表盘.html"),"HTML (*.html)")
            if not op: return
            DashboardGenerator().generate(self.history,op)
            self._log(f"仪表盘: {op}"); QMessageBox.information(self,"成功",f"数据仪表盘已生成:\n{op}")
        except Exception as e: QMessageBox.critical(self,"错误",f"生成失败: {e}")

    def _open_rule_config(self):
        dlg = RuleConfigDialog(self.all_rules,self.enabled_rules,self)
        if dlg.exec()==QDialog.Accepted:
            self.enabled_rules = dlg.get_enabled_rules()
            n = len(self.all_rules) if self.enabled_rules is None else len(self.enabled_rules)
            self.statusBar.showMessage(f"规则配置: 已启用 {n}/{len(self.all_rules)} 条")

    def _open_rule_editor(self):
        dlg = RuleEditorDialog(self.rules_dir,self)
        dlg.exec()
        self._load_rules_info()
        self._log("规则编辑器已关闭")

    def _show_about(self):
        QMessageBox.about(self,"关于",f"App 隐私合规检测工具 v{__version__}\n\n"
            "支持 Android APK / iOS IPA\n"
            "119+ 检测规则 · Word/HTML/PDF/JSON/CSV/Excel\n"
            "隐私政策分析 · 重打包检测 · 数据仪表盘\n"
            "iOS Mach-O深度分析 · 网络请求深度分析\n"
            "隐私政策-代码一致性检测 · 风险指数体系\n"
            "代码安全审计 · OWASP Mobile Top 10\n"
            "插件机制 · 增量扫描缓存\n"
            "规则编辑器 · 批量对比 · 历史管理\n\n"
            "仅限检测自己拥有或已获授权的应用")

    def _log(self, msg):
        ts = datetime.now().strftime("%H:%M:%S")
        self.log_text.append(f"[{ts}] {msg}")
        self.log_text.verticalScrollBar().setValue(self.log_text.verticalScrollBar().maximum())


class RuleConfigDialog(QDialog):
    def __init__(self, all_rules, enabled_rules, parent=None):
        super().__init__(parent)
        self.setWindowTitle("规则配置"); self.setMinimumSize(600,500)
        self.all_rules = all_rules; self.enabled_rules = enabled_rules; self.checkboxes = {}
        layout = QVBoxLayout(self)
        bl = QHBoxLayout()
        for txt, fn in [("全选",self._all),("全不选",self._none),("仅高风险",lambda:self._risk("high")),("仅中风险",lambda:self._risk("medium"))]:
            b=QPushButton(txt); b.clicked.connect(fn); bl.addWidget(b)
        bl.addStretch(); layout.addLayout(bl)
        self.search = QLineEdit(); self.search.setPlaceholderText("搜索规则..."); self.search.textChanged.connect(self._filter)
        layout.addWidget(self.search)
        scroll = QScrollArea(); scroll.setWidgetResizable(True)
        sc = QWidget(); self.sl = QVBoxLayout(sc)
        for r in all_rules:
            cb = QCheckBox(f"[{r.get('risk','?').upper()}] [{r.get('id','')}] {r.get('name','')}")
            cb.setChecked(True if enabled_rules is None else r.get("id") in enabled_rules)
            cb.setStyleSheet(f"color:{RISK_COLORS.get(r.get('risk','info'),'#000')};")
            self.checkboxes[r.get("id")] = cb; self.sl.addWidget(cb)
        self.sl.addStretch(); scroll.setWidget(sc); layout.addWidget(scroll,1)
        btl = QHBoxLayout(); btl.addStretch()
        ok=QPushButton("确定"); ok.clicked.connect(self.accept); btl.addWidget(ok)
        cancel=QPushButton("取消"); cancel.clicked.connect(self.reject); btl.addWidget(cancel)
        layout.addLayout(btl)
    def _all(self): [cb.setChecked(True) for cb in self.checkboxes.values()]
    def _none(self): [cb.setChecked(False) for cb in self.checkboxes.values()]
    def _risk(self, lv):
        for r in self.all_rules:
            if r.get("risk")==lv: self.checkboxes[r.get("id")].setChecked(True)
    def _filter(self, t):
        t=t.lower()
        for r in self.all_rules:
            cb=self.checkboxes[r.get("id")]
            cb.setVisible(t in r.get("name","").lower() or t in r.get("id","").lower() or not t)
    def get_enabled_rules(self):
        en=[rid for rid,cb in self.checkboxes.items() if cb.isChecked()]
        return None if len(en)==len(self.all_rules) else en
