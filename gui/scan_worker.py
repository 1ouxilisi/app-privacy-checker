"""
扫描工作线程 v3.0
支持 Android APK 和 iOS IPA，在后台线程执行扫描
"""
import os
import sys
from PySide6.QtCore import QThread, Signal

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.apk_scanner import APKScanner
from scanner.ipa_scanner import IPAScanner
from scanner.rule_engine import RuleEngine


class ScanWorker(QThread):
    """扫描工作线程"""

    progress = Signal(int, str)
    file_started = Signal(str)
    file_finished = Signal(str, dict)
    all_finished = Signal(list)
    error = Signal(str, str)
    log = Signal(str)

    def __init__(self, files, rules_dir, output_dir=None, enabled_rules=None):
        super().__init__()
        self.files = files
        self.rules_dir = rules_dir
        self.output_dir = output_dir
        self.enabled_rules = enabled_rules
        self._is_running = True
        self.results = []

    def stop(self):
        self._is_running = False

    def run(self):
        total = len(self.files)
        self.log.emit(f"开始扫描，共 {total} 个文件")

        try:
            engine = RuleEngine(self.rules_dir)
            if self.enabled_rules is not None:
                engine.rules = [r for r in engine.rules if r.get("id") in self.enabled_rules]
                self.log.emit(f"已启用 {len(engine.rules)} 条规则")
        except Exception as e:
            self.error.emit("规则加载", str(e))
            return

        for idx, file_path in enumerate(self.files):
            if not self._is_running:
                self.log.emit("扫描已停止")
                break

            filename = os.path.basename(file_path)
            self.file_started.emit(filename)
            self.progress.emit(int(idx / total * 100), f"正在扫描: {filename}")

            try:
                ext = os.path.splitext(filename)[1].lower()
                self.log.emit(f"[{idx+1}/{total}] 解析文件: {filename} ({ext})")

                if ext == ".ipa":
                    scanner = IPAScanner(file_path)
                else:
                    scanner = APKScanner(file_path)

                scan_data = scanner.get_full_report_data()
                scan_data["file_path"] = file_path

                self.log.emit(f"[{idx+1}/{total}] 执行合规检测...")
                results = engine.run(scan_data)
                summary = engine.summarize(results)

                result_data = {
                    "file_path": file_path,
                    "apk_name": filename,
                    "scan_data": scan_data,
                    "results": results,
                    "summary": summary,
                }
                self.results.append(result_data)
                self.file_finished.emit(filename, result_data)
                self.log.emit(f"[{idx+1}/{total}] 完成: 发现 {summary['total']} 项问题 "
                              f"(高{summary['high']} 中{summary['medium']} 低{summary['low']})")

            except Exception as e:
                self.error.emit(filename, str(e))
                self.log.emit(f"[{idx+1}/{total}] 失败: {filename} - {e}")

        self.progress.emit(100, "扫描完成")
        self.all_finished.emit(self.results)
        self.log.emit(f"全部扫描完成，成功 {len(self.results)}/{total} 个文件")
