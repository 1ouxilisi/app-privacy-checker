"""
批量任务管理对话框 v8.0
功能：
- 任务列表可视化管理
- 暂停/继续/取消任务
- 进度实时显示
- 批量添加文件
- 任务统计
"""
import os
import sys
from datetime import datetime
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QPushButton, QLabel,
    QTableWidget, QTableWidgetItem, QHeaderView, QProgressBar,
    QFileDialog, QMessageBox, QAbstractItemView, QGroupBox,
    QComboBox, QCheckBox
)
from PySide6.QtCore import Qt, QTimer
from PySide6.QtGui import QColor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))
from scanner.task_queue import TaskQueue


class BatchTaskDialog(QDialog):
    """批量任务管理对话框"""

    STATUS_LABELS = {
        "pending": "等待中",
        "running": "扫描中",
        "completed": "已完成",
        "failed": "失败",
        "skipped": "已跳过",
        "paused": "已暂停",
    }
    STATUS_COLORS = {
        "pending": "#95A5A6",
        "running": "#3498DB",
        "completed": "#27AE60",
        "failed": "#C0392B",
        "skipped": "#7F8C8D",
        "paused": "#E67E22",
    }

    def __init__(self, parent=None):
        super().__init__(parent)
        self.setWindowTitle("批量任务管理")
        self.setMinimumSize(900, 600)
        self.task_queue = TaskQueue()
        self.timer = QTimer(self)
        self.timer.timeout.connect(self._refresh)
        self.timer.start(1000)  # 每秒刷新
        self._init_ui()
        self._refresh()

    def _init_ui(self):
        layout = QVBoxLayout(self)

        # 顶部控制栏
        ctrl = QGroupBox("任务控制")
        ctrl_layout = QHBoxLayout(ctrl)

        self.btn_add = QPushButton("添加文件")
        self.btn_add.clicked.connect(self._add_files)
        self.btn_add_dir = QPushButton("添加目录")
        self.btn_add_dir.clicked.connect(self._add_directory)
        self.btn_start = QPushButton("开始扫描")
        self.btn_start.setStyleSheet("background-color:#27AE60;color:white;font-weight:bold;")
        self.btn_start.clicked.connect(self._start_all)
        self.btn_pause = QPushButton("暂停")
        self.btn_pause.clicked.connect(self._pause_all)
        self.btn_resume = QPushButton("继续")
        self.btn_resume.clicked.connect(self._resume_all)
        self.btn_cancel = QPushButton("取消选中")
        self.btn_cancel.clicked.connect(self._cancel_selected)
        self.btn_clear = QPushButton("清空已完成")
        self.btn_clear.clicked.connect(self._clear_completed)

        for b in [self.btn_add, self.btn_add_dir, self.btn_start, self.btn_pause,
                  self.btn_resume, self.btn_cancel, self.btn_clear]:
            ctrl_layout.addWidget(b)
        ctrl_layout.addStretch()
        layout.addWidget(ctrl)

        # 统计信息
        stats = QGroupBox("任务统计")
        stats_layout = QHBoxLayout(stats)
        self.lbl_total = QLabel("总数: 0")
        self.lbl_pending = QLabel("等待: 0")
        self.lbl_running = QLabel("运行: 0")
        self.lbl_completed = QLabel("完成: 0")
        self.lbl_failed = QLabel("失败: 0")
        for lbl in [self.lbl_total, self.lbl_pending, self.lbl_running,
                    self.lbl_completed, self.lbl_failed]:
            lbl.setStyleSheet("font-weight:bold;padding:5px;")
            stats_layout.addWidget(lbl)
        stats_layout.addStretch()
        layout.addWidget(stats)

        # 任务列表
        self.table = QTableWidget()
        self.table.setColumnCount(6)
        self.table.setHorizontalHeaderLabels(["文件名", "状态", "进度", "开始时间", "完成时间", "耗时"])
        self.table.horizontalHeader().setSectionResizeMode(0, QHeaderView.Stretch)
        self.table.horizontalHeader().setSectionResizeMode(1, QHeaderView.ResizeToContents)
        self.table.horizontalHeader().setSectionResizeMode(2, QHeaderView.Stretch)
        self.table.setSelectionBehavior(QAbstractItemView.SelectRows)
        self.table.setEditTriggers(QAbstractItemView.NoEditTriggers)
        layout.addWidget(self.table, 1)

        # 底部按钮
        bottom = QHBoxLayout()
        bottom.addStretch()
        self.btn_close = QPushButton("关闭")
        self.btn_close.clicked.connect(self.accept)
        bottom.addWidget(self.btn_close)
        layout.addLayout(bottom)

    def _add_files(self):
        files, _ = QFileDialog.getOpenFileNames(
            self, "选择文件", "", "移动应用 (*.apk *.ipa);;APK (*.apk);;IPA (*.ipa);;所有文件 (*.*)"
        )
        for f in files:
            self.task_queue.add_task(f)
        self._refresh()

    def _add_directory(self):
        directory = QFileDialog.getExistingDirectory(self, "选择目录")
        if not directory:
            return
        import glob
        apks = glob.glob(os.path.join(directory, "**", "*.apk"), recursive=True)
        ipas = glob.glob(os.path.join(directory, "**", "*.ipa"), recursive=True)
        for f in apks + ipas:
            self.task_queue.add_task(f)
        self._refresh()

    def _start_all(self):
        self.task_queue.start()
        self._refresh()

    def _pause_all(self):
        self.task_queue.pause()
        self._refresh()

    def _resume_all(self):
        self.task_queue.resume()
        self._refresh()

    def _cancel_selected(self):
        rows = set(item.row() for item in self.table.selectedItems())
        tasks = self.task_queue.get_all_tasks()
        for row in rows:
            if row < len(tasks):
                task_id = tasks[row].get("id")
                if task_id:
                    self.task_queue.cancel_task(task_id)
        self._refresh()

    def _clear_completed(self):
        self.task_queue.clear_completed()
        self._refresh()

    def _refresh(self):
        """刷新任务列表"""
        tasks = self.task_queue.get_all_tasks()
        stats = self.task_queue.get_stats()

        # 更新统计
        self.lbl_total.setText(f"总数: {stats.get('total', 0)}")
        self.lbl_pending.setText(f"等待: {stats.get('pending', 0)}")
        self.lbl_running.setText(f"运行: {stats.get('running', 0)}")
        self.lbl_completed.setText(f"完成: {stats.get('completed', 0)}")
        self.lbl_failed.setText(f"失败: {stats.get('failed', 0)}")

        # 更新表格
        self.table.setRowCount(len(tasks))
        for i, task in enumerate(tasks):
            filename = os.path.basename(task.get("file_path", ""))
            status = task.get("status", "pending")
            status_label = self.STATUS_LABELS.get(status, status)
            progress = task.get("progress", 0)
            start_time = task.get("start_time", "") or "-"
            end_time = task.get("end_time", "") or "-"
            duration = task.get("duration", "") or "-"

            # 文件名
            item_name = QTableWidgetItem(filename)
            item_name.setToolTip(task.get("file_path", ""))
            self.table.setItem(i, 0, item_name)

            # 状态
            item_status = QTableWidgetItem(status_label)
            item_status.setForeground(QColor(self.STATUS_COLORS.get(status, "#000")))
            self.table.setItem(i, 1, item_status)

            # 进度（用进度条单元格）
            progress_widget = self._create_progress_widget(progress, status)
            self.table.setCellWidget(i, 2, progress_widget)

            # 时间
            self.table.setItem(i, 3, QTableWidgetItem(start_time))
            self.table.setItem(i, 4, QTableWidgetItem(end_time))
            self.table.setItem(i, 5, QTableWidgetItem(duration))

    def _create_progress_widget(self, progress: int, status: str):
        """创建进度条单元格组件"""
        widget = QWidget()
        layout = QHBoxLayout(widget)
        layout.setContentsMargins(2, 2, 2, 2)
        bar = QProgressBar()
        bar.setRange(0, 100)
        bar.setValue(progress)
        bar.setTextVisible(True)
        bar.setFormat(f"{progress}%")
        if status == "completed":
            bar.setStyleSheet("QProgressBar::chunk { background-color: #27AE60; }")
        elif status == "failed":
            bar.setStyleSheet("QProgressBar::chunk { background-color: #C0392B; }")
        elif status == "running":
            bar.setStyleSheet("QProgressBar::chunk { background-color: #3498DB; }")
        layout.addWidget(bar)
        return widget

    def closeEvent(self, event):
        """关闭时停止定时器"""
        self.timer.stop()
        super().closeEvent(event)
