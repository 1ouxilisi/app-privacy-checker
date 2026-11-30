"""
GUI 规则编辑器 v4.0
可视化编辑检测规则，无需手写 YAML
"""
import os
import yaml
from PySide6.QtWidgets import (
    QDialog, QVBoxLayout, QHBoxLayout, QFormLayout, QPushButton,
    QLineEdit, QTextEdit, QComboBox, QListWidget, QListWidgetItem,
    QLabel, QMessageBox, QTabWidget, QWidget, QFileDialog, QSplitter
)
from PySide6.QtCore import Qt


class RuleEditorDialog(QDialog):
    """规则编辑器对话框"""

    RISK_LEVELS = [("high", "高风险"), ("medium", "中风险"), ("low", "低风险"), ("info", "提示")]
    RULE_TYPES = ["permission", "sdk", "api", "string", "component", "permission_absence", "file"]

    def __init__(self, rules_dir, parent=None):
        super().__init__(parent)
        self.setWindowTitle("规则编辑器")
        self.setMinimumSize(900, 600)
        self.rules_dir = rules_dir
        self.current_rule = None
        self.current_file = None
        self.all_rules = []
        self._init_ui()
        self._load_all_rules()

    def _init_ui(self):
        layout = QHBoxLayout(self)

        # 左侧：规则列表
        left = QWidget()
        left_layout = QVBoxLayout(left)
        left_layout.addWidget(QLabel("规则列表"))
        self.rule_list = QListWidget()
        self.rule_list.currentItemChanged.connect(self._on_rule_selected)
        left_layout.addWidget(self.rule_list, 1)

        btn_layout = QHBoxLayout()
        self.btn_new = QPushButton("新建")
        self.btn_new.clicked.connect(self._new_rule)
        self.btn_delete = QPushButton("删除")
        self.btn_delete.clicked.connect(self._delete_rule)
        self.btn_save = QPushButton("保存")
        self.btn_save.clicked.connect(self._save_rule)
        btn_layout.addWidget(self.btn_new)
        btn_layout.addWidget(self.btn_delete)
        btn_layout.addWidget(self.btn_save)
        left_layout.addLayout(btn_layout)

        # 右侧：编辑表单
        right = QWidget()
        form_layout = QFormLayout(right)

        self.id_edit = QLineEdit()
        self.id_edit.setPlaceholderText("规则编号，如 CUSTOM-001")
        form_layout.addRow("规则编号*", self.id_edit)

        self.name_edit = QLineEdit()
        self.name_edit.setPlaceholderText("规则名称")
        form_layout.addRow("规则名称*", self.name_edit)

        self.type_combo = QComboBox()
        self.type_combo.addItems(self.RULE_TYPES)
        form_layout.addRow("规则类型*", self.type_combo)

        self.risk_combo = QComboBox()
        for val, label in self.RISK_LEVELS:
            self.risk_combo.addItem(label, val)
        form_layout.addRow("风险等级*", self.risk_combo)

        self.desc_edit = QTextEdit()
        self.desc_edit.setMaximumHeight(80)
        self.desc_edit.setPlaceholderText("问题描述")
        form_layout.addRow("问题描述*", self.desc_edit)

        self.legal_edit = QTextEdit()
        self.legal_edit.setMaximumHeight(60)
        self.legal_edit.setPlaceholderText("法规依据")
        form_layout.addRow("法规依据", self.legal_edit)

        self.suggestion_edit = QTextEdit()
        self.suggestion_edit.setMaximumHeight(80)
        self.suggestion_edit.setPlaceholderText("整改建议")
        form_layout.addRow("整改建议*", self.suggestion_edit)

        self.patterns_edit = QTextEdit()
        self.patterns_edit.setPlaceholderText("匹配正则表达式，每行一个")
        form_layout.addRow("匹配模式*", self.patterns_edit)

        # 底部按钮
        bottom = QHBoxLayout()
        bottom.addStretch()
        self.btn_close = QPushButton("关闭")
        self.btn_close.clicked.connect(self.accept)
        bottom.addWidget(self.btn_close)
        form_layout.addRow(bottom)

        splitter = QSplitter(Qt.Horizontal)
        splitter.addWidget(left)
        splitter.addWidget(right)
        splitter.setSizes([300, 600])
        layout.addWidget(splitter)

    def _load_all_rules(self):
        """加载所有规则文件"""
        self.rule_list.clear()
        self.all_rules = []
        import glob
        for yf in glob.glob(os.path.join(self.rules_dir, "*.yaml")) + glob.glob(os.path.join(self.rules_dir, "*.yml")):
            try:
                with open(yf, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if data and "rules" in data:
                    for r in data["rules"]:
                        r["_file"] = yf
                        self.all_rules.append(r)
                        item = QListWidgetItem(f"[{r.get('risk','?').upper()}] {r.get('id','')} {r.get('name','')}")
                        item.setData(Qt.UserRole, r)
                        self.rule_list.addItem(item)
            except Exception as e:
                QMessageBox.warning(self, "警告", f"加载规则文件失败: {yf}\n{e}")

    def _on_rule_selected(self, current, previous):
        """规则选中事件"""
        if not current:
            return
        rule = current.data(Qt.UserRole)
        if not rule:
            return
        self.current_rule = rule
        self.current_file = rule.get("_file", "")
        self.id_edit.setText(rule.get("id", ""))
        self.name_edit.setText(rule.get("name", ""))
        rtype = rule.get("type", "permission")
        idx = self.type_combo.findText(rtype)
        if idx >= 0:
            self.type_combo.setCurrentIndex(idx)
        risk = rule.get("risk", "low")
        for i in range(self.risk_combo.count()):
            if self.risk_combo.itemData(i) == risk:
                self.risk_combo.setCurrentIndex(i)
                break
        self.desc_edit.setPlainText(rule.get("description", ""))
        self.legal_edit.setPlainText(rule.get("legal_basis", ""))
        self.suggestion_edit.setPlainText(rule.get("suggestion", ""))
        patterns = rule.get("patterns", [])
        if patterns and isinstance(patterns[0], dict):
            # SDK 类型的 patterns 是 dict 列表
            self.patterns_edit.setPlainText("\n".join(p.get("class_pattern", "") for p in patterns))
        else:
            self.patterns_edit.setPlainText("\n".join(patterns))

    def _new_rule(self):
        """新建规则"""
        self.current_rule = None
        self.current_file = os.path.join(self.rules_dir, "custom_rules.yaml")
        self.id_edit.clear()
        self.name_edit.clear()
        self.desc_edit.clear()
        self.legal_edit.clear()
        self.suggestion_edit.clear()
        self.patterns_edit.clear()
        self.id_edit.setFocus()

    def _delete_rule(self):
        """删除当前规则"""
        if not self.current_rule:
            QMessageBox.information(self, "提示", "请先选择要删除的规则")
            return
        reply = QMessageBox.question(self, "确认", f"确定删除规则 {self.current_rule.get('id','')}？",
                                     QMessageBox.Yes | QMessageBox.No)
        if reply != QMessageBox.Yes:
            return
        # 从文件中删除
        rule_file = self.current_rule.get("_file", "")
        if rule_file and os.path.exists(rule_file):
            try:
                with open(rule_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f)
                if data and "rules" in data:
                    data["rules"] = [r for r in data["rules"] if r.get("id") != self.current_rule.get("id")]
                    with open(rule_file, "w", encoding="utf-8") as f:
                        yaml.dump(data, f, allow_unicode=True, default_flow_style=False)
            except Exception as e:
                QMessageBox.critical(self, "错误", f"删除失败: {e}")
                return
        self._load_all_rules()
        QMessageBox.information(self, "成功", "规则已删除")

    def _save_rule(self):
        """保存当前规则"""
        rule_id = self.id_edit.text().strip()
        name = self.name_edit.text().strip()
        if not rule_id or not name:
            QMessageBox.warning(self, "警告", "规则编号和名称不能为空")
            return

        patterns = [p.strip() for p in self.patterns_edit.toPlainText().split("\n") if p.strip()]
        if not patterns:
            QMessageBox.warning(self, "警告", "至少需要一个匹配模式")
            return

        rule = {
            "id": rule_id,
            "name": name,
            "type": self.type_combo.currentText(),
            "risk": self.risk_combo.currentData(),
            "description": self.desc_edit.toPlainText().strip(),
            "legal_basis": self.legal_edit.toPlainText().strip(),
            "suggestion": self.suggestion_edit.toPlainText().strip(),
            "patterns": patterns,
        }

        # 保存到 custom_rules.yaml
        target_file = os.path.join(self.rules_dir, "custom_rules.yaml")
        try:
            if os.path.exists(target_file):
                with open(target_file, "r", encoding="utf-8") as f:
                    data = yaml.safe_load(f) or {"rules": []}
            else:
                data = {"rules": []}

            # 替换或添加
            existing = [r for r in data["rules"] if r.get("id") == rule_id]
            if existing:
                data["rules"] = [rule if r.get("id") == rule_id else r for r in data["rules"]]
            else:
                data["rules"].append(rule)

            with open(target_file, "w", encoding="utf-8") as f:
                yaml.dump(data, f, allow_unicode=True, default_flow_style=False)

            self._load_all_rules()
            QMessageBox.information(self, "成功", f"规则已保存到 {os.path.basename(target_file)}")
        except Exception as e:
            QMessageBox.critical(self, "错误", f"保存失败: {e}")
